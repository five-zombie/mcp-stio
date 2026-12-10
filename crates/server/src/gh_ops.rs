//! Guarded GitHub CLI (`gh`) & Actions operations (`gh:read` / `gh:write`, Fase 13 / D33 / T-13.3).
//!
//! Verifies `gh` availability and `gh auth status` before executing commands, validates
//! `owner/repo` identifiers, bounds output sizes, and produces audit metadata for mutations.

use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;

use crate::tools::truncate_utf8_chars;

const MAX_GH_STDOUT_BYTES: usize = 512 * 1024;

pub struct GhCtx<'a> {
    pub project_dir: Option<&'a Path>,
    pub max_answer_chars: usize,
}

fn validate_repo_slug(raw: &str) -> Result<String, ToolFailure> {
    let trimmed = raw.trim();
    let Some((owner, repo)) = trimmed.split_once('/') else {
        return Err(ToolFailure::new(
            "invalid_params",
            "repo must use 'owner/repo' format",
        ));
    };
    let valid_part = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    };
    if !valid_part(owner) || !valid_part(repo) || repo.contains('/') {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("invalid repository identifier '{raw}'"),
        ));
    }
    Ok(format!("{owner}/{repo}"))
}

fn validate_gh_cli_value(
    field: &str,
    raw: &str,
    allow_spaces: bool,
) -> Result<String, ToolFailure> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.starts_with('-')
        || trimmed.contains('\0')
        || trimmed.contains("..")
        || trimmed
            .chars()
            .any(|c| c.is_control() || (!allow_spaces && c.is_whitespace()))
    {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("invalid {field} value '{raw}'"),
        ));
    }
    Ok(trimmed.to_string())
}

fn infer_repo_from_git_remote(project_dir: Option<&Path>) -> Option<String> {
    let dir = project_dir?;
    if dir.as_os_str().is_empty() || !dir.is_dir() {
        return None;
    }
    let out = Command::new("git")
        .args(["remote", "get-url", "origin"])
        .current_dir(dir)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let url = String::from_utf8_lossy(&out.stdout).trim().to_string();
    // Support `https://github.com/owner/repo.git` and `git@github.com:owner/repo.git`.
    let slug_part = if let Some(rest) = url.strip_prefix("git@github.com:") {
        rest
    } else {
        let idx = url.find("github.com/")?;
        &url[idx + "github.com/".len()..]
    };
    let cleaned = slug_part.trim_end_matches(".git").trim_end_matches('/');
    validate_repo_slug(cleaned).ok()
}

fn resolve_repo(ctx: &GhCtx<'_>, args: &Value) -> Result<Option<String>, ToolFailure> {
    if let Some(r) = args
        .get("repo")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return validate_repo_slug(r).map(Some);
    }
    Ok(infer_repo_from_git_remote(ctx.project_dir))
}

fn ensure_gh_ready() -> Result<(), ToolFailure> {
    let auth = Command::new("gh")
        .args(["auth", "status"])
        .env("GH_PROMPT_DISABLED", "1")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            ToolFailure::new(
                "gh_unavailable",
                format!("GitHub CLI ('gh') is not available in PATH: {e}"),
            )
        })?;
    if !auth.status.success() {
        let detail = String::from_utf8_lossy(&auth.stderr).trim().to_string();
        return Err(ToolFailure::new(
            "gh_unauthenticated",
            if detail.is_empty() {
                "gh CLI is not authenticated; run `gh auth login` first".to_string()
            } else {
                format!("gh CLI authentication check failed: {detail}")
            },
        ));
    }
    Ok(())
}

fn run_gh(args: &[String]) -> Result<String, ToolFailure> {
    ensure_gh_ready()?;
    let out = Command::new("gh")
        .args(args)
        .env("GH_PROMPT_DISABLED", "1")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| ToolFailure::new("gh_error", format!("failed to execute gh: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(ToolFailure::new(
            "gh_error",
            if stderr.is_empty() {
                format!("gh exited with status {}", out.status)
            } else {
                stderr
            },
        ));
    }
    let slice = if out.stdout.len() > MAX_GH_STDOUT_BYTES {
        &out.stdout[..MAX_GH_STDOUT_BYTES]
    } else {
        &out.stdout
    };
    Ok(String::from_utf8_lossy(slice).into_owned())
}

pub fn handle_gh_read(ctx: &GhCtx<'_>, tool: &str, args: &Value) -> Result<Value, ToolFailure> {
    let repo_slug = resolve_repo(ctx, args)?;

    match tool {
        "gh.actions_list" => {
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(10)
                .clamp(1, 30);
            let mut gh_args = vec![
                "run".to_string(),
                "list".to_string(),
                "--limit".to_string(),
                limit.to_string(),
                "--json".to_string(),
                "databaseId,workflowName,headBranch,status,conclusion,url".to_string(),
            ];
            if let Some(ref r) = repo_slug {
                gh_args.push("-R".to_string());
                gh_args.push(r.clone());
            }
            if let Some(wf) = args
                .get("workflow")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                gh_args.push("-w".to_string());
                gh_args.push(validate_gh_cli_value("workflow", wf, true)?);
            }
            if let Some(br) = args
                .get("branch")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                gh_args.push("-b".to_string());
                gh_args.push(validate_gh_cli_value("branch", br, false)?);
            }
            let raw = run_gh(&gh_args)?;
            let runs: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!([]));
            Ok(json!({ "repo": repo_slug, "runs": runs }))
        }
        "gh.actions_view" => {
            let run_id = args
                .get("run_id")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| ToolFailure::new("invalid_params", "run_id is required"))?;
            let mut gh_args = vec![
                "run".to_string(),
                "view".to_string(),
                run_id.to_string(),
                "--json".to_string(),
                "databaseId,workflowName,headBranch,status,conclusion,url,jobs".to_string(),
            ];
            if let Some(ref r) = repo_slug {
                gh_args.push("-R".to_string());
                gh_args.push(r.clone());
            }
            let raw = run_gh(&gh_args)?;
            let detail: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
            Ok(json!({ "repo": repo_slug, "run": detail }))
        }
        "gh.actions_logs" => {
            let run_id = args
                .get("run_id")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| ToolFailure::new("invalid_params", "run_id is required"))?;
            let failed_only = args
                .get("failed_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let tail_lines = args
                .get("tail_lines")
                .and_then(|v| v.as_u64())
                .unwrap_or(120)
                .clamp(10, 500) as usize;
            let max_chars = ctx.max_answer_chars.max(1024);

            let mut gh_args = vec!["run".to_string(), "view".to_string(), run_id.to_string()];
            if let Some(job_id) = args.get("job_id").and_then(|v| v.as_u64()) {
                gh_args.push("--job".to_string());
                gh_args.push(job_id.to_string());
                gh_args.push("--log".to_string());
            } else if failed_only {
                gh_args.push("--log-failed".to_string());
            } else {
                gh_args.push("--log".to_string());
            }
            if let Some(ref r) = repo_slug {
                gh_args.push("-R".to_string());
                gh_args.push(r.clone());
            }
            let raw = run_gh(&gh_args)?;
            let all_lines: Vec<&str> = raw.lines().collect();
            let start = all_lines.len().saturating_sub(tail_lines);
            let tailed = all_lines[start..].join("\n");
            let (bounded, truncated) = truncate_utf8_chars(&tailed, max_chars);
            Ok(json!({
                "repo": repo_slug,
                "run_id": run_id,
                "logs": bounded,
                "truncated": truncated || start > 0,
            }))
        }
        "gh.pr_list" => {
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(10)
                .clamp(1, 30);
            let mut gh_args = vec![
                "pr".to_string(),
                "list".to_string(),
                "--limit".to_string(),
                limit.to_string(),
                "--json".to_string(),
                "number,title,state,headRefName,baseRefName,url".to_string(),
            ];
            if let Some(ref r) = repo_slug {
                gh_args.push("-R".to_string());
                gh_args.push(r.clone());
            }
            let raw = run_gh(&gh_args)?;
            let prs: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!([]));
            Ok(json!({ "repo": repo_slug, "pull_requests": prs }))
        }
        "gh.pr_view" => {
            let pr_num = args
                .get("pr_number")
                .or_else(|| args.get("number"))
                .and_then(|v| v.as_u64())
                .ok_or_else(|| ToolFailure::new("invalid_params", "pr_number is required"))?;
            let mut gh_args = vec![
                "pr".to_string(),
                "view".to_string(),
                pr_num.to_string(),
                "--json".to_string(),
                "number,title,state,headRefName,baseRefName,url,body".to_string(),
            ];
            if let Some(ref r) = repo_slug {
                gh_args.push("-R".to_string());
                gh_args.push(r.clone());
            }
            let raw = run_gh(&gh_args)?;
            let pr: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
            Ok(json!({ "repo": repo_slug, "pull_request": pr }))
        }
        other => Err(ToolFailure::new(
            "tool_not_found",
            format!("unknown gh read tool '{other}'"),
        )),
    }
}

pub fn handle_gh_write(
    ctx: &GhCtx<'_>,
    tool: &str,
    args: &Value,
) -> Result<(Value, Value), ToolFailure> {
    let repo_slug = resolve_repo(ctx, args)?;

    match tool {
        "gh.actions_rerun" => {
            let run_id = args
                .get("run_id")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| ToolFailure::new("invalid_params", "run_id is required"))?;
            let failed_only = args
                .get("failed_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let mut gh_args = vec!["run".to_string(), "rerun".to_string(), run_id.to_string()];
            if failed_only {
                gh_args.push("--failed".to_string());
            }
            if let Some(ref r) = repo_slug {
                gh_args.push("-R".to_string());
                gh_args.push(r.clone());
            }
            // Exit status & stderr already checked by `run_gh`; stdout is unused.
            run_gh(&gh_args)?;
            let meta = json!({ "repo": repo_slug, "run_id": run_id, "failed_only": failed_only });
            Ok((
                json!({
                    "rerun_triggered": true,
                    "repo": repo_slug,
                    "run_id": run_id,
                    "failed_only": failed_only,
                }),
                meta,
            ))
        }
        "gh.pr_create" => {
            let title = args
                .get("title")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolFailure::new("invalid_params", "title is required"))?;
            let body = args.get("body").and_then(|v| v.as_str()).unwrap_or("");
            let draft = args.get("draft").and_then(|v| v.as_bool()).unwrap_or(false);

            let mut gh_args = vec![
                "pr".to_string(),
                "create".to_string(),
                "--title".to_string(),
                title.to_string(),
                "--body".to_string(),
                body.to_string(),
            ];
            if draft {
                gh_args.push("--draft".to_string());
            }
            if let Some(head) = args
                .get("head")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                gh_args.push("--head".to_string());
                gh_args.push(validate_gh_cli_value("head", head, false)?);
            }
            if let Some(base) = args
                .get("base")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                gh_args.push("--base".to_string());
                gh_args.push(validate_gh_cli_value("base", base, false)?);
            }
            if let Some(ref r) = repo_slug {
                gh_args.push("-R".to_string());
                gh_args.push(r.clone());
            }
            let out = run_gh(&gh_args)?;
            let url = out.lines().last().unwrap_or("").trim().to_string();
            let meta = json!({ "repo": repo_slug, "title": title, "url": url });
            Ok((
                json!({ "created": true, "repo": repo_slug, "title": title, "url": url }),
                meta,
            ))
        }
        "gh.pr_comment" => {
            let pr_num = args
                .get("pr_number")
                .or_else(|| args.get("number"))
                .and_then(|v| v.as_u64())
                .ok_or_else(|| ToolFailure::new("invalid_params", "pr_number is required"))?;
            let body = args
                .get("body")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ToolFailure::new("invalid_params", "body is required"))?;
            let mut gh_args = vec![
                "pr".to_string(),
                "comment".to_string(),
                pr_num.to_string(),
                "--body".to_string(),
                body.to_string(),
            ];
            if let Some(ref r) = repo_slug {
                gh_args.push("-R".to_string());
                gh_args.push(r.clone());
            }
            // Exit status & stderr already checked by `run_gh`; stdout is unused.
            run_gh(&gh_args)?;
            let meta = json!({ "repo": repo_slug, "pr_number": pr_num });
            Ok((
                json!({ "commented": true, "repo": repo_slug, "pr_number": pr_num }),
                meta,
            ))
        }
        other => Err(ToolFailure::new(
            "tool_not_found",
            format!("unknown gh write tool '{other}'"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gh_cli_arg_validation_rejects_flag_injection_and_control_chars() {
        assert!(validate_gh_cli_value("branch", "--repo=evil/repo", false).is_err());
        assert!(validate_gh_cli_value("workflow", "-R", true).is_err());
        assert!(validate_gh_cli_value("head", "feat/foo bar", false).is_err());
        assert!(validate_gh_cli_value("base", "main\n--flag", false).is_err());
        assert_eq!(
            validate_gh_cli_value("branch", "feat/my-branch", false).unwrap(),
            "feat/my-branch"
        );
        assert_eq!(
            validate_gh_cli_value("workflow", "CI Build", true).unwrap(),
            "CI Build"
        );
    }
}
