//! MCP tool `agent_support.create_issue` (`AS-B.1`, `AS-B.2`, `AS-B.3`).
//!
//! Creates GitHub issues on allowlisted repositories under the configured GitHub App
//! bot identity (`<app-slug>[bot]`) with strict validation, git-remote repo inference,
//! default+custom label merging, structured attribution metadata, rate limiting,
//! and secret-free audit logging.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use mcp_studio_core::queue::ToolFailure;
use mcp_studio_storage::agent_support::{
    self, AgentSupportError, normalize_labels, validate_repo_slug,
};
use mcp_studio_storage::tickets as repo;
use serde_json::{Value, json};

use crate::agent_support::{
    MAX_AGENT_MODEL_CHARS, MAX_AGENT_NAME_CHARS, MAX_ISSUE_BODY_BYTES, MAX_ISSUE_LABELS,
    MAX_ISSUE_TITLE_CHARS, create_github_issue, format_issue_body_with_attribution,
    get_or_refresh_installation_token, infer_workspace_github_repo, resolve_github_endpoint,
};

use super::{ToolRuntime, now_ms};

fn validate_single_line_field(
    raw: Option<&str>,
    field_name: &str,
    max_chars: usize,
) -> Result<String, ToolFailure> {
    let val = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ToolFailure::new("invalid_params", format!("{field_name} is required")))?;
    if val.chars().count() > max_chars {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("{field_name} exceeds maximum length of {max_chars} characters"),
        ));
    }
    if val.chars().any(char::is_control) {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("{field_name} must be a single line without control characters"),
        ));
    }
    Ok(val.to_string())
}

fn validate_body_field(raw: Option<&str>) -> Result<String, ToolFailure> {
    let val = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ToolFailure::new("invalid_params", "body is required"))?;
    if val.len() > MAX_ISSUE_BODY_BYTES {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("body exceeds maximum size of {MAX_ISSUE_BODY_BYTES} bytes"),
        ));
    }
    Ok(val.to_string())
}

fn parse_labels_arg(args: &Value) -> Result<Vec<String>, ToolFailure> {
    let Some(raw) = args.get("labels") else {
        return Ok(Vec::new());
    };
    if raw.is_null() {
        return Ok(Vec::new());
    }
    let arr = raw
        .as_array()
        .ok_or_else(|| ToolFailure::new("invalid_params", "labels must be an array of strings"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            ToolFailure::new("invalid_params", "every entry in labels must be a string")
        })?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn map_storage_tool_err(e: AgentSupportError) -> ToolFailure {
    match e {
        AgentSupportError::Invalid(msg) => ToolFailure::new("invalid_params", msg),
        AgentSupportError::Crypto => ToolFailure::new(
            "secret_crypto_error",
            "failed to decrypt configured Agent Support private key",
        ),
        AgentSupportError::Db(msg) => ToolFailure::new("db_error", msg),
    }
}

/// Invocation context shared between workspace MCP (`POST /mcp`) and Proxy Hub Coordinated MCP mode.
pub struct AgentSupportInvocationContext<'a> {
    pub rate_limit_key: &'a str,
    pub attribution_label: &'a str,
    pub workspace_id_for_audit: Option<&'a str>,
    pub audit_actor_type: &'a str,
    pub actor_id: &'a str,
    pub project_dir: Option<&'a Path>,
    pub proxy_id: Option<&'a str>,
    pub proxy_slug: Option<&'a str>,
    pub auth_method: Option<&'a str>,
}

impl ToolRuntime {
    pub(super) async fn handle_agent_support_create_issue_async(
        self: &Arc<Self>,
        workspace_id: &str,
        agent_id: &str,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let rt = Arc::clone(self);
        let ws_id = workspace_id.to_string();
        let aid = agent_id.to_string();
        let args_owned = args.clone();
        tokio::task::spawn_blocking(move || {
            rt.execute_agent_support_create_issue(&ws_id, &aid, &args_owned)
        })
        .await
        .map_err(|e| {
            ToolFailure::new(
                "internal_error",
                format!("agent_support issue worker failed: {e}"),
            )
        })?
    }

    /// Execute `agent_support.create_issue` locally for a Proxy Hub instance in `coordinated` MCP mode (`AS-D.2`).
    /// Enforces explicit `repo` (no workspace git-remote inference), isolated rate limiting per
    /// `proxy:{proxy_id}`, proxy attribution metadata, and secret-free audit logging.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_proxy_agent_support_create_issue_async(
        self: &Arc<Self>,
        proxy_id: &str,
        proxy_title: &str,
        proxy_slug: &str,
        audit_actor_type: &'static str,
        actor_id: &str,
        auth_method: &'static str,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let rt = Arc::clone(self);
        let pid = proxy_id.to_string();
        let ptitle = proxy_title.to_string();
        let pslug = proxy_slug.to_string();
        let aid = actor_id.to_string();
        let args_owned = args.clone();
        tokio::task::spawn_blocking(move || {
            let rate_key = format!("proxy:{pid}");
            let label = if ptitle.trim().is_empty() {
                format!("Proxy: {pslug}")
            } else if ptitle.eq_ignore_ascii_case(&pslug) {
                format!("Proxy: {}", ptitle.trim())
            } else {
                format!("Proxy: {} ({pslug})", ptitle.trim())
            };
            let ctx = AgentSupportInvocationContext {
                rate_limit_key: &rate_key,
                attribution_label: &label,
                workspace_id_for_audit: None,
                audit_actor_type,
                actor_id: &aid,
                project_dir: None,
                proxy_id: Some(&pid),
                proxy_slug: Some(&pslug),
                auth_method: Some(auth_method),
            };
            rt.execute_agent_support_create_issue_in_context(&ctx, &args_owned)
        })
        .await
        .map_err(|e| {
            ToolFailure::new(
                "internal_error",
                format!("agent_support issue worker failed: {e}"),
            )
        })?
    }

    pub(super) fn execute_agent_support_create_issue(
        &self,
        workspace_id: &str,
        agent_id: &str,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let (ws_label, ws_project_dir) = {
            let db = mcp_studio_core::lock(&self.db);
            let ws_opt = mcp_studio_storage::workspaces::get(db.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
            match ws_opt {
                Some(ws) => {
                    let lbl = if !ws.title.trim().is_empty() {
                        ws.title
                    } else if !ws.slug.trim().is_empty() {
                        ws.slug
                    } else {
                        ws.id
                    };
                    (lbl, PathBuf::from(ws.project_dir))
                }
                None => (workspace_id.to_string(), PathBuf::new()),
            }
        };
        let ctx = AgentSupportInvocationContext {
            rate_limit_key: workspace_id,
            attribution_label: &ws_label,
            workspace_id_for_audit: Some(workspace_id),
            audit_actor_type: "oauth",
            actor_id: agent_id,
            project_dir: Some(&ws_project_dir),
            proxy_id: None,
            proxy_slug: None,
            auth_method: None,
        };
        self.execute_agent_support_create_issue_in_context(&ctx, args)
    }

    fn execute_agent_support_create_issue_in_context(
        &self,
        ctx: &AgentSupportInvocationContext<'_>,
        args: &Value,
    ) -> Result<Value, ToolFailure> {
        let now = now_ms();

        // 1. Validate required & optional MCP tool inputs (`AS-B.1`, `AS-B.2`).
        let agent_name = validate_single_line_field(
            args.get("agent_name").and_then(Value::as_str),
            "agent_name",
            MAX_AGENT_NAME_CHARS,
        )?;
        let agent_model = validate_single_line_field(
            args.get("agent_model").and_then(Value::as_str),
            "agent_model",
            MAX_AGENT_MODEL_CHARS,
        )?;
        let title = validate_single_line_field(
            args.get("title").and_then(Value::as_str),
            "title",
            MAX_ISSUE_TITLE_CHARS,
        )?;
        let raw_body = validate_body_field(args.get("body").and_then(Value::as_str))?;
        let req_labels = parse_labels_arg(args)?;
        let explicit_repo = args
            .get("repo")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        // 2. Load config and decrypted private key under a brief DB lock.
        let (cfg, private_key_opt) = {
            let db = mcp_studio_core::lock(&self.db);
            let cfg = agent_support::get_config_view(db.conn()).map_err(map_storage_tool_err)?;
            let key = agent_support::load_decrypted_private_key(db.conn(), &self.master_key.key)
                .map_err(map_storage_tool_err)?;
            (cfg, key)
        };

        if !cfg.enabled {
            return Err(ToolFailure::new(
                "agent_support_disabled",
                "Agent Support issue creation is disabled in Dashboard settings",
            ));
        }
        if cfg.app_id.trim().is_empty() || cfg.installation_id.trim().is_empty() {
            return Err(ToolFailure::new(
                "agent_support_not_configured",
                "Agent Support GitHub App ID or Installation ID is not configured",
            ));
        }
        let private_key_pem = private_key_opt.ok_or_else(|| {
            ToolFailure::new(
                "agent_support_not_configured",
                "Agent Support GitHub App private key is not configured",
            )
        })?;
        if cfg.allowed_repos.is_empty() {
            return Err(ToolFailure::new(
                "repo_not_allowed",
                "Agent Support allowed_repos allowlist is empty; configure at least one owner/repo in Dashboard settings",
            ));
        }

        // 3. Resolve target `owner/repo` (explicit required for Proxy Hub; inferred from
        //    `git remote get-url origin` for workspaces) and enforce `allowed_repos` (`AS-B.2`, `AS-D.2`).
        let target_repo = match (explicit_repo, ctx.project_dir) {
            (Some(raw), _) => validate_repo_slug(&raw).map_err(map_storage_tool_err)?,
            (None, Some(proj_dir)) => {
                infer_workspace_github_repo(proj_dir, &self.trusted_dir_projects)
                    .map_err(|e| ToolFailure::new("invalid_params", e))?
            }
            (None, None) => {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "repo is required when calling agent_support.create_issue through Proxy Hub (expected 'owner/repo')",
                ));
            }
        };
        let allowed_match = cfg
            .allowed_repos
            .iter()
            .find(|allowed| allowed.eq_ignore_ascii_case(&target_repo))
            .cloned();
        let Some(canonical_repo) = allowed_match else {
            return Err(ToolFailure::new(
                "repo_not_allowed",
                format!(
                    "repository '{target_repo}' is outside the configured Agent Support allowed_repos allowlist"
                ),
            ));
        };

        // 4. Merge `default_labels` + caller `labels` with deduplication & bounds (`AS-B.2`).
        let mut combined_raw_labels = cfg.default_labels.clone();
        combined_raw_labels.extend(req_labels);
        let merged_labels = normalize_labels(&combined_raw_labels, MAX_ISSUE_LABELS)
            .map_err(map_storage_tool_err)?;

        // 5. Enforce isolated sliding-window rate limit (per workspace or per `proxy:{proxy_id}`).
        {
            let mut limiter = mcp_studio_core::lock(&self.agent_support_limiter);
            if let Err(retry_ms) = limiter.check_and_record(ctx.rate_limit_key, now) {
                let scope_noun = if ctx.proxy_id.is_some() {
                    "proxy"
                } else {
                    "workspace"
                };
                return Err(ToolFailure::new(
                    "rate_limited",
                    format!(
                        "Agent Support issue creation rate limit exceeded for this {scope_noun}; retry later"
                    ),
                )
                .with_retry_after_ms(retry_ms.max(1_000) as u64));
            }
        }

        // 6. Append structured attribution metadata block (`AS-B.2`, `AS-D.2`).
        let attributed_body = format_issue_body_with_attribution(
            &raw_body,
            &agent_name,
            &agent_model,
            ctx.attribution_label,
            now,
        );

        // 7. Exchange/reuse GitHub App Installation Token & call `POST /repos/{owner}/{repo}/issues` (`AS-B.3`).
        let (api_base, policy) = resolve_github_endpoint(self);
        let token = get_or_refresh_installation_token(
            &self.agent_support_cache,
            &api_base,
            &cfg.app_id,
            &cfg.installation_id,
            &private_key_pem,
            cfg.updated_at,
            policy,
        )
        .map_err(|e| e.into_tool_failure())?;

        let issue_res = match create_github_issue(
            &api_base,
            &token,
            &canonical_repo,
            &title,
            &attributed_body,
            &merged_labels,
            policy,
        ) {
            Ok(created) => Ok(created),
            Err(err) if err.upstream_status == Some(401) => {
                // Cached installation token may have been revoked early; refresh once and retry.
                mcp_studio_core::lock(&self.agent_support_cache).invalidate();
                let fresh_token = get_or_refresh_installation_token(
                    &self.agent_support_cache,
                    &api_base,
                    &cfg.app_id,
                    &cfg.installation_id,
                    &private_key_pem,
                    cfg.updated_at,
                    policy,
                )
                .map_err(|e| e.into_tool_failure())?;
                create_github_issue(
                    &api_base,
                    &fresh_token,
                    &canonical_repo,
                    &title,
                    &attributed_body,
                    &merged_labels,
                    policy,
                )
            }
            Err(err) => Err(err),
        };

        // 8. Record non-secret audit log entry (`AS-B.3`, `AS-D.2`).
        match issue_res {
            Ok(created) => {
                let target_id = format!("{canonical_repo}#{}", created.issue_number);
                let mut meta_val = json!({
                    "repo": canonical_repo,
                    "issue_number": created.issue_number,
                    "html_url": created.html_url,
                    "author_login": created.author_login,
                    "agent_name": agent_name,
                    "agent_model": agent_model,
                    "labels": merged_labels,
                });
                if let Some(obj) = meta_val.as_object_mut() {
                    if let Some(pid) = ctx.proxy_id {
                        obj.insert("proxy_id".to_string(), json!(pid));
                    }
                    if let Some(pslug) = ctx.proxy_slug {
                        obj.insert("proxy_slug".to_string(), json!(pslug));
                    }
                    if let Some(am) = ctx.auth_method {
                        obj.insert("auth_method".to_string(), json!(am));
                    }
                }
                let meta = meta_val.to_string();
                let db = mcp_studio_core::lock(&self.db);
                if repo::audit(
                    db.conn(),
                    ctx.audit_actor_type,
                    Some(ctx.actor_id),
                    "agent_support.create_issue",
                    ctx.workspace_id_for_audit,
                    Some("github_issue"),
                    Some(&target_id),
                    &meta,
                    now_ms(),
                )
                .is_err()
                {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                }

                Ok(json!({
                    "repo": canonical_repo,
                    "issue_number": created.issue_number,
                    "html_url": created.html_url,
                    "author_login": created.author_login,
                    "labels": merged_labels,
                }))
            }
            Err(err) => {
                let mut meta_val = json!({
                    "repo": canonical_repo,
                    "agent_name": agent_name,
                    "agent_model": agent_model,
                    "error_code": err.code,
                });
                if let Some(obj) = meta_val.as_object_mut() {
                    if let Some(pid) = ctx.proxy_id {
                        obj.insert("proxy_id".to_string(), json!(pid));
                    }
                    if let Some(pslug) = ctx.proxy_slug {
                        obj.insert("proxy_slug".to_string(), json!(pslug));
                    }
                    if let Some(am) = ctx.auth_method {
                        obj.insert("auth_method".to_string(), json!(am));
                    }
                }
                let meta = meta_val.to_string();
                let db = mcp_studio_core::lock(&self.db);
                if repo::audit(
                    db.conn(),
                    ctx.audit_actor_type,
                    Some(ctx.actor_id),
                    "agent_support.create_issue.failed",
                    ctx.workspace_id_for_audit,
                    Some("github_issue"),
                    Some(&canonical_repo),
                    &meta,
                    now_ms(),
                )
                .is_err()
                {
                    self.metrics.persist_errors.fetch_add(1, Ordering::Relaxed);
                }
                Err(err.into_tool_failure())
            }
        }
    }
}
