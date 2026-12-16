//! Agent Support GitHub App Bot (`AS-A.2`, `AS-A.3`, `AS-B.1`..`AS-B.3`).
//!
//! Enables connected MCP agents to open GitHub issues under a configured GitHub App
//! installation identity (`<app-slug>[bot]`) rather than a personal user token:
//! - Signs short-lived RS256 JWTs (`<= 10 min`) from the master-key-decrypted PEM private key.
//! - Exchanges JWTs for Installation Access Tokens and caches them in memory until near expiry.
//! - Enforces strict `owner/repo` allowlists, input size/sanitization limits, per-workspace rate
//!   limiting, structured agent attribution metadata, and non-secret audit logging.

pub mod client;
pub mod handlers;
#[cfg(test)]
pub(crate) mod tests;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use mcp_studio_core::proxy::SsrfPolicy;
use mcp_studio_storage::agent_support::validate_repo_slug;
use zeroize::Zeroizing;

pub use client::{
    CreatedGitHubIssue, GitHubAppConnectionInfo, GitHubAppError, InstallationTokenResponse,
    create_github_issue, exchange_installation_token, get_or_refresh_installation_token,
    sign_github_app_jwt, validate_rsa_private_key_pem, verify_github_app_connection,
};
pub use handlers::{
    AgentSupportPutBody, AgentSupportTestBody, agent_support_get, agent_support_put,
    agent_support_test,
};

pub const GITHUB_API_BASE: &str = "https://api.github.com";

/// Safety margin before an installation token expires (refresh 2 minutes early).
const TOKEN_REFRESH_MARGIN_SECS: u64 = 120;
/// Fallback installation token TTL when `expires_at` cannot be parsed (55 minutes).
const DEFAULT_INSTALLATION_TOKEN_TTL_SECS: u64 = 55 * 60;

/// Per-workspace issue creation rate limit (max 10 issues per 5-minute sliding window).
pub const RATE_LIMIT_WINDOW_MS: i64 = 5 * 60 * 1000;
pub const RATE_LIMIT_MAX_ISSUES: usize = 10;
const MAX_RATE_LIMIT_WORKSPACES: usize = 512;

/// Input guardrail limits for `agent_support.create_issue` (`AS-B.2`).
pub const MAX_AGENT_NAME_CHARS: usize = 100;
pub const MAX_AGENT_MODEL_CHARS: usize = 120;
pub const MAX_ISSUE_TITLE_CHARS: usize = 256;
pub const MAX_ISSUE_BODY_BYTES: usize = 32 * 1024;
pub const MAX_ISSUE_LABELS: usize = 20;

pub fn resolve_github_endpoint(_rt: &crate::tools::ToolRuntime) -> (String, SsrfPolicy) {
    #[cfg(test)]
    {
        if let Some(ep) = mcp_studio_core::lock(&_rt.github_api_test_endpoint).clone() {
            return ep;
        }
    }
    (GITHUB_API_BASE.to_string(), SsrfPolicy::default())
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone, PartialEq, Eq)]
struct TokenCacheKey {
    api_base: String,
    app_id: String,
    installation_id: String,
    config_updated_at: i64,
}

struct CachedInstallationToken {
    key: TokenCacheKey,
    token: Zeroizing<String>,
    expires_at_secs: u64,
}

/// In-memory cache for the active GitHub App Installation Access Token (`AS-A.2`).
/// Automatically invalidates whenever `app_id`, `installation_id`, `api_base`, or
/// `config_updated_at` changes, or when the token is within `TOKEN_REFRESH_MARGIN_SECS` of expiry.
#[derive(Default)]
pub struct InstallationTokenCache {
    entry: Option<CachedInstallationToken>,
}

impl InstallationTokenCache {
    pub fn get(
        &self,
        api_base: &str,
        app_id: &str,
        installation_id: &str,
        config_updated_at: i64,
        now_secs: u64,
    ) -> Option<Zeroizing<String>> {
        let entry = self.entry.as_ref()?;
        if entry.key.api_base != api_base
            || entry.key.app_id != app_id
            || entry.key.installation_id != installation_id
            || entry.key.config_updated_at != config_updated_at
        {
            return None;
        }
        if now_secs.saturating_add(TOKEN_REFRESH_MARGIN_SECS) >= entry.expires_at_secs {
            return None;
        }
        Some(Zeroizing::new(entry.token.as_str().to_string()))
    }

    pub fn put(
        &mut self,
        api_base: &str,
        app_id: &str,
        installation_id: &str,
        config_updated_at: i64,
        token: Zeroizing<String>,
        expires_at_secs: u64,
    ) {
        self.entry = Some(CachedInstallationToken {
            key: TokenCacheKey {
                api_base: api_base.to_string(),
                app_id: app_id.to_string(),
                installation_id: installation_id.to_string(),
                config_updated_at,
            },
            token,
            expires_at_secs,
        });
    }

    pub fn invalidate(&mut self) {
        self.entry = None;
    }
}

/// Bounded per-workspace sliding-window rate limiter for `agent_support.create_issue`.
#[derive(Default)]
pub struct AgentSupportRateLimiter {
    hits: HashMap<String, Vec<i64>>,
}

impl AgentSupportRateLimiter {
    pub fn check_and_record(&mut self, workspace_id: &str, now_ms: i64) -> Result<(), i64> {
        if !self.hits.contains_key(workspace_id) && self.hits.len() >= MAX_RATE_LIMIT_WORKSPACES {
            self.hits.retain(|_, v| {
                v.retain(|t| now_ms.saturating_sub(*t) < RATE_LIMIT_WINDOW_MS);
                !v.is_empty()
            });
            if self.hits.len() >= MAX_RATE_LIMIT_WORKSPACES
                && let Some(oldest) = self
                    .hits
                    .iter()
                    .min_by_key(|(_, v)| v.last().copied().unwrap_or(0))
                    .map(|(k, _)| k.clone())
            {
                self.hits.remove(&oldest);
            }
        }
        let entries = self.hits.entry(workspace_id.to_string()).or_default();
        entries.retain(|t| now_ms.saturating_sub(*t) < RATE_LIMIT_WINDOW_MS);
        if entries.len() >= RATE_LIMIT_MAX_ISSUES {
            let earliest = entries.first().copied().unwrap_or(now_ms);
            let retry_after = earliest
                .saturating_add(RATE_LIMIT_WINDOW_MS)
                .saturating_sub(now_ms)
                .max(1_000);
            return Err(retry_after);
        }
        entries.push(now_ms);
        Ok(())
    }
}

/// Parse an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`, optional fractional seconds)
/// into UNIX epoch seconds. Returns `None` on malformed input.
pub fn parse_rfc3339_utc_secs(raw: &str) -> Option<u64> {
    let s = raw.trim();
    let s = s.strip_suffix('Z').or_else(|| s.strip_suffix('z'))?;
    let (date_part, time_part) = s.split_once('T').or_else(|| s.split_once('t'))?;
    let time_whole = time_part.split('.').next()?;

    let mut d_parts = date_part.split('-');
    let year: i64 = d_parts.next()?.parse().ok()?;
    let month: u32 = d_parts.next()?.parse().ok()?;
    let day: u32 = d_parts.next()?.parse().ok()?;
    if d_parts.next().is_some() {
        return None;
    }

    let mut t_parts = time_whole.split(':');
    let hour: u32 = t_parts.next()?.parse().ok()?;
    let minute: u32 = t_parts.next()?.parse().ok()?;
    let second: u32 = t_parts.next()?.parse().ok()?;
    if t_parts.next().is_some() {
        return None;
    }

    if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        return None;
    }
    let total_secs = (days as u64).checked_mul(86_400)?.checked_add(
        u64::from(hour) * 3_600 + u64::from(minute) * 60 + u64::from(second.min(59)),
    )?;
    Some(total_secs)
}

/// Howard Hinnant's civil-from-days / days-from-civil algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => return None,
    };
    if day > max_day {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe as i64 - 719_468)
}

/// Format UNIX milliseconds as an ISO-8601 / RFC-3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_rfc3339_utc_ms(now_ms: i64) -> String {
    let secs = now_ms.max(0) / 1_000;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Extract a GitHub `owner/repo` slug from an HTTPS or SSH `git remote` URL.
pub fn parse_github_remote_url(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    let path_part = if let Some(rest) = trimmed
        .strip_prefix("https://github.com/")
        .or_else(|| trimmed.strip_prefix("http://github.com/"))
        .or_else(|| trimmed.strip_prefix("ssh://git@github.com/"))
        .or_else(|| trimmed.strip_prefix("git://github.com/"))
        .or_else(|| trimmed.strip_prefix("git@github.com:"))
    {
        rest
    } else {
        trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .and_then(|s| s.split_once('@').map(|(_, host_path)| host_path))
            .and_then(|hp| hp.strip_prefix("github.com/"))?
    };

    let clean = path_part.trim_end_matches('/').trim_end_matches(".git");
    validate_repo_slug(clean).ok()
}

/// Infer the GitHub `owner/repo` from `git remote get-url origin` inside `project_dir`.
pub fn infer_workspace_github_repo(
    project_dir: &Path,
    trusted_dir_projects: &[PathBuf],
) -> Result<String, String> {
    if project_dir.as_os_str().is_empty() {
        return Err("workspace project_dir is not configured".to_string());
    }
    let canon_dir = if !trusted_dir_projects.is_empty() {
        mcp_studio_core::policy::validate_project_dir(project_dir, trusted_dir_projects)
            .map_err(|e| e.to_string())?
    } else {
        std::fs::canonicalize(project_dir)
            .map_err(|e| format!("invalid workspace project_dir: {e}"))?
    };

    let out = Command::new("git")
        .args(["remote", "get-url", "origin"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .current_dir(&canon_dir)
        .output()
        .map_err(|e| format!("failed to run git remote get-url origin: {e}"))?;
    if !out.status.success() {
        return Err("failed to read git remote 'origin' for active workspace".to_string());
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    parse_github_remote_url(&raw).ok_or_else(|| {
        "git remote 'origin' is not a recognized GitHub owner/repo URL; pass 'repo' explicitly"
            .to_string()
    })
}

fn sanitize_metadata_inline(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| if c == '|' { '/' } else { c })
        .collect()
}

/// Append a structured Agent Support attribution block to the issue `body` (`AS-B.2`).
pub fn format_issue_body_with_attribution(
    body: &str,
    agent_name: &str,
    agent_model: &str,
    workspace_label: &str,
    now_ms: i64,
) -> String {
    let clean_body = body.replace('\0', "").trim().to_string();
    let clean_agent = sanitize_metadata_inline(agent_name);
    let clean_model = sanitize_metadata_inline(agent_model);
    let clean_workspace = sanitize_metadata_inline(workspace_label);
    let timestamp = format_rfc3339_utc_ms(now_ms);

    format!(
        "{clean_body}\n\n---\n### Agent Support Metadata\n- **Agent Name:** {clean_agent}\n- **Agent Model:** {clean_model}\n- **Workspace:** {clean_workspace}\n- **Timestamp:** {timestamp}\n"
    )
}
