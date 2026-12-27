//! GitHub App RS256 JWT signer, Installation Access Token exchange/cache,
//! connection verifier, and GitHub Issues REST API client (`AS-A.2`, `AS-A.3`, `AS-B.3`).

use std::fmt;
use std::io::Read;
use std::sync::Mutex;
use std::time::Duration;

use axum::http::StatusCode;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use mcp_studio_core::proxy::{SsrfPolicy, validate_upstream_url};
use mcp_studio_core::queue::ToolFailure;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{
    DEFAULT_INSTALLATION_TOKEN_TTL_SECS, InstallationTokenCache, now_unix_secs,
    parse_rfc3339_utc_secs,
};
use crate::VERSION;
use crate::control::ApiError;
use crate::outbound::verify_resolved_ips;

const GITHUB_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const GITHUB_MAX_RESPONSE_BYTES: usize = 256 * 1024;
pub(crate) const GITHUB_API_VERSION: &str = "2022-11-28";

/// Maximum GitHub App JWT lifetime per GitHub specification (`<= 10 minutes`; we issue 9 min).
const GITHUB_JWT_TTL_SECS: u64 = 540;
/// Clock drift skew backdate recommended by GitHub docs (60 seconds).
const GITHUB_JWT_BACKDATE_SECS: u64 = 60;

#[derive(Debug, Clone)]
pub struct GitHubAppError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub upstream_status: Option<u16>,
}

impl GitHubAppError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            upstream_status: None,
        }
    }

    pub fn with_upstream_status(mut self, upstream_status: u16) -> Self {
        self.upstream_status = Some(upstream_status);
        self
    }

    pub fn into_api_error(self) -> ApiError {
        ApiError::owned(self.status, self.code, self.message)
    }

    pub fn into_tool_failure(self) -> ToolFailure {
        ToolFailure::new(self.code, self.message)
    }
}

impl fmt::Display for GitHubAppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for GitHubAppError {}

#[derive(Serialize)]
struct GitHubAppJwtClaims<'a> {
    iat: u64,
    exp: u64,
    iss: &'a str,
}

/// Verify that `private_key_pem` can be parsed as a valid RSA private key for RS256 signing.
pub fn validate_rsa_private_key_pem(private_key_pem: &str) -> Result<(), GitHubAppError> {
    EncodingKey::from_rsa_pem(private_key_pem.trim().as_bytes()).map_err(|_| {
        GitHubAppError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_private_key",
            "private_key could not be parsed as a valid RSA PEM private key (PKCS#1 or PKCS#8)",
        )
    })?;
    Ok(())
}

/// Sign a GitHub App authentication JWT (`RS256`, `iss = app_id`, `exp - now <= 10 min`).
pub fn sign_github_app_jwt(
    app_id: &str,
    private_key_pem: &str,
    now_secs: u64,
) -> Result<Zeroizing<String>, GitHubAppError> {
    let iss = app_id.trim();
    if iss.is_empty() {
        return Err(GitHubAppError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "app_id is required to sign GitHub App JWT",
        ));
    }
    let key = EncodingKey::from_rsa_pem(private_key_pem.trim().as_bytes()).map_err(|_| {
        GitHubAppError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_private_key",
            "failed to parse RSA private key PEM for RS256 signing",
        )
    })?;
    let claims = GitHubAppJwtClaims {
        iat: now_secs.saturating_sub(GITHUB_JWT_BACKDATE_SECS),
        exp: now_secs.saturating_add(GITHUB_JWT_TTL_SECS),
        iss,
    };
    let header = Header::new(Algorithm::RS256);
    let jwt = encode(&header, &claims, &key).map_err(|_| {
        GitHubAppError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "jwt_sign_failed",
            "failed to sign GitHub App RS256 JWT",
        )
    })?;
    Ok(Zeroizing::new(jwt))
}

/// Response from `POST /app/installations/{installation_id}/access_tokens`.
pub struct InstallationTokenResponse {
    pub token: Zeroizing<String>,
    pub expires_at: Option<String>,
    pub expires_at_secs: u64,
}

impl fmt::Debug for InstallationTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallationTokenResponse")
            .field("token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("expires_at_secs", &self.expires_at_secs)
            .finish()
    }
}

/// Summary returned by `POST /api/control/agent-support/test` (`AS-A.3`).
#[derive(Debug, Clone, Serialize)]
pub struct GitHubAppConnectionInfo {
    pub app_id: String,
    pub app_slug: String,
    pub app_name: String,
    pub bot_login: String,
    pub installation_id: String,
    pub installation_account: Option<String>,
    pub repository_selection: Option<String>,
    pub permissions: Value,
    pub token_expires_at: Option<String>,
}

/// Created issue response from `POST /repos/{owner}/{repo}/issues` (`AS-B.3`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreatedGitHubIssue {
    pub issue_number: u64,
    pub html_url: String,
    pub author_login: String,
}

fn read_bounded_utf8(resp: ureq::Response) -> Result<String, GitHubAppError> {
    let mut reader = resp.into_reader();
    let mut buf = Vec::new();
    reader
        .by_ref()
        .take((GITHUB_MAX_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| {
            GitHubAppError::new(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                format!("failed reading GitHub API response: {e}"),
            )
        })?;
    if buf.len() > GITHUB_MAX_RESPONSE_BYTES {
        return Err(GitHubAppError::new(
            StatusCode::BAD_GATEWAY,
            "github_api_error",
            "GitHub API response exceeded maximum size limit",
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        GitHubAppError::new(
            StatusCode::BAD_GATEWAY,
            "github_api_error",
            "GitHub API returned non-UTF-8 payload",
        )
    })
}

fn sanitize_github_error_message(body: &str, status: u16) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(body)
        && let Some(msg) = v.get("message").and_then(Value::as_str)
    {
        let clean: String = msg
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(240)
            .collect();
        if !clean.is_empty() {
            return format!("GitHub API returned HTTP {status}: {clean}");
        }
    }
    format!("GitHub API returned HTTP {status}")
}

fn github_json_request(
    method: &str,
    url: &str,
    bearer_token: &str,
    body_json: Option<&Value>,
    policy: SsrfPolicy,
) -> Result<(u16, Value), GitHubAppError> {
    let parsed = validate_upstream_url(url, policy).map_err(|e| {
        GitHubAppError::new(
            StatusCode::BAD_GATEWAY,
            "unsafe_url",
            format!("blocked unsafe GitHub API URL: {e}"),
        )
    })?;
    verify_resolved_ips(&parsed.host, parsed.port, policy).map_err(|e| {
        GitHubAppError::new(
            StatusCode::BAD_GATEWAY,
            "unsafe_url",
            format!("blocked GitHub API host resolution: {e}"),
        )
    })?;

    // Use per-phase timeouts (matching `proxy_hub/forward.rs`) instead of a single
    // global `.timeout(...)` wrapper (`DeadlineStream`) to harden macOS loopback I/O.
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(GITHUB_HTTP_TIMEOUT.min(Duration::from_secs(10)))
        .timeout_read(GITHUB_HTTP_TIMEOUT)
        .timeout_write(GITHUB_HTTP_TIMEOUT)
        .redirects(0)
        .build();

    let auth_header = Zeroizing::new(format!("Bearer {bearer_token}"));
    let user_agent = format!("mcp-studio/{VERSION}");

    let mut req = agent
        .request(method, url)
        .set("Accept", "application/vnd.github+json")
        .set("X-GitHub-Api-Version", GITHUB_API_VERSION)
        .set("User-Agent", &user_agent)
        .set("Authorization", &auth_header)
        .set("Connection", "close");

    let raw_resp = match body_json {
        Some(payload) => {
            let serialized = serde_json::to_string(payload).map_err(|e| {
                GitHubAppError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "serialization_error",
                    format!("failed to encode GitHub API request payload: {e}"),
                )
            })?;
            req = req.set("Content-Type", "application/json");
            req.send_string(&serialized)
        }
        None => req.call(),
    };

    match raw_resp {
        Ok(resp) => {
            let status = resp.status();
            if (300..400).contains(&status) {
                return Err(GitHubAppError::new(
                    StatusCode::BAD_GATEWAY,
                    "github_redirect_blocked",
                    format!("GitHub API returned unexpected redirect HTTP {status}"),
                )
                .with_upstream_status(status));
            }
            let text = read_bounded_utf8(resp)?;
            if text.trim().is_empty() {
                return Ok((status, json!({})));
            }
            let parsed_json: Value = serde_json::from_str(&text).map_err(|_| {
                GitHubAppError::new(
                    StatusCode::BAD_GATEWAY,
                    "github_api_error",
                    "GitHub API returned invalid JSON",
                )
                .with_upstream_status(status)
            })?;
            Ok((status, parsed_json))
        }
        Err(ureq::Error::Status(code, resp)) => {
            let err_body = read_bounded_utf8(resp).unwrap_or_default();
            let msg = sanitize_github_error_message(&err_body, code);
            let mapped = match code {
                401 => GitHubAppError::new(StatusCode::BAD_GATEWAY, "github_auth_failed", msg),
                403 => GitHubAppError::new(StatusCode::FORBIDDEN, "github_forbidden", msg),
                404 => GitHubAppError::new(StatusCode::NOT_FOUND, "github_not_found", msg),
                422 => GitHubAppError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "github_validation_failed",
                    msg,
                ),
                429 => {
                    GitHubAppError::new(StatusCode::TOO_MANY_REQUESTS, "github_rate_limited", msg)
                }
                _ => GitHubAppError::new(StatusCode::BAD_GATEWAY, "github_api_error", msg),
            };
            Err(mapped.with_upstream_status(code))
        }
        Err(ureq::Error::Transport(t)) => Err(GitHubAppError::new(
            StatusCode::BAD_GATEWAY,
            "github_transport_error",
            format!(
                "GitHub API transport failed: {}",
                t.message()
                    .map(str::to_string)
                    .unwrap_or_else(|| t.to_string())
            ),
        )),
    }
}

/// Exchange an RS256 GitHub App JWT for a GitHub App Installation Access Token (`AS-A.2`).
pub fn exchange_installation_token(
    api_base: &str,
    app_id: &str,
    installation_id: &str,
    private_key_pem: &str,
    policy: SsrfPolicy,
) -> Result<InstallationTokenResponse, GitHubAppError> {
    let now_secs = now_unix_secs();
    let jwt = sign_github_app_jwt(app_id, private_key_pem, now_secs)?;
    let base = api_base.trim_end_matches('/');
    let url = format!("{base}/app/installations/{installation_id}/access_tokens");
    let (_, body) = github_json_request("POST", &url, &jwt, Some(&json!({})), policy)?;

    let raw_token = body
        .get("token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            GitHubAppError::new(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                "GitHub installation token response did not include a token",
            )
        })?;
    let expires_at = body
        .get("expires_at")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let expires_at_secs = expires_at
        .as_deref()
        .and_then(parse_rfc3339_utc_secs)
        .unwrap_or_else(|| now_secs.saturating_add(DEFAULT_INSTALLATION_TOKEN_TTL_SECS));

    Ok(InstallationTokenResponse {
        token: Zeroizing::new(raw_token.to_string()),
        expires_at,
        expires_at_secs,
    })
}

/// Retrieve a cached Installation Access Token or exchange a new one when absent/near expiry (`AS-A.2`).
#[allow(clippy::too_many_arguments)]
pub fn get_or_refresh_installation_token(
    cache: &Mutex<InstallationTokenCache>,
    api_base: &str,
    app_id: &str,
    installation_id: &str,
    private_key_pem: &str,
    config_updated_at: i64,
    policy: SsrfPolicy,
) -> Result<Zeroizing<String>, GitHubAppError> {
    let now_secs = now_unix_secs();
    {
        let guard = mcp_studio_core::lock(cache);
        if let Some(tok) = guard.get(
            api_base,
            app_id,
            installation_id,
            config_updated_at,
            now_secs,
        ) {
            return Ok(tok);
        }
    }

    let exchanged =
        exchange_installation_token(api_base, app_id, installation_id, private_key_pem, policy)?;
    let token_copy = Zeroizing::new(exchanged.token.as_str().to_string());
    {
        let mut guard = mcp_studio_core::lock(cache);
        guard.put(
            api_base,
            app_id,
            installation_id,
            config_updated_at,
            exchanged.token,
            exchanged.expires_at_secs,
        );
    }
    Ok(token_copy)
}

/// Verify GitHub App credentials end-to-end (`GET /app`, `GET /app/installations/{id}`,
/// and `POST /app/installations/{id}/access_tokens`) for `POST /api/control/agent-support/test` (`AS-A.3`).
pub fn verify_github_app_connection(
    api_base: &str,
    app_id: &str,
    installation_id: &str,
    private_key_pem: &str,
    policy: SsrfPolicy,
) -> Result<GitHubAppConnectionInfo, GitHubAppError> {
    let now_secs = now_unix_secs();
    let jwt = sign_github_app_jwt(app_id, private_key_pem, now_secs)?;
    let base = api_base.trim_end_matches('/');

    let (_, app_json) = github_json_request("GET", &format!("{base}/app"), &jwt, None, policy)?;
    let app_slug = app_json
        .get("slug")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("github-app")
        .to_string();
    let app_name = app_json
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&app_slug)
        .to_string();

    let (_, inst_json) = github_json_request(
        "GET",
        &format!("{base}/app/installations/{installation_id}"),
        &jwt,
        None,
        policy,
    )?;
    let installation_account = inst_json
        .get("account")
        .and_then(|a| a.get("login"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let repository_selection = inst_json
        .get("repository_selection")
        .and_then(Value::as_str)
        .map(str::to_string);
    let permissions = inst_json
        .get("permissions")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let token_resp =
        exchange_installation_token(api_base, app_id, installation_id, private_key_pem, policy)?;

    Ok(GitHubAppConnectionInfo {
        app_id: app_id.trim().to_string(),
        bot_login: format!("{app_slug}[bot]"),
        app_slug,
        app_name,
        installation_id: installation_id.trim().to_string(),
        installation_account,
        repository_selection,
        permissions,
        token_expires_at: token_resp.expires_at,
    })
}

/// Create a GitHub issue via `POST /repos/{owner}/{repo}/issues` using an Installation Token (`AS-B.3`).
pub fn create_github_issue(
    api_base: &str,
    installation_token: &str,
    repo: &str,
    title: &str,
    body: &str,
    labels: &[String],
    policy: SsrfPolicy,
) -> Result<CreatedGitHubIssue, GitHubAppError> {
    let base = api_base.trim_end_matches('/');
    let url = format!("{base}/repos/{repo}/issues");
    let mut payload = json!({
        "title": title,
        "body": body,
    });
    if !labels.is_empty()
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("labels".to_string(), json!(labels));
    }

    let (_, resp) = github_json_request("POST", &url, installation_token, Some(&payload), policy)?;
    let issue_number = resp.get("number").and_then(Value::as_u64).ok_or_else(|| {
        GitHubAppError::new(
            StatusCode::BAD_GATEWAY,
            "github_api_error",
            "GitHub create issue response missing 'number'",
        )
    })?;
    let html_url = resp
        .get("html_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            GitHubAppError::new(
                StatusCode::BAD_GATEWAY,
                "github_api_error",
                "GitHub create issue response missing 'html_url'",
            )
        })?
        .to_string();
    let author_login = resp
        .get("user")
        .and_then(|u| u.get("login"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("github-app[bot]")
        .to_string();

    Ok(CreatedGitHubIssue {
        issue_number,
        html_url,
        author_login,
    })
}
