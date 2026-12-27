//! SSRF-hardened HTTP client for GitHub Releases, Compare API, checksums, and
//! streaming binary downloads (`T-45.3`).

use std::fmt;
use std::io::{Read, Write};
use std::time::Duration;

use mcp_studio_core::proxy::{
    MAX_REDIRECTS, ParsedUrl, SsrfPolicy, should_forward_credentials, validate_upstream_url,
};
use mcp_studio_core::versioning::{
    DEFAULT_RELEASE_REPO, SHA256SUMS_ASSET_NAME, SemVer, validate_list_pagination,
};
use mcp_studio_storage::agent_support::validate_repo_slug;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::VERSION;
use crate::agent_support::client::GITHUB_API_VERSION;
use crate::outbound::{resolve_redirect_url, verify_resolved_ips};

use super::{
    DEFAULT_CONNECT_TIMEOUT, DownloadDigest, GITHUB_API_BASE, GITHUB_API_TIMEOUT,
    GITHUB_DOWNLOAD_TIMEOUT, GITHUB_RAW_BASE, GITHUB_WEB_BASE, GitHubChangedFile,
    GitHubCommitSummary, GitHubCompareResponse, GitHubRelease, GitHubReleaseAsset,
    MAX_API_RESPONSE_BYTES, MAX_CHECKSUM_BYTES, MAX_DOWNLOAD_BYTES, RELEASE_INDEX_BRANCH,
    RELEASE_INDEX_FILENAME, RELEASE_INDEX_SCHEMA_VERSION, RateLimitInfo, UpdaterError,
};

const GITHUB_API_HOST: &str = "api.github.com";
const GITHUB_WEB_HOST: &str = "github.com";
const DOWNLOAD_CHUNK_BYTES: usize = 64 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const COMPARE_TRUNCATION_FILES_THRESHOLD: usize = 300;
const PRERELEASE_SCAN_PER_PAGE: u8 = 30;

/// Latest release plus optional scan list and non-fatal scan error message.
pub type StatusSnapshot = (GitHubRelease, Option<Vec<GitHubRelease>>, Option<String>);

/// Configuration for connecting to GitHub Releases or an explicit mirror URL.
#[derive(Clone)]
pub struct UpdaterEndpointConfig {
    pub api_base: String,
    pub web_base: String,
    pub raw_base: String,
    pub release_index_branch: String,
    pub repo: String,
    /// Optional token read from `GITHUB_TOKEN`; forwarded only to official GitHub HTTPS hosts.
    pub github_token: Option<Zeroizing<String>>,
    pub ssrf_policy: SsrfPolicy,
    pub connect_timeout: Duration,
    pub api_timeout: Duration,
    pub download_timeout: Duration,
    pub max_download_bytes: u64,
}

impl fmt::Debug for UpdaterEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdaterEndpointConfig")
            .field("api_base", &self.api_base)
            .field("web_base", &self.web_base)
            .field("raw_base", &self.raw_base)
            .field("release_index_branch", &self.release_index_branch)
            .field("repo", &self.repo)
            .field(
                "github_token",
                &self.github_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("ssrf_policy", &self.ssrf_policy)
            .field("connect_timeout", &self.connect_timeout)
            .field("api_timeout", &self.api_timeout)
            .field("download_timeout", &self.download_timeout)
            .field("max_download_bytes", &self.max_download_bytes)
            .finish()
    }
}

impl Default for UpdaterEndpointConfig {
    fn default() -> Self {
        Self {
            api_base: GITHUB_API_BASE.to_string(),
            web_base: GITHUB_WEB_BASE.to_string(),
            raw_base: GITHUB_RAW_BASE.to_string(),
            release_index_branch: RELEASE_INDEX_BRANCH.to_string(),
            repo: DEFAULT_RELEASE_REPO.to_string(),
            github_token: None,
            ssrf_policy: SsrfPolicy::default(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            api_timeout: GITHUB_API_TIMEOUT,
            download_timeout: GITHUB_DOWNLOAD_TIMEOUT,
            max_download_bytes: MAX_DOWNLOAD_BYTES,
        }
    }
}

/// Hardened synchronous client for GitHub Releases metadata and artifact downloads.
#[derive(Debug, Clone)]
pub struct UpdaterClient {
    cfg: UpdaterEndpointConfig,
    user_agent: String,
}

impl UpdaterClient {
    /// Validate and build a client from explicit endpoint settings.
    pub fn new(mut cfg: UpdaterEndpointConfig) -> Result<Self, UpdaterError> {
        cfg.repo = validate_repo_slug(&cfg.repo)
            .map_err(|e| UpdaterError::InvalidConfig(format!("invalid repo slug: {e}")))?;
        cfg.api_base = cfg.api_base.trim().trim_end_matches('/').to_string();
        cfg.web_base = cfg.web_base.trim().trim_end_matches('/').to_string();
        cfg.raw_base = cfg.raw_base.trim().trim_end_matches('/').to_string();
        cfg.release_index_branch = cfg.release_index_branch.trim().to_string();
        encode_path_segment(&cfg.release_index_branch)?;
        validate_upstream_url(&cfg.api_base, cfg.ssrf_policy)
            .map_err(|e| UpdaterError::UnsafeUrl(e.to_string()))?;
        validate_upstream_url(&cfg.web_base, cfg.ssrf_policy)
            .map_err(|e| UpdaterError::UnsafeUrl(e.to_string()))?;
        validate_upstream_url(&cfg.raw_base, cfg.ssrf_policy)
            .map_err(|e| UpdaterError::UnsafeUrl(e.to_string()))?;
        cfg.github_token = cfg
            .github_token
            .map(|tok| tok.as_str().trim().to_string())
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new);
        Ok(Self {
            cfg,
            user_agent: format!("mcp-studio-updater/{VERSION}"),
        })
    }

    /// Build a client using default GitHub hosts, optional `repo` / `base_url` overrides,
    /// and optional `GITHUB_TOKEN` from the process environment.
    pub fn from_defaults(repo: Option<&str>, base_url: Option<&str>) -> Result<Self, UpdaterError> {
        let mut cfg = UpdaterEndpointConfig::default();
        if let Some(r) = repo.map(str::trim).filter(|s| !s.is_empty()) {
            cfg.repo = r.to_string();
        }
        if let Some(base) = base_url.map(str::trim).filter(|s| !s.is_empty()) {
            let trimmed = base.trim_end_matches('/').to_string();
            cfg.api_base = trimmed.clone();
            cfg.web_base = trimmed.clone();
            cfg.raw_base = trimmed;
        }
        if let Ok(tok) = std::env::var("GITHUB_TOKEN") {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                cfg.github_token = Some(Zeroizing::new(trimmed.to_string()));
            }
        }
        Self::new(cfg)
    }

    pub fn endpoint_config(&self) -> &UpdaterEndpointConfig {
        &self.cfg
    }

    pub fn releases_page_url(&self) -> String {
        format!("{}/{}/releases", self.cfg.web_base, self.cfg.repo)
    }

    pub fn release_tag_url(&self, tag: &str) -> String {
        let enc = encode_path_segment(tag).unwrap_or_else(|_| tag.to_string());
        format!("{}/{}/releases/tag/{enc}", self.cfg.web_base, self.cfg.repo)
    }

    pub fn compare_url(&self, from_ref: &str, to_ref: &str) -> String {
        let f = encode_path_segment(from_ref).unwrap_or_else(|_| from_ref.to_string());
        let t = encode_path_segment(to_ref).unwrap_or_else(|_| to_ref.to_string());
        format!("{}/{}/compare/{f}...{t}", self.cfg.web_base, self.cfg.repo)
    }

    /// URL of the static `releases.json` index served via `raw.githubusercontent.com`.
    pub fn release_index_url(&self) -> String {
        let branch_enc = encode_path_segment(&self.cfg.release_index_branch)
            .unwrap_or_else(|_| self.cfg.release_index_branch.clone());
        format!(
            "{}/{}/{branch_enc}/{RELEASE_INDEX_FILENAME}",
            self.cfg.raw_base, self.cfg.repo
        )
    }

    /// Fetch the static `releases.json` index from `raw_base` (zero REST API quota cost).
    pub fn fetch_release_index(&self) -> Result<Vec<GitHubRelease>, UpdaterError> {
        let url = self.release_index_url();
        let value = self.get_json_raw(&url)?;
        parse_release_index(&value)
    }

    /// Fetch latest release and full scan list in a single request when `raw` index is present.
    /// Falls back to GitHub REST API only if `releases.json` returns HTTP 404.
    pub fn fetch_status_snapshot(
        &self,
        include_prerelease: bool,
        scan_per_page: u8,
    ) -> Result<StatusSnapshot, UpdaterError> {
        match self.fetch_release_index() {
            Ok(releases) => {
                let latest = select_latest_from_list(&releases, include_prerelease)?;
                Ok((latest, Some(releases), None))
            }
            Err(UpdaterError::NotFound(_)) => {
                let latest = self.fetch_latest_release_api(include_prerelease)?;
                let (scan, scan_err) = match self.fetch_releases_api(scan_per_page, 1) {
                    Ok(list) => (Some(list), None),
                    Err(e) => (None, Some(e.to_string())),
                };
                Ok((latest, scan, scan_err))
            }
            Err(err) => Err(err),
        }
    }

    /// Fetch latest stable release via `raw` `releases.json` (fallback to API on HTTP 404).
    pub fn fetch_latest_stable(&self) -> Result<GitHubRelease, UpdaterError> {
        match self.fetch_release_index() {
            Ok(releases) => select_latest_from_list(&releases, false),
            Err(UpdaterError::NotFound(_)) => self.fetch_latest_stable_api(),
            Err(err) => Err(err),
        }
    }

    /// Fetch a paginated list of releases via `raw` `releases.json` (fallback to API on HTTP 404).
    pub fn fetch_releases(
        &self,
        per_page: u8,
        page: u32,
    ) -> Result<Vec<GitHubRelease>, UpdaterError> {
        let (valid_limit, valid_page) = validate_list_pagination(u32::from(per_page), page)?;
        match self.fetch_release_index() {
            Ok(releases) => {
                let offset = (valid_page.saturating_sub(1) as usize)
                    .saturating_mul(usize::from(valid_limit));
                Ok(releases
                    .into_iter()
                    .skip(offset)
                    .take(usize::from(valid_limit))
                    .collect())
            }
            Err(UpdaterError::NotFound(_)) => self.fetch_releases_api(valid_limit, valid_page),
            Err(err) => Err(err),
        }
    }

    /// Resolve the latest non-draft release for the selected channel via `raw` `releases.json`
    /// (fallback to API on HTTP 404).
    pub fn fetch_latest_release(
        &self,
        include_prerelease: bool,
    ) -> Result<GitHubRelease, UpdaterError> {
        match self.fetch_release_index() {
            Ok(releases) => select_latest_from_list(&releases, include_prerelease),
            Err(UpdaterError::NotFound(_)) => self.fetch_latest_release_api(include_prerelease),
            Err(err) => Err(err),
        }
    }

    /// Fetch metadata for a specific Git release tag via `raw` `releases.json`
    /// (fallback to API on HTTP 404).
    pub fn fetch_release_by_tag(&self, tag: &str) -> Result<GitHubRelease, UpdaterError> {
        let _ = encode_path_segment(tag)?;
        match self.fetch_release_index() {
            Ok(releases) => releases
                .into_iter()
                .find(|r| r.tag_name == tag)
                .ok_or_else(|| UpdaterError::NotFound(format!("release tag {tag} not found"))),
            Err(UpdaterError::NotFound(_)) => self.fetch_release_by_tag_api(tag),
            Err(err) => Err(err),
        }
    }

    fn fetch_latest_stable_api(&self) -> Result<GitHubRelease, UpdaterError> {
        let url = format!(
            "{}/repos/{}/releases/latest",
            self.cfg.api_base, self.cfg.repo
        );
        let value = self.get_json(&url)?;
        parse_github_release(&value)
    }

    fn fetch_releases_api(
        &self,
        valid_limit: u8,
        valid_page: u32,
    ) -> Result<Vec<GitHubRelease>, UpdaterError> {
        let url = format!(
            "{}/repos/{}/releases?per_page={valid_limit}&page={valid_page}",
            self.cfg.api_base, self.cfg.repo
        );
        let value = self.get_json(&url)?;
        let arr = value.as_array().ok_or_else(|| {
            UpdaterError::InvalidJson("expected array from releases endpoint".to_string())
        })?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(parse_github_release(item)?);
        }
        Ok(out)
    }

    fn fetch_latest_release_api(
        &self,
        include_prerelease: bool,
    ) -> Result<GitHubRelease, UpdaterError> {
        if !include_prerelease {
            return self.fetch_latest_stable_api();
        }
        let releases = self.fetch_releases_api(PRERELEASE_SCAN_PER_PAGE, 1)?;
        select_latest_from_list(&releases, true)
    }

    fn fetch_release_by_tag_api(&self, tag: &str) -> Result<GitHubRelease, UpdaterError> {
        let encoded = encode_path_segment(tag)?;
        let url = format!(
            "{}/repos/{}/releases/tags/{encoded}",
            self.cfg.api_base, self.cfg.repo
        );
        let value = self.get_json(&url)?;
        parse_github_release(&value)
    }

    /// Compare two Git refs via `/repos/{repo}/compare/{from}...{to}`.
    pub fn compare_refs(
        &self,
        from_ref: &str,
        to_ref: &str,
        include_files: bool,
    ) -> Result<GitHubCompareResponse, UpdaterError> {
        let from_enc = encode_path_segment(from_ref)?;
        let to_enc = encode_path_segment(to_ref)?;
        let url = format!(
            "{}/repos/{}/compare/{from_enc}...{to_enc}",
            self.cfg.api_base, self.cfg.repo
        );
        let value = self.get_json(&url)?;
        parse_compare_response(&value, include_files)
    }

    /// Download `SHA256SUMS.txt` directly from the release web URL (no API quota cost).
    pub fn fetch_sha256sums_for_tag(&self, tag: Option<&str>) -> Result<String, UpdaterError> {
        let url = self.download_url(tag, SHA256SUMS_ASSET_NAME)?;
        let resp = self.send_get(&url, false, self.cfg.api_timeout)?;
        let bytes = read_capped_bytes(resp, MAX_CHECKSUM_BYTES)?;
        String::from_utf8(bytes).map_err(|_| UpdaterError::InvalidUtf8)
    }

    /// Stream a release binary asset directly into `writer` while computing SHA-256.
    pub fn download_asset_to_writer<W: Write>(
        &self,
        tag: Option<&str>,
        asset_name: &str,
        writer: &mut W,
    ) -> Result<DownloadDigest, UpdaterError> {
        let url = self.download_url(tag, asset_name)?;
        let resp = self.send_get(&url, false, self.cfg.download_timeout)?;
        let mut reader = resp.into_reader();
        let mut buf = vec![0u8; DOWNLOAD_CHUNK_BYTES];
        let mut hasher = Sha256::new();
        let mut total = 0u64;

        loop {
            let n = reader.read(&mut buf).map_err(|e| {
                UpdaterError::Transport(format!("failed reading asset stream: {e}"))
            })?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > self.cfg.max_download_bytes {
                return Err(UpdaterError::ResponseTooLarge {
                    limit_bytes: self.cfg.max_download_bytes,
                });
            }
            hasher.update(&buf[..n]);
            writer
                .write_all(&buf[..n])
                .map_err(|e| UpdaterError::Io(format!("failed writing asset bytes: {e}")))?;
        }

        let digest = hex::encode(hasher.finalize());
        Ok(DownloadDigest {
            bytes_written: total,
            sha256_hex: digest,
        })
    }

    fn download_url(&self, tag: Option<&str>, asset_name: &str) -> Result<String, UpdaterError> {
        let asset_enc = encode_path_segment(asset_name)?;
        let url = match tag {
            Some(t) => {
                let tag_enc = encode_path_segment(t)?;
                format!(
                    "{}/{}/releases/download/{tag_enc}/{asset_enc}",
                    self.cfg.web_base, self.cfg.repo
                )
            }
            None => format!(
                "{}/{}/releases/latest/download/{asset_enc}",
                self.cfg.web_base, self.cfg.repo
            ),
        };
        Ok(url)
    }

    fn get_json(&self, url: &str) -> Result<Value, UpdaterError> {
        self.get_json_with_mode(url, true)
    }

    fn get_json_raw(&self, url: &str) -> Result<Value, UpdaterError> {
        self.get_json_with_mode(url, false)
    }

    fn get_json_with_mode(&self, url: &str, is_api_request: bool) -> Result<Value, UpdaterError> {
        let resp = self.send_get(url, is_api_request, self.cfg.api_timeout)?;
        let bytes = read_capped_bytes(resp, MAX_API_RESPONSE_BYTES)?;
        let text = String::from_utf8(bytes).map_err(|_| UpdaterError::InvalidUtf8)?;
        serde_json::from_str::<Value>(&text)
            .map_err(|e| UpdaterError::InvalidJson(format!("failed to parse JSON response: {e}")))
    }

    fn send_get(
        &self,
        url: &str,
        is_api_request: bool,
        read_timeout: Duration,
    ) -> Result<ureq::Response, UpdaterError> {
        let mut current_url = url.to_string();
        let initial_parsed = validate_upstream_url(&current_url, self.cfg.ssrf_policy)
            .map_err(|e| UpdaterError::UnsafeUrl(e.to_string()))?;
        let mut current_parsed = initial_parsed.clone();

        // Per-phase timeouts mirror `agent_support/client.rs` and `proxy_hub/forward.rs`.
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(self.cfg.connect_timeout)
            .timeout_read(read_timeout)
            .timeout_write(self.cfg.api_timeout)
            .redirects(0)
            .build();

        for _hop in 0..=MAX_REDIRECTS {
            verify_resolved_ips(
                &current_parsed.host,
                current_parsed.port,
                self.cfg.ssrf_policy,
            )
            .map_err(|e| UpdaterError::UnsafeUrl(e.to_string()))?;

            let mut req = agent
                .get(&current_url)
                .set("User-Agent", &self.user_agent)
                .set("Connection", "close");
            if is_api_request {
                req = req
                    .set("Accept", "application/vnd.github+json")
                    .set("X-GitHub-Api-Version", GITHUB_API_VERSION);
            }
            let auth_header = self
                .github_auth_for_hop(&initial_parsed, &current_parsed)
                .map(|tok| Zeroizing::new(format!("Bearer {}", tok.as_str())));
            if let Some(ref auth) = auth_header {
                req = req.set("Authorization", auth.as_str());
            }

            let resp = match req.call() {
                Ok(r) => r,
                Err(ureq::Error::Status(code, err_resp)) => {
                    return Err(map_http_error(code, err_resp));
                }
                Err(ureq::Error::Transport(t)) => {
                    return Err(UpdaterError::Transport(
                        t.message()
                            .map(str::to_string)
                            .unwrap_or_else(|| t.to_string()),
                    ));
                }
            };

            let status = resp.status();
            if (300..400).contains(&status) {
                let Some(loc) = resp.header("location") else {
                    return Err(UpdaterError::HttpStatus {
                        status,
                        message: "redirect response missing Location header".to_string(),
                    });
                };
                let next_url = resolve_redirect_url(&current_parsed, loc);
                let next_parsed = validate_upstream_url(&next_url, self.cfg.ssrf_policy)
                    .map_err(|e| UpdaterError::UnsafeUrl(e.to_string()))?;
                current_url = next_url;
                current_parsed = next_parsed;
                continue;
            }
            return Ok(resp);
        }

        Err(UpdaterError::TooManyRedirects)
    }

    fn github_auth_for_hop<'a>(
        &'a self,
        initial: &ParsedUrl,
        current: &ParsedUrl,
    ) -> Option<&'a Zeroizing<String>> {
        let token = self.cfg.github_token.as_ref()?;
        if !should_forward_credentials(initial, current) {
            return None;
        }
        if current.scheme != "https" {
            return None;
        }
        let host = current.host.as_str();
        if host.eq_ignore_ascii_case(GITHUB_API_HOST) || host.eq_ignore_ascii_case(GITHUB_WEB_HOST)
        {
            Some(token)
        } else {
            None
        }
    }
}

fn read_capped_bytes(resp: ureq::Response, max_bytes: usize) -> Result<Vec<u8>, UpdaterError> {
    let mut reader = resp.into_reader();
    let mut buf = Vec::new();
    let cap = (max_bytes as u64).saturating_add(1);
    reader
        .by_ref()
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| UpdaterError::Transport(format!("failed reading response body: {e}")))?;
    if buf.len() > max_bytes {
        return Err(UpdaterError::ResponseTooLarge {
            limit_bytes: max_bytes as u64,
        });
    }
    Ok(buf)
}

fn map_http_error(code: u16, resp: ureq::Response) -> UpdaterError {
    let retry_after_secs = resp
        .header("retry-after")
        .and_then(|v| v.trim().parse::<u64>().ok());
    let remaining = resp
        .header("x-ratelimit-remaining")
        .and_then(|v| v.trim().parse::<u64>().ok());
    let reset_at_secs = resp
        .header("x-ratelimit-reset")
        .and_then(|v| v.trim().parse::<u64>().ok());

    let raw_body = read_capped_bytes(resp, MAX_ERROR_BODY_BYTES).unwrap_or_default();
    let body_text = String::from_utf8_lossy(&raw_body);
    let message = sanitize_error_message(&body_text, code);

    let is_rate_limited = code == 429
        || (code == 403
            && (remaining == Some(0)
                || retry_after_secs.is_some()
                || message.to_ascii_lowercase().contains("rate limit")));
    if is_rate_limited {
        return UpdaterError::RateLimited(RateLimitInfo {
            status: code,
            remaining,
            reset_at_secs,
            retry_after_secs,
            message,
        });
    }
    if code == 404 {
        return UpdaterError::NotFound(message);
    }
    UpdaterError::HttpStatus {
        status: code,
        message,
    }
}

fn sanitize_error_message(body: &str, status: u16) -> String {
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

fn encode_path_segment(raw: &str) -> Result<String, UpdaterError> {
    let s = raw.trim();
    if s.is_empty() || s == "." || s == ".." || s.contains('/') || s.contains('\\') {
        return Err(UpdaterError::InvalidConfig(format!(
            "invalid URL path segment: {raw:?}"
        )));
    }
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    Ok(out)
}

fn parse_release_index(v: &Value) -> Result<Vec<GitHubRelease>, UpdaterError> {
    let schema = v
        .get("schema_version")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            UpdaterError::InvalidJson("release index missing schema_version".to_string())
        })?;
    if schema != RELEASE_INDEX_SCHEMA_VERSION {
        return Err(UpdaterError::InvalidJson(format!(
            "unsupported release index schema_version {schema} (expected {RELEASE_INDEX_SCHEMA_VERSION})"
        )));
    }
    let arr = v.get("releases").and_then(Value::as_array).ok_or_else(|| {
        UpdaterError::InvalidJson("release index missing releases array".to_string())
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(parse_github_release(item)?);
    }
    Ok(out)
}

fn select_latest_from_list(
    releases: &[GitHubRelease],
    include_prerelease: bool,
) -> Result<GitHubRelease, UpdaterError> {
    let candidates: Vec<&GitHubRelease> = releases
        .iter()
        .filter(|r| !r.draft && (include_prerelease || !r.prerelease))
        .collect();
    if candidates.is_empty() {
        return Err(UpdaterError::NotFound(
            "no published releases found".to_string(),
        ));
    }
    let mut best: Option<(SemVer, &GitHubRelease)> = None;
    for rel in &candidates {
        if let Ok(ver) = SemVer::parse(&rel.tag_name) {
            let replace = match &best {
                None => true,
                Some((prev, _)) => ver > *prev,
            };
            if replace {
                best = Some((ver, *rel));
            }
        }
    }
    if let Some((_, rel)) = best {
        return Ok(rel.clone());
    }
    Ok(candidates[0].clone())
}

fn parse_github_release(v: &Value) -> Result<GitHubRelease, UpdaterError> {
    let tag_name = v
        .get("tag_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| UpdaterError::InvalidJson("release missing tag_name".to_string()))?
        .to_string();
    let name = v
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(tag_name.as_str())
        .to_string();
    let body = v
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let prerelease = v
        .get("prerelease")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let draft = v.get("draft").and_then(Value::as_bool).unwrap_or(false);
    let published_at = v
        .get("published_at")
        .and_then(Value::as_str)
        .or_else(|| v.get("created_at").and_then(Value::as_str))
        .unwrap_or_default()
        .to_string();
    let html_url = v
        .get("html_url")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let assets = v
        .get("assets")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let asset_name = item.get("name").and_then(Value::as_str)?.to_string();
                    let url = item
                        .get("browser_download_url")
                        .and_then(Value::as_str)?
                        .to_string();
                    Some(GitHubReleaseAsset {
                        name: asset_name,
                        size: item.get("size").and_then(Value::as_u64).unwrap_or(0),
                        browser_download_url: url,
                        content_type: item
                            .get("content_type")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(GitHubRelease {
        tag_name,
        name,
        body,
        prerelease,
        draft,
        published_at,
        html_url,
        assets,
    })
}

fn parse_compare_response(
    v: &Value,
    include_files: bool,
) -> Result<GitHubCompareResponse, UpdaterError> {
    let status = v
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let ahead_by = v.get("ahead_by").and_then(Value::as_u64).unwrap_or(0);
    let behind_by = v.get("behind_by").and_then(Value::as_u64).unwrap_or(0);
    let total_commits = v.get("total_commits").and_then(Value::as_u64).unwrap_or(0);
    let html_url = v
        .get("html_url")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    let commits: Vec<GitHubCommitSummary> = v
        .get("commits")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let sha = item.get("sha").and_then(Value::as_str)?.to_string();
                    let short_sha: String = sha.chars().take(7).collect();
                    let commit_obj = item.get("commit");
                    let raw_msg = commit_obj
                        .and_then(|c| c.get("message"))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let subject = raw_msg
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    let author = commit_obj
                        .and_then(|c| c.get("author"))
                        .and_then(|a| a.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let date = commit_obj
                        .and_then(|c| c.get("author"))
                        .and_then(|a| a.get("date"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let c_url = item
                        .get("html_url")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    Some(GitHubCommitSummary {
                        sha,
                        short_sha,
                        message: subject,
                        author,
                        date,
                        html_url: c_url,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let raw_files_len = v.get("files").and_then(Value::as_array).map_or(0, Vec::len);
    let files: Vec<GitHubChangedFile> = if include_files {
        v.get("files")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| {
                        let filename = item.get("filename").and_then(Value::as_str)?.to_string();
                        Some(GitHubChangedFile {
                            filename,
                            status: item
                                .get("status")
                                .and_then(Value::as_str)
                                .unwrap_or("modified")
                                .to_string(),
                            additions: item.get("additions").and_then(Value::as_u64).unwrap_or(0),
                            deletions: item.get("deletions").and_then(Value::as_u64).unwrap_or(0),
                            changes: item.get("changes").and_then(Value::as_u64).unwrap_or(0),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let truncated = (total_commits as usize) > commits.len()
        || raw_files_len >= COMPARE_TRUNCATION_FILES_THRESHOLD;

    Ok(GitHubCompareResponse {
        status,
        ahead_by,
        behind_by,
        total_commits,
        html_url,
        commits,
        files,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::{Arc, Mutex};

    use super::*;
    use serde_json::json;

    #[derive(Debug, Clone)]
    struct RecordedReq {
        path: String,
        auth: Option<String>,
        api_version: Option<String>,
    }

    struct MockResp {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl MockResp {
        fn json(status: u16, val: Value) -> Self {
            Self {
                status,
                headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                body: serde_json::to_vec(&val).unwrap(),
            }
        }
    }

    fn spawn_mock<F>(max_reqs: usize, handler: F) -> (String, Arc<Mutex<Vec<RecordedReq>>>)
    where
        F: Fn(&str, usize) -> MockResp + Send + 'static,
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec_clone = Arc::clone(&recorded);

        std::thread::spawn(move || {
            for idx in 0..max_reqs {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]);
                let mut lines = text.lines();
                let first = lines.next().unwrap_or_default();
                let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
                let mut auth = None;
                let mut api_version = None;
                for line in lines {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("authorization") {
                            auth = Some(v.trim().to_string());
                        } else if k.eq_ignore_ascii_case("x-github-api-version") {
                            api_version = Some(v.trim().to_string());
                        }
                    }
                }
                mcp_studio_core::lock(&rec_clone).push(RecordedReq {
                    path: path.clone(),
                    auth,
                    api_version,
                });
                let resp = handler(&path, idx);
                let reason = match resp.status {
                    200 => "OK",
                    302 => "Found",
                    403 => "Forbidden",
                    404 => "Not Found",
                    429 => "Too Many Requests",
                    _ => "Error",
                };
                let mut head = format!(
                    "HTTP/1.1 {} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    resp.status,
                    resp.body.len()
                );
                for (k, v) in resp.headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&resp.body);
            }
        });

        (format!("http://{addr}"), recorded)
    }

    fn dev_client(base_url: &str, token: Option<&str>, max_download: u64) -> UpdaterClient {
        UpdaterClient::new(UpdaterEndpointConfig {
            api_base: base_url.to_string(),
            web_base: base_url.to_string(),
            raw_base: base_url.to_string(),
            repo: "five-zombie/mcp-stio".to_string(),
            github_token: token.map(|s| Zeroizing::new(s.to_string())),
            ssrf_policy: SsrfPolicy {
                allow_private_dev: true,
            },
            max_download_bytes: max_download,
            ..UpdaterEndpointConfig::default()
        })
        .unwrap()
    }

    #[test]
    fn fetches_latest_list_tag_and_compare_without_leaking_token_to_mirror() {
        // Simulates a mirror without release-index/releases.json (raw 404 -> API fallback).
        let (base, recorded) = spawn_mock(7, |path, _| match path {
            "/repos/five-zombie/mcp-stio/releases/latest" => MockResp::json(
                200,
                json!({
                    "tag_name": "v0.3.0",
                    "name": "MCP Studio v0.3.0",
                    "body": "<!-- mcp-studio-update: safe -->\n## Summary\n- Ready.",
                    "prerelease": false,
                    "draft": false,
                    "published_at": "2026-12-20T00:00:00Z",
                    "html_url": "https://github.com/five-zombie/mcp-stio/releases/tag/v0.3.0",
                    "assets": [{
                        "name": "mcp-studio-linux-amd64.tar.gz",
                        "size": 123,
                        "browser_download_url": "https://github.com/five-zombie/mcp-stio/releases/download/v0.3.0/mcp-studio-linux-amd64.tar.gz",
                        "content_type": "application/gzip"
                    }]
                }),
            ),
            "/repos/five-zombie/mcp-stio/releases?per_page=30&page=1" => MockResp::json(
                200,
                json!([
                    { "tag_name": "v0.3.1-pre", "body": "", "prerelease": true, "draft": false },
                    { "tag_name": "v0.4.0-draft", "body": "", "prerelease": false, "draft": true },
                    { "tag_name": "v0.3.0", "body": "", "prerelease": false, "draft": false }
                ]),
            ),
            "/repos/five-zombie/mcp-stio/releases/tags/v0.3.1-pre%2Bmeta" => MockResp::json(
                200,
                json!({ "tag_name": "v0.3.1-pre+meta", "body": "ok", "prerelease": true, "draft": false }),
            ),
            "/repos/five-zombie/mcp-stio/compare/v0.2.5...v0.3.0" => MockResp::json(
                200,
                json!({
                    "status": "ahead",
                    "ahead_by": 2,
                    "behind_by": 0,
                    "total_commits": 5,
                    "html_url": "https://github.com/five-zombie/mcp-stio/compare/v0.2.5...v0.3.0",
                    "commits": [{
                        "sha": "1234567890abcdef",
                        "html_url": "https://github.com/five-zombie/mcp-stio/commit/1234567890abcdef",
                        "commit": {
                            "message": "feat(updater): add client\n\nDetailed body.",
                            "author": { "name": "dev", "date": "2026-12-27T00:00:00Z" }
                        }
                    }],
                    "files": [{
                        "filename": "crates/server/src/updater/client.rs",
                        "status": "added",
                        "additions": 100,
                        "deletions": 0,
                        "changes": 100
                    }]
                }),
            ),
            _ => MockResp::json(404, json!({ "message": "not found" })),
        });

        let client = dev_client(
            &base,
            Some("ghp_secret_should_not_leak"),
            MAX_DOWNLOAD_BYTES,
        );
        let latest = client.fetch_latest_release(false).unwrap();
        assert_eq!(latest.tag_name, "v0.3.0");
        assert_eq!(latest.assets.len(), 1);

        let latest_pre = client.fetch_latest_release(true).unwrap();
        assert_eq!(latest_pre.tag_name, "v0.3.1-pre");

        let tagged = client.fetch_release_by_tag("v0.3.1-pre+meta").unwrap();
        assert_eq!(tagged.tag_name, "v0.3.1-pre+meta");

        let cmp = client.compare_refs("v0.2.5", "v0.3.0", true).unwrap();
        assert_eq!(cmp.status, "ahead");
        assert!(cmp.truncated);
        assert_eq!(cmp.commits[0].short_sha, "1234567");
        assert_eq!(cmp.commits[0].message, "feat(updater): add client");
        assert_eq!(cmp.files.len(), 1);

        let reqs = mcp_studio_core::lock(&recorded);
        assert_eq!(reqs.len(), 7);
        assert_eq!(
            reqs[0].path,
            "/five-zombie/mcp-stio/release-index/releases.json"
        );
        assert_eq!(reqs[1].path, "/repos/five-zombie/mcp-stio/releases/latest");
        assert_eq!(
            reqs[2].path,
            "/five-zombie/mcp-stio/release-index/releases.json"
        );
        assert_eq!(
            reqs[3].path,
            "/repos/five-zombie/mcp-stio/releases?per_page=30&page=1"
        );
        assert_eq!(
            reqs[4].path,
            "/five-zombie/mcp-stio/release-index/releases.json"
        );
        assert_eq!(
            reqs[5].path,
            "/repos/five-zombie/mcp-stio/releases/tags/v0.3.1-pre%2Bmeta"
        );
        assert_eq!(
            reqs[6].path,
            "/repos/five-zombie/mcp-stio/compare/v0.2.5...v0.3.0"
        );
        for req in reqs.iter() {
            assert!(req.auth.is_none(), "token leaked to non-GitHub mirror");
            if req.path.starts_with("/repos/") {
                assert_eq!(req.api_version.as_deref(), Some(GITHUB_API_VERSION));
            } else {
                assert!(req.api_version.is_none());
            }
        }

        assert!(client.fetch_releases(0, 1).is_err());
        assert!(client.fetch_releases(101, 1).is_err());
        assert!(client.fetch_releases(10, 0).is_err());
    }

    #[test]
    fn raw_release_index_serves_metadata_with_zero_api_calls_and_no_token() {
        let index_body = json!({
            "schema_version": 1,
            "generated_at": "2026-12-27T16:00:00Z",
            "repo": "five-zombie/mcp-stio",
            "releases": [
                {
                    "tag_name": "v0.3.5-pre",
                    "name": "MCP Studio v0.3.5-pre",
                    "body": "<!-- mcp-studio-update: safe -->",
                    "prerelease": true,
                    "draft": false,
                    "published_at": "2026-12-27T15:00:00Z",
                    "html_url": "",
                    "assets": []
                },
                {
                    "tag_name": "v0.3.0",
                    "name": "MCP Studio v0.3.0",
                    "body": "<!-- mcp-studio-update: minor-breaking -->\n## Migration Notes\n- Test note.",
                    "prerelease": false,
                    "draft": false,
                    "published_at": "2026-12-25T11:00:00Z",
                    "html_url": "",
                    "assets": [{
                        "name": "mcp-studio-linux-amd64.tar.gz",
                        "size": 123,
                        "browser_download_url": "",
                        "content_type": "application/gzip"
                    }]
                },
                {
                    "tag_name": "v0.2.0",
                    "name": "MCP Studio v0.2.0",
                    "body": "",
                    "prerelease": false,
                    "draft": false,
                    "published_at": "2026-12-10T00:00:00Z",
                    "html_url": "",
                    "assets": []
                }
            ]
        });
        let (base, recorded) = spawn_mock(5, move |path, _| match path {
            "/five-zombie/mcp-stio/release-index/releases.json" => {
                MockResp::json(200, index_body.clone())
            }
            _ => panic!("unexpected API call when raw index succeeded: {path}"),
        });

        let client = dev_client(&base, Some("ghp_must_not_send"), MAX_DOWNLOAD_BYTES);
        let (latest_stable, scan, scan_err) = client.fetch_status_snapshot(false, 100).unwrap();
        assert_eq!(latest_stable.tag_name, "v0.3.0");
        assert!(scan_err.is_none());
        assert_eq!(scan.unwrap().len(), 3);

        assert_eq!(
            client.fetch_latest_release(true).unwrap().tag_name,
            "v0.3.5-pre"
        );
        let page2 = client.fetch_releases(2, 2).unwrap();
        assert_eq!(page2.len(), 1);
        assert_eq!(page2[0].tag_name, "v0.2.0");
        assert_eq!(
            client.fetch_release_by_tag("v0.3.0").unwrap().assets.len(),
            1
        );
        assert!(matches!(
            client.fetch_release_by_tag("v9.9.9"),
            Err(UpdaterError::NotFound(_))
        ));

        let reqs = mcp_studio_core::lock(&recorded);
        assert_eq!(reqs.len(), 5);
        for req in reqs.iter() {
            assert_eq!(
                req.path,
                "/five-zombie/mcp-stio/release-index/releases.json"
            );
            assert!(req.auth.is_none());
            assert!(req.api_version.is_none());
        }

        // Invalid schema_version fails closed without falling back to REST API.
        let (bad_base, bad_reqs) = spawn_mock(1, |_, _| {
            MockResp::json(200, json!({ "schema_version": 99, "releases": [] }))
        });
        let bad_client = dev_client(&bad_base, None, MAX_DOWNLOAD_BYTES);
        assert!(matches!(
            bad_client.fetch_latest_stable(),
            Err(UpdaterError::InvalidJson(_))
        ));
        assert_eq!(mcp_studio_core::lock(&bad_reqs).len(), 1);
    }

    #[test]
    fn rate_limit_and_not_found_errors_are_typed() {
        let (base, _) = spawn_mock(4, |_, idx| match idx {
            0 => MockResp {
                status: 403,
                headers: vec![
                    ("X-RateLimit-Remaining".to_string(), "0".to_string()),
                    ("Retry-After".to_string(), "42".to_string()),
                    ("Content-Type".to_string(), "application/json".to_string()),
                ],
                body: serde_json::to_vec(&json!({ "message": "API rate limit exceeded" })).unwrap(),
            },
            1 => MockResp {
                status: 429,
                headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                body: serde_json::to_vec(&json!({ "message": "secondary rate limit" })).unwrap(),
            },
            _ => MockResp::json(404, json!({ "message": "Not Found" })),
        });

        let client = dev_client(&base, None, MAX_DOWNLOAD_BYTES);
        match client.fetch_latest_stable().unwrap_err() {
            UpdaterError::RateLimited(info) => {
                assert_eq!(info.status, 403);
                assert_eq!(info.remaining, Some(0));
                assert_eq!(info.retry_after_secs, Some(42));
            }
            other => panic!("expected RateLimited, got {other:?}"),
        }
        assert!(matches!(
            client.fetch_latest_stable(),
            Err(UpdaterError::RateLimited(_))
        ));
        assert!(matches!(
            client.fetch_release_by_tag("v9.9.9"),
            Err(UpdaterError::NotFound(_))
        ));
    }

    #[test]
    fn streaming_download_hashes_enforces_cap_and_blocks_metadata_redirect() {
        let payload = b"binary-release-payload-bytes".to_vec();
        let expected_hash = hex::encode(Sha256::digest(&payload));
        let payload_clone = payload.clone();

        let (base, _) = spawn_mock(4, move |path, _| match path {
            "/five-zombie/mcp-stio/releases/latest/download/SHA256SUMS.txt" => MockResp {
                status: 200,
                headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
                body: format!("{expected_hash}  mcp-studio-linux-amd64.tar.gz\n").into_bytes(),
            },
            "/five-zombie/mcp-stio/releases/download/v0.3.0/mcp-studio-linux-amd64.tar.gz" => {
                MockResp {
                    status: 302,
                    headers: vec![("Location".to_string(), "/cdn/asset.bin".to_string())],
                    body: Vec::new(),
                }
            }
            "/cdn/asset.bin" => MockResp {
                status: 200,
                headers: vec![(
                    "Content-Type".to_string(),
                    "application/octet-stream".to_string(),
                )],
                body: payload_clone.clone(),
            },
            _ => MockResp {
                status: 302,
                headers: vec![(
                    "Location".to_string(),
                    "http://169.254.169.254/latest/meta-data/".to_string(),
                )],
                body: Vec::new(),
            },
        });

        let client = dev_client(&base, None, 1024);
        let sums = client.fetch_sha256sums_for_tag(None).unwrap();
        assert!(sums.contains("mcp-studio-linux-amd64.tar.gz"));

        let mut sink = Vec::new();
        let digest = client
            .download_asset_to_writer(Some("v0.3.0"), "mcp-studio-linux-amd64.tar.gz", &mut sink)
            .unwrap();
        assert_eq!(sink, payload);
        assert_eq!(digest.bytes_written, payload.len() as u64);
        assert_eq!(digest.sha256_hex, hex::encode(Sha256::digest(&payload)));

        let mut blocked_sink = Vec::new();
        assert!(matches!(
            client.download_asset_to_writer(Some("v0.3.0"), "evil.bin", &mut blocked_sink),
            Err(UpdaterError::UnsafeUrl(_))
        ));

        let (cap_base, _) = spawn_mock(1, |_, _| MockResp {
            status: 200,
            headers: vec![(
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            )],
            body: vec![0xAB; 64],
        });
        let small_client = dev_client(&cap_base, None, 16);
        let mut cap_sink = Vec::new();
        assert!(matches!(
            small_client.download_asset_to_writer(None, "big.bin", &mut cap_sink),
            Err(UpdaterError::ResponseTooLarge { limit_bytes: 16 })
        ));
    }

    #[test]
    fn github_auth_forwarding_is_restricted_to_official_https_same_origin() {
        let client = UpdaterClient::new(UpdaterEndpointConfig {
            github_token: Some(Zeroizing::new("ghp_test_token".to_string())),
            ..UpdaterEndpointConfig::default()
        })
        .unwrap();

        let api = validate_upstream_url("https://api.github.com/repos/a/b", SsrfPolicy::default())
            .unwrap();
        let api_same =
            validate_upstream_url("https://api.github.com/other", SsrfPolicy::default()).unwrap();
        let web = validate_upstream_url("https://github.com/a/b", SsrfPolicy::default()).unwrap();
        let cdn = validate_upstream_url(
            "https://objects.githubusercontent.com/blob",
            SsrfPolicy::default(),
        )
        .unwrap();

        assert!(client.github_auth_for_hop(&api, &api_same).is_some());
        assert!(client.github_auth_for_hop(&api, &web).is_none());
        assert!(client.github_auth_for_hop(&web, &cdn).is_none());
    }
}
