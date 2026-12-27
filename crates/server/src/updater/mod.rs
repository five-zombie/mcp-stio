//! GitHub Releases client and bounded metadata cache for `mcp-studio update`
//! and the Control Plane Update Center (`F45` / `T-45.3`).
//!
//! Security and resource invariants:
//! - External calls run outside database locks with per-phase timeouts and manual
//!   redirect validation (SSRF and DNS-rebinding hardened via `outbound::verify_resolved_ips`).
//! - Optional `GITHUB_TOKEN` credentials are attached strictly to HTTPS requests
//!   targeting official GitHub hosts and are dropped on cross-origin redirects.
//! - Response bodies are capped and binary downloads stream directly into a writer
//!   while computing SHA-256 on the fly to avoid buffering large payloads in RAM.

pub mod cache;
pub mod cli;
pub mod client;
pub mod install;

use std::fmt;
use std::time::Duration;

use mcp_studio_core::versioning::{ReleaseMetadata, VersionError};
use serde::{Deserialize, Serialize};

pub use cache::{
    CacheLookup, DEFAULT_CACHE_TTL_MS, DEFAULT_REFRESH_COOLDOWN_MS, MAX_CACHE_BYTES,
    MAX_COMPARE_ENTRIES, MAX_RELEASE_PAGE_ENTRIES, UpdaterCache,
};
pub use cli::{
    CliEnv, CliIo, UPDATE_USAGE, UpdateCliOptions, execute_update, parse_update_args,
    run_update_cli, validate_update_options,
};
pub use client::{UpdaterClient, UpdaterEndpointConfig};
pub use install::{
    BACKUPS_DIRNAME, DB_FILENAME, InstallMode, InstallOutcome, InstallRequest,
    MAX_EXTRACTED_BINARY_BYTES, MAX_TAR_HEADER_ENTRIES, MAX_TAR_STREAM_BYTES, PREV_BINARY_SUFFIX,
    RollbackOutcome, SMOKE_TEST_TIMEOUT, WINDOWS_OLD_SUFFIX, archive_data_dir_for_major,
    atomic_replace_binary, backup_binary, backup_sqlite_pre_update, check_target_dir_writable,
    cleanup_windows_old_binary, compute_file_sha256, detect_install_mode, detect_install_mode_with,
    extract_binary_from_tar_gz, install_verified_archive, is_container_environment,
    prev_binary_path, resolve_canonical_exe, rollback_binary, smoke_test_binary,
    verify_download_sha256, verify_file_sha256, windows_old_binary_path,
};

/// Official GitHub REST API base URL.
pub const GITHUB_API_BASE: &str = "https://api.github.com";

/// Official GitHub web base URL used for direct release downloads and compare links.
pub const GITHUB_WEB_BASE: &str = "https://github.com";

/// Official GitHub raw content base URL used for the static `releases.json` index.
pub const GITHUB_RAW_BASE: &str = "https://raw.githubusercontent.com";

/// Branch storing the static `releases.json` index (avoids `api.github.com` quotas).
pub const RELEASE_INDEX_BRANCH: &str = "release-index";

/// Filename of the static release metadata index published to `RELEASE_INDEX_BRANCH`.
pub const RELEASE_INDEX_FILENAME: &str = "releases.json";

/// Expected `schema_version` inside `releases.json`.
pub const RELEASE_INDEX_SCHEMA_VERSION: u64 = 1;

/// Per-phase connect timeout for updater requests.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Per-phase read/write timeout for GitHub API JSON and checksum metadata requests.
pub const GITHUB_API_TIMEOUT: Duration = Duration::from_secs(15);

/// Per-phase read timeout for streaming release binary downloads.
pub const GITHUB_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Hard cap for GitHub Releases / Compare API JSON responses (4 MiB).
pub const MAX_API_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Hard cap for `SHA256SUMS.txt` downloads (1 MiB).
pub const MAX_CHECKSUM_BYTES: usize = 1024 * 1024;

/// Hard cap for streaming release artifact downloads (200 MiB).
pub const MAX_DOWNLOAD_BYTES: u64 = 200 * 1024 * 1024;

/// Rate-limit metadata extracted from GitHub HTTP 403 / 429 responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitInfo {
    pub status: u16,
    pub remaining: Option<u64>,
    pub reset_at_secs: Option<u64>,
    pub retry_after_secs: Option<u64>,
    pub message: String,
}

impl RateLimitInfo {
    /// Approximate retry delay in seconds when reported by upstream headers.
    pub fn effective_retry_after_secs(&self, now_secs: u64) -> Option<u64> {
        if let Some(secs) = self.retry_after_secs {
            return Some(secs);
        }
        self.reset_at_secs
            .map(|reset| reset.saturating_sub(now_secs))
    }
}

/// Typed errors returned by updater client and cache operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdaterError {
    InvalidConfig(String),
    UnsafeUrl(String),
    RateLimited(RateLimitInfo),
    NotFound(String),
    HttpStatus { status: u16, message: String },
    TooManyRedirects,
    ResponseTooLarge { limit_bytes: u64 },
    InvalidJson(String),
    InvalidUtf8,
    Transport(String),
    Io(String),
    Version(VersionError),
    CooldownActive { retry_after_ms: u64 },
    InvalidArchive(String),
    ChecksumMismatch { expected: String, actual: String },
    SmokeTestFailed(String),
    BackupFailed(String),
    PermissionDenied(String),
}

impl fmt::Display for UpdaterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpdaterError::InvalidConfig(msg) => write!(f, "invalid updater configuration: {msg}"),
            UpdaterError::UnsafeUrl(msg) => write!(f, "blocked unsafe updater URL: {msg}"),
            UpdaterError::RateLimited(info) => write!(f, "{}", info.message),
            UpdaterError::NotFound(msg) => write!(f, "release resource not found: {msg}"),
            UpdaterError::HttpStatus { status, message } => {
                write!(f, "HTTP {status}: {message}")
            }
            UpdaterError::TooManyRedirects => {
                write!(f, "too many redirects while fetching release")
            }
            UpdaterError::ResponseTooLarge { limit_bytes } => {
                write!(f, "response exceeded size limit of {limit_bytes} bytes")
            }
            UpdaterError::InvalidJson(msg) => write!(f, "invalid GitHub API JSON: {msg}"),
            UpdaterError::InvalidUtf8 => write!(f, "response body is not valid UTF-8"),
            UpdaterError::Transport(msg) => write!(f, "updater transport error: {msg}"),
            UpdaterError::Io(msg) => write!(f, "updater I/O error: {msg}"),
            UpdaterError::Version(err) => write!(f, "{err}"),
            UpdaterError::CooldownActive { retry_after_ms } => {
                write!(
                    f,
                    "manual update check cooldown active; retry in {}s",
                    retry_after_ms.div_ceil(1000)
                )
            }
            UpdaterError::InvalidArchive(msg) => write!(f, "invalid release archive: {msg}"),
            UpdaterError::ChecksumMismatch { expected, actual } => {
                write!(
                    f,
                    "SHA-256 checksum mismatch (expected {expected}, got {actual})"
                )
            }
            UpdaterError::SmokeTestFailed(msg) => {
                write!(f, "staged binary smoke test failed: {msg}")
            }
            UpdaterError::BackupFailed(msg) => write!(f, "pre-update backup failed: {msg}"),
            UpdaterError::PermissionDenied(msg) => write!(f, "permission denied: {msg}"),
        }
    }
}

impl std::error::Error for UpdaterError {}

impl From<VersionError> for UpdaterError {
    fn from(value: VersionError) -> Self {
        UpdaterError::Version(value)
    }
}

/// Asset entry attached to a GitHub Release response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubReleaseAsset {
    pub name: String,
    pub size: u64,
    pub browser_download_url: String,
    pub content_type: String,
}

/// Parsed GitHub Release metadata used by both CLI and Dashboard endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubRelease {
    pub tag_name: String,
    pub name: String,
    pub body: String,
    pub prerelease: bool,
    pub draft: bool,
    pub published_at: String,
    pub html_url: String,
    pub assets: Vec<GitHubReleaseAsset>,
}

impl GitHubRelease {
    /// Project into the pure `core::versioning` metadata shape for range analysis.
    pub fn to_metadata(&self) -> ReleaseMetadata {
        ReleaseMetadata {
            tag_name: self.tag_name.clone(),
            body: self.body.clone(),
            prerelease: self.prerelease,
            draft: self.draft,
            published_at: self.published_at.clone(),
        }
    }
}

/// Summarized commit item from GitHub Compare API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubCommitSummary {
    pub sha: String,
    pub short_sha: String,
    pub message: String,
    pub author: String,
    pub date: String,
    pub html_url: String,
}

/// Summarized file change entry from GitHub Compare API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubChangedFile {
    pub filename: String,
    pub status: String,
    pub additions: u64,
    pub deletions: u64,
    pub changes: u64,
}

/// Summarized result from GitHub Compare API (`/compare/<from>...<to>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubCompareResponse {
    pub status: String,
    pub ahead_by: u64,
    pub behind_by: u64,
    pub total_commits: u64,
    pub html_url: String,
    pub commits: Vec<GitHubCommitSummary>,
    pub files: Vec<GitHubChangedFile>,
    pub truncated: bool,
}

/// Streaming download outcome carrying written byte count and lowercase SHA-256 hex digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadDigest {
    pub bytes_written: u64,
    pub sha256_hex: String,
}
