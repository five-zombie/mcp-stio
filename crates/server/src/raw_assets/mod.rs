//! Workspace raw assets (`<knowledge_dir>/raw-assets/{images,svgs,html,videos,raws}/`)
//! validation, canonical path guards, streaming temp-to-rename ingestion, quota checks,
//! and `.gitignore` guidance for `F42` (`FR-17` / `D54`).

use std::time::Duration;

use serde::Serialize;

mod git_helper;
mod ops;
mod paths;
mod specs;
#[cfg(test)]
mod tests;
mod validation;

pub use git_helper::{
    GIT_BLOCK_END, GIT_BLOCK_START, GitConfigMode, GitConfigOutcome, apply_git_raw_assets_config,
    has_raw_assets_git_rule,
};

pub(crate) use ops::list_assets_with_extra;
pub use ops::{
    cleanup_orphan_temp_files, delete_asset, get_asset_entry, ingest_asset_stream, list_assets,
    rename_asset,
};
pub use paths::{
    ensure_raw_assets_dirs, is_tmp_upload_name, resolve_asset_path, sanitize_filename,
};
pub use specs::{
    default_allowed_extensions, detect_extractors, is_download_only_raw, load_extra_raw_extensions,
    normalize_extra_extensions, save_extra_raw_extensions, security_headers_for,
};
pub(crate) use specs::{detect_extractors_with_path, find_executable_on_path};

pub const RAW_ASSETS_DIR: &str = "raw-assets";
pub const TMP_UPLOAD_PREFIX: &str = ".upload-";
pub const TMP_UPLOAD_SUFFIX: &str = ".tmp";
pub const DEFAULT_WORKSPACE_QUOTA_BYTES: u64 = 250 * 1024 * 1024;
pub const ORPHAN_TMP_MAX_AGE: Duration = Duration::from_secs(10 * 60);

pub const MAX_IMAGE_BYTES: u64 = 5 * 1024 * 1024;
pub const MAX_SVG_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_HTML_BYTES: u64 = 5 * 1024 * 1024;
pub const MAX_VIDEO_BYTES: u64 = 50 * 1024 * 1024;
pub const MAX_RAW_DOC_BYTES: u64 = 15 * 1024 * 1024;
pub const MAX_RAW_TEXT_BYTES: u64 = 10 * 1024 * 1024;

pub const ZIP_MAX_ENTRIES: usize = 2048;
pub const ZIP_MAX_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
pub const ZIP_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
pub const ZIP_MAX_COMPRESSION_RATIO: u64 = 100;

pub(super) const STREAM_COPY_BUF_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetCategory {
    Images,
    Svgs,
    Html,
    Videos,
    Raws,
}

impl AssetCategory {
    pub const ALL: [Self; 5] = [
        Self::Images,
        Self::Svgs,
        Self::Html,
        Self::Videos,
        Self::Raws,
    ];

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "images" => Some(Self::Images),
            "svgs" => Some(Self::Svgs),
            "html" => Some(Self::Html),
            "videos" => Some(Self::Videos),
            "raws" => Some(Self::Raws),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Images => "images",
            Self::Svgs => "svgs",
            Self::Html => "html",
            Self::Videos => "videos",
            Self::Raws => "raws",
        }
    }

    pub fn max_bytes_for_ext(self, ext: &str) -> u64 {
        match self {
            Self::Images => MAX_IMAGE_BYTES,
            Self::Svgs => MAX_SVG_BYTES,
            Self::Html => MAX_HTML_BYTES,
            Self::Videos => MAX_VIDEO_BYTES,
            Self::Raws => {
                if matches!(ext, "txt" | "md" | "csv" | "rtf") {
                    MAX_RAW_TEXT_BYTES
                } else {
                    MAX_RAW_DOC_BYTES
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    Reject,
    Overwrite,
    Rename,
}

impl ConflictPolicy {
    pub fn parse(raw: Option<&str>) -> Result<Self, AssetError> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(Self::Reject),
            Some(v) => match v.to_ascii_lowercase().as_str() {
                "reject" => Ok(Self::Reject),
                "overwrite" => Ok(Self::Overwrite),
                "rename" => Ok(Self::Rename),
                _ => Err(AssetError::InvalidParams(
                    "on_conflict must be 'reject', 'overwrite', or 'rename'".to_string(),
                )),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssetEntry {
    pub category: AssetCategory,
    pub filename: String,
    pub path: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssetQuotaSummary {
    pub used_bytes: u64,
    pub quota_bytes: u64,
    pub remaining_bytes: u64,
    pub git_warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExtractorStatus {
    pub pdftotext: bool,
    pub ffprobe: bool,
    pub ffmpeg: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssetResponseHeaders {
    pub content_security_policy: Option<&'static str>,
    pub allow_same_origin_frame: bool,
    pub attachment: bool,
}

pub fn limits_by_category_json() -> serde_json::Value {
    serde_json::json!({
        "images": MAX_IMAGE_BYTES,
        "svgs": MAX_SVG_BYTES,
        "html": MAX_HTML_BYTES,
        "videos": MAX_VIDEO_BYTES,
        "raws_doc": MAX_RAW_DOC_BYTES,
        "raws_text": MAX_RAW_TEXT_BYTES,
        "quota_total": DEFAULT_WORKSPACE_QUOTA_BYTES,
    })
}

#[derive(Debug)]
pub enum AssetError {
    InvalidParams(String),
    NotFound(String),
    Conflict(String),
    PayloadTooLarge(String),
    QuotaExceeded(String),
    UnsupportedMediaType(String),
    InvalidAsset(String),
    Boundary(String),
    Busy(String),
    Io(String),
}

impl std::fmt::Display for AssetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidParams(m)
            | Self::NotFound(m)
            | Self::Conflict(m)
            | Self::PayloadTooLarge(m)
            | Self::QuotaExceeded(m)
            | Self::UnsupportedMediaType(m)
            | Self::InvalidAsset(m)
            | Self::Boundary(m)
            | Self::Busy(m)
            | Self::Io(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for AssetError {}

#[derive(Debug, Clone, Copy)]
pub struct AssetIngestOptions<'a> {
    pub conflict_policy: ConflictPolicy,
    pub expected_sha256: Option<&'a str>,
    pub quota_bytes: u64,
}
