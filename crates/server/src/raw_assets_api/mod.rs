//! Control Plane REST API for Workspace Raw Assets (`F42` / `FR-17` / `T-42.2`).
//!
//! Endpoints:
//! - `GET    /api/v1/workspaces/{id}/raw-assets?category=&q=&limit=`
//! - `POST   /api/v1/workspaces/{id}/raw-assets?category=<cat>&filename=<name>&on_conflict=reject|overwrite|rename`
//! - `GET    /api/v1/workspaces/{id}/raw-assets/content?path=<rel>&download=0|1`
//! - `GET    /api/v1/workspaces/{id}/raw-assets/extract?path=<rel>&page=<n>&offset=<k>&limit=<m>`
//! - `GET    /api/v1/workspaces/{id}/raw-assets/video-frame?path=<rel>&at_sec=<f>&max_width=<px>`
//! - `DELETE /api/v1/workspaces/{id}/raw-assets?path=<rel>`
//! - `PATCH  /api/v1/workspaces/{id}/raw-assets`
//!
//! Security & resource invariants:
//! - All endpoints require an active operator session cookie (`session_from`).
//! - Mutations (`POST`, `DELETE`, `PATCH`) require `X-CSRF-Token` (`require_csrf`),
//!   record structured `audit_log` rows without file contents/secrets, and publish
//!   SSE `workspace.raw_assets_updated`.
//! - Uploads stream directly through a bounded channel into `spawn_blocking`
//!   (`ingest_asset_stream`) so videos/documents are never buffered in RAM.
//! - Content serving streams file handles in 64 KiB chunks with HTTP `Range` (`206` / `416`),
//!   `ETag`, `X-Content-Type-Options: nosniff`, `Cross-Origin-Resource-Policy: same-origin`,
//!   and per-category CSP `sandbox` / `Content-Disposition: attachment` preserved via
//!   `PreserveRawAssetHeaders`.
//! - Global SQLite lock is never held across filesystem I/O or streaming.

use serde::Deserialize;

mod handlers;
mod helpers;
#[cfg(test)]
mod tests;

pub use handlers::{
    raw_assets_content, raw_assets_delete, raw_assets_extract, raw_assets_git_config,
    raw_assets_list, raw_assets_rename, raw_assets_upload, raw_assets_video_frame,
};
pub(crate) use helpers::{RawAssetsDirError, resolve_raw_assets_project_dir};

pub(super) const STREAM_CHUNK_BYTES: usize = 64 * 1024;
pub(super) const STREAM_CHANNEL_CAPACITY: usize = 4;
pub(super) const UPLOAD_MEM_CLAIM_BYTES: u64 = 256 * 1024;
pub(super) const CONTENT_MEM_CLAIM_BYTES: u64 = 64 * 1024;
pub(super) const DEFAULT_VIDEO_FRAME_WIDTH: u32 = 960;
pub(super) const MIN_VIDEO_FRAME_WIDTH: u32 = 64;
pub(super) const MAX_VIDEO_FRAME_WIDTH: u32 = 1280;
pub(super) const ASSET_CACHE_CONTROL: &str = "private, max-age=60";
pub(super) const DEFAULT_ASSET_CSP: &str = "default-src 'none'; frame-ancestors 'self'";

#[derive(Deserialize, Default)]
pub struct ListAssetsQuery {
    pub category: Option<String>,
    pub q: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Deserialize)]
pub struct UploadAssetQuery {
    pub category: String,
    pub filename: String,
    pub on_conflict: Option<String>,
}

#[derive(Deserialize)]
pub struct AssetPathQuery {
    pub path: String,
}

#[derive(Deserialize)]
pub struct AssetContentQuery {
    pub path: String,
    pub download: Option<u8>,
}

#[derive(Deserialize)]
pub struct AssetExtractQuery {
    pub path: String,
    pub page: Option<u32>,
    pub sheet: Option<String>,
    pub offset: Option<u64>,
    pub limit: Option<usize>,
}

#[derive(Deserialize)]
pub struct VideoFrameQuery {
    pub path: String,
    pub at_sec: Option<f64>,
    pub max_width: Option<u32>,
}

#[derive(Deserialize)]
pub struct RenameAssetBody {
    pub path: String,
    pub new_filename: String,
}

#[derive(Deserialize)]
pub struct GitConfigBody {
    pub mode: String,
}
