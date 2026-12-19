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

use std::fs::File;
use std::future::poll_fn;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_core::Stream;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::mpsc;

use crate::control::{
    ApiError, ApiJson, PreserveRawAssetHeaders, now_ms, require_csrf, session_from,
};
use crate::http::SharedState;
use crate::logging::field;
use crate::raw_assets::{
    self, AssetCategory, AssetEntry, AssetError, AssetIngestOptions, ConflictPolicy,
    DEFAULT_WORKSPACE_QUOTA_BYTES,
};
use crate::raw_assets_extract::{
    self, DocExtractRequest, EXTRACT_DOC_MEM_CLAIM_BYTES, MAX_VIDEO_FRAME_BYTES, VideoFrameResult,
};
use mcp_studio_core::resources::{ClaimPriority, MemoryClaimGuard};
use mcp_studio_storage::{tickets as repo, workspaces};

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const STREAM_CHANNEL_CAPACITY: usize = 4;
const UPLOAD_MEM_CLAIM_BYTES: u64 = 256 * 1024;
const CONTENT_MEM_CLAIM_BYTES: u64 = 64 * 1024;
const DEFAULT_VIDEO_FRAME_WIDTH: u32 = 960;
const MIN_VIDEO_FRAME_WIDTH: u32 = 64;
const MAX_VIDEO_FRAME_WIDTH: u32 = 1280;
const ASSET_CACHE_CONTROL: &str = "private, max-age=60";
const DEFAULT_ASSET_CSP: &str = "default-src 'none'; frame-ancestors 'self'";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ByteRange {
    start: u64,
    end: u64,
}

struct ChannelBodyStream {
    rx: mpsc::Receiver<Result<Bytes, io::Error>>,
}

impl Stream for ChannelBodyStream {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

struct ChannelReader {
    rx: mpsc::Receiver<Result<Bytes, String>>,
    current: Bytes,
    pos: usize,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<Result<Bytes, String>>) -> Self {
        Self {
            rx,
            current: Bytes::new(),
            pos: 0,
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.current.len() {
            match self.rx.blocking_recv() {
                Some(Ok(chunk)) => {
                    self.current = chunk;
                    self.pos = 0;
                }
                Some(Err(msg)) => {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, msg));
                }
                None => return Ok(0),
            }
        }
        let avail = &self.current[self.pos..];
        let take = avail.len().min(buf.len());
        buf[..take].copy_from_slice(&avail[..take]);
        self.pos += take;
        Ok(take)
    }
}

fn load_workspace_dir(state: &SharedState, id: &str) -> Result<(PathBuf, String), ApiError> {
    let ws = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        workspaces::get(conn.conn(), id)
            .map_err(|e| {
                state
                    .control
                    .logger
                    .error("workspace repo error", &[field("detail", &e.to_string())]);
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "database error",
                )
            })?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "workspace_not_found",
                    "workspace not found",
                )
            })?
    };
    if ws.project_dir.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_params",
            "workspace project_dir is not configured",
        ));
    }
    Ok((PathBuf::from(ws.project_dir), ws.knowledge_dir))
}

fn map_asset_err(state: &SharedState, err: AssetError) -> ApiError {
    match err {
        AssetError::InvalidParams(m) => {
            ApiError::owned(StatusCode::BAD_REQUEST, "invalid_params", m)
        }
        AssetError::NotFound(m) => ApiError::owned(StatusCode::NOT_FOUND, "not_found", m),
        AssetError::Conflict(m) => ApiError::owned(StatusCode::CONFLICT, "duplicate_asset", m),
        AssetError::PayloadTooLarge(m) => {
            ApiError::owned(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", m)
        }
        AssetError::QuotaExceeded(m) => {
            ApiError::owned(StatusCode::PAYLOAD_TOO_LARGE, "quota_exceeded", m)
        }
        AssetError::UnsupportedMediaType(m) => ApiError::owned(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            m,
        ),
        AssetError::InvalidAsset(m) => {
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_asset", m)
        }
        AssetError::Boundary(m) => ApiError::owned(StatusCode::FORBIDDEN, "boundary_violation", m),
        AssetError::Busy(m) => {
            ApiError::owned(StatusCode::SERVICE_UNAVAILABLE, "extractor_busy", m)
                .with_retry_after(2)
        }
        AssetError::Io(detail) => {
            state
                .control
                .logger
                .error("raw asset storage error", &[field("detail", &detail)]);
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "raw asset storage error",
            )
        }
    }
}

async fn claim_memory(state: &SharedState, bytes: u64) -> Result<MemoryClaimGuard, ApiError> {
    state
        .runtime
        .claim_memory(bytes, ClaimPriority::Interactive)
        .await
        .map_err(|f| {
            let mut err = ApiError::owned(
                StatusCode::SERVICE_UNAVAILABLE,
                "memory_pressure",
                f.message,
            );
            if let Some(ms) = f.retry_after_ms {
                let secs = i64::try_from(ms.div_ceil(1000)).unwrap_or(1).max(1);
                err = err.with_retry_after(secs);
            }
            err
        })
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ApiError> {
    let Some(val) = headers.get(name) else {
        return Ok(None);
    };
    val.to_str().map(Some).map_err(|_| {
        ApiError::owned(
            StatusCode::BAD_REQUEST,
            "invalid_params",
            format!("header '{name}' must be valid ASCII"),
        )
    })
}

fn parse_expected_sha256(headers: &HeaderMap) -> Result<Option<String>, ApiError> {
    let Some(raw) = header_str(headers, "x-asset-sha256")? else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_asset",
            "X-Asset-Sha256 must be a 64-character hex string",
        ));
    }
    Ok(Some(trimmed.to_ascii_lowercase()))
}

fn audit_raw_asset(
    state: &SharedState,
    user_id: i64,
    workspace_id: &str,
    action: &str,
    metadata: serde_json::Value,
    now: i64,
) {
    let uid = user_id.to_string();
    let meta_json = metadata.to_string();
    let conn = mcp_studio_core::lock(&state.runtime.db);
    if let Err(e) = repo::audit(
        conn.conn(),
        "user",
        Some(&uid),
        action,
        Some(workspace_id),
        Some("workspace"),
        Some(workspace_id),
        &meta_json,
        now,
    ) {
        state
            .runtime
            .metrics
            .persist_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        state.control.logger.error(
            "failed to write raw asset audit",
            &[field("action", action), field("detail", &e.to_string())],
        );
    }
}

fn emit_raw_assets_updated(
    state: &SharedState,
    workspace_id: &str,
    action: &str,
    entry: &AssetEntry,
    now: i64,
) {
    let payload = json!({
        "workspace_id": workspace_id,
        "action": action,
        "category": entry.category,
        "path": entry.path,
        "filename": entry.filename,
        "size_bytes": entry.size_bytes,
        "ts_ms": now,
    });
    state
        .control
        .publish_event("workspace.raw_assets_updated", payload.to_string());
}

fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    let trimmed = if_none_match.trim();
    if trimmed == "*" {
        return true;
    }
    trimmed.split(',').any(|cand| {
        let c = cand.trim();
        let norm = c.strip_prefix("W/").unwrap_or(c);
        norm == etag
    })
}

fn parse_single_byte_range(raw: &str, total_len: u64) -> Result<ByteRange, ()> {
    let spec = raw.trim().strip_prefix("bytes=").ok_or(())?.trim();
    if spec.is_empty() || spec.contains(',') || total_len == 0 {
        return Err(());
    }
    let (start_s, end_s) = spec.split_once('-').ok_or(())?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() {
        // Suffix range: bytes=-N
        if end_s.is_empty() {
            return Err(());
        }
        let suffix: u64 = end_s.parse().map_err(|_| ())?;
        if suffix == 0 {
            return Err(());
        }
        let start = total_len.saturating_sub(suffix);
        return Ok(ByteRange {
            start,
            end: total_len - 1,
        });
    }
    let start: u64 = start_s.parse().map_err(|_| ())?;
    if start >= total_len {
        return Err(());
    }
    let end = if end_s.is_empty() {
        total_len - 1
    } else {
        let parsed: u64 = end_s.parse().map_err(|_| ())?;
        if parsed < start {
            return Err(());
        }
        parsed.min(total_len - 1)
    };
    Ok(ByteRange { start, end })
}

fn range_not_satisfiable_response(total_len: u64) -> Response {
    let mut res = (StatusCode::RANGE_NOT_SATISFIABLE, Body::empty()).into_response();
    let h = res.headers_mut();
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(v) = HeaderValue::from_str(&format!("bytes */{total_len}")) {
        h.insert(header::CONTENT_RANGE, v);
    }
    h.insert(
        "content-security-policy",
        HeaderValue::from_static(DEFAULT_ASSET_CSP),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(ASSET_CACHE_CONTROL),
    );
    res.extensions_mut().insert(PreserveRawAssetHeaders);
    res
}

fn apply_asset_headers(
    headers: &mut axum::http::HeaderMap,
    entry: &AssetEntry,
    etag: &str,
    force_download: bool,
) -> Result<(), ApiError> {
    let sec = raw_assets::security_headers_for(entry.category, &entry.filename, force_download);
    let csp = sec.content_security_policy.unwrap_or(DEFAULT_ASSET_CSP);
    headers.insert("content-security-policy", HeaderValue::from_static(csp));
    headers.insert(
        "x-frame-options",
        HeaderValue::from_static(if sec.allow_same_origin_frame {
            "SAMEORIGIN"
        } else {
            "DENY"
        }),
    );
    headers.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(ASSET_CACHE_CONTROL),
    );
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    let etag_val = HeaderValue::from_str(etag).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to format ETag header",
        )
    })?;
    headers.insert(header::ETAG, etag_val);
    let mime_val = HeaderValue::from_str(&entry.mime_type).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to format Content-Type header",
        )
    })?;
    headers.insert(header::CONTENT_TYPE, mime_val);
    if sec.attachment {
        let disp = format!("attachment; filename=\"{}\"", entry.filename);
        let disp_val = HeaderValue::from_str(&disp).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to format Content-Disposition header",
            )
        })?;
        headers.insert(header::CONTENT_DISPOSITION, disp_val);
    }
    Ok(())
}

fn asset_json(entry: &AssetEntry) -> serde_json::Value {
    json!({
        "category": entry.category,
        "filename": entry.filename,
        "path": entry.path,
        "mime_type": entry.mime_type,
        "size_bytes": entry.size_bytes,
        "sha256": entry.sha256,
        "updated_at": entry.updated_at_ms,
    })
}

async fn handle_upload_with_quota(
    state: &SharedState,
    workspace_id: &str,
    headers: &HeaderMap,
    query: UploadAssetQuery,
    body: Body,
    quota_bytes: u64,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(state, headers, now)?;
    require_csrf(headers, &auth)?;
    let (project_dir, knowledge_dir) = load_workspace_dir(state, workspace_id)?;

    let category = AssetCategory::parse(&query.category).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_params",
            "category must be one of: images, svgs, html, videos, raws",
        )
    })?;
    let filename =
        raw_assets::sanitize_filename(&query.filename).map_err(|e| map_asset_err(state, e))?;
    let conflict_policy =
        ConflictPolicy::parse(query.on_conflict.as_deref()).map_err(|e| map_asset_err(state, e))?;
    let expected_sha256 = parse_expected_sha256(headers)?;

    let _mem_guard = claim_memory(state, UPLOAD_MEM_CLAIM_BYTES).await?;

    let (tx, rx) = mpsc::channel::<Result<Bytes, String>>(STREAM_CHANNEL_CAPACITY);
    let ingest_handle = tokio::task::spawn_blocking(move || {
        let reader = ChannelReader::new(rx);
        raw_assets::ingest_asset_stream(
            &project_dir,
            &knowledge_dir,
            category,
            &filename,
            AssetIngestOptions {
                conflict_policy,
                expected_sha256: expected_sha256.as_deref(),
                quota_bytes,
            },
            reader,
        )
    });

    let mut data_stream = body.into_data_stream();
    while let Some(item) = poll_fn(|cx| Pin::new(&mut data_stream).poll_next(cx)).await {
        match item {
            Ok(chunk) => {
                if !chunk.is_empty() && tx.send(Ok(chunk)).await.is_err() {
                    break;
                }
            }
            Err(e) => {
                if tx
                    .send(Err(format!("upload stream error: {e}")))
                    .await
                    .is_err()
                {
                    break;
                }
                break;
            }
        }
    }
    drop(tx);

    let entry = match ingest_handle.await {
        Ok(Ok(e)) => e,
        Ok(Err(e)) => return Err(map_asset_err(state, e)),
        Err(e) => {
            state.control.logger.error(
                "raw asset upload task failed",
                &[field("detail", &e.to_string())],
            );
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "upload worker failed",
            ));
        }
    };

    audit_raw_asset(
        state,
        auth.user_id,
        workspace_id,
        "raw_asset.upload",
        json!({
            "workspace_id": workspace_id,
            "path": entry.path,
            "category": entry.category,
            "size_bytes": entry.size_bytes,
            "sha256": entry.sha256,
            "on_conflict": conflict_policy,
        }),
        now,
    );
    emit_raw_assets_updated(state, workspace_id, "upload", &entry, now);

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "data": asset_json(&entry),
        })),
    )
        .into_response())
}

/// `GET /api/v1/workspaces/{id}/raw-assets?category=&q=&limit=`
pub async fn raw_assets_list(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    Query(query): Query<ListAssetsQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let (project_dir, knowledge_dir) = load_workspace_dir(&state, &id)?;

    let category_filter = match query.category.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => Some(AssetCategory::parse(raw).ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_params",
                "category must be one of: images, svgs, html, videos, raws",
            )
        })?),
    };

    let q = query.q;
    let limit = query.limit;
    let listed = tokio::task::spawn_blocking(move || {
        let res = raw_assets::list_assets(
            &project_dir,
            &knowledge_dir,
            category_filter,
            q.as_deref(),
            limit,
            DEFAULT_WORKSPACE_QUOTA_BYTES,
        );
        let extractors = raw_assets::detect_extractors();
        (res, extractors)
    })
    .await
    .map_err(|e| {
        state.control.logger.error(
            "raw asset list task failed",
            &[field("detail", &e.to_string())],
        );
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "asset listing failed",
        )
    })?;

    let (entries, quota) = listed.0.map_err(|e| map_asset_err(&state, e))?;
    let items: Vec<serde_json::Value> = entries.iter().map(asset_json).collect();

    Ok(Json(json!({
        "data": {
            "workspace_id": id,
            "items": items,
            "used_bytes": quota.used_bytes,
            "quota_bytes": quota.quota_bytes,
            "remaining_bytes": quota.remaining_bytes,
            "limits_by_category": raw_assets::limits_by_category_json(),
            "extractors": listed.1,
            "git_warning": quota.git_warning,
        }
    }))
    .into_response())
}

/// `POST /api/v1/workspaces/{id}/raw-assets?category=<cat>&filename=<name>&on_conflict=reject|overwrite|rename`
pub async fn raw_assets_upload(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    Query(query): Query<UploadAssetQuery>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    handle_upload_with_quota(
        &state,
        &id,
        &headers,
        query,
        body,
        DEFAULT_WORKSPACE_QUOTA_BYTES,
    )
    .await
}

/// `GET /api/v1/workspaces/{id}/raw-assets/content?path=<rel>&download=0|1`
pub async fn raw_assets_content(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    Query(query): Query<AssetContentQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let (project_dir, knowledge_dir) = load_workspace_dir(&state, &id)?;
    let force_download = query.download.unwrap_or(0) != 0;
    let if_none_match = header_str(&headers, "if-none-match")?.map(str::to_string);
    let range_header = header_str(&headers, "range")?.map(str::to_string);

    let _mem_guard = claim_memory(&state, CONTENT_MEM_CLAIM_BYTES).await?;

    let rel = query.path;
    let (entry, canon_file) = tokio::task::spawn_blocking(move || {
        raw_assets::get_asset_entry(&project_dir, &knowledge_dir, &rel)
    })
    .await
    .map_err(|e| {
        state.control.logger.error(
            "raw asset metadata task failed",
            &[field("detail", &e.to_string())],
        );
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to inspect asset",
        )
    })?
    .map_err(|e| map_asset_err(&state, e))?;

    let etag = format!("\"{}\"", entry.sha256);
    if let Some(inm) = if_none_match.as_deref()
        && etag_matches(inm, &etag)
    {
        let mut res = (StatusCode::NOT_MODIFIED, Body::empty()).into_response();
        apply_asset_headers(res.headers_mut(), &entry, &etag, force_download)?;
        res.extensions_mut().insert(PreserveRawAssetHeaders);
        return Ok(res);
    }

    let (status, range) = match range_header.as_deref() {
        Some(raw) => match parse_single_byte_range(raw, entry.size_bytes) {
            Ok(r) => (StatusCode::PARTIAL_CONTENT, Some(r)),
            Err(()) => return Ok(range_not_satisfiable_response(entry.size_bytes)),
        },
        None => (StatusCode::OK, None),
    };

    let (start, content_len) = match range {
        Some(r) => (r.start, r.end.saturating_sub(r.start).saturating_add(1)),
        None => (0, entry.size_bytes),
    };

    let (tx, rx) = mpsc::channel::<Result<Bytes, io::Error>>(STREAM_CHANNEL_CAPACITY);
    let stream_logger = state.control.logger.clone();
    tokio::task::spawn_blocking(move || {
        let _hold_guard = _mem_guard;
        let mut file = match File::open(&canon_file) {
            Ok(f) => f,
            Err(e) => {
                stream_logger.error(
                    "failed opening raw asset for streaming",
                    &[field("detail", &e.to_string())],
                );
                if tx.blocking_send(Err(e)).is_err() {
                    return;
                }
                return;
            }
        };
        if start > 0
            && let Err(e) = file.seek(SeekFrom::Start(start))
        {
            if tx.blocking_send(Err(e)).is_err() {
                return;
            }
            return;
        }
        let mut remaining = content_len;
        let mut buf = [0_u8; STREAM_CHUNK_BYTES];
        while remaining > 0 {
            let want = (remaining.min(buf.len() as u64)) as usize;
            match file.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => {
                    remaining = remaining.saturating_sub(n as u64);
                    let chunk = Bytes::copy_from_slice(&buf[..n]);
                    if tx.blocking_send(Ok(chunk)).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    if tx.blocking_send(Err(e)).is_err() {
                        break;
                    }
                    break;
                }
            }
        }
    });

    let mut res = (status, Body::from_stream(ChannelBodyStream { rx })).into_response();
    apply_asset_headers(res.headers_mut(), &entry, &etag, force_download)?;
    if let Some(r) = range {
        let cr = format!("bytes {}-{}/{}", r.start, r.end, entry.size_bytes);
        let cr_val = HeaderValue::from_str(&cr).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to format Content-Range header",
            )
        })?;
        res.headers_mut().insert(header::CONTENT_RANGE, cr_val);
    }
    let cl_val = HeaderValue::from_str(&content_len.to_string()).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to format Content-Length header",
        )
    })?;
    res.headers_mut().insert(header::CONTENT_LENGTH, cl_val);
    res.extensions_mut().insert(PreserveRawAssetHeaders);
    Ok(res)
}

/// `GET /api/v1/workspaces/{id}/raw-assets/extract?path=<rel>&page=<n>&sheet=<s>&offset=<k>&limit=<m>`
pub async fn raw_assets_extract(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    Query(query): Query<AssetExtractQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let (project_dir, knowledge_dir) = load_workspace_dir(&state, &id)?;
    let req = DocExtractRequest::normalized(query.page, query.sheet, query.offset, query.limit);

    let mem_bytes = (req.limit as u64)
        .saturating_add(CONTENT_MEM_CLAIM_BYTES)
        .max(EXTRACT_DOC_MEM_CLAIM_BYTES);
    let _mem_guard = claim_memory(&state, mem_bytes).await?;

    let rel = query.path;
    let (entry, outcome) = tokio::task::spawn_blocking(move || {
        let (entry, canon_file) = raw_assets::get_asset_entry(&project_dir, &knowledge_dir, &rel)?;
        let out = raw_assets_extract::extract_asset(&entry, &canon_file, &req)?;
        Ok::<_, AssetError>((entry, out))
    })
    .await
    .map_err(|e| {
        state.control.logger.error(
            "raw asset extract task failed",
            &[field("detail", &e.to_string())],
        );
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "asset extraction failed",
        )
    })?
    .map_err(|e| map_asset_err(&state, e))?;

    let mut data = json!({
        "workspace_id": id,
        "asset": asset_json(&entry),
        "extractor_available": outcome.extractor_available,
        "needs_ocr": outcome.needs_ocr,
        "page": outcome.page,
        "offset": outcome.offset,
        "limit": outcome.limit,
        "total_bytes": outcome.total_bytes,
        "truncated": outcome.truncated,
        "extractors": outcome.extractors,
    });
    if let Some(obj) = data.as_object_mut() {
        if let Some(tp) = outcome.total_pages {
            obj.insert("total_pages".to_string(), json!(tp));
        }
        if let Some(s) = outcome.sheet {
            obj.insert("sheet".to_string(), json!(s));
        }
        if let Some(ss) = outcome.sheets {
            obj.insert("sheets".to_string(), json!(ss));
        }
        if let Some(t) = outcome.text {
            obj.insert("text".to_string(), json!(t));
        }
        if let Some(v) = outcome.video {
            obj.insert("video".to_string(), json!(v));
        }
        if let Some(h) = outcome.hint {
            obj.insert("hint".to_string(), json!(h));
        }
    }

    Ok(Json(json!({ "data": data })).into_response())
}

/// `GET /api/v1/workspaces/{id}/raw-assets/video-frame?path=<rel>&at_sec=<f>&max_width=<px>`
pub async fn raw_assets_video_frame(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    Query(query): Query<VideoFrameQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let (project_dir, knowledge_dir) = load_workspace_dir(&state, &id)?;

    let at_sec = query.at_sec.unwrap_or(0.0);
    if !at_sec.is_finite() || at_sec < 0.0 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_params",
            "at_sec must be a non-negative finite number",
        ));
    }
    let max_width = query.max_width.unwrap_or(DEFAULT_VIDEO_FRAME_WIDTH);
    if !(MIN_VIDEO_FRAME_WIDTH..=MAX_VIDEO_FRAME_WIDTH).contains(&max_width) {
        return Err(ApiError::owned(
            StatusCode::BAD_REQUEST,
            "invalid_params",
            format!(
                "max_width must be between {MIN_VIDEO_FRAME_WIDTH} and {MAX_VIDEO_FRAME_WIDTH}"
            ),
        ));
    }

    let _mem_guard = claim_memory(&state, MAX_VIDEO_FRAME_BYTES as u64).await?;

    let rel = query.path;
    let (entry, frame_res) = tokio::task::spawn_blocking(move || {
        let (entry, canon_file) = raw_assets::get_asset_entry(&project_dir, &knowledge_dir, &rel)?;
        if entry.category != AssetCategory::Videos {
            return Err(AssetError::InvalidAsset(
                "video-frame only supports assets in the videos category".to_string(),
            ));
        }
        let res = raw_assets_extract::extract_video_frame(&canon_file, at_sec, max_width)?;
        Ok::<_, AssetError>((entry, res))
    })
    .await
    .map_err(|e| {
        state.control.logger.error(
            "video frame extraction task failed",
            &[field("detail", &e.to_string())],
        );
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "video frame extraction failed",
        )
    })?
    .map_err(|e| map_asset_err(&state, e))?;

    match frame_res {
        VideoFrameResult::Unavailable { hint } => Ok(Json(json!({
            "data": {
                "workspace_id": id,
                "asset": asset_json(&entry),
                "at_sec": at_sec,
                "max_width": max_width,
                "extractor_available": false,
                "hint": hint,
            }
        }))
        .into_response()),
        VideoFrameResult::Available {
            mime_type,
            bytes,
            at_sec,
            width,
        } => {
            let content_len = bytes.len();
            let mut res = (StatusCode::OK, Body::from(bytes)).into_response();
            let h = res.headers_mut();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime_type));
            if let Ok(v) = HeaderValue::from_str(&content_len.to_string()) {
                h.insert(header::CONTENT_LENGTH, v);
            }
            if let Ok(v) = HeaderValue::from_str(&format!("{at_sec:.3}")) {
                h.insert("x-video-frame-at-sec", v);
            }
            if let Ok(v) = HeaderValue::from_str(&width.to_string()) {
                h.insert("x-video-frame-max-width", v);
            }
            h.insert(
                "content-security-policy",
                HeaderValue::from_static(DEFAULT_ASSET_CSP),
            );
            h.insert("x-frame-options", HeaderValue::from_static("DENY"));
            h.insert(
                "cross-origin-resource-policy",
                HeaderValue::from_static("same-origin"),
            );
            h.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static(ASSET_CACHE_CONTROL),
            );
            res.extensions_mut().insert(PreserveRawAssetHeaders);
            Ok(res)
        }
    }
}

/// `DELETE /api/v1/workspaces/{id}/raw-assets?path=<rel>`
pub async fn raw_assets_delete(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    Query(query): Query<AssetPathQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let (project_dir, knowledge_dir) = load_workspace_dir(&state, &id)?;

    let rel = query.path;
    let deleted = tokio::task::spawn_blocking(move || {
        raw_assets::delete_asset(&project_dir, &knowledge_dir, &rel)
    })
    .await
    .map_err(|e| {
        state.control.logger.error(
            "raw asset delete task failed",
            &[field("detail", &e.to_string())],
        );
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "asset deletion failed",
        )
    })?
    .map_err(|e| map_asset_err(&state, e))?;

    audit_raw_asset(
        &state,
        auth.user_id,
        &id,
        "raw_asset.delete",
        json!({
            "workspace_id": id,
            "path": deleted.path,
            "category": deleted.category,
            "size_bytes": deleted.size_bytes,
            "sha256": deleted.sha256,
        }),
        now,
    );
    emit_raw_assets_updated(&state, &id, "delete", &deleted, now);

    Ok(Json(json!({
        "data": asset_json(&deleted),
    }))
    .into_response())
}

/// `PATCH /api/v1/workspaces/{id}/raw-assets`
pub async fn raw_assets_rename(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<RenameAssetBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let (project_dir, knowledge_dir) = load_workspace_dir(&state, &id)?;

    let rel = body.path;
    let new_filename = body.new_filename;
    let (old_entry, new_entry) = tokio::task::spawn_blocking(move || {
        raw_assets::rename_asset(&project_dir, &knowledge_dir, &rel, &new_filename)
    })
    .await
    .map_err(|e| {
        state.control.logger.error(
            "raw asset rename task failed",
            &[field("detail", &e.to_string())],
        );
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "asset rename failed",
        )
    })?
    .map_err(|e| map_asset_err(&state, e))?;

    audit_raw_asset(
        &state,
        auth.user_id,
        &id,
        "raw_asset.rename",
        json!({
            "workspace_id": id,
            "old_path": old_entry.path,
            "new_path": new_entry.path,
            "category": new_entry.category,
            "size_bytes": new_entry.size_bytes,
            "sha256": new_entry.sha256,
        }),
        now,
    );
    emit_raw_assets_updated(&state, &id, "rename", &new_entry, now);

    Ok(Json(json!({
        "data": {
            "old_path": old_entry.path,
            "asset": asset_json(&new_entry),
        }
    }))
    .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Level};
    use crate::control;
    use crate::http::build_state;
    use crate::logging::Logger;
    use crate::tools::ToolRuntime;
    use axum::Router;
    use axum::extract::ConnectInfo;
    use axum::http::{Method, Request};
    use http_body_util::BodyExt;
    use mcp_studio_storage::db::Db;
    use mcp_studio_storage::workspaces::NewWorkspace;
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tower::ServiceExt;

    const CP_HOST: &str = "127.0.0.1:8787";

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mcp-raw-assets-api-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_minimal_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut central = Vec::new();
        for (name, payload) in entries {
            let local_offset = buf.len() as u32;
            let nb = name.as_bytes();
            buf.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
            buf.extend_from_slice(&20_u16.to_le_bytes());
            buf.extend_from_slice(&0_u16.to_le_bytes());
            buf.extend_from_slice(&0_u16.to_le_bytes());
            buf.extend_from_slice(&0_u16.to_le_bytes());
            buf.extend_from_slice(&0_u16.to_le_bytes());
            buf.extend_from_slice(&0_u32.to_le_bytes());
            buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            buf.extend_from_slice(&0_u16.to_le_bytes());
            buf.extend_from_slice(nb);
            buf.extend_from_slice(payload);

            central.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
            central.extend_from_slice(&20_u16.to_le_bytes());
            central.extend_from_slice(&20_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u32.to_le_bytes());
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u32.to_le_bytes());
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(nb);
        }
        let cd_offset = buf.len() as u32;
        let cd_size = central.len() as u32;
        buf.extend_from_slice(&central);
        buf.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_offset.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf
    }

    async fn setup_fixture(
        tag: &str,
        max_body_bytes: usize,
    ) -> (
        PathBuf,
        PathBuf,
        SharedState,
        Router,
        String,
        String,
        String,
    ) {
        let data_dir = temp_dir(&format!("{tag}-data"));
        let proj_dir = temp_dir(&format!("{tag}-proj"));
        let db_path = data_dir.join("test.db");
        let db = Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &data_dir.join("backups"), 1).unwrap();
        let ws = workspaces::create(
            db.conn(),
            &NewWorkspace {
                slug: format!("raw-ws-{tag}"),
                title: "Raw Assets WS".into(),
                description: String::new(),
                project_dir: proj_dir.to_string_lossy().into_owned(),
                host: mcp_studio_core::DEFAULT_BIND_HOST.into(),
                preferred_port: None,
                mcp_name: "raw-assets-ws".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            10,
        )
        .unwrap();

        let rt = ToolRuntime::new(db, 60_000);
        let cfg = Config {
            max_body_bytes,
            ..Config::default()
        };
        let state = build_state(
            &cfg,
            &data_dir.to_string_lossy(),
            rt,
            Some("tok-raw-api"),
            Arc::new(Logger::new(Level::Error)),
        );
        let app = control::router(state.clone());

        let mut setup_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/setup")
            .header(header::HOST, CP_HOST)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-setup-token", "tok-raw-api")
            .body(Body::from(
                json!({
                    "username": "operator",
                    "display_name": "Operator",
                    "password": "strong-raw-assets-password-2026"
                })
                .to_string(),
            ))
            .unwrap();
        setup_req
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45001))));
        let setup_res = app.clone().oneshot(setup_req).await.unwrap();
        assert_eq!(setup_res.status(), StatusCode::CREATED);
        let cookie_val = setup_res
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let body = setup_res.into_body().collect().await.unwrap().to_bytes();
        let j: Value = serde_json::from_slice(&body).unwrap();
        let csrf = j["data"]["csrf_token"].as_str().unwrap().to_string();

        (data_dir, proj_dir, state, app, ws.id, cookie_val, csrf)
    }

    async fn read_bytes(res: Response) -> Vec<u8> {
        res.into_body().collect().await.unwrap().to_bytes().to_vec()
    }

    async fn read_json(res: Response) -> Value {
        let b = read_bytes(res).await;
        serde_json::from_slice(&b).unwrap()
    }

    fn count_tmp_files(proj_dir: &std::path::Path, cat: &str) -> usize {
        let dir = proj_dir.join(".knowledges/raw-assets").join(cat);
        if !dir.is_dir() {
            return 0;
        }
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(raw_assets::is_tmp_upload_name)
            })
            .count()
    }

    #[tokio::test]
    async fn t42_2_upload_list_etag_rename_delete_csrf_audit_and_sse() {
        let (data_dir, proj_dir, state, app, ws_id, cookie, csrf) =
            setup_fixture("crud", 1024 * 1024).await;
        let mut sse_rx = state.control.subscribe_events();

        // 1. Unauthenticated request rejected with 401.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/raw-assets"))
                    .header(header::HOST, CP_HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // 2. Mutations require CSRF token.
        let png = b"\x89PNG\r\n\x1a\nhello-image-bytes".to_vec();
        let no_csrf = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets?category=images&filename=logo.png"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(png.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);
        assert_eq!(read_json(no_csrf).await["error"]["code"], "csrf_invalid");

        // 3. Valid upload with X-Asset-Sha256 succeeds (201) + emits SSE.
        let png_sha = hex::encode(Sha256::digest(&png));
        let up = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets?category=images&filename=logo.png"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header("x-asset-sha256", &png_sha)
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(Body::from(png.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up.status(), StatusCode::CREATED);
        let up_j = read_json(up).await;
        assert_eq!(
            up_j["data"]["path"],
            ".knowledges/raw-assets/images/logo.png"
        );
        assert_eq!(up_j["data"]["sha256"], png_sha);
        let ev = sse_rx.try_recv().unwrap();
        assert_eq!(ev.0, "workspace.raw_assets_updated");
        assert!(ev.1.contains("\"upload\""));

        // 4. Default conflict returns 409 duplicate_asset.
        let dup = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets?category=images&filename=logo.png"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(png.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup.status(), StatusCode::CONFLICT);
        assert_eq!(read_json(dup).await["error"]["code"], "duplicate_asset");

        // 5. on_conflict=rename produces logo-1.png; overwrite replaces logo.png.
        let ren_up = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets?category=images&filename=logo.png&on_conflict=rename"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(png.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ren_up.status(), StatusCode::CREATED);
        assert_eq!(read_json(ren_up).await["data"]["filename"], "logo-1.png");

        let ov_up = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets?category=images&filename=logo.png&on_conflict=overwrite"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(png.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ov_up.status(), StatusCode::CREATED);

        // 6. Malformed or mismatched X-Asset-Sha256 rejected with 422.
        let bad_sha = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets?category=images&filename=badsha.png"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header("x-asset-sha256", "not-hex")
                    .body(Body::from(png.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_sha.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // 7. GET list returns items, quota (250 MiB), limits, extractors, AND default strict CSP.
        let list_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets?category=images"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_res.status(), StatusCode::OK);
        assert_eq!(list_res.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            list_res.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let list_j = read_json(list_res).await;
        assert_eq!(list_j["data"]["items"].as_array().unwrap().len(), 2);
        assert_eq!(list_j["data"]["quota_bytes"], DEFAULT_WORKSPACE_QUOTA_BYTES);
        assert!(
            list_j["data"]["limits_by_category"]["videos"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert!(list_j["data"]["extractors"]["pdftotext"].is_boolean());

        // 8. Conditional GET /content with If-None-Match returns 304.
        let etag = format!("\"{png_sha}\"");
        let nm = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets/content?path=.knowledges/raw-assets/images/logo.png"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header(header::IF_NONE_MATCH, &etag)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(nm.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(nm.headers().get(header::ETAG).unwrap(), etag.as_str());

        // 9. PATCH rename succeeds, extension mismatch fails, DELETE removes file.
        let bad_patch = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(format!("/api/v1/workspaces/{ws_id}/raw-assets"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "path": ".knowledges/raw-assets/images/logo-1.png",
                            "new_filename": "evil.js"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_patch.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let patch_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(format!("/api/v1/workspaces/{ws_id}/raw-assets"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "path": ".knowledges/raw-assets/images/logo-1.png",
                            "new_filename": "banner.png"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(patch_ok.status(), StatusCode::OK);
        assert_eq!(
            read_json(patch_ok).await["data"]["asset"]["filename"],
            "banner.png"
        );

        let del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets?path=.knowledges/raw-assets/images/banner.png"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del.status(), StatusCode::OK);
        assert!(
            !proj_dir
                .join(".knowledges/raw-assets/images/banner.png")
                .exists()
        );

        // 10. Audit log recorded upload, rename, and delete with workspace_id and without raw bytes.
        let actions: Vec<(String, Option<String>, String)> = {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            let mut stmt = conn
                .conn()
                .prepare("SELECT action, workspace_id, metadata_json FROM audit_log WHERE action LIKE 'raw_asset.%' ORDER BY created_at ASC")
                .unwrap();
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let action_names: Vec<&str> = actions.iter().map(|(a, _, _)| a.as_str()).collect();
        assert!(action_names.contains(&"raw_asset.upload"));
        assert!(action_names.contains(&"raw_asset.rename"));
        assert!(action_names.contains(&"raw_asset.delete"));
        for (_, logged_ws, meta) in &actions {
            assert_eq!(logged_ws.as_deref(), Some(ws_id.as_str()));
            assert!(!meta.contains("hello-image-bytes"));
        }

        mcp_studio_core::remove_temp_dir(&data_dir);
        mcp_studio_core::remove_temp_dir(&proj_dir);
    }

    #[tokio::test]
    async fn t42_2_streaming_bypass_limits_quota_and_tmp_cleanup() {
        // Set global DefaultBodyLimit to 64 KiB to prove ONLY POST /raw-assets disables it.
        let (data_dir, proj_dir, state, app, ws_id, cookie, csrf) =
            setup_fixture("stream", 64 * 1024).await;

        // 1. 128 KiB SVG upload (> 64 KiB global max_body) succeeds via streaming.
        let mut svg_128k = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><!-- ".to_vec();
        svg_128k.extend(vec![b'a'; 128 * 1024]);
        svg_128k.extend_from_slice(b" --></svg>");
        let ok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets?category=svgs&filename=big-ok.svg"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(svg_128k))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_res.status(), StatusCode::CREATED);

        // 2. PATCH JSON > 64 KiB is STILL rejected by global DefaultBodyLimit.
        let big_patch = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(format!("/api/v1/workspaces/{ws_id}/raw-assets"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(
                        "{{\"path\":\"{}\",\"new_filename\":\"x.svg\"}}",
                        "a".repeat(80 * 1024)
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(big_patch.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // 3. SVG > 2 MiB rejected with 413 payload_too_large and leaves zero .upload-*.tmp.
        let mut svg_over = b"<svg>".to_vec();
        svg_over.extend(vec![b'z'; raw_assets::MAX_SVG_BYTES as usize + 10]);
        let too_big = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets?category=svgs&filename=huge.svg"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(svg_over))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            read_json(too_big).await["error"]["code"],
            "payload_too_large"
        );
        assert_eq!(count_tmp_files(&proj_dir, "svgs"), 0);

        // 4. Quota exceeded returns 413 quota_exceeded and cleans up temp files.
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_str(&cookie).unwrap());
        headers.insert("x-csrf-token", HeaderValue::from_str(&csrf).unwrap());
        let err = handle_upload_with_quota(
            &state,
            &ws_id,
            &headers,
            UploadAssetQuery {
                category: "images".into(),
                filename: "quota.png".into(),
                on_conflict: None,
            },
            Body::from(b"\x89PNG\r\n\x1a\n1234567890".to_vec()),
            16,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(err.code(), "quota_exceeded");
        assert_eq!(count_tmp_files(&proj_dir, "images"), 0);

        // 5. Spoofed PNG and denied .exe return 422 / 415 with zero orphan .tmp files.
        let spoof = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets?category=images&filename=spoof.png"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(b"definitely-not-a-png".to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(spoof.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(read_json(spoof).await["error"]["code"], "invalid_asset");
        assert_eq!(count_tmp_files(&proj_dir, "images"), 0);

        let exe = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets?category=raws&filename=bad.exe"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(b"MZ".to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(exe.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(count_tmp_files(&proj_dir, "raws"), 0);

        mcp_studio_core::remove_temp_dir(&data_dir);
        mcp_studio_core::remove_temp_dir(&proj_dir);
    }

    #[tokio::test]
    async fn t42_2_range_requests_and_category_security_headers() {
        let (data_dir, proj_dir, _state, app, ws_id, cookie, csrf) =
            setup_fixture("range", 1024 * 1024).await;

        // Upload MP4 (4096+ bytes), HTML, SVG, XLSX.
        let mut mp4 = b"\x00\x00\x00\x14ftypisom\x00\x00\x02\x00".to_vec();
        for i in 0..4096_u32 {
            mp4.push((i % 251) as u8);
        }
        let html = b"<!doctype html><html><body><script>alert(1)</script></body></html>".to_vec();
        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script/></svg>".to_vec();
        let xlsx = build_minimal_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("xl/workbook.xml", b"<workbook/>"),
        ]);

        for (cat, name, payload) in [
            ("videos", "demo.mp4", mp4.clone()),
            ("html", "mock.html", html.clone()),
            ("svgs", "icon.svg", svg.clone()),
            ("raws", "sheet.xlsx", xlsx.clone()),
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!(
                            "/api/v1/workspaces/{ws_id}/raw-assets?category={cat}&filename={name}"
                        ))
                        .header(header::HOST, CP_HOST)
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::from(payload))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                StatusCode::CREATED,
                "upload failed for {name}"
            );
        }

        // 1. Valid Range: bytes=0-1023 -> 206 exact slice.
        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets/content?path=.knowledges/raw-assets/videos/demo.mp4"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header(header::RANGE, "bytes=0-1023")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(r1.headers().get(header::ACCEPT_RANGES).unwrap(), "bytes");
        assert_eq!(
            r1.headers().get(header::CONTENT_RANGE).unwrap(),
            &format!("bytes 0-1023/{}", mp4.len())
        );
        assert_eq!(
            r1.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        let slice = read_bytes(r1).await;
        assert_eq!(slice.len(), 1024);
        assert_eq!(slice, mp4[0..1024]);

        // 2. Suffix range: bytes=-64 -> last 64 bytes.
        let r_tail = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets/content?path=.knowledges/raw-assets/videos/demo.mp4"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header(header::RANGE, "bytes=-64")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_tail.status(), StatusCode::PARTIAL_CONTENT);
        let tail_bytes = read_bytes(r_tail).await;
        assert_eq!(tail_bytes, mp4[mp4.len() - 64..]);

        // 3. Invalid ranges return 416.
        for bad_range in ["bytes=999999-", "bytes=50-10", "bytes=abc"] {
            let r_bad = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(format!(
                            "/api/v1/workspaces/{ws_id}/raw-assets/content?path=.knowledges/raw-assets/videos/demo.mp4"
                        ))
                        .header(header::HOST, CP_HOST)
                        .header(header::COOKIE, &cookie)
                        .header(header::RANGE, bad_range)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                r_bad.status(),
                StatusCode::RANGE_NOT_SATISFIABLE,
                "range {bad_range}"
            );
            assert_eq!(
                r_bad.headers().get(header::CONTENT_RANGE).unwrap(),
                &format!("bytes */{}", mp4.len())
            );
        }

        // 4. HTML sandbox preview vs download=1.
        let h_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets/content?path=.knowledges/raw-assets/html/mock.html"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(h_res.status(), StatusCode::OK);
        let h_csp = h_res
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(h_csp.contains("sandbox"));
        assert!(!h_csp.contains("allow-scripts"));
        assert_eq!(
            h_res.headers().get("x-frame-options").unwrap(),
            "SAMEORIGIN"
        );
        assert!(h_res.headers().get(header::CONTENT_DISPOSITION).is_none());

        let h_dl = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets/content?path=.knowledges/raw-assets/html/mock.html&download=1"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(h_dl.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            h_dl.headers().get(header::CONTENT_DISPOSITION).unwrap(),
            "attachment; filename=\"mock.html\""
        );

        // 5. SVG has CSP sandbox + DENY framing.
        let s_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets/content?path=.knowledges/raw-assets/svgs/icon.svg"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let s_csp = s_res
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(s_csp.contains("sandbox"));
        assert_eq!(s_res.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            s_res.headers().get("cross-origin-resource-policy").unwrap(),
            "same-origin"
        );

        // 6. Office (.xlsx) forces Content-Disposition: attachment.
        let x_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets/content?path=.knowledges/raw-assets/raws/sheet.xlsx"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            x_res.headers().get(header::CONTENT_DISPOSITION).unwrap(),
            "attachment; filename=\"sheet.xlsx\""
        );

        mcp_studio_core::remove_temp_dir(&data_dir);
        mcp_studio_core::remove_temp_dir(&proj_dir);
    }

    #[tokio::test]
    async fn t42_2_isolation_extract_video_frame_and_memory_pressure() {
        let (data_dir, proj_a, state, app, ws_a, cookie, csrf) =
            setup_fixture("iso", 1024 * 1024).await;
        let proj_b = temp_dir("iso-proj-b");
        let ws_b = {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            workspaces::create(
                conn.conn(),
                &NewWorkspace {
                    slug: "raw-ws-iso-b".into(),
                    title: "Raw Assets WS B".into(),
                    description: String::new(),
                    project_dir: proj_b.to_string_lossy().into_owned(),
                    host: mcp_studio_core::DEFAULT_BIND_HOST.into(),
                    preferred_port: None,
                    mcp_name: "raw-assets-ws-b".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                11,
            )
            .unwrap()
            .id
        };

        // Upload note.txt (with multibyte UTF-8) and doc.xlsx to ws_a.
        let text_body = "Halo éé dunia raw-assets!";
        let up = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_a}/raw-assets?category=raws&filename=note.txt"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(text_body.as_bytes().to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up.status(), StatusCode::CREATED);

        let xlsx = build_minimal_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("xl/workbook.xml", b"<workbook/>"),
        ]);
        let up_x = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_a}/raw-assets?category=raws&filename=doc.xlsx"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(xlsx))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up_x.status(), StatusCode::CREATED);

        // D21: ws_b cannot read or delete ws_a's asset.
        let cross_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_b}/raw-assets/content?path=.knowledges/raw-assets/raws/note.txt"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_get.status(), StatusCode::NOT_FOUND);

        let trav = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_a}/raw-assets/content?path=.knowledges/raw-assets/raws/../../secret.txt"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(trav.status(), StatusCode::FORBIDDEN);

        // Extract paginated UTF-8 text (offset=6 lands inside 'é' at bytes 5..7, must advance cleanly).
        let ext_txt = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_a}/raw-assets/extract?path=.knowledges/raw-assets/raws/note.txt&offset=6&limit=6"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ext_txt.status(), StatusCode::OK);
        let ej = read_json(ext_txt).await;
        assert_eq!(ej["data"]["extractor_available"], true);
        assert_eq!(ej["data"]["truncated"], true);
        assert!(ej["data"]["text"].as_str().unwrap().starts_with('é'));

        // Extract on minimal .xlsx now runs via T-42.3 extractor (extractor_available=true).
        let ext_x = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_a}/raw-assets/extract?path=.knowledges/raw-assets/raws/doc.xlsx"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ext_x.status(), StatusCode::OK);
        let xj = read_json(ext_x).await;
        assert_eq!(xj["data"]["extractor_available"], true);
        assert_eq!(xj["data"]["total_pages"], 0);

        // video-frame validates params and non-video category.
        let bad_vf = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_a}/raw-assets/video-frame?path=.knowledges/raw-assets/raws/note.txt&at_sec=-1"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_vf.status(), StatusCode::BAD_REQUEST);

        let wrong_cat = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_a}/raw-assets/video-frame?path=.knowledges/raw-assets/raws/note.txt&max_width=640"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_cat.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // Under ResourceGovernor L3 survival_freeze, streaming content sheds with 503 memory_pressure.
        const MIB: u64 = 1024 * 1024;
        state.runtime.governor.update_host_metrics(
            mcp_studio_core::resources::HostMetricsSnapshot {
                mem_total_bytes: 1_000 * MIB,
                mem_available_bytes: 10 * MIB,
                self_rss_bytes: 15 * MIB,
                cgroup_limit_bytes: None,
                psi_mem_some10: Some(35.0),
                psi_mem_full10: Some(20.0),
                psi_cpu_some10: Some(60.0),
                cpu_cores: 8,
            },
            5_000,
        );
        let p_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_a}/raw-assets/content?path=.knowledges/raw-assets/raws/note.txt"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p_res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(p_res.headers().get("retry-after").is_some());
        assert_eq!(read_json(p_res).await["error"]["code"], "memory_pressure");

        mcp_studio_core::remove_temp_dir(&data_dir);
        mcp_studio_core::remove_temp_dir(&proj_a);
        mcp_studio_core::remove_temp_dir(&proj_b);
    }

    #[tokio::test]
    async fn t42_3_extract_api_docx_xlsx_sheet_and_video_frame_endpoint() {
        let (data_dir, proj_dir, _state, app, ws_id, cookie, csrf) =
            setup_fixture("t42-3", 1024 * 1024).await;

        let docx = build_minimal_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            (
                "word/document.xml",
                b"<w:document><w:body><w:p><w:r><w:t>API DOCX Text</w:t></w:r></w:p></w:body></w:document>",
            ),
        ]);
        let xlsx = build_minimal_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            (
                "xl/workbook.xml",
                br#"<workbook><sheets><sheet name="Summary" r:id="rId1"/></sheets></workbook>"#,
            ),
            (
                "xl/_rels/workbook.xml.rels",
                br#"<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>"#,
            ),
            (
                "xl/worksheets/sheet1.xml",
                br#"<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Revenue</t></is></c><c r="B1"><v>99</v></c></row></sheetData></worksheet>"#,
            ),
        ]);

        for (name, bytes) in [("spec.docx", docx), ("report.xlsx", xlsx)] {
            let up = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!(
                            "/api/v1/workspaces/{ws_id}/raw-assets?category=raws&filename={name}"
                        ))
                        .header(header::HOST, CP_HOST)
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::from(bytes))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(up.status(), StatusCode::CREATED);
        }

        let docx_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets/extract?path=.knowledges/raw-assets/raws/spec.docx"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(docx_res.status(), StatusCode::OK);
        let dj = read_json(docx_res).await;
        assert_eq!(dj["data"]["extractor_available"], true);
        assert_eq!(dj["data"]["text"], "API DOCX Text");

        let xlsx_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_id}/raw-assets/extract?path=.knowledges/raw-assets/raws/report.xlsx&sheet=Summary"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(xlsx_res.status(), StatusCode::OK);
        let xj = read_json(xlsx_res).await;
        assert_eq!(xj["data"]["sheet"], "Summary");
        assert_eq!(xj["data"]["text"], "Revenue	99");

        // If ffmpeg exists on host, test real /video-frame returning image/jpeg with CSP headers.
        let path_var = std::env::var_os("PATH");
        if let Some(ffmpeg) = raw_assets::find_executable_on_path(path_var.as_deref(), "ffmpeg") {
            let sample_mp4 = proj_dir.join("gen.mp4");
            let st = std::process::Command::new(&ffmpeg)
                .args([
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-f",
                    "lavfi",
                    "-i",
                    "color=c=blue:s=160x120:d=1",
                    "-c:v",
                    "mpeg4",
                    "-pix_fmt",
                    "yuv420p",
                    "-y",
                ])
                .arg(&sample_mp4)
                .status()
                .unwrap();
            assert!(st.success());
            let mp4_bytes = std::fs::read(&sample_mp4).unwrap();
            let up_v = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!(
                            "/api/v1/workspaces/{ws_id}/raw-assets?category=videos&filename=demo.mp4"
                        ))
                        .header(header::HOST, CP_HOST)
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::from(mp4_bytes))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(up_v.status(), StatusCode::CREATED);

            let vf = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(format!(
                            "/api/v1/workspaces/{ws_id}/raw-assets/video-frame?path=.knowledges/raw-assets/videos/demo.mp4&at_sec=0.1&max_width=128"
                        ))
                        .header(header::HOST, CP_HOST)
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(vf.status(), StatusCode::OK);
            assert_eq!(
                vf.headers().get(header::CONTENT_TYPE).unwrap(),
                "image/jpeg"
            );
            assert_eq!(
                vf.headers().get("x-content-type-options").unwrap(),
                "nosniff"
            );
            assert_eq!(
                vf.headers().get(header::CACHE_CONTROL).unwrap(),
                "private, max-age=60"
            );
            let jpeg = read_bytes(vf).await;
            assert!(jpeg.starts_with(&[0xFF, 0xD8, 0xFF]));
        }

        mcp_studio_core::remove_temp_dir(&data_dir);
        mcp_studio_core::remove_temp_dir(&proj_dir);
    }

    #[tokio::test]
    async fn audit_raw_asset_increments_persist_errors_on_failure() {
        let (data_dir, proj_dir, state, _app, ws_id, _cookie, _csrf) =
            setup_fixture("audit-err", 1024 * 1024).await;
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            conn.conn()
                .execute_batch(
                    "CREATE TRIGGER block_audit_insert
                     BEFORE INSERT ON audit_log
                     BEGIN
                       SELECT RAISE(ABORT, 'simulated audit failure');
                     END;",
                )
                .unwrap();
        }
        let before = state
            .runtime
            .metrics
            .persist_errors
            .load(std::sync::atomic::Ordering::Relaxed);
        audit_raw_asset(
            &state,
            1,
            &ws_id,
            "raw_asset.upload",
            json!({ "workspace_id": ws_id }),
            now_ms(),
        );
        let after = state
            .runtime
            .metrics
            .persist_errors
            .load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(after, before + 1);

        mcp_studio_core::remove_temp_dir(&data_dir);
        mcp_studio_core::remove_temp_dir(&proj_dir);
    }
}
