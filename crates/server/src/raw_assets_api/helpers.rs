use std::io::{self, Read};
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_core::Stream;
use serde_json::json;
use tokio::sync::mpsc;

use crate::control::{ApiError, PreserveRawAssetHeaders};
use crate::http::SharedState;
use crate::logging::field;
use crate::raw_assets::{self, AssetEntry, AssetError};
use mcp_studio_core::resources::{ClaimPriority, MemoryClaimGuard};
use mcp_studio_storage::{tickets as repo, workspaces};

use super::{ASSET_CACHE_CONTROL, DEFAULT_ASSET_CSP};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ByteRange {
    pub(super) start: u64,
    pub(super) end: u64,
}

pub(super) struct ChannelBodyStream {
    pub(super) rx: mpsc::Receiver<Result<Bytes, io::Error>>,
}

impl Stream for ChannelBodyStream {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

pub(super) struct ChannelReader {
    rx: mpsc::Receiver<Result<Bytes, String>>,
    current: Bytes,
    pos: usize,
}

impl ChannelReader {
    pub(super) fn new(rx: mpsc::Receiver<Result<Bytes, String>>) -> Self {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RawAssetsDirError {
    Unconfigured,
    Untrusted(String),
    Invalid(String),
}

pub(crate) fn resolve_raw_assets_project_dir(
    raw: &str,
    trusted_dirs: &[PathBuf],
) -> Result<PathBuf, RawAssetsDirError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RawAssetsDirError::Unconfigured);
    }
    let path = std::path::Path::new(trimmed);
    if !trusted_dirs.is_empty() {
        match mcp_studio_core::policy::validate_project_dir(path, trusted_dirs) {
            Ok(canon) => Ok(canon),
            Err(mcp_studio_core::policy::PathPolicyError::UntrustedProjectDir) => {
                Err(RawAssetsDirError::Untrusted(
                    "project directory is outside trusted_dir_projects".to_string(),
                ))
            }
            Err(e) => Err(RawAssetsDirError::Invalid(e.to_string())),
        }
    } else {
        let canon = std::fs::canonicalize(path).map_err(|e| {
            RawAssetsDirError::Invalid(format!("project_dir is not accessible: {e}"))
        })?;
        if !canon.is_dir() {
            return Err(RawAssetsDirError::Invalid(
                "project_dir is not a directory".to_string(),
            ));
        }
        Ok(canon)
    }
}

pub(super) fn load_workspace_dir(
    state: &SharedState,
    id: &str,
) -> Result<(PathBuf, String), ApiError> {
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
    let canon_dir =
        resolve_raw_assets_project_dir(&ws.project_dir, &state.runtime.trusted_dir_projects)
            .map_err(|e| match e {
                RawAssetsDirError::Unconfigured => ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_params",
                    "workspace project_dir is not configured",
                ),
                RawAssetsDirError::Untrusted(msg) => {
                    ApiError::owned(StatusCode::FORBIDDEN, "untrusted_project_dir", msg)
                }
                RawAssetsDirError::Invalid(msg) => {
                    ApiError::owned(StatusCode::FORBIDDEN, "boundary_violation", msg)
                }
            })?;
    Ok((canon_dir, ws.knowledge_dir))
}

pub(super) fn map_asset_err(state: &SharedState, err: AssetError) -> ApiError {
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

pub(super) async fn claim_memory(
    state: &SharedState,
    bytes: u64,
) -> Result<MemoryClaimGuard, ApiError> {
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

pub(super) fn header_str<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> Result<Option<&'a str>, ApiError> {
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

pub(super) fn parse_expected_sha256(headers: &HeaderMap) -> Result<Option<String>, ApiError> {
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

pub(super) fn audit_raw_asset(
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

pub(super) fn emit_raw_assets_updated(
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

pub(super) fn etag_matches(if_none_match: &str, etag: &str) -> bool {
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

pub(super) fn parse_single_byte_range(raw: &str, total_len: u64) -> Result<ByteRange, ()> {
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

pub(super) fn range_not_satisfiable_response(total_len: u64) -> Response {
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

pub(super) fn apply_asset_headers(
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

pub(super) fn asset_json(entry: &AssetEntry) -> serde_json::Value {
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
