use std::fs::File;
use std::future::poll_fn;
use std::io::{self, Read, Seek, SeekFrom};
use std::pin::Pin;

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_core::Stream;
use serde_json::json;
use tokio::sync::mpsc;

use crate::control::{
    ApiError, ApiJson, PreserveRawAssetHeaders, now_ms, require_csrf, session_from,
};
use crate::http::SharedState;
use crate::logging::field;
use crate::raw_assets::{
    self, AssetCategory, AssetError, AssetIngestOptions, ConflictPolicy,
    DEFAULT_WORKSPACE_QUOTA_BYTES,
};
use crate::raw_assets_extract::{
    self, DocExtractRequest, EXTRACT_DOC_MEM_CLAIM_BYTES, MAX_VIDEO_FRAME_BYTES, VideoFrameResult,
};

use super::helpers::{
    ChannelBodyStream, ChannelReader, apply_asset_headers, asset_json, audit_raw_asset,
    claim_memory, emit_raw_assets_updated, etag_matches, header_str, load_workspace_dir,
    map_asset_err, parse_expected_sha256, parse_single_byte_range, range_not_satisfiable_response,
};
use super::{
    ASSET_CACHE_CONTROL, AssetContentQuery, AssetExtractQuery, AssetPathQuery,
    CONTENT_MEM_CLAIM_BYTES, DEFAULT_ASSET_CSP, DEFAULT_VIDEO_FRAME_WIDTH, GitConfigBody,
    ListAssetsQuery, MAX_VIDEO_FRAME_WIDTH, MIN_VIDEO_FRAME_WIDTH, RenameAssetBody,
    STREAM_CHANNEL_CAPACITY, STREAM_CHUNK_BYTES, UPLOAD_MEM_CLAIM_BYTES, UploadAssetQuery,
    VideoFrameQuery,
};

pub(super) async fn handle_upload_with_quota(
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
        let extra_exts = raw_assets::load_extra_raw_extensions(&project_dir, &knowledge_dir);
        let res = extra_exts.as_ref().map_err(|_| ()).map(|exts| {
            raw_assets::list_assets_with_extra(
                &project_dir,
                &knowledge_dir,
                category_filter,
                q.as_deref(),
                limit,
                DEFAULT_WORKSPACE_QUOTA_BYTES,
                exts,
            )
        });
        let extractors = raw_assets::detect_extractors();
        (res, extractors, extra_exts)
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

    let extra_raw_extensions = listed.2.map_err(|e| map_asset_err(&state, e))?;
    let (entries, quota) = match listed.0 {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return Err(map_asset_err(&state, e)),
        Err(()) => {
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "asset listing failed",
            ));
        }
    };
    let items: Vec<serde_json::Value> = entries.iter().map(asset_json).collect();

    Ok(Json(json!({
        "data": {
            "workspace_id": id,
            "items": items,
            "used_bytes": quota.used_bytes,
            "quota_bytes": quota.quota_bytes,
            "remaining_bytes": quota.remaining_bytes,
            "limits_by_category": raw_assets::limits_by_category_json(),
            "default_extensions": raw_assets::default_allowed_extensions(),
            "extra_raw_extensions": extra_raw_extensions,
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
    let (entry, outcome, cache_hit) = tokio::task::spawn_blocking(move || {
        let (entry, canon_file) = raw_assets::get_asset_entry(&project_dir, &knowledge_dir, &rel)?;
        let (out, hit) = raw_assets_extract::extract_asset_cached(&entry, &canon_file, &req)?;
        Ok::<_, AssetError>((entry, out, hit))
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
        "cache_hit": cache_hit,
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
    let (entry, frame_res, cache_hit) = tokio::task::spawn_blocking(move || {
        let (entry, canon_file) = raw_assets::get_asset_entry(&project_dir, &knowledge_dir, &rel)?;
        if entry.category != AssetCategory::Videos {
            return Err(AssetError::InvalidAsset(
                "video-frame only supports assets in the videos category".to_string(),
            ));
        }
        let (res, hit) =
            raw_assets_extract::extract_video_frame_cached(&entry, &canon_file, at_sec, max_width)?;
        Ok::<_, AssetError>((entry, res, hit))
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
                "cache_hit": cache_hit,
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
            h.insert(
                "x-cache",
                HeaderValue::from_static(if cache_hit { "HIT" } else { "MISS" }),
            );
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

/// `POST /api/v1/workspaces/{id}/raw-assets/git-config` (`F42b`).
pub async fn raw_assets_git_config(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<GitConfigBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let (project_dir, knowledge_dir) = load_workspace_dir(&state, &id)?;
    let mode =
        raw_assets::GitConfigMode::parse(&body.mode).map_err(|e| map_asset_err(&state, e))?;

    let outcome = tokio::task::spawn_blocking(move || {
        raw_assets::apply_git_raw_assets_config(&project_dir, &knowledge_dir, mode)
    })
    .await
    .map_err(|e| {
        state.control.logger.error(
            "raw asset git config task failed",
            &[field("detail", &e.to_string())],
        );
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "git config helper failed",
        )
    })?
    .map_err(|e| map_asset_err(&state, e))?;

    audit_raw_asset(
        &state,
        auth.user_id,
        &id,
        "raw_asset.git_config",
        json!({
            "workspace_id": id,
            "mode": outcome.mode,
            "file": outcome.file,
            "changed": outcome.changed,
        }),
        now,
    );

    Ok(Json(json!({ "data": outcome })).into_response())
}
