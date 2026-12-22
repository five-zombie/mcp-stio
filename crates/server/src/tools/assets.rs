//! MCP tool group `group.assets` (`asset.{list,meta,read,extract,video_frames,copy}`, F42 / T-42.4).
//!
//! Security invariants:
//! - Read-only access to `<knowledge_dir>/raw-assets/` (no `asset.write` or `asset.delete`).
//! - `asset.copy` performs a streaming one-way copy into the workspace source tree under
//!   `CommitPipeline::copy_file_streaming` + `QuiesceGate`, enforces `is_knowledges_path_in`,
//!   extension parity, active ticket manifest check, `edit_provenance` (binary-safe, no lossy
//!   UTF-8 dump), and `audit_log` (`raw_asset.copy`).
//! - Image content blocks are attached via internal `__mcp_image_blocks` so `http/helpers.rs`
//!   emits native MCP `{ "type": "image", "data": "<base64>", "mimeType": "..." }` blocks
//!   without truncating base64 payloads.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde_json::{Value, json};

use mcp_studio_core::editor::commit::CopyConflictPolicy;
use mcp_studio_core::queue::ToolFailure;
use mcp_studio_core::resources::ClaimPriority;
use mcp_studio_storage::{edit_provenance, tickets as repo, workspaces};

use crate::raw_assets::{self, AssetCategory, AssetError, DEFAULT_WORKSPACE_QUOTA_BYTES};
use crate::raw_assets_extract::{self, DocExtractRequest, VideoFrameResult};
use crate::virtual_editor::is_knowledges_path_in;

use super::{ToolRuntime, workspace_knowledge_dir};

const MAX_MCP_IMAGE_BASE64_BYTES: u64 = 4 * 1024 * 1024;
const DEFAULT_MCP_TEXT_LIMIT: usize = 32 * 1024;
const MAX_MCP_TEXT_LIMIT: usize = 128 * 1024;
const MAX_VIDEO_FRAME_COUNT: usize = 6;
const DEFAULT_VIDEO_FRAME_WIDTH: u32 = 960;
const MAX_VIDEO_FRAME_WIDTH: u32 = 1280;
const BINARY_PROVENANCE_TEXT_THRESHOLD: u64 = 64 * 1024;

/// RFC 4648 standard Base64 encoder (no external dependency).
pub(crate) fn encode_base64_rfc4648(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0_usize;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push('=');
    }
    out
}

fn map_asset_tool_err(err: AssetError) -> ToolFailure {
    match err {
        AssetError::InvalidParams(m) => ToolFailure::new("invalid_params", m),
        AssetError::NotFound(m) => ToolFailure::new("not_found", m),
        AssetError::Conflict(m) => ToolFailure::new("duplicate_asset", m),
        AssetError::PayloadTooLarge(m) => ToolFailure::new("payload_too_large", m),
        AssetError::QuotaExceeded(m) => ToolFailure::new("quota_exceeded", m),
        AssetError::UnsupportedMediaType(m) => ToolFailure::new("unsupported_media_type", m),
        AssetError::InvalidAsset(m) => ToolFailure::new("invalid_asset", m),
        AssetError::Boundary(m) => ToolFailure::new("boundary_violation", m),
        AssetError::Busy(m) => ToolFailure::new("extractor_busy", m),
        AssetError::Io(m) => ToolFailure::new("io_error", m),
    }
}

fn claim_sync(
    rt: &ToolRuntime,
    bytes: u64,
) -> Result<mcp_studio_core::resources::MemoryClaimGuard, ToolFailure> {
    let claim = rt.governor.try_claim(bytes, ClaimPriority::Interactive);
    match claim {
        Ok(guard) => Ok(guard),
        Err(f) => {
            Err(ToolFailure::new(f.code(), f.to_string()).with_retry_after_ms(f.retry_after_ms()))
        }
    }
}

fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

fn arg_u64(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(Value::as_u64)
}

fn arg_usize(args: &Value, key: &str) -> Option<usize> {
    arg_u64(args, key).and_then(|n| usize::try_from(n).ok())
}

fn parse_optional_category(args: &Value) -> Result<Option<AssetCategory>, ToolFailure> {
    let Some(raw) = arg_str(args, "category") else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    AssetCategory::parse(trimmed).map(Some).ok_or_else(|| {
        ToolFailure::new(
            "invalid_params",
            "category must be one of: images, svgs, html, videos, raws",
        )
    })
}

fn read_image_bytes_bounded(path: &Path, size_bytes: u64) -> Result<Vec<u8>, ToolFailure> {
    if size_bytes > MAX_MCP_IMAGE_BASE64_BYTES {
        return Err(ToolFailure::new(
            "payload_too_large",
            format!(
                "image asset exceeds MCP native image block limit ({MAX_MCP_IMAGE_BASE64_BYTES} bytes)"
            ),
        ));
    }
    let mut f = File::open(path).map_err(|e| ToolFailure::new("io_error", e.to_string()))?;
    let mut buf = Vec::with_capacity(size_bytes as usize);
    f.by_ref()
        .take(MAX_MCP_IMAGE_BASE64_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| ToolFailure::new("io_error", e.to_string()))?;
    if (buf.len() as u64) > MAX_MCP_IMAGE_BASE64_BYTES {
        return Err(ToolFailure::new(
            "payload_too_large",
            "image asset exceeds MCP native image block limit",
        ));
    }
    Ok(buf)
}

fn ticket_manifest_allows_copy(manifest_json: &str, dest_path: &str) -> bool {
    let Ok(val) = serde_json::from_str::<Value>(manifest_json) else {
        return false;
    };
    let Some(arr) = val.as_array() else {
        return false;
    };
    arr.iter().any(|entry| {
        let Some(obj) = entry.as_object() else {
            return false;
        };
        let path_matches = obj
            .get("path")
            .and_then(|v| v.as_str())
            .is_some_and(|p| p == dest_path);
        if !path_matches {
            return false;
        }
        matches!(
            obj.get("op").and_then(|v| v.as_str()),
            Some("create" | "update")
        )
    })
}

fn map_video_probe_outcome(
    res: Result<raw_assets_extract::ExtractOutcome, AssetError>,
) -> (Option<raw_assets_extract::VideoProbe>, Option<String>) {
    match res {
        Ok(o) => {
            let err = if o.extractor_available { None } else { o.hint };
            (o.video, err)
        }
        Err(e) => (None, Some(e.to_string())),
    }
}

fn parse_f64_arg(args: &Value, key: &str, default: f64) -> Result<f64, ToolFailure> {
    let Some(v) = args.get(key) else {
        return Ok(default);
    };
    if v.is_null() {
        return Ok(default);
    }
    let num = v
        .as_f64()
        .ok_or_else(|| ToolFailure::new("invalid_params", format!("{key} must be a number")))?;
    if !num.is_finite() || num < 0.0 {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("{key} must be a non-negative finite number"),
        ));
    }
    Ok(num)
}

impl ToolRuntime {
    pub(super) fn handle_asset_tool(
        &self,
        workspace_id: &str,
        tool: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        now: i64,
    ) -> Result<Value, ToolFailure> {
        let (proj_dir_raw, knowledge_dir, ignored_paths) = {
            let conn = mcp_studio_core::lock(&self.db);
            let ws_opt = workspaces::get(conn.conn(), workspace_id)
                .map_err(|e| ToolFailure::new("db_error", e.to_string()))?;
            let kdir = workspace_knowledge_dir(conn.conn(), workspace_id).inspect_err(|_| {
                self.metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            })?;
            let proj = ws_opt
                .as_ref()
                .map(|w| w.project_dir.clone())
                .unwrap_or_default();
            let ignored: Vec<String> = match ws_opt.as_ref() {
                Some(w) => self.parse_workspace_ignored_paths(&w.ignored_paths_json)?,
                None => Vec::new(),
            };
            (proj, kdir, ignored)
        };
        let proj_dir = crate::raw_assets_api::resolve_raw_assets_project_dir(
            &proj_dir_raw,
            &self.trusted_dir_projects,
        )
        .map_err(|e| match e {
            crate::raw_assets_api::RawAssetsDirError::Unconfigured => ToolFailure::new(
                "invalid_params",
                format!("workspace project_dir is not configured for {knowledge_dir}/ access"),
            ),
            crate::raw_assets_api::RawAssetsDirError::Untrusted(msg) => {
                ToolFailure::new("untrusted_dir", msg)
            }
            crate::raw_assets_api::RawAssetsDirError::Invalid(msg) => {
                ToolFailure::new("boundary_violation", msg)
            }
        })?;

        match tool {
            "asset.list" => {
                let category = parse_optional_category(args)?;
                let query = arg_str(args, "query");
                let limit = arg_usize(args, "limit").map(|n| n.clamp(1, 500));
                let (entries, quota) = raw_assets::list_assets(
                    &proj_dir,
                    &knowledge_dir,
                    category,
                    query,
                    limit,
                    DEFAULT_WORKSPACE_QUOTA_BYTES,
                )
                .map_err(map_asset_tool_err)?;
                let extractors = raw_assets::detect_extractors();
                Ok(json!({
                    "workspace_id": workspace_id,
                    "knowledge_dir": knowledge_dir,
                    "items": entries,
                    "quota": quota,
                    "limits_by_category": raw_assets::limits_by_category_json(),
                    "extractors": extractors,
                }))
            }
            "asset.meta" => {
                let path = arg_str(args, "path")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
                let (entry, canon_file) =
                    raw_assets::get_asset_entry(&proj_dir, &knowledge_dir, path)
                        .map_err(map_asset_tool_err)?;
                let extractors = raw_assets::detect_extractors();
                let (video_probe, probe_error) =
                    if entry.category == AssetCategory::Videos && extractors.ffprobe {
                        let req = DocExtractRequest::normalized(None, None, None, Some(1024));
                        map_video_probe_outcome(raw_assets_extract::extract_asset(
                            &entry,
                            &canon_file,
                            &req,
                        ))
                    } else {
                        (None, None)
                    };
                let mut payload = json!({
                    "workspace_id": workspace_id,
                    "asset": entry,
                    "extractors": extractors,
                    "video": video_probe,
                });
                if let (Some(err), Some(obj)) = (probe_error, payload.as_object_mut()) {
                    obj.insert("probe_error".to_string(), json!(err));
                }
                Ok(payload)
            }
            "asset.read" => {
                let path = arg_str(args, "path")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
                let (entry, canon_file) =
                    raw_assets::get_asset_entry(&proj_dir, &knowledge_dir, path)
                        .map_err(map_asset_tool_err)?;
                if entry.category == AssetCategory::Images {
                    let _guard = claim_sync(self, entry.size_bytes.saturating_add(64 * 1024))?;
                    let bytes = read_image_bytes_bounded(&canon_file, entry.size_bytes)?;
                    let b64 = encode_base64_rfc4648(&bytes);
                    let image_block = json!({
                        "type": "image",
                        "data": b64,
                        "mimeType": entry.mime_type,
                    });
                    return Ok(json!({
                        "workspace_id": workspace_id,
                        "asset": entry,
                        "mode": "image",
                        "__mcp_image_blocks": [image_block],
                    }));
                }

                if raw_assets_extract::is_plain_utf8_extractable(&entry) {
                    let offset = arg_u64(args, "offset").unwrap_or(0);
                    let limit = arg_usize(args, "limit")
                        .unwrap_or(DEFAULT_MCP_TEXT_LIMIT)
                        .clamp(1, MAX_MCP_TEXT_LIMIT);
                    let _guard = claim_sync(self, (limit as u64).saturating_add(64 * 1024))?;
                    let (text, actual_offset, truncated) =
                        raw_assets_extract::read_utf8_file_slice(
                            &canon_file,
                            entry.size_bytes,
                            offset,
                            limit,
                        )
                        .map_err(map_asset_tool_err)?;
                    return Ok(json!({
                        "workspace_id": workspace_id,
                        "asset": entry,
                        "mode": "text",
                        "offset": actual_offset,
                        "limit": limit,
                        "truncated": truncated,
                        "content": text,
                    }));
                }

                let suggested = if entry.category == AssetCategory::Videos {
                    "asset.video_frames"
                } else {
                    "asset.extract"
                };
                Ok(json!({
                    "workspace_id": workspace_id,
                    "asset": entry,
                    "mode": "metadata_only",
                    "suggested_tool": suggested,
                    "hint": format!("Use {suggested} to inspect structured content or frames for this asset"),
                }))
            }
            "asset.extract" => {
                let path = arg_str(args, "path")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
                let page = arg_u64(args, "page").map(|n| n.min(u32::MAX as u64) as u32);
                let sheet = arg_str(args, "sheet").map(str::to_string);
                let offset = arg_u64(args, "offset");
                let limit = arg_usize(args, "limit").map(|n| n.clamp(1, MAX_MCP_TEXT_LIMIT));
                let req = DocExtractRequest::normalized(page, sheet, offset, limit);
                let _guard = claim_sync(
                    self,
                    (req.limit as u64)
                        .saturating_add(64 * 1024)
                        .max(raw_assets_extract::EXTRACT_DOC_MEM_CLAIM_BYTES),
                )?;
                let (entry, canon_file) =
                    raw_assets::get_asset_entry(&proj_dir, &knowledge_dir, path)
                        .map_err(map_asset_tool_err)?;
                let (outcome, cache_hit) =
                    raw_assets_extract::extract_asset_cached(&entry, &canon_file, &req)
                        .map_err(map_asset_tool_err)?;
                Ok(json!({
                    "workspace_id": workspace_id,
                    "asset": entry,
                    "cache_hit": cache_hit,
                    "extraction": outcome,
                }))
            }
            "asset.video_frames" => {
                let path = arg_str(args, "path")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "path is required"))?;
                let at_sec = parse_f64_arg(args, "at_sec", 0.0)?;
                let count = arg_usize(args, "count")
                    .unwrap_or(1)
                    .clamp(1, MAX_VIDEO_FRAME_COUNT);
                let max_width = arg_u64(args, "max_width")
                    .map(|n| n.clamp(64, MAX_VIDEO_FRAME_WIDTH as u64) as u32)
                    .unwrap_or(DEFAULT_VIDEO_FRAME_WIDTH);
                let (entry, canon_file) =
                    raw_assets::get_asset_entry(&proj_dir, &knowledge_dir, path)
                        .map_err(map_asset_tool_err)?;
                if entry.category != AssetCategory::Videos {
                    return Err(ToolFailure::new(
                        "invalid_asset",
                        "asset.video_frames only supports assets in the videos category",
                    ));
                }
                let mut image_blocks = Vec::new();
                let mut frames_meta = Vec::new();
                let mut hint_out: Option<&'static str> = None;
                for idx in 0..count {
                    let ts = at_sec + (idx as f64) * 1.0;
                    let _guard =
                        claim_sync(self, raw_assets_extract::MAX_VIDEO_FRAME_BYTES as u64)?;
                    let (frame_res, cache_hit) = raw_assets_extract::extract_video_frame_cached(
                        &entry,
                        &canon_file,
                        ts,
                        max_width,
                    )
                    .map_err(map_asset_tool_err)?;
                    match frame_res {
                        VideoFrameResult::Unavailable { hint } => {
                            hint_out = Some(hint);
                            break;
                        }
                        VideoFrameResult::Available {
                            mime_type,
                            bytes,
                            at_sec: actual_ts,
                            width,
                        } => {
                            let b64 = encode_base64_rfc4648(&bytes);
                            image_blocks.push(json!({
                                "type": "image",
                                "data": b64,
                                "mimeType": mime_type,
                            }));
                            frames_meta.push(json!({
                                "index": idx,
                                "at_sec": actual_ts,
                                "width": width,
                                "bytes": bytes.len(),
                                "mime_type": mime_type,
                                "cache_hit": cache_hit,
                            }));
                        }
                    }
                }
                Ok(json!({
                    "workspace_id": workspace_id,
                    "asset": entry,
                    "extractor_available": hint_out.is_none(),
                    "hint": hint_out,
                    "frames": frames_meta,
                    "__mcp_image_blocks": image_blocks,
                }))
            }
            "asset.copy" => {
                let ticket_id = arg_str(args, "ticket_id")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "ticket_id is required"))?;
                let source_path = arg_str(args, "source_path")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "source_path is required"))?;
                let dest_path = arg_str(args, "dest_path")
                    .ok_or_else(|| ToolFailure::new("invalid_params", "dest_path is required"))?;
                let conflict_policy = CopyConflictPolicy::parse(arg_str(args, "on_conflict"))
                    .map_err(|m| ToolFailure::new("invalid_params", m))?;
                let expected_sha = arg_str(args, "expected_sha256")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_ascii_lowercase);

                let kdir_ref = knowledge_dir.as_str();
                if is_knowledges_path_in(dest_path, kdir_ref) {
                    return Err(ToolFailure::new(
                        "boundary_violation",
                        format!("cannot copy asset into {kdir_ref}/ via asset.copy"),
                    ));
                }

                // Verify active ticket ownership & files_json manifest entry before copying.
                let ticket_files_json = {
                    let conn = mcp_studio_core::lock(&self.db);
                    let ticket = repo::get_ticket(conn.conn(), workspace_id, ticket_id)
                        .map_err(|e| ToolFailure::new("db_error", e.to_string()))?
                        .ok_or_else(|| ToolFailure::new("not_found", "ticket not found"))?;
                    if ticket.state == "pending" {
                        return Err(ToolFailure::new(
                            "ticket_pending",
                            "ticket is pending approval and cannot copy assets",
                        ));
                    }
                    if ticket.state == "done" {
                        return Err(ToolFailure::new(
                            "ticket_done",
                            "ticket is already completed",
                        ));
                    }
                    if ticket.owner_agent.as_deref() != Some(agent_id) {
                        return Err(ToolFailure::new(
                            "not_owner",
                            "ticket is not claimed by this agent",
                        ));
                    }
                    if let Some(exp) = ticket.claim_expires_at
                        && now >= exp
                    {
                        return Err(ToolFailure::new("lease_expired", "ticket claim expired"));
                    }
                    ticket.files_json
                };

                if !ticket_manifest_allows_copy(&ticket_files_json, dest_path) {
                    return Err(ToolFailure::new(
                        "manifest_violation",
                        format!(
                            "ticket '{ticket_id}' manifest does not authorize create/update for '{dest_path}'"
                        ),
                    ));
                }

                let (source_entry, source_abs) =
                    raw_assets::get_asset_entry(&proj_dir, &knowledge_dir, source_path)
                        .map_err(map_asset_tool_err)?;
                if let Some(ref exp) = expected_sha
                    && &source_entry.sha256 != exp
                {
                    return Err(ToolFailure::new(
                        "checksum_mismatch",
                        "source asset SHA-256 does not match expected_sha256",
                    ));
                }

                let _guard = claim_sync(self, 256 * 1024)?;

                let copy_res = {
                    let mut ve = mcp_studio_core::lock(&self.virtual_editor);
                    ve.copy_asset_to_workspace(
                        workspace_id,
                        &proj_dir,
                        &knowledge_dir,
                        &ignored_paths,
                        ticket_id,
                        &source_abs,
                        &source_entry.filename,
                        dest_path,
                        conflict_policy,
                        now,
                    )
                };
                let outcome = copy_res.map_err(|msg| {
                    let code = if msg.contains("extension_mismatch") {
                        "extension_mismatch"
                    } else if msg.contains("destination_exists") {
                        "destination_exists"
                    } else if msg.contains("forbidden")
                        || msg.contains("escapes")
                        || msg.contains("read-only")
                    {
                        "boundary_violation"
                    } else if msg.contains("held") || msg.contains("opened in a virtual buffer") {
                        "file_locked"
                    } else {
                        "copy_failed"
                    };
                    ToolFailure::new(code, msg)
                })?;

                let before_hash_str = outcome.before_hash.as_deref().unwrap_or("");
                let diff_summary = if outcome.bytes <= BINARY_PROVENANCE_TEXT_THRESHOLD
                    && matches!(
                        source_entry.category,
                        AssetCategory::Svgs | AssetCategory::Html
                    ) {
                    format!(
                        "[text asset copied from {} ({} bytes, sha256={})]",
                        source_entry.path, outcome.bytes, outcome.sha256
                    )
                } else {
                    format!(
                        "[binary asset copied: {} bytes, sha256={}]",
                        outcome.bytes, outcome.sha256
                    )
                };

                {
                    let conn = mcp_studio_core::lock(&self.db);
                    if let Err(e) = edit_provenance::record_entry_with_session(
                        conn.conn(),
                        workspace_id,
                        ticket_id,
                        agent_id,
                        session_id,
                        None,
                        &outcome.dest_path,
                        "published",
                        before_hash_str,
                        &outcome.sha256,
                        "",
                        &diff_summary,
                        now,
                    ) {
                        self.metrics
                            .persist_errors
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        return Err(ToolFailure::new("db_error", e.to_string()));
                    }
                    if let Err(e) = mcp_studio_storage::commands::invalidate_ticket_verifications(
                        conn.conn(),
                        workspace_id,
                        ticket_id,
                    ) {
                        self.metrics
                            .persist_errors
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        return Err(ToolFailure::new("db_error", e.to_string()));
                    }
                    let meta_json = json!({
                        "source_path": source_entry.path,
                        "dest_path": outcome.dest_path,
                        "size_bytes": outcome.bytes,
                        "sha256": outcome.sha256,
                        "ticket_id": ticket_id,
                        "mcp_session_id": session_id,
                    })
                    .to_string();
                    if let Err(e) = repo::audit(
                        conn.conn(),
                        "oauth",
                        Some(agent_id),
                        "raw_asset.copy",
                        Some(workspace_id),
                        Some("workspace"),
                        Some(workspace_id),
                        &meta_json,
                        now,
                    ) {
                        self.metrics
                            .persist_errors
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        return Err(ToolFailure::new("db_error", e.to_string()));
                    }
                }

                Ok(json!({
                    "source_path": source_entry.path,
                    "dest_path": outcome.dest_path,
                    "bytes": outcome.bytes,
                    "sha256": outcome.sha256,
                    "before_hash": outcome.before_hash,
                    "replaced": outcome.replaced,
                    "renamed": outcome.renamed,
                }))
            }
            _ => Err(ToolFailure::new(
                "invalid_params",
                format!("unknown asset tool '{tool}'"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_rfc4648_vectors() {
        assert_eq!(encode_base64_rfc4648(b""), "");
        assert_eq!(encode_base64_rfc4648(b"f"), "Zg==");
        assert_eq!(encode_base64_rfc4648(b"fo"), "Zm8=");
        assert_eq!(encode_base64_rfc4648(b"foo"), "Zm9v");
        assert_eq!(encode_base64_rfc4648(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn ticket_manifest_allows_copy_checks_op_and_path() {
        let manifest =
            r#"[{"op":"create","path":"public/logo.png"},{"op":"delete","path":"public/old.png"}]"#;
        assert!(ticket_manifest_allows_copy(manifest, "public/logo.png"));
        assert!(!ticket_manifest_allows_copy(manifest, "public/old.png"));
        assert!(!ticket_manifest_allows_copy(manifest, "public/other.png"));
    }

    #[test]
    fn corrupt_ignored_paths_json_fails_explicitly_and_counts_persist_error() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-assets-corrupt-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        mcp_studio_storage::db::seed_dev_workspace(db.conn()).unwrap();
        let ws = mcp_studio_storage::tickets::DEFAULT_WORKSPACE;
        db.conn()
            .execute(
                "INSERT INTO workspace_http_policy (workspace_id, ignored_paths_json, updated_at)
                 VALUES (?1, '{not-valid-json', 1)
                 ON CONFLICT(workspace_id) DO UPDATE SET ignored_paths_json = excluded.ignored_paths_json",
                rusqlite::params![ws],
            )
            .unwrap();
        let rt = ToolRuntime::new(db, 60_000);
        let err = rt
            .handle_asset_tool(ws, "asset.list", "agent-1", None, &json!({}), 10)
            .unwrap_err();
        assert_eq!(err.code, "db_error");
        assert!(
            err.message.contains("ignored_paths_json"),
            "{}",
            err.message
        );
        assert_eq!(
            rt.metrics
                .persist_errors
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn map_video_probe_outcome_surfaces_errors_and_unavailable_hint() {
        let (video, err) =
            map_video_probe_outcome(Err(AssetError::InvalidAsset("ffprobe failed".to_string())));
        assert!(video.is_none());
        assert_eq!(err.as_deref(), Some("ffprobe failed"));

        let unavail = raw_assets_extract::ExtractOutcome {
            extractor_available: false,
            needs_ocr: false,
            page: 1,
            total_pages: None,
            sheet: None,
            sheets: None,
            offset: 0,
            limit: 1024,
            total_bytes: 10,
            truncated: false,
            text: None,
            video: None,
            hint: Some("Install ffmpeg/ffprobe".to_string()),
            extractors: raw_assets::ExtractorStatus {
                pdftotext: false,
                ffprobe: false,
                ffmpeg: false,
            },
        };
        let (video2, err2) = map_video_probe_outcome(Ok(unavail));
        assert!(video2.is_none());
        assert_eq!(err2.as_deref(), Some("Install ffmpeg/ffprobe"));
    }

    #[test]
    fn trusted_dir_projects_blocks_untrusted_and_allows_trusted_project_dir() {
        let root = std::env::temp_dir().join(format!(
            "mcp-studio-assets-trust-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let trusted_root = root.join("trusted");
        let trusted_proj = trusted_root.join("proj");
        let outside_proj = root.join("outside");
        std::fs::create_dir_all(&trusted_proj).unwrap();
        std::fs::create_dir_all(&outside_proj).unwrap();

        let db_path = root.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &root.join("b"), 1).unwrap();
        let make_ws = |slug: &str, dir: &str| {
            workspaces::create(
                db.conn(),
                &workspaces::NewWorkspace {
                    slug: slug.into(),
                    title: slug.into(),
                    description: String::new(),
                    project_dir: dir.into(),
                    host: mcp_studio_core::DEFAULT_BIND_HOST.into(),
                    preferred_port: None,
                    mcp_name: slug.into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "auto".into(),
                    ignored_paths_json: "[]".into(),
                },
                10,
            )
            .unwrap()
            .id
        };
        let ws_empty = make_ws("assets-empty", "");
        let ws_outside = make_ws("assets-outside", &outside_proj.to_string_lossy());
        let ws_trusted = make_ws("assets-trusted", &trusted_proj.to_string_lossy());

        let rt = ToolRuntime::new_with_options(
            db,
            60_000,
            vec![0x42u8; 32],
            mcp_studio_storage::secrets::MasterKey::ephemeral([0x5Au8; 32], 1),
            vec![trusted_root.clone()],
        );

        let err_empty = rt
            .handle_asset_tool(&ws_empty, "asset.list", "agent-1", None, &json!({}), 10)
            .unwrap_err();
        assert_eq!(err_empty.code, "invalid_params");

        let err_out = rt
            .handle_asset_tool(&ws_outside, "asset.list", "agent-1", None, &json!({}), 10)
            .unwrap_err();
        assert_eq!(err_out.code, "untrusted_dir");

        let ok_res = rt
            .handle_asset_tool(&ws_trusted, "asset.list", "agent-1", None, &json!({}), 10)
            .unwrap();
        assert_eq!(ok_res["workspace_id"], ws_trusted);

        mcp_studio_core::remove_temp_dir(&root);
    }
}
