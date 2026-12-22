//! Bounded SHA-256 LRU in-memory caches for expensive raw-asset extractions and video frames (`F42b`).
//!
//! Security & memory invariants:
//! - Cache keys include the canonical `raw-assets/` parent directory alongside the asset SHA-256,
//!   preventing cross-workspace cache sharing.
//! - Content overwrites invalidate automatically because the key includes the file SHA-256.
//! - Total memory is strictly capped (`16 MiB` each for extractions and video frames) with bounded
//!   entry counts; unavailable extractor outcomes and plain UTF-8 slices are never cached.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use crate::raw_assets::{AssetCategory, AssetEntry, AssetError, ExtractorStatus};

use super::{
    DocExtractRequest, ExtractOutcome, VideoFrameResult, extract_asset, extract_video_frame,
    is_plain_utf8_extractable,
};

const EXTRACT_CACHE_MAX_BYTES: usize = 16 * 1024 * 1024;
const EXTRACT_CACHE_MAX_ENTRIES: usize = 128;
const FRAME_CACHE_MAX_BYTES: usize = 16 * 1024 * 1024;
const FRAME_CACHE_MAX_ENTRIES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ExtractCacheKey {
    scope: String,
    sha256: String,
    page: u32,
    sheet: Option<String>,
    offset: u64,
    limit: usize,
    extractors: (bool, bool, bool),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FrameCacheKey {
    scope: String,
    sha256: String,
    at_ms: u64,
    max_width: u32,
}

#[derive(Debug, Clone)]
struct CachedFrame {
    mime_type: &'static str,
    bytes: Vec<u8>,
    at_sec: f64,
    width: u32,
}

struct BoundedLru<K, V> {
    map: HashMap<K, (V, usize, u64)>,
    used_bytes: usize,
    max_bytes: usize,
    max_entries: usize,
    seq: u64,
}

impl<K: Eq + std::hash::Hash, V: Clone> BoundedLru<K, V> {
    fn new(max_bytes: usize, max_entries: usize) -> Self {
        Self {
            map: HashMap::new(),
            used_bytes: 0,
            max_bytes,
            max_entries,
            seq: 0,
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    fn get(&mut self, key: &K) -> Option<V> {
        let next = self.next_seq();
        let entry = self.map.get_mut(key)?;
        entry.2 = next;
        Some(entry.0.clone())
    }
}

impl<K: Clone + Eq + std::hash::Hash, V: Clone> BoundedLru<K, V> {
    fn insert_evicting(&mut self, key: K, value: V, size_bytes: usize) {
        if size_bytes > self.max_bytes || self.max_entries == 0 {
            return;
        }
        if let Some((_, old_size, _)) = self.map.remove(&key) {
            self.used_bytes = self.used_bytes.saturating_sub(old_size);
        }
        while self.map.len() >= self.max_entries
            || self.used_bytes.saturating_add(size_bytes) > self.max_bytes
        {
            let Some(oldest) = self
                .map
                .iter()
                .min_by_key(|(_, (_, _, seq))| *seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some((_, evicted_bytes, _)) = self.map.remove(&oldest) {
                self.used_bytes = self.used_bytes.saturating_sub(evicted_bytes);
            }
        }
        let next = self.next_seq();
        self.used_bytes = self.used_bytes.saturating_add(size_bytes);
        self.map.insert(key, (value, size_bytes, next));
    }
}

fn extract_cache() -> &'static Mutex<BoundedLru<ExtractCacheKey, ExtractOutcome>> {
    static CACHE: OnceLock<Mutex<BoundedLru<ExtractCacheKey, ExtractOutcome>>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(BoundedLru::new(
            EXTRACT_CACHE_MAX_BYTES,
            EXTRACT_CACHE_MAX_ENTRIES,
        ))
    })
}

fn frame_cache() -> &'static Mutex<BoundedLru<FrameCacheKey, CachedFrame>> {
    static CACHE: OnceLock<Mutex<BoundedLru<FrameCacheKey, CachedFrame>>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(BoundedLru::new(
            FRAME_CACHE_MAX_BYTES,
            FRAME_CACHE_MAX_ENTRIES,
        ))
    })
}

fn workspace_scope_key(canon_file: &Path) -> String {
    canon_file
        .parent()
        .and_then(Path::parent)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn extract_outcome_approx_bytes(outcome: &ExtractOutcome) -> usize {
    let text_len = outcome.text.as_ref().map_or(0, String::len);
    let sheet_len = outcome.sheet.as_ref().map_or(0, String::len);
    let sheets_len = outcome
        .sheets
        .as_ref()
        .map_or(0, |v| v.iter().map(String::len).sum());
    let video_len = outcome
        .video
        .as_ref()
        .map_or(0, |v| 128 + v.streams.len().saturating_mul(64));
    let hint_len = outcome.hint.as_ref().map_or(0, String::len);
    256usize
        .saturating_add(text_len)
        .saturating_add(sheet_len)
        .saturating_add(sheets_len)
        .saturating_add(video_len)
        .saturating_add(hint_len)
}

fn extractor_tuple(status: &ExtractorStatus) -> (bool, bool, bool) {
    (status.pdftotext, status.ffprobe, status.ffmpeg)
}

fn should_cache_extract(entry: &AssetEntry, outcome: &ExtractOutcome) -> bool {
    outcome.extractor_available
        && !is_plain_utf8_extractable(entry)
        && !matches!(entry.category, AssetCategory::Images)
}

/// Extract an asset with bounded workspace-scoped SHA-256 LRU caching.
///
/// Returns `(outcome, cache_hit)`. Plain UTF-8 slices and unavailable extractor responses
/// bypass the cache.
pub fn extract_asset_cached(
    entry: &AssetEntry,
    canon_file: &Path,
    req: &DocExtractRequest,
) -> Result<(ExtractOutcome, bool), AssetError> {
    if is_plain_utf8_extractable(entry) || matches!(entry.category, AssetCategory::Images) {
        return extract_asset(entry, canon_file, req).map(|out| (out, false));
    }

    let extractors = crate::raw_assets::detect_extractors();
    let key = ExtractCacheKey {
        scope: workspace_scope_key(canon_file),
        sha256: entry.sha256.clone(),
        page: req.page,
        sheet: req.sheet.clone(),
        offset: req.offset,
        limit: req.limit,
        extractors: extractor_tuple(&extractors),
    };

    if let Some(cached) = mcp_studio_core::lock(extract_cache()).get(&key) {
        return Ok((cached, true));
    }

    let outcome = extract_asset(entry, canon_file, req)?;
    if should_cache_extract(entry, &outcome) {
        let size = extract_outcome_approx_bytes(&outcome);
        let mut cache = mcp_studio_core::lock(extract_cache());
        cache.insert_evicting(key, outcome.clone(), size);
    }
    Ok((outcome, false))
}

/// Extract a video thumbnail frame with bounded workspace-scoped SHA-256 LRU caching.
///
/// Returns `(result, cache_hit)`. Unavailable (`ffmpeg` missing) outcomes bypass the cache.
pub fn extract_video_frame_cached(
    entry: &AssetEntry,
    canon_file: &Path,
    at_sec: f64,
    max_width: u32,
) -> Result<(VideoFrameResult, bool), AssetError> {
    if !at_sec.is_finite() || at_sec < 0.0 {
        return Err(AssetError::InvalidParams(
            "at_sec must be a non-negative finite number".to_string(),
        ));
    }
    if !(64..=1280).contains(&max_width) {
        return Err(AssetError::InvalidParams(
            "max_width must be between 64 and 1280".to_string(),
        ));
    }

    let at_ms = (at_sec * 1000.0).round() as u64;
    let key = FrameCacheKey {
        scope: workspace_scope_key(canon_file),
        sha256: entry.sha256.clone(),
        at_ms,
        max_width,
    };

    if let Some(cached) = mcp_studio_core::lock(frame_cache()).get(&key) {
        return Ok((
            VideoFrameResult::Available {
                mime_type: cached.mime_type,
                bytes: cached.bytes,
                at_sec: cached.at_sec,
                width: cached.width,
            },
            true,
        ));
    }

    let result = extract_video_frame(canon_file, at_sec, max_width)?;
    if let VideoFrameResult::Available {
        mime_type,
        ref bytes,
        at_sec: actual_ts,
        width,
    } = result
    {
        let cached = CachedFrame {
            mime_type,
            bytes: bytes.clone(),
            at_sec: actual_ts,
            width,
        };
        let size = bytes.len().saturating_add(128);
        let mut cache = mcp_studio_core::lock(frame_cache());
        cache.insert_evicting(key, cached, size);
    }
    Ok((result, false))
}

#[cfg(test)]
pub(super) fn clear_caches_for_test() {
    mcp_studio_core::lock(extract_cache()).map.clear();
    mcp_studio_core::lock(extract_cache()).used_bytes = 0;
    mcp_studio_core::lock(frame_cache()).map.clear();
    mcp_studio_core::lock(frame_cache()).used_bytes = 0;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_lru_evicts_oldest_and_respects_byte_cap() {
        let mut cache: BoundedLru<&'static str, Vec<u8>> = BoundedLru::new(10, 2);
        cache.insert_evicting("a", vec![1, 2, 3, 4], 4);
        cache.insert_evicting("b", vec![5, 6, 7, 8], 4);
        // Touch "a" so "b" becomes oldest.
        assert_eq!(cache.get(&"a"), Some(vec![1, 2, 3, 4]));
        cache.insert_evicting("c", vec![9, 10], 2);
        assert!(cache.get(&"b").is_none());
        assert_eq!(cache.get(&"a"), Some(vec![1, 2, 3, 4]));
        assert_eq!(cache.get(&"c"), Some(vec![9, 10]));
        // Oversized entry is ignored without evicting existing entries.
        cache.insert_evicting("big", vec![0; 11], 11);
        assert_eq!(cache.map.len(), 2);
        assert_eq!(cache.used_bytes, 6);
    }

    #[test]
    fn f42b_extract_cache_isolates_workspaces_and_invalidates_on_sha_change() {
        use std::time::{SystemTime, UNIX_EPOCH};

        clear_caches_for_test();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("mcp-raw-cache-iso-{}-{nanos}", std::process::id()));
        let ws_a = root.join("ws_a/.knowledges/raw-assets/raws");
        let ws_b = root.join("ws_b/.knowledges/raw-assets/raws");
        std::fs::create_dir_all(&ws_a).unwrap();
        std::fs::create_dir_all(&ws_b).unwrap();

        let file_a = ws_a.join("doc.rtf");
        let file_b = ws_b.join("doc.rtf");
        std::fs::write(&file_a, br"{\rtf1\ansi Alpha}").unwrap();
        std::fs::write(&file_b, br"{\rtf1\ansi Alpha}").unwrap();

        let entry_v1 = AssetEntry {
            category: AssetCategory::Raws,
            filename: "doc.rtf".to_string(),
            path: ".knowledges/raw-assets/raws/doc.rtf".to_string(),
            mime_type: "application/rtf".to_string(),
            size_bytes: 18,
            sha256: "a".repeat(64),
            updated_at_ms: 0,
        };
        let req = DocExtractRequest::normalized(Some(1), None, None, None);

        let (_, hit1) = extract_asset_cached(&entry_v1, &file_a, &req).unwrap();
        assert!(!hit1);
        let (_, hit2) = extract_asset_cached(&entry_v1, &file_a, &req).unwrap();
        assert!(hit2);
        // Same SHA-256 in a different workspace directory must not share cached entries.
        let (_, hit_ws_b) = extract_asset_cached(&entry_v1, &file_b, &req).unwrap();
        assert!(!hit_ws_b);

        // Overwritten content (new SHA-256) invalidates cache automatically.
        std::fs::write(&file_a, br"{\rtf1\ansi Beta}").unwrap();
        let mut entry_v2 = entry_v1;
        entry_v2.sha256 = "b".repeat(64);
        entry_v2.size_bytes = 17;
        let (out_v2, hit_v2) = extract_asset_cached(&entry_v2, &file_a, &req).unwrap();
        assert!(!hit_v2);
        assert!(out_v2.text.unwrap_or_default().contains("Beta"));

        mcp_studio_core::remove_temp_dir(&root);
    }
}
