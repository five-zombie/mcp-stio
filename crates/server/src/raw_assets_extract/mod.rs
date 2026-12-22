//! Document & video reference asset extractors for Workspace Raw Assets (`F42` / `T-42.3`).
//!
//! Supported extractors:
//! - Plain UTF-8 text (`svgs/`, `html/`, `.txt`, `.md`, `.csv`) via seek-bounded pagination.
//! - PDF (`.pdf`) via optional host `pdftotext` (`-f`/`-l`, `-enc UTF-8`) + optional `pdfinfo`
//!   for page count & `needs_ocr` detection.
//! - OOXML (`.docx`, `.pptx`, `.xlsx`) & ODF (`.odt`, `.odp`, `.ods`) via streaming ZIP central
//!   directory inspection, bounded `flate2` DEFLATE decompression (anti *zip bomb*), and linear-time
//!   XML text extraction (no DOM, no regex).
//! - RTF (`.rtf`) via linear-time state-machine stripping (no regex).
//! - Video metadata (`.mp4`, `.webm`, `.mov`) via optional host `ffprobe` JSON output.
//! - Video single-frame thumbnail extraction via optional host `ffmpeg` (`image2pipe` MJPEG).
//!
//! Security & resource invariants:
//! - External tools are always invoked via argument arrays (never a shell), with `stdin` nulled,
//!   bounded concurrent pipe reader threads, hard timeouts (`terminate_child`), and a bounded
//!   subprocess concurrency slot (`MAX_CONCURRENT_SUBPROCESSES = 2`).
//! - Missing host binaries degrade cleanly to `extractor_available: false` with an install hint.
//! - Callers acquire `MemoryClaimGuard` (`D48`) before invoking extraction or frame sampling.

mod cache;
mod odf_rtf;
mod ooxml;
mod pdf_video;
mod subprocess;
#[cfg(test)]
mod tests;
mod zip_xml;

pub use cache::{extract_asset_cached, extract_video_frame_cached};

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::Duration;

use serde::Serialize;

use crate::raw_assets::{self, AssetCategory, AssetEntry, AssetError, ExtractorStatus};

pub const DEFAULT_EXTRACT_LIMIT_BYTES: usize = 32 * 1024;
pub const MAX_EXTRACT_LIMIT_BYTES: usize = 256 * 1024;
pub const MAX_PDF_STDOUT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_PROBE_STDOUT_BYTES: usize = 256 * 1024;
pub const MAX_STDERR_BYTES: usize = 64 * 1024;
pub const MAX_VIDEO_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const EXTRACT_DOC_MEM_CLAIM_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_CENTRAL_DIR_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_CONCURRENT_SUBPROCESSES: usize = 2;
pub const MAX_ODS_COL_REPEAT: usize = 64;

const PDF_TIMEOUT: Duration = Duration::from_secs(15);
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const FFMPEG_TIMEOUT: Duration = Duration::from_secs(30);
const SUBPROCESS_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(15);
const ZIP_METHOD_STORED: u16 = 0;
const ZIP_METHOD_DEFLATE: u16 = 8;
const ZIP_RATIO_GUARD_MIN_BYTES: u64 = 1024;

#[derive(Debug, Clone)]
pub struct DocExtractRequest {
    pub page: u32,
    pub sheet: Option<String>,
    pub offset: u64,
    pub limit: usize,
}

impl DocExtractRequest {
    pub fn normalized(
        page: Option<u32>,
        sheet: Option<String>,
        offset: Option<u64>,
        limit: Option<usize>,
    ) -> Self {
        Self {
            page: page.unwrap_or(1).max(1),
            sheet: sheet
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            offset: offset.unwrap_or(0),
            limit: limit
                .unwrap_or(DEFAULT_EXTRACT_LIMIT_BYTES)
                .clamp(1, MAX_EXTRACT_LIMIT_BYTES),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VideoStreamInfo {
    pub codec_type: String,
    pub codec_name: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub fps: Option<String>,
    pub sample_rate: Option<String>,
    pub channels: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VideoProbe {
    pub duration_sec: Option<f64>,
    pub format_name: Option<String>,
    pub size_bytes: Option<u64>,
    pub bit_rate: Option<u64>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub codec_name: Option<String>,
    pub fps: Option<String>,
    pub streams: Vec<VideoStreamInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtractOutcome {
    pub extractor_available: bool,
    pub needs_ocr: bool,
    pub page: u32,
    pub total_pages: Option<u32>,
    pub sheet: Option<String>,
    pub sheets: Option<Vec<String>>,
    pub offset: u64,
    pub limit: usize,
    pub total_bytes: u64,
    pub truncated: bool,
    pub text: Option<String>,
    pub video: Option<VideoProbe>,
    pub hint: Option<String>,
    pub extractors: ExtractorStatus,
}

#[derive(Debug)]
pub enum VideoFrameResult {
    Available {
        mime_type: &'static str,
        bytes: Vec<u8>,
        at_sec: f64,
        width: u32,
    },
    Unavailable {
        hint: &'static str,
    },
}

pub fn is_plain_utf8_extractable(entry: &AssetEntry) -> bool {
    if matches!(entry.category, AssetCategory::Svgs | AssetCategory::Html) {
        return true;
    }
    if entry.category == AssetCategory::Raws {
        return matches!(
            file_ext_lower(&entry.filename).as_deref(),
            Some("txt" | "md" | "csv")
        );
    }
    false
}

pub(super) fn file_ext_lower(filename: &str) -> Option<String> {
    filename
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
}

pub fn slice_utf8_bytes(text: &str, offset: u64, limit: usize) -> (String, u64, bool) {
    let bytes = text.as_bytes();
    let total = bytes.len() as u64;
    if offset >= total || limit == 0 {
        return (String::new(), offset.min(total), false);
    }
    let mut start = offset as usize;
    while start < bytes.len() && (bytes[start] & 0b1100_0000) == 0b1000_0000 {
        start += 1;
    }
    let mut end = start.saturating_add(limit).min(bytes.len());
    while end > start && end < bytes.len() && (bytes[end] & 0b1100_0000) == 0b1000_0000 {
        end -= 1;
    }
    let slice = match std::str::from_utf8(&bytes[start..end]) {
        Ok(s) => s.to_string(),
        Err(_) => String::new(),
    };
    let truncated = (start as u64).saturating_add(slice.len() as u64) < total;
    (slice, start as u64, truncated)
}

pub fn read_utf8_file_slice(
    path: &Path,
    total_bytes: u64,
    offset: u64,
    limit: usize,
) -> Result<(String, u64, bool), AssetError> {
    if offset >= total_bytes || limit == 0 {
        return Ok((String::new(), offset.min(total_bytes), false));
    }
    let mut file =
        File::open(path).map_err(|e| AssetError::Io(format!("failed to open asset: {e}")))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| AssetError::Io(format!("failed to seek asset: {e}")))?;

    let read_cap = limit.saturating_add(3);
    let mut buf = Vec::with_capacity(read_cap.min(MAX_EXTRACT_LIMIT_BYTES + 3));
    file.take(read_cap as u64)
        .read_to_end(&mut buf)
        .map_err(|e| AssetError::Io(format!("failed to read asset text: {e}")))?;

    let mut start = 0_usize;
    while start < buf.len() && (buf[start] & 0b1100_0000) == 0b1000_0000 {
        start += 1;
    }
    let actual_offset = offset.saturating_add(start as u64);
    let slice = &buf[start..];
    let capped_len = slice.len().min(limit);
    let candidate = &slice[..capped_len];
    let text = match std::str::from_utf8(candidate) {
        Ok(s) => s.to_string(),
        Err(e) => {
            if let Some(err_len) = e.error_len() {
                return Err(AssetError::InvalidAsset(format!(
                    "asset contains invalid UTF-8 sequence ({err_len} bytes)"
                )));
            }
            let valid_up_to = e.valid_up_to();
            std::str::from_utf8(&candidate[..valid_up_to])
                .map_err(|_| AssetError::InvalidAsset("asset is not valid UTF-8".to_string()))?
                .to_string()
        }
    };
    let consumed = text.len() as u64;
    let truncated = actual_offset.saturating_add(consumed) < total_bytes;
    Ok((text, actual_offset, truncated))
}

pub fn extract_asset(
    entry: &AssetEntry,
    canon_file: &Path,
    req: &DocExtractRequest,
) -> Result<ExtractOutcome, AssetError> {
    let path_var = std::env::var_os("PATH");
    extract_asset_with_path(entry, canon_file, req, path_var.as_deref())
}

pub(crate) fn extract_asset_with_path(
    entry: &AssetEntry,
    canon_file: &Path,
    req: &DocExtractRequest,
    path_override: Option<&OsStr>,
) -> Result<ExtractOutcome, AssetError> {
    let extractors = raw_assets::detect_extractors_with_path(path_override);

    if is_plain_utf8_extractable(entry) {
        let (text, actual_offset, truncated) =
            read_utf8_file_slice(canon_file, entry.size_bytes, req.offset, req.limit)?;
        return Ok(ExtractOutcome {
            extractor_available: true,
            needs_ocr: false,
            page: req.page,
            total_pages: None,
            sheet: None,
            sheets: None,
            offset: actual_offset,
            limit: req.limit,
            total_bytes: entry.size_bytes,
            truncated,
            text: Some(text),
            video: None,
            hint: None,
            extractors,
        });
    }

    match entry.category {
        AssetCategory::Images => Ok(ExtractOutcome {
            extractor_available: false,
            needs_ocr: false,
            page: req.page,
            total_pages: None,
            sheet: None,
            sheets: None,
            offset: 0,
            limit: req.limit,
            total_bytes: entry.size_bytes,
            truncated: false,
            text: None,
            video: None,
            hint: Some("Use /raw-assets/content to preview image assets directly".to_string()),
            extractors,
        }),
        AssetCategory::Videos => {
            extract_video_metadata(entry, canon_file, req, path_override, extractors)
        }
        AssetCategory::Raws => match file_ext_lower(&entry.filename).as_deref() {
            Some("pdf") => extract_pdf(entry, canon_file, req, path_override, extractors),
            Some("docx") => extract_docx(canon_file, req, extractors),
            Some("pptx") => extract_pptx(canon_file, req, extractors),
            Some("xlsx") => extract_xlsx(canon_file, req, extractors),
            Some("odt") => extract_odt(canon_file, req, extractors),
            Some("odp") => extract_odp(canon_file, req, extractors),
            Some("ods") => extract_ods(canon_file, req, extractors),
            Some("rtf") => extract_rtf(canon_file, req, extractors),
            _ => Err(AssetError::UnsupportedMediaType(
                "unsupported raw asset format for extraction".to_string(),
            )),
        },
        AssetCategory::Svgs | AssetCategory::Html => Err(AssetError::Io(
            "unexpected non-text extraction branch".to_string(),
        )),
    }
}

pub fn extract_video_frame(
    canon_file: &Path,
    at_sec: f64,
    max_width: u32,
) -> Result<VideoFrameResult, AssetError> {
    let path_var = std::env::var_os("PATH");
    extract_video_frame_with_path(canon_file, at_sec, max_width, path_var.as_deref())
}

pub(crate) fn extract_video_frame_with_path(
    canon_file: &Path,
    at_sec: f64,
    max_width: u32,
    path_override: Option<&OsStr>,
) -> Result<VideoFrameResult, AssetError> {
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
    let Some(ffmpeg_bin) = raw_assets::find_executable_on_path(path_override, "ffmpeg") else {
        return Ok(VideoFrameResult::Unavailable {
            hint: "Install ffmpeg/ffprobe",
        });
    };

    let ss_arg = format!("{at_sec:.3}");
    let scale_arg = format!("scale='min({max_width},iw)':-2");
    let args = vec![
        OsString::from("-hide_banner"),
        OsString::from("-loglevel"),
        OsString::from("error"),
        OsString::from("-ss"),
        OsString::from(ss_arg),
        OsString::from("-i"),
        canon_file.as_os_str().to_os_string(),
        OsString::from("-frames:v"),
        OsString::from("1"),
        OsString::from("-vf"),
        OsString::from(scale_arg),
        OsString::from("-f"),
        OsString::from("image2pipe"),
        OsString::from("-vcodec"),
        OsString::from("mjpeg"),
        OsString::from("-q:v"),
        OsString::from("5"),
        OsString::from("pipe:1"),
    ];

    let out = run_command_bounded(&ffmpeg_bin, &args, FFMPEG_TIMEOUT, MAX_VIDEO_FRAME_BYTES)?;
    if !out.success {
        return Err(AssetError::InvalidAsset(format!(
            "ffmpeg frame extraction failed (exit {:?}, stderr {} bytes)",
            out.exit_code, out.stderr_len
        )));
    }
    if out.stdout_truncated {
        return Err(AssetError::PayloadTooLarge(
            "extracted video frame exceeds maximum allowed size".to_string(),
        ));
    }
    if out.stdout.len() < 3 || out.stdout[0..3] != [0xFF, 0xD8, 0xFF] {
        return Err(AssetError::InvalidAsset(
            "ffmpeg did not produce a valid JPEG frame (timestamp may exceed duration)".to_string(),
        ));
    }

    Ok(VideoFrameResult::Available {
        mime_type: "image/jpeg",
        bytes: out.stdout,
        at_sec,
        width: max_width,
    })
}

use odf_rtf::{extract_odp, extract_ods, extract_odt, extract_rtf};
use ooxml::{extract_docx, extract_pptx, extract_xlsx};
#[cfg(test)]
use pdf_video::parse_ffprobe_json;
use pdf_video::{extract_pdf, extract_video_metadata};
use subprocess::run_command_bounded;
