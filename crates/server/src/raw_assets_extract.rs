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

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};

use crate::raw_assets::{
    self, AssetCategory, AssetEntry, AssetError, ExtractorStatus, MAX_RAW_TEXT_BYTES,
    ZIP_MAX_COMPRESSION_RATIO, ZIP_MAX_ENTRIES, ZIP_MAX_ENTRY_BYTES, ZIP_MAX_TOTAL_BYTES,
};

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

struct SubprocessLimiter {
    active: Mutex<usize>,
    cv: Condvar,
}

struct SubprocessPermit<'a> {
    limiter: &'a SubprocessLimiter,
}

impl SubprocessLimiter {
    fn new() -> Self {
        Self {
            active: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    fn acquire(&self, wait_timeout: Duration) -> Result<SubprocessPermit<'_>, AssetError> {
        let deadline = Instant::now() + wait_timeout;
        let mut guard = match self.active.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        while *guard >= MAX_CONCURRENT_SUBPROCESSES {
            let now = Instant::now();
            if now >= deadline {
                return Err(AssetError::Busy(
                    "extractor subprocess pool is busy; retry shortly".to_string(),
                ));
            }
            let remaining = deadline.saturating_duration_since(now);
            guard = match self.cv.wait_timeout(guard, remaining) {
                Ok((g, _)) => g,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
        *guard += 1;
        Ok(SubprocessPermit { limiter: self })
    }
}

impl Drop for SubprocessPermit<'_> {
    fn drop(&mut self) {
        let mut guard = match self.limiter.active.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = guard.saturating_sub(1);
        self.limiter.cv.notify_one();
    }
}

fn subprocess_limiter() -> &'static SubprocessLimiter {
    static LIMITER: OnceLock<SubprocessLimiter> = OnceLock::new();
    LIMITER.get_or_init(SubprocessLimiter::new)
}

struct CommandOutput {
    success: bool,
    exit_code: Option<i32>,
    stdout: Vec<u8>,
    stdout_truncated: bool,
    stderr_len: usize,
}

fn read_stream_bounded<R: Read>(
    mut reader: R,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), String> {
    let mut out = Vec::new();
    let cap = (max_bytes as u64).saturating_add(1);
    reader
        .by_ref()
        .take(cap)
        .read_to_end(&mut out)
        .map_err(|e| format!("pipe read failed: {e}"))?;
    let truncated = out.len() > max_bytes;
    if truncated {
        out.truncate(max_bytes);
    }
    Ok((out, truncated))
}

fn run_command_bounded(
    bin_path: &Path,
    args: &[OsString],
    timeout: Duration,
    max_stdout_bytes: usize,
) -> Result<CommandOutput, AssetError> {
    let _permit = subprocess_limiter().acquire(SUBPROCESS_WAIT_TIMEOUT)?;
    let mut child = Command::new(bin_path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AssetError::Io(format!("failed to spawn extractor tool: {e}")))?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| AssetError::Io("missing subprocess stdout pipe".to_string()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| AssetError::Io("missing subprocess stderr pipe".to_string()))?;

    let deadline = Instant::now() + timeout;
    std::thread::scope(|scope| {
        let out_handle = scope.spawn(move || read_stream_bounded(stdout_pipe, max_stdout_bytes));
        let err_handle = scope.spawn(move || read_stream_bounded(stderr_pipe, MAX_STDERR_BYTES));

        let mut timed_out = false;
        let exit_status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        mcp_studio_core::terminate_child(&mut child);
                        break Err(AssetError::Io(
                            "extractor tool exceeded execution timeout".to_string(),
                        ));
                    }
                    std::thread::sleep(POLL_INTERVAL);
                }
                Err(e) => {
                    mcp_studio_core::terminate_child(&mut child);
                    break Err(AssetError::Io(format!(
                        "failed waiting for extractor tool: {e}"
                    )));
                }
            }
        };

        let out_res = match out_handle.join() {
            Ok(r) => r,
            Err(_) => Err("stdout reader thread panicked".to_string()),
        };
        let err_res = match err_handle.join() {
            Ok(r) => r,
            Err(_) => Err("stderr reader thread panicked".to_string()),
        };

        if timed_out {
            return exit_status.map(|_| unreachable_output());
        }
        let status = exit_status?;
        let (stdout, stdout_truncated) =
            out_res.map_err(|m| AssetError::Io(format!("extractor output error: {m}")))?;
        let (stderr, _) =
            err_res.map_err(|m| AssetError::Io(format!("extractor stderr error: {m}")))?;
        Ok(CommandOutput {
            success: status.success(),
            exit_code: status.code(),
            stdout,
            stdout_truncated,
            stderr_len: stderr.len(),
        })
    })
}

fn unreachable_output() -> CommandOutput {
    CommandOutput {
        success: false,
        exit_code: None,
        stdout: Vec::new(),
        stdout_truncated: false,
        stderr_len: 0,
    }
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

fn file_ext_lower(filename: &str) -> Option<String> {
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

fn parse_pdfinfo_page_count(stdout: &[u8]) -> Option<u32> {
    let text = match std::str::from_utf8(stdout) {
        Ok(s) => s,
        Err(_) => return None,
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Pages:")
            && let Ok(n) = rest.trim().parse::<u32>()
        {
            return Some(n);
        }
    }
    None
}

fn extract_pdf(
    entry: &AssetEntry,
    canon_file: &Path,
    req: &DocExtractRequest,
    path_override: Option<&OsStr>,
    extractors: ExtractorStatus,
) -> Result<ExtractOutcome, AssetError> {
    let Some(pdftotext_bin) = raw_assets::find_executable_on_path(path_override, "pdftotext")
    else {
        return Ok(ExtractOutcome {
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
            hint: Some("Install poppler-utils (pdftotext)".to_string()),
            extractors,
        });
    };

    let total_pages =
        if let Some(pdfinfo_bin) = raw_assets::find_executable_on_path(path_override, "pdfinfo") {
            let info_args = vec![canon_file.as_os_str().to_os_string()];
            match run_command_bounded(
                &pdfinfo_bin,
                &info_args,
                PDF_TIMEOUT,
                MAX_PROBE_STDOUT_BYTES,
            ) {
                Ok(out) if out.success => parse_pdfinfo_page_count(&out.stdout),
                _ => None,
            }
        } else {
            None
        };

    if let Some(pages) = total_pages
        && pages > 0
        && req.page > pages
    {
        return Ok(ExtractOutcome {
            extractor_available: true,
            needs_ocr: false,
            page: req.page,
            total_pages: Some(pages),
            sheet: None,
            sheets: None,
            offset: 0,
            limit: req.limit,
            total_bytes: 0,
            truncated: false,
            text: Some(String::new()),
            video: None,
            hint: Some("Requested page exceeds PDF page count".to_string()),
            extractors,
        });
    }

    let page_s = req.page.to_string();
    let args = vec![
        OsString::from("-layout"),
        OsString::from("-enc"),
        OsString::from("UTF-8"),
        OsString::from("-f"),
        OsString::from(&page_s),
        OsString::from("-l"),
        OsString::from(&page_s),
        OsString::from("-nopgbrk"),
        canon_file.as_os_str().to_os_string(),
        OsString::from("-"),
    ];
    let out = run_command_bounded(&pdftotext_bin, &args, PDF_TIMEOUT, MAX_PDF_STDOUT_BYTES)?;
    if !out.success {
        return Err(AssetError::InvalidAsset(format!(
            "pdftotext failed (exit {:?}, stderr {} bytes)",
            out.exit_code, out.stderr_len
        )));
    }
    let full_text = String::from_utf8(out.stdout)
        .map_err(|_| AssetError::InvalidAsset("pdftotext output is not valid UTF-8".to_string()))?;
    let total_bytes = full_text.len() as u64;
    let needs_ocr = full_text.trim().is_empty() && total_pages.unwrap_or(1) >= req.page;
    let (sliced, actual_offset, slice_truncated) =
        slice_utf8_bytes(&full_text, req.offset, req.limit);

    Ok(ExtractOutcome {
        extractor_available: true,
        needs_ocr,
        page: req.page,
        total_pages,
        sheet: None,
        sheets: None,
        offset: actual_offset,
        limit: req.limit,
        total_bytes,
        truncated: slice_truncated || out.stdout_truncated,
        text: Some(sliced),
        video: None,
        hint: if needs_ocr {
            Some("No embedded text found on this page; OCR may be required".to_string())
        } else {
            None
        },
        extractors,
    })
}

#[derive(Deserialize)]
struct FfprobeRawOutput {
    format: Option<FfprobeRawFormat>,
    #[serde(default)]
    streams: Vec<FfprobeRawStream>,
}

#[derive(Deserialize)]
struct FfprobeRawFormat {
    format_name: Option<String>,
    duration: Option<String>,
    size: Option<String>,
    bit_rate: Option<String>,
}

#[derive(Deserialize)]
struct FfprobeRawStream {
    codec_type: Option<String>,
    codec_name: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
    avg_frame_rate: Option<String>,
    r_frame_rate: Option<String>,
    sample_rate: Option<String>,
    channels: Option<u32>,
}

fn parse_opt_f64(raw: Option<&str>) -> Option<f64> {
    let s = raw?;
    match s.trim().parse::<f64>() {
        Ok(v) if v.is_finite() => Some(v),
        _ => None,
    }
}

fn parse_opt_u64(raw: Option<&str>) -> Option<u64> {
    let s = raw?;
    s.trim().parse::<u64>().ok()
}

pub(crate) fn parse_ffprobe_json(bytes: &[u8]) -> Result<VideoProbe, AssetError> {
    let raw: FfprobeRawOutput = serde_json::from_slice(bytes)
        .map_err(|e| AssetError::InvalidAsset(format!("invalid ffprobe JSON: {e}")))?;
    let mut streams = Vec::with_capacity(raw.streams.len());
    struct PrimaryVideo {
        width: Option<u32>,
        height: Option<u32>,
        codec_name: Option<String>,
        fps: Option<String>,
    }
    let mut primary_video: Option<PrimaryVideo> = None;

    for st in raw.streams {
        let codec_type = st.codec_type.unwrap_or_else(|| "unknown".to_string());
        let fps = st
            .avg_frame_rate
            .filter(|s| s != "0/0")
            .or_else(|| st.r_frame_rate.filter(|s| s != "0/0"));
        if primary_video.is_none() && codec_type == "video" {
            primary_video = Some(PrimaryVideo {
                width: st.width,
                height: st.height,
                codec_name: st.codec_name.clone(),
                fps: fps.clone(),
            });
        }
        streams.push(VideoStreamInfo {
            codec_type,
            codec_name: st.codec_name,
            width: st.width,
            height: st.height,
            fps,
            sample_rate: st.sample_rate,
            channels: st.channels,
        });
    }

    let (width, height, codec_name, fps) = match primary_video {
        Some(pv) => (pv.width, pv.height, pv.codec_name, pv.fps),
        None => (None, None, None, None),
    };
    let fmt = raw.format.as_ref();
    Ok(VideoProbe {
        duration_sec: fmt.and_then(|f| parse_opt_f64(f.duration.as_deref())),
        format_name: fmt.and_then(|f| f.format_name.clone()),
        size_bytes: fmt.and_then(|f| parse_opt_u64(f.size.as_deref())),
        bit_rate: fmt.and_then(|f| parse_opt_u64(f.bit_rate.as_deref())),
        width,
        height,
        codec_name,
        fps,
        streams,
    })
}

fn extract_video_metadata(
    entry: &AssetEntry,
    canon_file: &Path,
    req: &DocExtractRequest,
    path_override: Option<&OsStr>,
    extractors: ExtractorStatus,
) -> Result<ExtractOutcome, AssetError> {
    let Some(ffprobe_bin) = raw_assets::find_executable_on_path(path_override, "ffprobe") else {
        return Ok(ExtractOutcome {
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
            hint: Some("Install ffmpeg/ffprobe".to_string()),
            extractors,
        });
    };

    let args = vec![
        OsString::from("-v"),
        OsString::from("quiet"),
        OsString::from("-print_format"),
        OsString::from("json"),
        OsString::from("-show_format"),
        OsString::from("-show_streams"),
        canon_file.as_os_str().to_os_string(),
    ];
    let out = run_command_bounded(&ffprobe_bin, &args, PROBE_TIMEOUT, MAX_PROBE_STDOUT_BYTES)?;
    if !out.success {
        return Err(AssetError::InvalidAsset(format!(
            "ffprobe failed (exit {:?}, stderr {} bytes)",
            out.exit_code, out.stderr_len
        )));
    }
    if out.stdout_truncated {
        return Err(AssetError::InvalidAsset(
            "ffprobe metadata exceeded maximum allowed size".to_string(),
        ));
    }
    let probe = parse_ffprobe_json(&out.stdout)?;
    Ok(ExtractOutcome {
        extractor_available: true,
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
        video: Some(probe),
        hint: None,
        extractors,
    })
}

// ---------------------------------------------------------------- ZIP Reader (anti zip bomb)

#[derive(Debug, Clone)]
struct ZipEntryMeta {
    lower_name: String,
    method: u16,
    comp_size: u64,
    uncomp_size: u64,
    local_offset: u64,
}

struct ZipIndex {
    file: File,
    file_len: u64,
    entries: Vec<ZipEntryMeta>,
    decompressed_budget: u64,
}

impl ZipIndex {
    fn open(path: &Path) -> Result<Self, AssetError> {
        let mut file =
            File::open(path).map_err(|e| AssetError::Io(format!("failed to open archive: {e}")))?;
        let file_len = file
            .metadata()
            .map_err(|e| AssetError::Io(format!("failed to stat archive: {e}")))?
            .len();
        if file_len < 22 {
            return Err(AssetError::InvalidAsset(
                "ZIP archive is truncated".to_string(),
            ));
        }

        let tail_len = file_len.min(65_557);
        let tail_start = file_len.saturating_sub(tail_len);
        file.seek(SeekFrom::Start(tail_start))
            .map_err(|e| AssetError::Io(format!("seek failed: {e}")))?;
        let mut tail = vec![0_u8; tail_len as usize];
        file.read_exact(&mut tail)
            .map_err(|e| AssetError::Io(format!("read failed: {e}")))?;

        let mut eocd_rel = None;
        let mut i = tail.len().saturating_sub(22);
        loop {
            if tail[i..i + 4] == [0x50, 0x4B, 0x05, 0x06] {
                eocd_rel = Some(i);
                break;
            }
            if i == 0 {
                break;
            }
            i -= 1;
        }
        let eocd_rel =
            eocd_rel.ok_or_else(|| AssetError::InvalidAsset("missing ZIP EOCD".to_string()))?;
        let eocd_abs = tail_start.saturating_add(eocd_rel as u64);
        let total_entries = u16::from_le_bytes([tail[eocd_rel + 10], tail[eocd_rel + 11]]) as usize;
        if total_entries == u16::MAX as usize {
            return Err(AssetError::InvalidAsset(
                "ZIP64 archives are not supported".to_string(),
            ));
        }
        if total_entries > ZIP_MAX_ENTRIES {
            return Err(AssetError::InvalidAsset(
                "ZIP archive exceeds maximum entry count (zip bomb guard)".to_string(),
            ));
        }
        let cd_size = u32::from_le_bytes([
            tail[eocd_rel + 12],
            tail[eocd_rel + 13],
            tail[eocd_rel + 14],
            tail[eocd_rel + 15],
        ]) as u64;
        let cd_offset = u32::from_le_bytes([
            tail[eocd_rel + 16],
            tail[eocd_rel + 17],
            tail[eocd_rel + 18],
            tail[eocd_rel + 19],
        ]) as u64;
        if cd_size == u32::MAX as u64 || cd_offset == u32::MAX as u64 {
            return Err(AssetError::InvalidAsset(
                "ZIP64 archives are not supported".to_string(),
            ));
        }
        if cd_offset.saturating_add(cd_size) > eocd_abs || cd_size > MAX_CENTRAL_DIR_BYTES {
            return Err(AssetError::InvalidAsset(
                "corrupt ZIP central directory".to_string(),
            ));
        }

        file.seek(SeekFrom::Start(cd_offset))
            .map_err(|e| AssetError::Io(format!("seek failed: {e}")))?;
        let mut cd = vec![0_u8; cd_size as usize];
        file.read_exact(&mut cd)
            .map_err(|e| AssetError::Io(format!("read central directory failed: {e}")))?;

        let mut cursor = 0_usize;
        let mut sum_uncompressed: u64 = 0;
        let mut sum_compressed: u64 = 0;
        let mut entries = Vec::with_capacity(total_entries);

        while cursor + 46 <= cd.len() {
            if cd[cursor..cursor + 4] != [0x50, 0x4B, 0x01, 0x02] {
                return Err(AssetError::InvalidAsset(
                    "invalid ZIP central directory entry".to_string(),
                ));
            }
            let method = u16::from_le_bytes([cd[cursor + 10], cd[cursor + 11]]);
            let comp_size = u32::from_le_bytes([
                cd[cursor + 20],
                cd[cursor + 21],
                cd[cursor + 22],
                cd[cursor + 23],
            ]) as u64;
            let uncomp_size = u32::from_le_bytes([
                cd[cursor + 24],
                cd[cursor + 25],
                cd[cursor + 26],
                cd[cursor + 27],
            ]) as u64;
            if comp_size == u32::MAX as u64 || uncomp_size == u32::MAX as u64 {
                return Err(AssetError::InvalidAsset(
                    "ZIP64 entry sizes are not supported".to_string(),
                ));
            }
            let name_len = u16::from_le_bytes([cd[cursor + 28], cd[cursor + 29]]) as usize;
            let extra_len = u16::from_le_bytes([cd[cursor + 30], cd[cursor + 31]]) as usize;
            let comment_len = u16::from_le_bytes([cd[cursor + 32], cd[cursor + 33]]) as usize;
            let local_offset = u32::from_le_bytes([
                cd[cursor + 42],
                cd[cursor + 43],
                cd[cursor + 44],
                cd[cursor + 45],
            ]) as u64;
            let name_start = cursor + 46;
            let name_end = name_start.saturating_add(name_len);
            if name_end > cd.len() {
                return Err(AssetError::InvalidAsset(
                    "truncated ZIP entry name".to_string(),
                ));
            }
            let entry_name = std::str::from_utf8(&cd[name_start..name_end])
                .map_err(|_| AssetError::InvalidAsset("ZIP entry name is not UTF-8".to_string()))?;
            if entry_name.starts_with('/')
                || entry_name.contains('\\')
                || entry_name.contains('\0')
                || entry_name.split('/').any(|seg| seg == "..")
            {
                return Err(AssetError::InvalidAsset(
                    "ZIP entry contains forbidden path".to_string(),
                ));
            }
            let lower_name = entry_name.to_ascii_lowercase();
            if lower_name.ends_with("vbaproject.bin") || lower_name.contains("macros/") {
                return Err(AssetError::InvalidAsset(
                    "macro-enabled Office entries are forbidden".to_string(),
                ));
            }
            if uncomp_size > ZIP_MAX_ENTRY_BYTES {
                return Err(AssetError::InvalidAsset(
                    "ZIP entry exceeds maximum uncompressed size (zip bomb guard)".to_string(),
                ));
            }
            sum_uncompressed = sum_uncompressed.saturating_add(uncomp_size);
            sum_compressed = sum_compressed.saturating_add(comp_size);
            if sum_uncompressed > ZIP_MAX_TOTAL_BYTES {
                return Err(AssetError::InvalidAsset(
                    "ZIP total uncompressed size exceeds limit (zip bomb guard)".to_string(),
                ));
            }
            let ratio_base = sum_compressed.max(1);
            if sum_uncompressed > ZIP_RATIO_GUARD_MIN_BYTES
                && sum_uncompressed / ratio_base > ZIP_MAX_COMPRESSION_RATIO
            {
                return Err(AssetError::InvalidAsset(
                    "ZIP compression ratio exceeds limit (zip bomb guard)".to_string(),
                ));
            }
            entries.push(ZipEntryMeta {
                lower_name,
                method,
                comp_size,
                uncomp_size,
                local_offset,
            });
            if entries.len() > ZIP_MAX_ENTRIES {
                return Err(AssetError::InvalidAsset(
                    "ZIP archive exceeds maximum entry count (zip bomb guard)".to_string(),
                ));
            }
            cursor = name_end
                .saturating_add(extra_len)
                .saturating_add(comment_len);
        }

        if entries.len() != total_entries {
            return Err(AssetError::InvalidAsset(
                "ZIP central directory entry count mismatch".to_string(),
            ));
        }

        Ok(Self {
            file,
            file_len,
            entries,
            decompressed_budget: ZIP_MAX_TOTAL_BYTES,
        })
    }

    fn find_case_insensitive(&self, target: &str) -> Option<ZipEntryMeta> {
        let lower = target.to_ascii_lowercase();
        self.entries.iter().find(|e| e.lower_name == lower).cloned()
    }

    fn read_entry_text(&mut self, meta: &ZipEntryMeta) -> Result<String, AssetError> {
        let bytes = self.read_entry_bytes(meta, ZIP_MAX_ENTRY_BYTES)?;
        String::from_utf8(bytes).map_err(|_| {
            AssetError::InvalidAsset("archive XML entry is not valid UTF-8".to_string())
        })
    }

    fn read_entry_bytes(
        &mut self,
        meta: &ZipEntryMeta,
        max_bytes: u64,
    ) -> Result<Vec<u8>, AssetError> {
        let effective_limit = max_bytes.min(self.decompressed_budget);
        if meta.local_offset.saturating_add(30) > self.file_len {
            return Err(AssetError::InvalidAsset(
                "ZIP local header out of bounds".to_string(),
            ));
        }
        self.file
            .seek(SeekFrom::Start(meta.local_offset))
            .map_err(|e| AssetError::Io(format!("seek failed: {e}")))?;
        let mut lh = [0_u8; 30];
        self.file
            .read_exact(&mut lh)
            .map_err(|e| AssetError::Io(format!("read local header failed: {e}")))?;
        if lh[0..4] != [0x50, 0x4B, 0x03, 0x04] {
            return Err(AssetError::InvalidAsset(
                "invalid ZIP local file header".to_string(),
            ));
        }
        let local_method = u16::from_le_bytes([lh[8], lh[9]]);
        if local_method != meta.method {
            return Err(AssetError::InvalidAsset(
                "ZIP compression method mismatch".to_string(),
            ));
        }
        let name_len = u16::from_le_bytes([lh[26], lh[27]]) as u64;
        let extra_len = u16::from_le_bytes([lh[28], lh[29]]) as u64;
        let data_off = meta
            .local_offset
            .saturating_add(30)
            .saturating_add(name_len)
            .saturating_add(extra_len);
        if data_off.saturating_add(meta.comp_size) > self.file_len {
            return Err(AssetError::InvalidAsset(
                "ZIP entry payload out of bounds".to_string(),
            ));
        }
        self.file
            .seek(SeekFrom::Start(data_off))
            .map_err(|e| AssetError::Io(format!("seek failed: {e}")))?;

        let cap = effective_limit.saturating_add(1);
        let mut out = Vec::new();
        match meta.method {
            ZIP_METHOD_STORED => {
                if meta.comp_size > effective_limit {
                    return Err(AssetError::InvalidAsset(
                        "ZIP entry exceeds maximum decompressed size (zip bomb guard)".to_string(),
                    ));
                }
                self.file
                    .by_ref()
                    .take(meta.comp_size)
                    .read_to_end(&mut out)
                    .map_err(|e| AssetError::Io(format!("read stored entry failed: {e}")))?;
            }
            ZIP_METHOD_DEFLATE => {
                let limited = self.file.by_ref().take(meta.comp_size);
                let mut decoder = DeflateDecoder::new(limited).take(cap);
                decoder.read_to_end(&mut out).map_err(|e| {
                    AssetError::InvalidAsset(format!("failed to inflate ZIP entry: {e}"))
                })?;
                if (out.len() as u64) > effective_limit {
                    return Err(AssetError::InvalidAsset(
                        "ZIP entry exceeds maximum decompressed size (zip bomb guard)".to_string(),
                    ));
                }
                let actual_len = out.len() as u64;
                if actual_len > ZIP_RATIO_GUARD_MIN_BYTES
                    && actual_len / meta.comp_size.max(1) > ZIP_MAX_COMPRESSION_RATIO
                {
                    return Err(AssetError::InvalidAsset(
                        "ZIP actual compression ratio exceeds limit (zip bomb guard)".to_string(),
                    ));
                }
            }
            other => {
                return Err(AssetError::InvalidAsset(format!(
                    "unsupported ZIP compression method ({other})"
                )));
            }
        }

        if meta.uncomp_size > ZIP_MAX_ENTRY_BYTES {
            return Err(AssetError::InvalidAsset(
                "ZIP entry exceeds maximum uncompressed size (zip bomb guard)".to_string(),
            ));
        }
        self.decompressed_budget = self.decompressed_budget.saturating_sub(out.len() as u64);
        Ok(out)
    }
}

// ---------------------------------------------------------------- Linear-Time XML Helpers

fn decode_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            out.push('&');
            rest = after;
            continue;
        };
        let entity = &after[..semi];
        if entity.len() > 16 {
            out.push('&');
            rest = after;
            continue;
        }
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            num if num.starts_with("#x") || num.starts_with("#X") => {
                if let Ok(code) = u32::from_str_radix(&num[2..], 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                }
            }
            num if num.starts_with('#') => {
                if let Ok(code) = num[1..].parse::<u32>()
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                }
            }
            _ => {
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    out
}

fn parse_tag_name(raw_tag: &str) -> (&str, bool, bool) {
    let trimmed = raw_tag.trim();
    if let Some(rest) = trimmed.strip_prefix('/') {
        let name = rest
            .split(|c: char| c.is_ascii_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        return (name, true, false);
    }
    let self_closing = trimmed.ends_with('/');
    let body = trimmed.trim_end_matches('/');
    let name = body
        .split(|c: char| c.is_ascii_whitespace() || c == '/')
        .next()
        .unwrap_or("");
    (name, false, self_closing)
}

fn extract_xml_attr(raw_tag: &str, attr_name: &str) -> Option<String> {
    let bytes = raw_tag.as_bytes();
    let mut i = 0_usize;
    while i < bytes.len() {
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len()
            && bytes[i] != b'='
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let key = &raw_tag[key_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            continue;
        }
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let val = &raw_tag[val_start..i];
        if key == attr_name {
            return Some(decode_xml_entities(val));
        }
        i += 1;
    }
    None
}

enum XmlToken<'a> {
    Text(&'a str),
    Tag(&'a str),
}

fn iter_xml_tokens(xml: &str) -> Vec<XmlToken<'_>> {
    let mut tokens = Vec::new();
    let mut pos = 0_usize;
    while pos < xml.len() {
        let rest = &xml[pos..];
        let Some(lt_rel) = rest.find('<') else {
            if !rest.is_empty() {
                tokens.push(XmlToken::Text(rest));
            }
            break;
        };
        if lt_rel > 0 {
            tokens.push(XmlToken::Text(&rest[..lt_rel]));
        }
        let tag_start = pos + lt_rel;
        let after = &xml[tag_start..];
        if after.starts_with("<!--") {
            if let Some(end) = after.find("-->") {
                pos = tag_start + end + 3;
            } else {
                break;
            }
            continue;
        }
        if after.starts_with("<![CDATA[") {
            if let Some(end) = after.find("]]>") {
                let inner = &after[9..end];
                if !inner.is_empty() {
                    tokens.push(XmlToken::Text(inner));
                }
                pos = tag_start + end + 3;
            } else {
                break;
            }
            continue;
        }
        if after.starts_with("<?") {
            if let Some(end) = after.find("?>") {
                pos = tag_start + end + 2;
            } else {
                break;
            }
            continue;
        }
        let Some(gt_rel) = find_tag_end(after) else {
            break;
        };
        tokens.push(XmlToken::Tag(&after[1..gt_rel]));
        pos = tag_start + gt_rel + 1;
    }
    tokens
}

fn find_tag_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    for (idx, &b) in bytes.iter().enumerate().skip(1) {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(idx),
            None => {}
        }
    }
    None
}

fn extract_flow_xml_text(xml: &str, only_text_tags: &[&str]) -> String {
    let mut out = String::new();
    let mut in_text_depth = 0_usize;

    for tok in iter_xml_tokens(xml) {
        match tok {
            XmlToken::Tag(raw) => {
                let (name, is_closing, self_closing) = parse_tag_name(raw);
                if only_text_tags.contains(&name) {
                    if is_closing {
                        in_text_depth = in_text_depth.saturating_sub(1);
                    } else if !self_closing {
                        in_text_depth = in_text_depth.saturating_add(1);
                    }
                }
                if is_closing {
                    if matches!(
                        name,
                        "w:p" | "a:p" | "text:p" | "text:h" | "table:table-row"
                    ) {
                        push_newline_collapsed(&mut out);
                    }
                } else if !only_text_tags.contains(&name) {
                    if matches!(name, "w:br" | "w:cr" | "a:br" | "text:line-break") {
                        out.push('\n');
                    } else if matches!(name, "w:tab" | "text:tab") {
                        out.push('\t');
                    } else if name == "text:s" {
                        out.push(' ');
                    }
                }
            }
            XmlToken::Text(t) => {
                if only_text_tags.is_empty() || in_text_depth > 0 {
                    let decoded = decode_xml_entities(t);
                    out.push_str(&decoded);
                }
            }
        }
    }
    out.trim_end().to_string()
}

fn push_newline_collapsed(out: &mut String) {
    if out.is_empty() {
        return;
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
}

struct TextOutcomeMeta {
    total_pages: Option<u32>,
    sheet: Option<String>,
    sheets: Option<Vec<String>>,
    hint: Option<String>,
}

fn build_text_outcome(
    req: &DocExtractRequest,
    extractors: ExtractorStatus,
    full_text: &str,
    meta: TextOutcomeMeta,
) -> ExtractOutcome {
    let total_bytes = full_text.len() as u64;
    let (sliced, actual_offset, truncated) = slice_utf8_bytes(full_text, req.offset, req.limit);
    ExtractOutcome {
        extractor_available: true,
        needs_ocr: false,
        page: req.page,
        total_pages: meta.total_pages,
        sheet: meta.sheet,
        sheets: meta.sheets,
        offset: actual_offset,
        limit: req.limit,
        total_bytes,
        truncated,
        text: Some(sliced),
        video: None,
        hint: meta.hint,
        extractors,
    }
}

// ---------------------------------------------------------------- OOXML Extractors

fn extract_docx(
    canon_file: &Path,
    req: &DocExtractRequest,
    extractors: ExtractorStatus,
) -> Result<ExtractOutcome, AssetError> {
    let mut zip = ZipIndex::open(canon_file)?;
    let doc_meta = zip
        .find_case_insensitive("word/document.xml")
        .ok_or_else(|| AssetError::InvalidAsset("DOCX missing word/document.xml".to_string()))?;
    let xml = zip.read_entry_text(&doc_meta)?;
    let text = extract_flow_xml_text(&xml, &["w:t"]);
    Ok(build_text_outcome(
        req,
        extractors,
        &text,
        TextOutcomeMeta {
            total_pages: Some(1),
            sheet: None,
            sheets: None,
            hint: None,
        },
    ))
}

fn parse_slide_number(lower_name: &str) -> Option<u32> {
    let rest = lower_name.strip_prefix("ppt/slides/slide")?;
    let num = rest.strip_suffix(".xml")?;
    num.parse::<u32>().ok()
}

fn extract_pptx(
    canon_file: &Path,
    req: &DocExtractRequest,
    extractors: ExtractorStatus,
) -> Result<ExtractOutcome, AssetError> {
    let mut zip = ZipIndex::open(canon_file)?;
    let mut slides: Vec<(u32, ZipEntryMeta)> = Vec::new();
    for e in &zip.entries {
        if let Some(n) = parse_slide_number(&e.lower_name) {
            slides.push((n, e.clone()));
        }
    }
    slides.sort_by_key(|(n, _)| *n);
    let total_pages = slides.len() as u32;
    if slides.is_empty() {
        return Ok(build_text_outcome(
            req,
            extractors,
            "",
            TextOutcomeMeta {
                total_pages: Some(0),
                sheet: None,
                sheets: None,
                hint: None,
            },
        ));
    }
    let idx = req.page.saturating_sub(1) as usize;
    let Some((_, slide_meta)) = slides.get(idx) else {
        return Ok(build_text_outcome(
            req,
            extractors,
            "",
            TextOutcomeMeta {
                total_pages: Some(total_pages),
                sheet: None,
                sheets: None,
                hint: Some("Requested slide exceeds PPTX slide count".to_string()),
            },
        ));
    };
    let xml = zip.read_entry_text(slide_meta)?;
    let text = extract_flow_xml_text(&xml, &["a:t"]);
    Ok(build_text_outcome(
        req,
        extractors,
        &text,
        TextOutcomeMeta {
            total_pages: Some(total_pages),
            sheet: None,
            sheets: None,
            hint: None,
        },
    ))
}

fn parse_xlsx_shared_strings(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_si = false;
    let mut in_t = false;
    let mut in_rph = false;
    let mut current = String::new();

    for tok in iter_xml_tokens(xml) {
        match tok {
            XmlToken::Tag(raw) => {
                let (name, is_closing, self_closing) = parse_tag_name(raw);
                match name {
                    "si" => {
                        if is_closing {
                            if in_si {
                                out.push(std::mem::take(&mut current));
                                in_si = false;
                            }
                        } else if self_closing {
                            out.push(String::new());
                        } else {
                            in_si = true;
                            current.clear();
                        }
                    }
                    "rPh" => {
                        if is_closing {
                            in_rph = false;
                        } else if !self_closing {
                            in_rph = true;
                        }
                    }
                    "t" => {
                        if is_closing {
                            in_t = false;
                        } else if !self_closing {
                            in_t = true;
                        }
                    }
                    _ => {}
                }
            }
            XmlToken::Text(t) => {
                if in_si && in_t && !in_rph {
                    current.push_str(&decode_xml_entities(t));
                }
            }
        }
    }
    out
}

fn normalize_xlsx_target(target: &str) -> Option<String> {
    let cleaned = target.replace('\\', "/");
    let stripped = cleaned.trim_start_matches('/');
    if stripped.is_empty() || stripped.split('/').any(|s| s == "..") {
        return None;
    }
    if stripped.to_ascii_lowercase().starts_with("xl/") {
        Some(stripped.to_string())
    } else {
        Some(format!("xl/{stripped}"))
    }
}

fn parse_xlsx_rels(xml: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for tok in iter_xml_tokens(xml) {
        if let XmlToken::Tag(raw) = tok {
            let (name, is_closing, _) = parse_tag_name(raw);
            if !is_closing
                && name == "Relationship"
                && let (Some(id), Some(target)) =
                    (extract_xml_attr(raw, "Id"), extract_xml_attr(raw, "Target"))
                && let Some(norm) = normalize_xlsx_target(&target)
            {
                map.insert(id, norm);
            }
        }
    }
    map
}

fn parse_xlsx_sheets(
    workbook_xml: &str,
    rels: &HashMap<String, String>,
) -> Vec<(String, Option<String>)> {
    let mut sheets = Vec::new();
    for tok in iter_xml_tokens(workbook_xml) {
        if let XmlToken::Tag(raw) = tok {
            let (name, is_closing, _) = parse_tag_name(raw);
            if !is_closing && name == "sheet" {
                let sheet_name = extract_xml_attr(raw, "name")
                    .unwrap_or_else(|| format!("Sheet{}", sheets.len() + 1));
                let target = extract_xml_attr(raw, "r:id").and_then(|rid| rels.get(&rid).cloned());
                sheets.push((sheet_name, target));
            }
        }
    }
    sheets
}

fn parse_xlsx_worksheet(xml: &str, shared_strings: &[String]) -> String {
    let mut out = String::new();
    let mut row_cells: Vec<String> = Vec::new();
    let mut in_row = false;
    let mut in_cell = false;
    let mut cell_type = String::new();
    let mut cell_val = String::new();
    let mut in_v = false;
    let mut in_is = false;
    let mut in_t = false;

    for tok in iter_xml_tokens(xml) {
        match tok {
            XmlToken::Tag(raw) => {
                let (name, is_closing, self_closing) = parse_tag_name(raw);
                match name {
                    "row" => {
                        if is_closing {
                            if in_row {
                                while row_cells.last().is_some_and(|c| c.is_empty()) {
                                    row_cells.pop();
                                }
                                if !row_cells.is_empty() {
                                    push_newline_collapsed(&mut out);
                                    out.push_str(&row_cells.join("\t"));
                                }
                                row_cells.clear();
                                in_row = false;
                            }
                        } else if !self_closing {
                            row_cells.clear();
                            in_row = true;
                        }
                    }
                    "c" if in_row => {
                        if is_closing {
                            let resolved = if cell_type == "s" {
                                match cell_val.trim().parse::<usize>() {
                                    Ok(idx) => shared_strings.get(idx).cloned().unwrap_or_default(),
                                    Err(_) => String::new(),
                                }
                            } else if cell_type == "b" {
                                if cell_val.trim() == "1" {
                                    "TRUE".to_string()
                                } else {
                                    "FALSE".to_string()
                                }
                            } else {
                                cell_val.clone()
                            };
                            row_cells.push(resolved);
                            in_cell = false;
                            cell_type.clear();
                            cell_val.clear();
                        } else if self_closing {
                            row_cells.push(String::new());
                        } else {
                            in_cell = true;
                            cell_type = extract_xml_attr(raw, "t").unwrap_or_default();
                            cell_val.clear();
                        }
                    }
                    "v" if in_cell => {
                        in_v = !is_closing && !self_closing;
                    }
                    "is" if in_cell => {
                        in_is = !is_closing && !self_closing;
                    }
                    "t" if in_cell && in_is => {
                        in_t = !is_closing && !self_closing;
                    }
                    _ => {}
                }
            }
            XmlToken::Text(t) => {
                if in_cell && (in_v || (in_is && in_t)) {
                    cell_val.push_str(&decode_xml_entities(t));
                }
            }
        }
    }
    out
}

fn select_named_item<'a>(
    names: &'a [String],
    requested_name: Option<&str>,
    page: u32,
    kind_label: &str,
) -> Result<Option<(usize, &'a str)>, AssetError> {
    if names.is_empty() {
        return Ok(None);
    }
    if let Some(target) = requested_name {
        if let Some((idx, name)) = names.iter().enumerate().find(|(_, n)| n.as_str() == target) {
            return Ok(Some((idx, name.as_str())));
        }
        if let Some((idx, name)) = names
            .iter()
            .enumerate()
            .find(|(_, n)| n.eq_ignore_ascii_case(target))
        {
            return Ok(Some((idx, name.as_str())));
        }
        return Err(AssetError::InvalidParams(format!(
            "{kind_label} '{target}' not found"
        )));
    }
    let idx = page.saturating_sub(1) as usize;
    Ok(names.get(idx).map(|n| (idx, n.as_str())))
}

fn extract_xlsx(
    canon_file: &Path,
    req: &DocExtractRequest,
    extractors: ExtractorStatus,
) -> Result<ExtractOutcome, AssetError> {
    let mut zip = ZipIndex::open(canon_file)?;
    let wb_meta = zip
        .find_case_insensitive("xl/workbook.xml")
        .ok_or_else(|| AssetError::InvalidAsset("XLSX missing xl/workbook.xml".to_string()))?;
    let wb_xml = zip.read_entry_text(&wb_meta)?;
    let rels = match zip.find_case_insensitive("xl/_rels/workbook.xml.rels") {
        Some(m) => {
            let xml = zip.read_entry_text(&m)?;
            parse_xlsx_rels(&xml)
        }
        None => HashMap::new(),
    };
    let shared_strings = match zip.find_case_insensitive("xl/sharedstrings.xml") {
        Some(m) => {
            let xml = zip.read_entry_text(&m)?;
            parse_xlsx_shared_strings(&xml)
        }
        None => Vec::new(),
    };

    let sheet_defs = parse_xlsx_sheets(&wb_xml, &rels);
    let sheet_names: Vec<String> = sheet_defs.iter().map(|(n, _)| n.clone()).collect();
    let total_pages = sheet_names.len() as u32;
    let selected = select_named_item(&sheet_names, req.sheet.as_deref(), req.page, "sheet")?;
    let Some((idx, selected_name)) = selected else {
        let hint = if sheet_names.is_empty() {
            None
        } else {
            Some("Requested page exceeds XLSX sheet count".to_string())
        };
        return Ok(build_text_outcome(
            req,
            extractors,
            "",
            TextOutcomeMeta {
                total_pages: Some(total_pages),
                sheet: None,
                sheets: Some(sheet_names),
                hint,
            },
        ));
    };

    let fallback_path = format!("xl/worksheets/sheet{}.xml", idx + 1);
    let target_path = sheet_defs[idx].1.as_deref().unwrap_or(&fallback_path);
    let text = match zip.find_case_insensitive(target_path) {
        Some(ws_meta) => {
            let ws_xml = zip.read_entry_text(&ws_meta)?;
            parse_xlsx_worksheet(&ws_xml, &shared_strings)
        }
        None => String::new(),
    };

    Ok(build_text_outcome(
        req,
        extractors,
        &text,
        TextOutcomeMeta {
            total_pages: Some(total_pages),
            sheet: Some(selected_name.to_string()),
            sheets: Some(sheet_names),
            hint: None,
        },
    ))
}

// ---------------------------------------------------------------- ODF Extractors

fn split_xml_sections(xml: &str, tag_name: &str) -> Vec<(String, String)> {
    let mut sections = Vec::new();
    let mut pos = 0_usize;
    let open_prefix = format!("<{tag_name}");
    let close_tag = format!("</{tag_name}>");

    while let Some(rel) = xml[pos..].find(&open_prefix) {
        let start = pos + rel;
        let after_name = start + open_prefix.len();
        let Some(next_ch) = xml[after_name..].chars().next() else {
            break;
        };
        if !matches!(next_ch, ' ' | '\t' | '\n' | '\r' | '>' | '/') {
            pos = after_name;
            continue;
        }
        let Some(gt_rel) = find_tag_end(&xml[start..]) else {
            break;
        };
        let open_tag_inner = &xml[start + 1..start + gt_rel];
        let body_start = start + gt_rel + 1;
        if open_tag_inner.trim_end().ends_with('/') {
            sections.push((open_tag_inner.to_string(), String::new()));
            pos = body_start;
            continue;
        }
        let Some(close_rel) = xml[body_start..].find(&close_tag) else {
            break;
        };
        let body_end = body_start + close_rel;
        sections.push((
            open_tag_inner.to_string(),
            xml[body_start..body_end].to_string(),
        ));
        pos = body_end + close_tag.len();
    }
    sections
}

fn extract_odt(
    canon_file: &Path,
    req: &DocExtractRequest,
    extractors: ExtractorStatus,
) -> Result<ExtractOutcome, AssetError> {
    let mut zip = ZipIndex::open(canon_file)?;
    let meta = zip
        .find_case_insensitive("content.xml")
        .ok_or_else(|| AssetError::InvalidAsset("ODT missing content.xml".to_string()))?;
    let xml = zip.read_entry_text(&meta)?;
    let text = extract_flow_xml_text(&xml, &["text:p", "text:h", "text:span", "text:a"]);
    Ok(build_text_outcome(
        req,
        extractors,
        &text,
        TextOutcomeMeta {
            total_pages: Some(1),
            sheet: None,
            sheets: None,
            hint: None,
        },
    ))
}

fn extract_odp(
    canon_file: &Path,
    req: &DocExtractRequest,
    extractors: ExtractorStatus,
) -> Result<ExtractOutcome, AssetError> {
    let mut zip = ZipIndex::open(canon_file)?;
    let meta = zip
        .find_case_insensitive("content.xml")
        .ok_or_else(|| AssetError::InvalidAsset("ODP missing content.xml".to_string()))?;
    let xml = zip.read_entry_text(&meta)?;
    let pages = split_xml_sections(&xml, "draw:page");
    let total_pages = pages.len() as u32;
    if pages.is_empty() {
        let fallback = extract_flow_xml_text(&xml, &["text:p", "text:h", "text:span", "text:a"]);
        return Ok(build_text_outcome(
            req,
            extractors,
            &fallback,
            TextOutcomeMeta {
                total_pages: Some(1),
                sheet: None,
                sheets: None,
                hint: None,
            },
        ));
    }
    let idx = req.page.saturating_sub(1) as usize;
    let Some((_, body)) = pages.get(idx) else {
        return Ok(build_text_outcome(
            req,
            extractors,
            "",
            TextOutcomeMeta {
                total_pages: Some(total_pages),
                sheet: None,
                sheets: None,
                hint: Some("Requested page exceeds ODP slide count".to_string()),
            },
        ));
    };
    let text = extract_flow_xml_text(body, &["text:p", "text:h", "text:span", "text:a"]);
    Ok(build_text_outcome(
        req,
        extractors,
        &text,
        TextOutcomeMeta {
            total_pages: Some(total_pages),
            sheet: None,
            sheets: None,
            hint: None,
        },
    ))
}

fn parse_ods_table_tsv(table_xml: &str) -> String {
    let mut out = String::new();
    let mut row_cells: Vec<String> = Vec::new();
    let mut in_row = false;
    let mut in_cell = false;
    let mut in_text = false;
    let mut cell_repeat: usize = 1;
    let mut cell_val = String::new();

    for tok in iter_xml_tokens(table_xml) {
        match tok {
            XmlToken::Tag(raw) => {
                let (name, is_closing, self_closing) = parse_tag_name(raw);
                match name {
                    "table:table-row" => {
                        if is_closing {
                            if in_row {
                                while row_cells.last().is_some_and(|c| c.is_empty()) {
                                    row_cells.pop();
                                }
                                if !row_cells.is_empty() {
                                    push_newline_collapsed(&mut out);
                                    out.push_str(&row_cells.join("\t"));
                                }
                                row_cells.clear();
                                in_row = false;
                            }
                        } else if !self_closing {
                            row_cells.clear();
                            in_row = true;
                        }
                    }
                    "table:table-cell" if in_row => {
                        if is_closing {
                            let val = cell_val.trim().to_string();
                            let reps = cell_repeat.clamp(1, MAX_ODS_COL_REPEAT);
                            for _ in 0..reps {
                                row_cells.push(val.clone());
                            }
                            in_cell = false;
                            cell_val.clear();
                            cell_repeat = 1;
                        } else if self_closing {
                            let reps = extract_xml_attr(raw, "table:number-columns-repeated")
                                .and_then(|s| s.parse::<usize>().ok())
                                .unwrap_or(1)
                                .clamp(1, MAX_ODS_COL_REPEAT);
                            for _ in 0..reps {
                                row_cells.push(String::new());
                            }
                        } else {
                            in_cell = true;
                            cell_val.clear();
                            cell_repeat = extract_xml_attr(raw, "table:number-columns-repeated")
                                .and_then(|s| s.parse::<usize>().ok())
                                .unwrap_or(1);
                        }
                    }
                    "text:p" | "text:h" if in_cell => {
                        if is_closing {
                            in_text = false;
                            if !cell_val.is_empty() && !cell_val.ends_with(' ') {
                                cell_val.push(' ');
                            }
                        } else if !self_closing {
                            in_text = true;
                        }
                    }
                    _ => {}
                }
            }
            XmlToken::Text(t) => {
                if in_cell && in_text {
                    cell_val.push_str(&decode_xml_entities(t));
                }
            }
        }
    }
    out
}

fn extract_ods(
    canon_file: &Path,
    req: &DocExtractRequest,
    extractors: ExtractorStatus,
) -> Result<ExtractOutcome, AssetError> {
    let mut zip = ZipIndex::open(canon_file)?;
    let meta = zip
        .find_case_insensitive("content.xml")
        .ok_or_else(|| AssetError::InvalidAsset("ODS missing content.xml".to_string()))?;
    let xml = zip.read_entry_text(&meta)?;
    let tables = split_xml_sections(&xml, "table:table");
    let sheet_names: Vec<String> = tables
        .iter()
        .enumerate()
        .map(|(i, (open_tag, _))| {
            extract_xml_attr(open_tag, "table:name").unwrap_or_else(|| format!("Sheet{}", i + 1))
        })
        .collect();
    let total_pages = sheet_names.len() as u32;
    let selected = select_named_item(&sheet_names, req.sheet.as_deref(), req.page, "sheet")?;
    let Some((idx, selected_name)) = selected else {
        let hint = if sheet_names.is_empty() {
            None
        } else {
            Some("Requested page exceeds ODS sheet count".to_string())
        };
        return Ok(build_text_outcome(
            req,
            extractors,
            "",
            TextOutcomeMeta {
                total_pages: Some(total_pages),
                sheet: None,
                sheets: Some(sheet_names),
                hint,
            },
        ));
    };
    let text = parse_ods_table_tsv(&tables[idx].1);
    Ok(build_text_outcome(
        req,
        extractors,
        &text,
        TextOutcomeMeta {
            total_pages: Some(total_pages),
            sheet: Some(selected_name.to_string()),
            sheets: Some(sheet_names),
            hint: None,
        },
    ))
}

// ---------------------------------------------------------------- Lightweight RTF Stripper

fn is_skipped_rtf_destination(word: &str) -> bool {
    matches!(
        word,
        "fonttbl"
            | "colortbl"
            | "stylesheet"
            | "info"
            | "pict"
            | "object"
            | "header"
            | "headerl"
            | "headerr"
            | "headerf"
            | "footer"
            | "footerl"
            | "footerr"
            | "footerf"
            | "xmlnstbl"
            | "themedata"
            | "colorschememapping"
            | "datastore"
            | "latentstyles"
            | "listtable"
            | "listoverridetable"
            | "rsidtbl"
            | "generator"
            | "panose"
    )
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn strip_rtf_text(bytes: &[u8]) -> String {
    let mut out = String::new();
    // Stack tracks (skip_destination, uc_fallback_skip_count) per brace level.
    let mut stack: Vec<(bool, usize)> = vec![(false, 1)];
    let mut i = 0_usize;
    let mut pending_skip_chars = 0_usize;

    while i < bytes.len() {
        let b = bytes[i];
        let skipping = stack.last().is_some_and(|s| s.0);
        match b {
            b'{' => {
                let top = stack.last().copied().unwrap_or((false, 1));
                stack.push(top);
                i += 1;
            }
            b'}' => {
                if stack.len() > 1 {
                    stack.pop();
                }
                pending_skip_chars = 0;
                i += 1;
            }
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    break;
                }
                let next = bytes[i];
                match next {
                    b'\\' | b'{' | b'}' => {
                        if !skipping {
                            if pending_skip_chars > 0 {
                                pending_skip_chars -= 1;
                            } else {
                                out.push(next as char);
                            }
                        }
                        i += 1;
                    }
                    b'*' => {
                        if let Some(top) = stack.last_mut() {
                            top.0 = true;
                        }
                        i += 1;
                    }
                    b'\'' => {
                        if i + 2 < bytes.len()
                            && let (Some(hi), Some(lo)) =
                                (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
                        {
                            let val = (hi << 4) | lo;
                            if !skipping {
                                if pending_skip_chars > 0 {
                                    pending_skip_chars -= 1;
                                } else {
                                    out.push(val as char);
                                }
                            }
                            i += 3;
                        } else {
                            i += 1;
                        }
                    }
                    b'~' => {
                        if !skipping {
                            out.push(' ');
                        }
                        i += 1;
                    }
                    b'\n' | b'\r' => {
                        if !skipping {
                            push_newline_collapsed(&mut out);
                        }
                        i += 1;
                    }
                    b'a'..=b'z' | b'A'..=b'Z' => {
                        let w_start = i;
                        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                            i += 1;
                        }
                        let word = std::str::from_utf8(&bytes[w_start..i]).unwrap_or("");
                        let p_start = i;
                        if i < bytes.len() && bytes[i] == b'-' {
                            i += 1;
                        }
                        while i < bytes.len() && bytes[i].is_ascii_digit() {
                            i += 1;
                        }
                        let param_str = std::str::from_utf8(&bytes[p_start..i]).unwrap_or("");
                        let param: Option<i32> = if param_str.is_empty() {
                            None
                        } else {
                            param_str.parse::<i32>().ok()
                        };
                        if i < bytes.len() && bytes[i] == b' ' {
                            i += 1;
                        }
                        if is_skipped_rtf_destination(word) {
                            if let Some(top) = stack.last_mut() {
                                top.0 = true;
                            }
                            continue;
                        }
                        match word {
                            "uc" => {
                                if let Some(n) = param
                                    && let Some(top) = stack.last_mut()
                                {
                                    top.1 = n.max(0) as usize;
                                }
                            }
                            "u" if !skipping => {
                                if let Some(raw_code) = param {
                                    let code_u16 = if raw_code < 0 {
                                        (raw_code + 65_536) as u32
                                    } else {
                                        raw_code as u32
                                    };
                                    if let Some(ch) = char::from_u32(code_u16) {
                                        out.push(ch);
                                    }
                                    pending_skip_chars = stack.last().map(|s| s.1).unwrap_or(1);
                                }
                            }
                            "par" | "line" | "row" if !skipping => {
                                push_newline_collapsed(&mut out);
                            }
                            "tab" | "cell" if !skipping => {
                                out.push('\t');
                            }
                            "emdash" if !skipping => out.push('—'),
                            "endash" if !skipping => out.push('–'),
                            _ => {}
                        }
                    }
                    _ => {
                        i += 1;
                    }
                }
            }
            b'\n' | b'\r' => {
                i += 1;
            }
            other => {
                if !skipping {
                    if pending_skip_chars > 0 {
                        pending_skip_chars -= 1;
                    } else if other.is_ascii() {
                        out.push(other as char);
                    }
                }
                i += 1;
            }
        }
    }
    out.trim().to_string()
}

fn extract_rtf(
    canon_file: &Path,
    req: &DocExtractRequest,
    extractors: ExtractorStatus,
) -> Result<ExtractOutcome, AssetError> {
    let mut file =
        File::open(canon_file).map_err(|e| AssetError::Io(format!("failed to open RTF: {e}")))?;
    let mut buf = Vec::new();
    file.by_ref()
        .take(MAX_RAW_TEXT_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| AssetError::Io(format!("failed to read RTF: {e}")))?;
    if buf.len() as u64 > MAX_RAW_TEXT_BYTES {
        return Err(AssetError::PayloadTooLarge(
            "RTF asset exceeds maximum readable size".to_string(),
        ));
    }
    let text = strip_rtf_text(&buf);
    Ok(build_text_outcome(
        req,
        extractors,
        &text,
        TextOutcomeMeta {
            total_pages: Some(1),
            sheet: None,
            sheets: None,
            hint: None,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mcp-raw-extract-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn deflate_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    fn build_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut central = Vec::new();
        for (name, payload, use_deflate) in entries {
            let local_offset = buf.len() as u32;
            let nb = name.as_bytes();
            let (method, data): (u16, Vec<u8>) = if *use_deflate {
                (ZIP_METHOD_DEFLATE, deflate_bytes(payload))
            } else {
                (ZIP_METHOD_STORED, payload.to_vec())
            };
            let comp_len = data.len() as u32;
            let uncomp_len = payload.len() as u32;

            buf.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
            buf.extend_from_slice(&20_u16.to_le_bytes());
            buf.extend_from_slice(&0_u16.to_le_bytes());
            buf.extend_from_slice(&method.to_le_bytes());
            buf.extend_from_slice(&0_u16.to_le_bytes());
            buf.extend_from_slice(&0_u16.to_le_bytes());
            buf.extend_from_slice(&0_u32.to_le_bytes());
            buf.extend_from_slice(&comp_len.to_le_bytes());
            buf.extend_from_slice(&uncomp_len.to_le_bytes());
            buf.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            buf.extend_from_slice(&0_u16.to_le_bytes());
            buf.extend_from_slice(nb);
            buf.extend_from_slice(&data);

            central.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
            central.extend_from_slice(&20_u16.to_le_bytes());
            central.extend_from_slice(&20_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u32.to_le_bytes());
            central.extend_from_slice(&comp_len.to_le_bytes());
            central.extend_from_slice(&uncomp_len.to_le_bytes());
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

    fn make_entry(cat: AssetCategory, filename: &str, mime: &str, size_bytes: u64) -> AssetEntry {
        AssetEntry {
            category: cat,
            filename: filename.to_string(),
            path: format!("raw-assets/{}/{filename}", cat.as_str()),
            mime_type: mime.to_string(),
            size_bytes,
            sha256: "0".repeat(64),
            updated_at_ms: 0,
        }
    }

    #[test]
    fn t42_3_extracts_docx_pptx_and_xlsx_with_deflate() {
        let dir = temp_dir("ooxml");
        let req = DocExtractRequest::normalized(Some(1), None, None, None);

        // DOCX (DEFLATE)
        let docx = build_zip(&[
            ("[Content_Types].xml", b"<Types/>", true),
            (
                "word/document.xml",
                b"<w:document><w:body><w:p><w:r><w:t>Hello &amp; World</w:t></w:r></w:p><w:p><w:r><w:t>Second</w:t><w:tab/><w:t>Line</w:t></w:r></w:p></w:body></w:document>",
                true,
            ),
        ]);
        let docx_path = dir.join("spec.docx");
        std::fs::write(&docx_path, &docx).unwrap();
        let out = extract_asset_with_path(
            &make_entry(
                AssetCategory::Raws,
                "spec.docx",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                docx.len() as u64,
            ),
            &docx_path,
            &req,
            Some(OsStr::new("")),
        )
        .unwrap();
        assert!(out.extractor_available);
        assert_eq!(out.text.as_deref(), Some("Hello & World\nSecond\tLine"));

        // PPTX (2 slides, numeric ordering slide10 after slide2)
        let pptx = build_zip(&[
            ("[Content_Types].xml", b"<Types/>", true),
            (
                "ppt/slides/slide1.xml",
                b"<p:sld><a:t>Slide One</a:t></p:sld>",
                true,
            ),
            (
                "ppt/slides/slide2.xml",
                b"<p:sld><a:t>Slide Two</a:t></p:sld>",
                true,
            ),
        ]);
        let pptx_path = dir.join("deck.pptx");
        std::fs::write(&pptx_path, &pptx).unwrap();
        let s2 = extract_asset_with_path(
            &make_entry(
                AssetCategory::Raws,
                "deck.pptx",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                pptx.len() as u64,
            ),
            &pptx_path,
            &DocExtractRequest::normalized(Some(2), None, None, None),
            Some(OsStr::new("")),
        )
        .unwrap();
        assert_eq!(s2.total_pages, Some(2));
        assert_eq!(s2.text.as_deref(), Some("Slide Two"));

        // XLSX with sharedStrings, rels, and multiple sheets
        let xlsx = build_zip(&[
            ("[Content_Types].xml", b"<Types/>", true),
            (
                "xl/workbook.xml",
                br#"<workbook><sheets><sheet name="Overview" sheetId="1" r:id="rId1"/><sheet name="Budget" sheetId="2" r:id="rId2"/></sheets></workbook>"#,
                true,
            ),
            (
                "xl/_rels/workbook.xml.rels",
                br#"<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>"#,
                true,
            ),
            (
                "xl/sharedStrings.xml",
                b"<sst><si><t>Item</t></si><si><t>Cost</t><rPh><t>ignored</t></rPh></si><si><t>Coffee</t></si></sst>",
                true,
            ),
            (
                "xl/worksheets/sheet1.xml",
                br#"<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row></sheetData></worksheet>"#,
                true,
            ),
            (
                "xl/worksheets/sheet2.xml",
                br#"<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>2</v></c><c r="B1"><v>42</v></c><c r="C1" t="b"><v>1</v></c></row></sheetData></worksheet>"#,
                true,
            ),
        ]);
        let xlsx_path = dir.join("fin.xlsx");
        std::fs::write(&xlsx_path, &xlsx).unwrap();
        let sh = extract_asset_with_path(
            &make_entry(
                AssetCategory::Raws,
                "fin.xlsx",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                xlsx.len() as u64,
            ),
            &xlsx_path,
            &DocExtractRequest::normalized(None, Some("Budget".into()), None, None),
            Some(OsStr::new("")),
        )
        .unwrap();
        assert_eq!(sh.sheet.as_deref(), Some("Budget"));
        assert_eq!(sh.sheets.as_ref().unwrap(), &vec!["Overview", "Budget"]);
        assert_eq!(sh.text.as_deref(), Some("Coffee\t42\tTRUE"));

        mcp_studio_core::remove_temp_dir(&dir);
    }

    #[test]
    fn t42_3_extracts_odt_odp_ods_and_rtf() {
        let dir = temp_dir("odf-rtf");
        let req = DocExtractRequest::normalized(Some(1), None, None, None);

        // ODT
        let odt = build_zip(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text", false),
            (
                "content.xml",
                b"<office:body><text:h>Title</text:h><text:p>Body <text:span>text</text:span></text:p></office:body>",
                true,
            ),
        ]);
        let odt_path = dir.join("notes.odt");
        std::fs::write(&odt_path, &odt).unwrap();
        let out = extract_asset_with_path(
            &make_entry(
                AssetCategory::Raws,
                "notes.odt",
                "application/vnd.oasis.opendocument.text",
                odt.len() as u64,
            ),
            &odt_path,
            &req,
            Some(OsStr::new("")),
        )
        .unwrap();
        assert_eq!(out.text.as_deref(), Some("Title\nBody text"));

        // ODP
        let odp = build_zip(&[
            ("mimetype", b"application/vnd.oasis.opendocument.presentation", false),
            (
                "content.xml",
                br#"<office:body><draw:page draw:name="p1"><text:p>First</text:p></draw:page><draw:page draw:name="p2"><text:p>Second</text:p></draw:page></office:body>"#,
                true,
            ),
        ]);
        let odp_path = dir.join("slides.odp");
        std::fs::write(&odp_path, &odp).unwrap();
        let out_p = extract_asset_with_path(
            &make_entry(
                AssetCategory::Raws,
                "slides.odp",
                "application/vnd.oasis.opendocument.presentation",
                odp.len() as u64,
            ),
            &odp_path,
            &DocExtractRequest::normalized(Some(2), None, None, None),
            Some(OsStr::new("")),
        )
        .unwrap();
        assert_eq!(out_p.total_pages, Some(2));
        assert_eq!(out_p.text.as_deref(), Some("Second"));

        // ODS
        let ods = build_zip(&[
            ("mimetype", b"application/vnd.oasis.opendocument.spreadsheet", false),
            (
                "content.xml",
                br#"<office:body><table:table table:name="Sales"><table:table-row><table:table-cell><text:p>Q1</text:p></table:table-cell><table:table-cell table:number-columns-repeated="2"><text:p>100</text:p></table:table-cell></table:table-row></table:table></office:body>"#,
                true,
            ),
        ]);
        let ods_path = dir.join("sales.ods");
        std::fs::write(&ods_path, &ods).unwrap();
        let out_s = extract_asset_with_path(
            &make_entry(
                AssetCategory::Raws,
                "sales.ods",
                "application/vnd.oasis.opendocument.spreadsheet",
                ods.len() as u64,
            ),
            &ods_path,
            &DocExtractRequest::normalized(None, Some("Sales".into()), None, None),
            Some(OsStr::new("")),
        )
        .unwrap();
        assert_eq!(out_s.text.as_deref(), Some("Q1\t100\t100"));

        // RTF (with skipped fonttbl, unicode escape, escaped braces, and \par/\tab)
        let rtf_bytes = br"{\rtf1\ansi{\fonttbl{\f0 Arial;}}{\*\generator Secret;}Hello\tab\{\u233? World\}\par Line 2}";
        let rtf_path = dir.join("memo.rtf");
        std::fs::write(&rtf_path, rtf_bytes).unwrap();
        let out_r = extract_asset_with_path(
            &make_entry(
                AssetCategory::Raws,
                "memo.rtf",
                "application/rtf",
                rtf_bytes.len() as u64,
            ),
            &rtf_path,
            &req,
            Some(OsStr::new("")),
        )
        .unwrap();
        assert_eq!(out_r.text.as_deref(), Some("Hello\t{é World}\nLine 2"));

        mcp_studio_core::remove_temp_dir(&dir);
    }

    #[test]
    fn t42_3_zip_bomb_header_lying_deflate_rejected() {
        let dir = temp_dir("bomb");
        // Compress 300 KiB of zeroes (~1000:1 ratio) to bypass header check via lied uncomp_size=10.
        let zeros = vec![0_u8; 300 * 1024];
        let comp = deflate_bytes(&zeros);
        assert!(comp.len() < 1024, "expected tiny deflate payload");
        let nb = b"word/document.xml";
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        buf.extend_from_slice(&20_u16.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&ZIP_METHOD_DEFLATE.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&0_u32.to_le_bytes());
        buf.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        buf.extend_from_slice(&10_u32.to_le_bytes()); // lied uncomp_size
        buf.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(nb);
        buf.extend_from_slice(&comp);

        let cd_off = buf.len() as u32;
        buf.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        buf.extend_from_slice(&20_u16.to_le_bytes());
        buf.extend_from_slice(&20_u16.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&ZIP_METHOD_DEFLATE.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&0_u32.to_le_bytes());
        buf.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        buf.extend_from_slice(&10_u32.to_le_bytes());
        buf.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&0_u32.to_le_bytes());
        buf.extend_from_slice(&0_u32.to_le_bytes());
        buf.extend_from_slice(nb);
        let cd_size = (buf.len() as u32) - cd_off;

        buf.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());
        buf.extend_from_slice(&1_u16.to_le_bytes());
        buf.extend_from_slice(&1_u16.to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_off.to_le_bytes());
        buf.extend_from_slice(&0_u16.to_le_bytes());

        let path = dir.join("bomb.docx");
        std::fs::write(&path, &buf).unwrap();
        let err = extract_asset_with_path(
            &make_entry(
                AssetCategory::Raws,
                "bomb.docx",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                buf.len() as u64,
            ),
            &path,
            &DocExtractRequest::normalized(Some(1), None, None, None),
            Some(OsStr::new("")),
        )
        .unwrap_err();
        assert!(
            matches!(err, AssetError::InvalidAsset(ref m) if m.contains("ratio")),
            "got: {err:?}"
        );

        mcp_studio_core::remove_temp_dir(&dir);
    }

    #[test]
    fn t42_3_empty_path_fallback_and_ffprobe_json_parser() {
        let dir = temp_dir("fallback");
        let pdf_path = dir.join("doc.pdf");
        std::fs::write(&pdf_path, b"%PDF-1.4\n").unwrap();
        let mp4_path = dir.join("vid.mp4");
        std::fs::write(&mp4_path, b"\x00\x00\x00\x14ftypisom\x00\x00\x02\x00").unwrap();
        let req = DocExtractRequest::normalized(Some(1), None, None, None);

        // Missing PATH yields extractor_available: false cleanly for pdf, ffprobe, ffmpeg.
        let pdf_out = extract_asset_with_path(
            &make_entry(AssetCategory::Raws, "doc.pdf", "application/pdf", 9),
            &pdf_path,
            &req,
            Some(OsStr::new("")),
        )
        .unwrap();
        assert!(!pdf_out.extractor_available);
        assert!(pdf_out.hint.as_deref().unwrap().contains("pdftotext"));

        let vid_out = extract_asset_with_path(
            &make_entry(AssetCategory::Videos, "vid.mp4", "video/mp4", 16),
            &mp4_path,
            &req,
            Some(OsStr::new("")),
        )
        .unwrap();
        assert!(!vid_out.extractor_available);
        assert!(vid_out.hint.as_deref().unwrap().contains("ffmpeg"));

        let frame_out =
            extract_video_frame_with_path(&mp4_path, 0.0, 640, Some(OsStr::new(""))).unwrap();
        assert!(matches!(frame_out, VideoFrameResult::Unavailable { .. }));

        // JSON parser handles real ffprobe payload shape.
        let sample = br#"{
            "format": {"format_name":"mov,mp4,m4a,3gp,3g2,mj2","duration":"12.500000","size":"4096","bit_rate":"262144"},
            "streams": [
                {"codec_type":"video","codec_name":"h264","width":1280,"height":720,"avg_frame_rate":"30/1"},
                {"codec_type":"audio","codec_name":"aac","sample_rate":"48000","channels":2}
            ]
        }"#;
        let probe = parse_ffprobe_json(sample).unwrap();
        assert_eq!(probe.duration_sec, Some(12.5));
        assert_eq!(probe.width, Some(1280));
        assert_eq!(probe.height, Some(720));
        assert_eq!(probe.codec_name.as_deref(), Some("h264"));
        assert_eq!(probe.fps.as_deref(), Some("30/1"));
        assert_eq!(probe.streams.len(), 2);

        mcp_studio_core::remove_temp_dir(&dir);
    }

    #[test]
    fn t42_3_real_host_pdftotext_and_needs_ocr_if_installed() {
        let path_var = std::env::var_os("PATH");
        if raw_assets::find_executable_on_path(path_var.as_deref(), "pdftotext").is_none() {
            return;
        }
        let dir = temp_dir("pdf-host");
        // Build minimal 1-page valid PDF with embedded text "Hello PDF World"
        let pdf_text = b"%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n\
4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n\
5 0 obj << /Length 49 >> stream\nBT /F1 12 Tf 10 100 Td (Hello PDF World) Tj ET\nendstream endobj\n\
trailer << /Root 1 0 R >>\n%%EOF\n";
        let pdf_path = dir.join("hello.pdf");
        std::fs::write(&pdf_path, pdf_text).unwrap();
        let out = extract_asset_with_path(
            &make_entry(
                AssetCategory::Raws,
                "hello.pdf",
                "application/pdf",
                pdf_text.len() as u64,
            ),
            &pdf_path,
            &DocExtractRequest::normalized(Some(1), None, None, None),
            path_var.as_deref(),
        )
        .unwrap();
        assert!(out.extractor_available);
        assert!(!out.needs_ocr);
        assert!(out.text.as_deref().unwrap().contains("Hello PDF World"));

        // Blank 1-page PDF triggers needs_ocr: true
        let blank_pdf = b"%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >> endobj\n\
trailer << /Root 1 0 R >>\n%%EOF\n";
        let blank_path = dir.join("blank.pdf");
        std::fs::write(&blank_path, blank_pdf).unwrap();
        let blank_out = extract_asset_with_path(
            &make_entry(
                AssetCategory::Raws,
                "blank.pdf",
                "application/pdf",
                blank_pdf.len() as u64,
            ),
            &blank_path,
            &DocExtractRequest::normalized(Some(1), None, None, None),
            path_var.as_deref(),
        )
        .unwrap();
        assert!(blank_out.extractor_available);
        assert!(blank_out.needs_ocr);

        mcp_studio_core::remove_temp_dir(&dir);
    }

    #[test]
    fn t42_3_real_host_ffprobe_and_ffmpeg_frame_if_installed() {
        let path_var = std::env::var_os("PATH");
        let Some(ffmpeg) = raw_assets::find_executable_on_path(path_var.as_deref(), "ffmpeg")
        else {
            return;
        };
        if raw_assets::find_executable_on_path(path_var.as_deref(), "ffprobe").is_none() {
            return;
        }
        let dir = temp_dir("video-host");
        let mp4_path = dir.join("sample.mp4");
        let status = Command::new(&ffmpeg)
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "color=c=red:s=160x120:d=1",
                "-c:v",
                "mpeg4",
                "-pix_fmt",
                "yuv420p",
                "-y",
            ])
            .arg(&mp4_path)
            .status()
            .unwrap();
        assert!(status.success(), "ffmpeg synthetic mp4 generation failed");

        let size = std::fs::metadata(&mp4_path).unwrap().len();
        let probe_out = extract_asset_with_path(
            &make_entry(AssetCategory::Videos, "sample.mp4", "video/mp4", size),
            &mp4_path,
            &DocExtractRequest::normalized(Some(1), None, None, None),
            path_var.as_deref(),
        )
        .unwrap();
        assert!(probe_out.extractor_available);
        let video = probe_out.video.unwrap();
        assert_eq!(video.width, Some(160));
        assert_eq!(video.height, Some(120));
        assert!(video.duration_sec.unwrap_or(0.0) > 0.5);

        let frame =
            extract_video_frame_with_path(&mp4_path, 0.2, 128, path_var.as_deref()).unwrap();
        match frame {
            VideoFrameResult::Available {
                mime_type, bytes, ..
            } => {
                assert_eq!(mime_type, "image/jpeg");
                assert!(bytes.starts_with(&[0xFF, 0xD8, 0xFF]));
            }
            VideoFrameResult::Unavailable { .. } => panic!("expected available frame"),
        }

        mcp_studio_core::remove_temp_dir(&dir);
    }
}
