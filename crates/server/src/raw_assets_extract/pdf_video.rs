//! PDF (`pdftotext`/`pdfinfo`) and video (`ffprobe`) extraction helpers.

use std::ffi::{OsStr, OsString};
use std::path::Path;

use serde::Deserialize;

use crate::raw_assets::{self, AssetEntry, AssetError, ExtractorStatus};

use super::subprocess::run_command_bounded;
use super::{
    DocExtractRequest, ExtractOutcome, MAX_PDF_STDOUT_BYTES, MAX_PROBE_STDOUT_BYTES, PDF_TIMEOUT,
    PROBE_TIMEOUT, VideoProbe, VideoStreamInfo, slice_utf8_bytes,
};

pub(super) fn parse_pdfinfo_page_count(stdout: &[u8]) -> Option<u32> {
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

pub(super) fn extract_pdf(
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

pub(super) fn extract_video_metadata(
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
