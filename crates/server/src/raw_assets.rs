//! Workspace raw assets (`<knowledge_dir>/raw-assets/{images,svgs,html,videos,raws}/`)
//! validation, canonical path guards, streaming temp-to-rename ingestion, quota checks,
//! and `.gitignore` guidance for `F42` (`FR-17` / `D54`).

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::knowledges::effective_knowledge_dir;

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

const STREAM_COPY_BUF_BYTES: usize = 64 * 1024;
static UPLOAD_SEQ: AtomicU64 = AtomicU64::new(0);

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

pub fn detect_extractors() -> ExtractorStatus {
    let path_var = std::env::var_os("PATH");
    detect_extractors_with_path(path_var.as_deref())
}

pub(crate) fn detect_extractors_with_path(path_var: Option<&std::ffi::OsStr>) -> ExtractorStatus {
    ExtractorStatus {
        pdftotext: find_executable_on_path(path_var, "pdftotext").is_some(),
        ffprobe: find_executable_on_path(path_var, "ffprobe").is_some(),
        ffmpeg: find_executable_on_path(path_var, "ffmpeg").is_some(),
    }
}

pub(crate) fn find_executable_on_path(
    path_var: Option<&std::ffi::OsStr>,
    bin: &str,
) -> Option<PathBuf> {
    let paths = path_var?;
    for dir in std::env::split_paths(paths) {
        let candidate = dir.join(bin);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{bin}.exe"));
            if is_executable_file(&exe) {
                return Some(exe);
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn is_download_only_raw(category: AssetCategory, filename: &str) -> bool {
    if category != AssetCategory::Raws {
        return false;
    }
    matches!(
        filename
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .as_deref(),
        Some("docx" | "pptx" | "xlsx" | "odt" | "odp" | "ods" | "rtf")
    )
}

pub fn security_headers_for(
    category: AssetCategory,
    filename: &str,
    force_download: bool,
) -> AssetResponseHeaders {
    let attachment = force_download || is_download_only_raw(category, filename);
    match category {
        AssetCategory::Html => AssetResponseHeaders {
            content_security_policy: Some(
                "sandbox; default-src 'none'; frame-ancestors 'self'; img-src 'self' data:; style-src 'unsafe-inline'",
            ),
            allow_same_origin_frame: !attachment,
            attachment,
        },
        AssetCategory::Svgs => AssetResponseHeaders {
            content_security_policy: Some(
                "default-src 'none'; frame-ancestors 'self'; style-src 'unsafe-inline'; sandbox",
            ),
            allow_same_origin_frame: false,
            attachment,
        },
        _ => AssetResponseHeaders {
            content_security_policy: None,
            allow_same_origin_frame: false,
            attachment,
        },
    }
}

pub fn get_asset_entry(
    project_dir: &Path,
    knowledge_dir: &str,
    raw_rel_path: &str,
) -> Result<(AssetEntry, PathBuf), AssetError> {
    let (norm_path, category, canon_file) =
        resolve_asset_path(project_dir, knowledge_dir, raw_rel_path)?;
    let filename = canon_file
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| AssetError::InvalidParams("invalid asset filename".to_string()))?
        .to_string();
    let spec = lookup_spec(category, &filename)?;
    let meta = fs::symlink_metadata(&canon_file)
        .map_err(|e| AssetError::Io(format!("stat failed: {e}")))?;
    let (sha256, size_bytes) = sha256_file_hex(&canon_file)?;
    let updated_at_ms = meta.modified().map(system_time_to_ms).unwrap_or(0);
    Ok((
        AssetEntry {
            category,
            filename,
            path: norm_path,
            mime_type: spec.mime.to_string(),
            size_bytes,
            sha256,
            updated_at_ms,
        },
        canon_file,
    ))
}

pub fn rename_asset(
    project_dir: &Path,
    knowledge_dir: &str,
    raw_rel_path: &str,
    raw_new_filename: &str,
) -> Result<(AssetEntry, AssetEntry), AssetError> {
    let kdir = effective_knowledge_dir(knowledge_dir);
    let (old_norm_path, category, canon_old) =
        resolve_asset_path(project_dir, knowledge_dir, raw_rel_path)?;
    let old_filename = canon_old
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| AssetError::InvalidParams("invalid source filename".to_string()))?
        .to_string();
    let old_spec = lookup_spec(category, &old_filename)?;

    let new_filename = sanitize_filename(raw_new_filename)?;
    let new_spec = lookup_spec(category, &new_filename)?;
    if old_spec.ext != new_spec.ext {
        return Err(AssetError::InvalidParams(format!(
            "cannot change asset extension from '.{}' to '.{}' on rename",
            old_spec.ext, new_spec.ext
        )));
    }
    if old_filename == new_filename {
        let (entry, _) = get_asset_entry(project_dir, knowledge_dir, &old_norm_path)?;
        return Ok((entry.clone(), entry));
    }

    let parent = canon_old
        .parent()
        .ok_or_else(|| AssetError::Boundary("missing asset parent directory".to_string()))?;
    let target = parent.join(&new_filename);
    match fs::symlink_metadata(&target) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(AssetError::Boundary(
                "symlinked target asset is forbidden".to_string(),
            ));
        }
        Ok(_) => {
            return Err(AssetError::Conflict(format!(
                "asset '{new_filename}' already exists in {}",
                category.as_str()
            )));
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(AssetError::Io(format!("failed checking destination: {e}")));
        }
    }

    let (sha256, size_bytes) = sha256_file_hex(&canon_old)?;
    let old_updated_at_ms = fs::symlink_metadata(&canon_old)
        .map_err(|e| AssetError::Io(format!("stat failed: {e}")))?
        .modified()
        .map(system_time_to_ms)
        .unwrap_or(0);

    // Atomic non-overwriting publish via hard_link + unlink source; avoids TOCTOU race.
    if let Err(e) = fs::hard_link(&canon_old, &target) {
        if e.kind() == ErrorKind::AlreadyExists {
            return Err(AssetError::Conflict(format!(
                "asset '{new_filename}' already exists in {}",
                category.as_str()
            )));
        }
        return Err(AssetError::Io(format!("failed to rename asset: {e}")));
    }
    if let Err(e) = fs::remove_file(&canon_old) {
        mcp_studio_core::remove_temp_file(&target);
        return Err(AssetError::Io(format!(
            "failed to remove old asset link after rename: {e}"
        )));
    }
    #[cfg(unix)]
    if let Ok(d) = File::open(parent) {
        mcp_studio_core::sync_dir_best_effort(&d);
    }

    let new_updated_at_ms = fs::symlink_metadata(&target)
        .map_err(|e| AssetError::Io(format!("stat failed: {e}")))?
        .modified()
        .map(system_time_to_ms)
        .unwrap_or(0);

    let old_entry = AssetEntry {
        category,
        filename: old_filename,
        path: old_norm_path,
        mime_type: old_spec.mime.to_string(),
        size_bytes,
        sha256: sha256.clone(),
        updated_at_ms: old_updated_at_ms,
    };
    let new_entry = AssetEntry {
        category,
        filename: new_filename.clone(),
        path: format!(
            "{kdir}/{RAW_ASSETS_DIR}/{}/{new_filename}",
            category.as_str()
        ),
        mime_type: new_spec.mime.to_string(),
        size_bytes,
        sha256,
        updated_at_ms: new_updated_at_ms,
    };
    Ok((old_entry, new_entry))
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AllowedSpec {
    ext: &'static str,
    mime: &'static str,
    kind: SpecKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpecKind {
    Png,
    Jpeg,
    Webp,
    Gif,
    Svg,
    Html,
    Mp4,
    Webm,
    Mov,
    Pdf,
    OoxmlDocx,
    OoxmlPptx,
    OoxmlXlsx,
    OdfOdt,
    OdfOdp,
    OdfOds,
    Rtf,
    Utf8Text,
}

const ALLOWED_SPECS: &[AllowedSpec] = &[
    AllowedSpec {
        ext: "png",
        mime: "image/png",
        kind: SpecKind::Png,
    },
    AllowedSpec {
        ext: "jpg",
        mime: "image/jpeg",
        kind: SpecKind::Jpeg,
    },
    AllowedSpec {
        ext: "jpeg",
        mime: "image/jpeg",
        kind: SpecKind::Jpeg,
    },
    AllowedSpec {
        ext: "webp",
        mime: "image/webp",
        kind: SpecKind::Webp,
    },
    AllowedSpec {
        ext: "gif",
        mime: "image/gif",
        kind: SpecKind::Gif,
    },
    AllowedSpec {
        ext: "svg",
        mime: "image/svg+xml",
        kind: SpecKind::Svg,
    },
    AllowedSpec {
        ext: "html",
        mime: "text/html; charset=utf-8",
        kind: SpecKind::Html,
    },
    AllowedSpec {
        ext: "htm",
        mime: "text/html; charset=utf-8",
        kind: SpecKind::Html,
    },
    AllowedSpec {
        ext: "mp4",
        mime: "video/mp4",
        kind: SpecKind::Mp4,
    },
    AllowedSpec {
        ext: "webm",
        mime: "video/webm",
        kind: SpecKind::Webm,
    },
    AllowedSpec {
        ext: "mov",
        mime: "video/quicktime",
        kind: SpecKind::Mov,
    },
    AllowedSpec {
        ext: "pdf",
        mime: "application/pdf",
        kind: SpecKind::Pdf,
    },
    AllowedSpec {
        ext: "docx",
        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        kind: SpecKind::OoxmlDocx,
    },
    AllowedSpec {
        ext: "pptx",
        mime: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        kind: SpecKind::OoxmlPptx,
    },
    AllowedSpec {
        ext: "xlsx",
        mime: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        kind: SpecKind::OoxmlXlsx,
    },
    AllowedSpec {
        ext: "odt",
        mime: "application/vnd.oasis.opendocument.text",
        kind: SpecKind::OdfOdt,
    },
    AllowedSpec {
        ext: "odp",
        mime: "application/vnd.oasis.opendocument.presentation",
        kind: SpecKind::OdfOdp,
    },
    AllowedSpec {
        ext: "ods",
        mime: "application/vnd.oasis.opendocument.spreadsheet",
        kind: SpecKind::OdfOds,
    },
    AllowedSpec {
        ext: "rtf",
        mime: "application/rtf",
        kind: SpecKind::Rtf,
    },
    AllowedSpec {
        ext: "txt",
        mime: "text/plain; charset=utf-8",
        kind: SpecKind::Utf8Text,
    },
    AllowedSpec {
        ext: "md",
        mime: "text/markdown; charset=utf-8",
        kind: SpecKind::Utf8Text,
    },
    AllowedSpec {
        ext: "csv",
        mime: "text/csv; charset=utf-8",
        kind: SpecKind::Utf8Text,
    },
];

const EXPLICIT_DENIED_EXTS: &[&str] = &[
    "exe", "msi", "elf", "dll", "so", "dylib", "bin", "wasm", "app", "apk", "dmg", "deb", "rpm",
    "sh", "bash", "bat", "ps1", "cmd", "js", "mjs", "cjs", "vbs", "zip", "tar", "gz", "tgz", "bz2",
    "xz", "7z", "rar", "docm", "xlsm", "pptm", "dotm", "xlam", "ppam", "doc", "xls", "ppt",
];

pub fn is_tmp_upload_name(name: &str) -> bool {
    name.starts_with(TMP_UPLOAD_PREFIX) && name.ends_with(TMP_UPLOAD_SUFFIX)
}

pub fn sanitize_filename(raw: &str) -> Result<String, AssetError> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 120 {
        return Err(AssetError::InvalidParams(
            "filename must be 1..=120 ASCII characters".to_string(),
        ));
    }
    if name.starts_with('.') || name.starts_with('-') {
        return Err(AssetError::InvalidParams(
            "filename cannot start with '.' or '-'".to_string(),
        ));
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') || name.contains("..") {
        return Err(AssetError::InvalidParams(
            "filename contains forbidden path characters".to_string(),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(AssetError::InvalidParams(
            "filename may only contain [A-Za-z0-9._-]".to_string(),
        ));
    }
    Ok(name.to_string())
}

fn lookup_spec(category: AssetCategory, filename: &str) -> Result<AllowedSpec, AssetError> {
    let ext = filename
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .ok_or_else(|| {
            AssetError::UnsupportedMediaType("asset filename must have an extension".to_string())
        })?;

    if EXPLICIT_DENIED_EXTS.contains(&ext.as_str()) {
        return Err(AssetError::UnsupportedMediaType(format!(
            "extension '.{ext}' is explicitly denied for raw-assets"
        )));
    }

    let spec = ALLOWED_SPECS
        .iter()
        .copied()
        .find(|s| s.ext == ext)
        .ok_or_else(|| {
            AssetError::UnsupportedMediaType(format!("unsupported asset extension '.{ext}'"))
        })?;

    let matches_category = match category {
        AssetCategory::Images => matches!(
            spec.kind,
            SpecKind::Png | SpecKind::Jpeg | SpecKind::Webp | SpecKind::Gif
        ),
        AssetCategory::Svgs => spec.kind == SpecKind::Svg,
        AssetCategory::Html => spec.kind == SpecKind::Html,
        AssetCategory::Videos => {
            matches!(spec.kind, SpecKind::Mp4 | SpecKind::Webm | SpecKind::Mov)
        }
        AssetCategory::Raws => matches!(
            spec.kind,
            SpecKind::Pdf
                | SpecKind::OoxmlDocx
                | SpecKind::OoxmlPptx
                | SpecKind::OoxmlXlsx
                | SpecKind::OdfOdt
                | SpecKind::OdfOdp
                | SpecKind::OdfOds
                | SpecKind::Rtf
                | SpecKind::Utf8Text
        ),
    };

    if !matches_category {
        return Err(AssetError::UnsupportedMediaType(format!(
            "extension '.{ext}' does not belong in category '{}'",
            category.as_str()
        )));
    }

    Ok(spec)
}

pub fn ensure_raw_assets_dirs(
    project_dir: &Path,
    knowledge_dir: &str,
) -> Result<PathBuf, AssetError> {
    let kdir = effective_knowledge_dir(knowledge_dir);
    let canon_project = fs::canonicalize(project_dir)
        .map_err(|e| AssetError::Boundary(format!("project_dir is not accessible: {e}")))?;
    let knl_root = canon_project.join(&kdir);
    fs::create_dir_all(&knl_root)
        .map_err(|e| AssetError::Io(format!("failed to create {kdir}/: {e}")))?;
    let canon_knl = fs::canonicalize(&knl_root)
        .map_err(|e| AssetError::Boundary(format!("failed to canonicalize {kdir}/: {e}")))?;
    if !canon_knl.starts_with(&canon_project) {
        return Err(AssetError::Boundary(format!(
            "{kdir}/ escapes project_dir boundary"
        )));
    }

    let assets_root = canon_knl.join(RAW_ASSETS_DIR);
    fs::create_dir_all(&assets_root)
        .map_err(|e| AssetError::Io(format!("failed to create raw-assets/: {e}")))?;
    let canon_assets = fs::canonicalize(&assets_root)
        .map_err(|e| AssetError::Boundary(format!("failed to canonicalize raw-assets/: {e}")))?;
    if !canon_assets.starts_with(&canon_knl) {
        return Err(AssetError::Boundary(
            "raw-assets/ escapes knowledge_dir boundary".to_string(),
        ));
    }

    for cat in AssetCategory::ALL {
        let sub = canon_assets.join(cat.as_str());
        fs::create_dir_all(&sub)
            .map_err(|e| AssetError::Io(format!("failed to create {}: {e}", cat.as_str())))?;
    }
    Ok(canon_assets)
}

fn resolve_existing_assets_root(
    project_dir: &Path,
    knowledge_dir: &str,
) -> Result<Option<PathBuf>, AssetError> {
    let kdir = effective_knowledge_dir(knowledge_dir);
    let canon_project = fs::canonicalize(project_dir)
        .map_err(|e| AssetError::Boundary(format!("project_dir is not accessible: {e}")))?;
    let knl_root = canon_project.join(&kdir);
    if !knl_root.exists() {
        return Ok(None);
    }
    let canon_knl = fs::canonicalize(&knl_root)
        .map_err(|e| AssetError::Boundary(format!("failed to canonicalize {kdir}/: {e}")))?;
    if !canon_knl.starts_with(&canon_project) {
        return Err(AssetError::Boundary(format!(
            "{kdir}/ escapes project_dir boundary"
        )));
    }
    let assets_root = knl_root.join(RAW_ASSETS_DIR);
    if !assets_root.exists() {
        return Ok(None);
    }
    let canon_assets = fs::canonicalize(&assets_root)
        .map_err(|e| AssetError::Boundary(format!("failed to canonicalize raw-assets/: {e}")))?;
    if !canon_assets.starts_with(&canon_knl) {
        return Err(AssetError::Boundary(
            "raw-assets/ escapes knowledge_dir boundary".to_string(),
        ));
    }
    Ok(Some(canon_assets))
}

pub fn resolve_asset_path(
    project_dir: &Path,
    knowledge_dir: &str,
    raw_rel_path: &str,
) -> Result<(String, AssetCategory, PathBuf), AssetError> {
    let kdir = effective_knowledge_dir(knowledge_dir);
    let normalized = raw_rel_path.trim().replace('\\', "/");
    if normalized.is_empty() || normalized.contains('\0') {
        return Err(AssetError::InvalidParams("invalid asset path".to_string()));
    }
    let p = Path::new(&normalized);
    if p.is_absolute() {
        return Err(AssetError::Boundary(
            "asset path must be relative".to_string(),
        ));
    }

    let mut parts: Vec<String> = Vec::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    AssetError::InvalidParams("asset path must be valid UTF-8".to_string())
                })?;
                parts.push(s.to_string());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(AssetError::Boundary(
                    "asset path traversal is forbidden".to_string(),
                ));
            }
        }
    }

    let rel_after_assets: &[String] =
        if parts.len() >= 3 && parts[0] == kdir && parts[1] == RAW_ASSETS_DIR {
            &parts[2..]
        } else if parts.len() >= 2 && parts[0] == RAW_ASSETS_DIR {
            &parts[1..]
        } else {
            return Err(AssetError::Boundary(format!(
                "asset path must reside under {kdir}/{RAW_ASSETS_DIR}/"
            )));
        };

    if rel_after_assets.len() != 2 {
        return Err(AssetError::InvalidParams(
            "asset path must be <category>/<filename> under raw-assets/".to_string(),
        ));
    }

    let category = AssetCategory::parse(&rel_after_assets[0])
        .ok_or_else(|| AssetError::InvalidParams("unknown asset category".to_string()))?;
    let filename = sanitize_filename(&rel_after_assets[1])?;
    let _spec = lookup_spec(category, &filename)?;

    let assets_root = resolve_existing_assets_root(project_dir, knowledge_dir)?
        .ok_or_else(|| AssetError::NotFound("raw-assets directory does not exist".to_string()))?;
    let cat_dir = assets_root.join(category.as_str());
    let canon_cat = fs::canonicalize(&cat_dir)
        .map_err(|e| AssetError::Boundary(format!("failed to canonicalize category dir: {e}")))?;
    if !canon_cat.starts_with(&assets_root) {
        return Err(AssetError::Boundary(
            "category directory escapes raw-assets boundary".to_string(),
        ));
    }

    let target = canon_cat.join(&filename);
    let meta = fs::symlink_metadata(&target)
        .map_err(|_| AssetError::NotFound(format!("asset '{filename}' not found")))?;
    if meta.file_type().is_symlink() {
        return Err(AssetError::Boundary(
            "symlinked asset files are forbidden".to_string(),
        ));
    }
    if !meta.is_file() {
        return Err(AssetError::InvalidParams(
            "target asset is not a regular file".to_string(),
        ));
    }

    let canon_file = fs::canonicalize(&target)
        .map_err(|e| AssetError::Boundary(format!("failed to canonicalize asset file: {e}")))?;
    if !canon_file.starts_with(&canon_cat) {
        return Err(AssetError::Boundary(
            "asset escapes category directory boundary".to_string(),
        ));
    }

    let norm_path = format!("{kdir}/{RAW_ASSETS_DIR}/{}/{filename}", category.as_str());
    Ok((norm_path, category, canon_file))
}

fn sha256_file_hex(path: &Path) -> Result<(String, u64), AssetError> {
    let mut f = File::open(path).map_err(|e| AssetError::Io(format!("open failed: {e}")))?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; STREAM_COPY_BUF_BYTES];
    let mut total: u64 = 0;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| AssetError::Io(format!("read failed: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn system_time_to_ms(st: SystemTime) -> i64 {
    st.duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn file_updated_at_ms(path: &Path) -> Result<i64, AssetError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| AssetError::Io(format!("failed to read asset metadata: {e}")))?;
    match meta.modified() {
        Ok(m) => Ok(system_time_to_ms(m)),
        Err(e) if e.kind() == ErrorKind::Unsupported => Ok(0),
        Err(e) => Err(AssetError::Io(format!(
            "failed to read asset modified time: {e}"
        ))),
    }
}

pub fn cleanup_orphan_temp_files(
    project_dir: &Path,
    knowledge_dir: &str,
    max_age: Duration,
) -> Result<usize, AssetError> {
    let Some(assets_root) = resolve_existing_assets_root(project_dir, knowledge_dir)? else {
        return Ok(0);
    };
    let now = SystemTime::now();
    let mut removed = 0_usize;
    for cat in AssetCategory::ALL {
        let dir = assets_root.join(cat.as_str());
        if !dir.is_dir() {
            continue;
        }
        let entries = fs::read_dir(&dir)
            .map_err(|e| AssetError::Io(format!("failed to read category dir: {e}")))?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !is_tmp_upload_name(name_str) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let modified = match meta.modified() {
                Ok(m) => m,
                Err(e) => {
                    eprintln!(
                        "mcp-studio: failed to read mtime for orphan temp file {}: {e}",
                        entry.path().display()
                    );
                    continue;
                }
            };
            let age = match now.duration_since(modified) {
                Ok(d) => d,
                // File mtime is ahead of system clock; treat as brand new so it is not deleted early.
                Err(_) => Duration::ZERO,
            };
            if age >= max_age && fs::remove_file(entry.path()).is_ok() {
                removed = removed.saturating_add(1);
            }
        }
    }
    Ok(removed)
}

pub fn list_assets(
    project_dir: &Path,
    knowledge_dir: &str,
    category_filter: Option<AssetCategory>,
    query: Option<&str>,
    limit: Option<usize>,
    quota_bytes: u64,
) -> Result<(Vec<AssetEntry>, AssetQuotaSummary), AssetError> {
    let kdir = effective_knowledge_dir(knowledge_dir);
    let needle = query
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let max_items = limit.unwrap_or(200).clamp(1, 1000);

    let mut all_entries: Vec<AssetEntry> = Vec::new();
    let mut used_bytes: u64 = 0;

    if let Some(assets_root) = resolve_existing_assets_root(project_dir, knowledge_dir)? {
        for cat in AssetCategory::ALL {
            let dir = assets_root.join(cat.as_str());
            if !dir.is_dir() {
                continue;
            }
            let entries = fs::read_dir(&dir)
                .map_err(|e| AssetError::Io(format!("failed to read category dir: {e}")))?;
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(filename) = name.to_str() else {
                    continue;
                };
                if is_tmp_upload_name(filename) || filename.starts_with('.') {
                    continue;
                }
                let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.is_file() {
                    continue;
                }
                let Ok(spec) = lookup_spec(cat, filename) else {
                    continue;
                };
                let size_bytes = meta.len();
                used_bytes = used_bytes.saturating_add(size_bytes);

                let include_cat = category_filter.is_none_or(|c| c == cat);
                let include_query = needle.as_ref().is_none_or(|q| {
                    filename.to_ascii_lowercase().contains(q) || cat.as_str().contains(q)
                });
                if !include_cat || !include_query {
                    continue;
                }

                let (sha256, _) = sha256_file_hex(&entry.path())?;
                let updated_at_ms = meta.modified().map(system_time_to_ms).unwrap_or(0);
                all_entries.push(AssetEntry {
                    category: cat,
                    filename: filename.to_string(),
                    path: format!("{kdir}/{RAW_ASSETS_DIR}/{}/{filename}", cat.as_str()),
                    mime_type: spec.mime.to_string(),
                    size_bytes,
                    sha256,
                    updated_at_ms,
                });
            }
        }
    }

    all_entries.sort_by(|a, b| a.path.cmp(&b.path));
    all_entries.truncate(max_items);

    let remaining_bytes = quota_bytes.saturating_sub(used_bytes);
    let git_warning = detect_git_large_asset_warning(project_dir, &kdir, used_bytes);
    Ok((
        all_entries,
        AssetQuotaSummary {
            used_bytes,
            quota_bytes,
            remaining_bytes,
            git_warning,
        },
    ))
}

fn detect_git_large_asset_warning(
    project_dir: &Path,
    kdir: &str,
    used_bytes: u64,
) -> Option<String> {
    if !project_dir.join(".git").exists() {
        return None;
    }
    const WARN_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;
    if used_bytes < WARN_THRESHOLD_BYTES {
        return None;
    }
    Some(format!(
        "Git repository detected with {used_bytes} bytes under {kdir}/{RAW_ASSETS_DIR}/; consider adding {kdir}/{RAW_ASSETS_DIR}/videos/ to .gitignore or Git LFS"
    ))
}

const MP4_BRANDS: &[&[u8; 4]] = &[
    b"isom", b"iso2", b"iso3", b"iso4", b"iso5", b"iso6", b"avc1", b"mp41", b"mp42", b"mmp4",
    b"M4V ", b"M4A ", b"MSNV", b"dash", b"f4v ", b"3gp4", b"3gp5", b"3gp6", b"3g2a",
];

const MOV_BRANDS: &[&[u8; 4]] = &[b"qt  ", b"isom", b"mp42", b"MSNV"];

fn has_compatible_ftyp_brand(sample: &[u8], allowed: &[&[u8; 4]]) -> bool {
    if sample.len() < 12 || &sample[4..8] != b"ftyp" {
        return false;
    }
    let major = &sample[8..12];
    if allowed.iter().any(|b| b.as_slice() == major) {
        return true;
    }
    // Also inspect compatible brands inside the ftyp box when captured in sample.
    let box_len = u32::from_be_bytes([sample[0], sample[1], sample[2], sample[3]]) as usize;
    let end = box_len.min(sample.len());
    let mut off = 16_usize;
    while off + 4 <= end {
        let brand = &sample[off..off + 4];
        if allowed.iter().any(|b| b.as_slice() == brand) {
            return true;
        }
        off += 4;
    }
    false
}

fn verify_magic_bytes(
    kind: SpecKind,
    sample: &[u8],
    validated_utf8: Option<&str>,
) -> Result<(), AssetError> {
    match kind {
        SpecKind::Png => {
            if !sample.starts_with(b"\x89PNG\r\n\x1a\n") {
                return Err(AssetError::InvalidAsset(
                    "invalid PNG signature".to_string(),
                ));
            }
        }
        SpecKind::Jpeg => {
            if sample.len() < 3 || sample[0..3] != [0xFF, 0xD8, 0xFF] {
                return Err(AssetError::InvalidAsset(
                    "invalid JPEG signature".to_string(),
                ));
            }
        }
        SpecKind::Webp => {
            if sample.len() < 12 || &sample[0..4] != b"RIFF" || &sample[8..12] != b"WEBP" {
                return Err(AssetError::InvalidAsset(
                    "invalid WebP signature".to_string(),
                ));
            }
        }
        SpecKind::Gif => {
            if !(sample.starts_with(b"GIF87a") || sample.starts_with(b"GIF89a")) {
                return Err(AssetError::InvalidAsset(
                    "invalid GIF signature".to_string(),
                ));
            }
        }
        SpecKind::Pdf => {
            if !sample.starts_with(b"%PDF-") {
                return Err(AssetError::InvalidAsset("invalid PDF header".to_string()));
            }
        }
        SpecKind::Webm => {
            if sample.len() < 4 || sample[0..4] != [0x1A, 0x45, 0xDF, 0xA3] {
                return Err(AssetError::InvalidAsset(
                    "invalid WebM EBML header".to_string(),
                ));
            }
        }
        SpecKind::Mp4 => {
            if !has_compatible_ftyp_brand(sample, MP4_BRANDS) {
                return Err(AssetError::InvalidAsset(
                    "invalid MP4 ftyp box header or incompatible brand".to_string(),
                ));
            }
        }
        SpecKind::Mov => {
            if !has_compatible_ftyp_brand(sample, MOV_BRANDS) {
                return Err(AssetError::InvalidAsset(
                    "invalid MOV ftyp box header or incompatible brand".to_string(),
                ));
            }
        }
        SpecKind::Rtf => {
            if !sample.starts_with(b"{\\rtf") {
                return Err(AssetError::InvalidAsset("invalid RTF header".to_string()));
            }
        }
        SpecKind::Svg => {
            let text = validated_utf8
                .ok_or_else(|| AssetError::InvalidAsset("SVG must be valid UTF-8".to_string()))?;
            if text.contains('\0') {
                return Err(AssetError::InvalidAsset(
                    "SVG must not contain NUL bytes".to_string(),
                ));
            }
            if !text.to_ascii_lowercase().contains("<svg") {
                return Err(AssetError::InvalidAsset(
                    "SVG must contain an <svg element".to_string(),
                ));
            }
        }
        SpecKind::Html => {
            let text = validated_utf8
                .ok_or_else(|| AssetError::InvalidAsset("HTML must be valid UTF-8".to_string()))?;
            if text.contains('\0') {
                return Err(AssetError::InvalidAsset(
                    "HTML must not contain NUL bytes".to_string(),
                ));
            }
        }
        SpecKind::Utf8Text => {
            let text = validated_utf8.ok_or_else(|| {
                AssetError::InvalidAsset("text asset must be valid UTF-8".to_string())
            })?;
            if text.contains('\0') {
                return Err(AssetError::InvalidAsset(
                    "text asset must not contain NUL bytes".to_string(),
                ));
            }
        }
        SpecKind::OoxmlDocx
        | SpecKind::OoxmlPptx
        | SpecKind::OoxmlXlsx
        | SpecKind::OdfOdt
        | SpecKind::OdfOdp
        | SpecKind::OdfOds => {
            if sample.len() < 4 || &sample[0..4] != b"PK\x03\x04" {
                return Err(AssetError::InvalidAsset(
                    "invalid OOXML/ODF ZIP archive signature".to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn read_stored_zip_entry(
    f: &mut File,
    file_len: u64,
    local_offset: u64,
    expected_name: &str,
) -> Result<Vec<u8>, AssetError> {
    if local_offset.saturating_add(30) > file_len {
        return Err(AssetError::InvalidAsset(
            "ZIP local header out of bounds".to_string(),
        ));
    }
    f.seek(SeekFrom::Start(local_offset))
        .map_err(|e| AssetError::Io(format!("seek failed: {e}")))?;
    let mut lh = [0_u8; 30];
    f.read_exact(&mut lh)
        .map_err(|e| AssetError::Io(format!("read local header failed: {e}")))?;
    if lh[0..4] != [0x50, 0x4B, 0x03, 0x04] {
        return Err(AssetError::InvalidAsset(
            "invalid ZIP local file header".to_string(),
        ));
    }
    let method = u16::from_le_bytes([lh[8], lh[9]]);
    if method != 0 {
        return Err(AssetError::InvalidAsset(format!(
            "ODF '{expected_name}' entry must be stored uncompressed"
        )));
    }
    let comp_size = u32::from_le_bytes([lh[18], lh[19], lh[20], lh[21]]) as u64;
    let name_len = u16::from_le_bytes([lh[26], lh[27]]) as u64;
    let extra_len = u16::from_le_bytes([lh[28], lh[29]]) as u64;
    if comp_size > 256 {
        return Err(AssetError::InvalidAsset(format!(
            "ODF '{expected_name}' entry exceeds maximum allowed size"
        )));
    }
    let data_off = local_offset
        .saturating_add(30)
        .saturating_add(name_len)
        .saturating_add(extra_len);
    if data_off.saturating_add(comp_size) > file_len {
        return Err(AssetError::InvalidAsset(
            "ODF mimetype entry truncated".to_string(),
        ));
    }
    f.seek(SeekFrom::Start(data_off))
        .map_err(|e| AssetError::Io(format!("seek failed: {e}")))?;
    let mut out = vec![0_u8; comp_size as usize];
    f.read_exact(&mut out)
        .map_err(|e| AssetError::Io(format!("read mimetype failed: {e}")))?;
    Ok(out)
}

fn verify_zip_archive_guards(path: &Path, kind: SpecKind, file_len: u64) -> Result<(), AssetError> {
    if file_len < 22 {
        return Err(AssetError::InvalidAsset(
            "ZIP archive is truncated".to_string(),
        ));
    }
    let mut f = File::open(path).map_err(|e| AssetError::Io(format!("open failed: {e}")))?;

    // Seek only the tail window (<= 65,557 bytes) to locate EOCD PK\x05\x06 without loading whole ZIP.
    let tail_len = file_len.min(65_557);
    let tail_start = file_len.saturating_sub(tail_len);
    f.seek(SeekFrom::Start(tail_start))
        .map_err(|e| AssetError::Io(format!("seek failed: {e}")))?;
    let mut tail = vec![0_u8; tail_len as usize];
    f.read_exact(&mut tail)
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
    if cd_offset.saturating_add(cd_size) > eocd_abs || cd_size > 4 * 1024 * 1024 {
        return Err(AssetError::InvalidAsset(
            "corrupt ZIP central directory".to_string(),
        ));
    }

    f.seek(SeekFrom::Start(cd_offset))
        .map_err(|e| AssetError::Io(format!("seek failed: {e}")))?;
    let mut cd = vec![0_u8; cd_size as usize];
    f.read_exact(&mut cd)
        .map_err(|e| AssetError::Io(format!("read central directory failed: {e}")))?;

    let mut cursor = 0_usize;
    let mut entries_seen = 0_usize;
    let mut sum_uncompressed: u64 = 0;
    let mut sum_compressed: u64 = 0;
    let mut names: Vec<String> = Vec::new();
    let mut odf_mimetype_local_off: Option<u64> = None;

    while cursor + 46 <= cd.len() {
        if cd[cursor..cursor + 4] != [0x50, 0x4B, 0x01, 0x02] {
            return Err(AssetError::InvalidAsset(
                "invalid ZIP central directory entry".to_string(),
            ));
        }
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
                "ZIP entry contains unsafe path".to_string(),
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
        if sum_uncompressed / ratio_base > ZIP_MAX_COMPRESSION_RATIO {
            return Err(AssetError::InvalidAsset(
                "ZIP compression ratio exceeds limit (zip bomb guard)".to_string(),
            ));
        }

        if lower_name == "mimetype" {
            odf_mimetype_local_off = Some(local_offset);
        }
        names.push(lower_name);
        entries_seen = entries_seen.saturating_add(1);
        if entries_seen > ZIP_MAX_ENTRIES {
            return Err(AssetError::InvalidAsset(
                "ZIP archive exceeds maximum entry count (zip bomb guard)".to_string(),
            ));
        }
        cursor = name_end
            .saturating_add(extra_len)
            .saturating_add(comment_len);
    }

    if entries_seen != total_entries {
        return Err(AssetError::InvalidAsset(
            "ZIP central directory entry count mismatch".to_string(),
        ));
    }

    match kind {
        SpecKind::OoxmlDocx => {
            if !names.iter().any(|n| n == "[content_types].xml")
                || !names.iter().any(|n| n.starts_with("word/"))
            {
                return Err(AssetError::InvalidAsset(
                    "invalid DOCX structure".to_string(),
                ));
            }
        }
        SpecKind::OoxmlPptx => {
            if !names.iter().any(|n| n == "[content_types].xml")
                || !names.iter().any(|n| n.starts_with("ppt/"))
            {
                return Err(AssetError::InvalidAsset(
                    "invalid PPTX structure".to_string(),
                ));
            }
        }
        SpecKind::OoxmlXlsx => {
            if !names.iter().any(|n| n == "[content_types].xml")
                || !names.iter().any(|n| n.starts_with("xl/"))
            {
                return Err(AssetError::InvalidAsset(
                    "invalid XLSX structure".to_string(),
                ));
            }
        }
        SpecKind::OdfOdt | SpecKind::OdfOdp | SpecKind::OdfOds => {
            let expected_mime = match kind {
                SpecKind::OdfOdt => "application/vnd.oasis.opendocument.text",
                SpecKind::OdfOdp => "application/vnd.oasis.opendocument.presentation",
                SpecKind::OdfOds => "application/vnd.oasis.opendocument.spreadsheet",
                _ => "",
            };
            let local_off = odf_mimetype_local_off.ok_or_else(|| {
                AssetError::InvalidAsset("invalid ODF structure: missing mimetype".to_string())
            })?;
            let mime_bytes = read_stored_zip_entry(&mut f, file_len, local_off, "mimetype")?;
            let mime_str = std::str::from_utf8(&mime_bytes)
                .map_err(|_| {
                    AssetError::InvalidAsset("ODF mimetype entry is not UTF-8".to_string())
                })?
                .trim();
            if mime_str != expected_mime {
                return Err(AssetError::InvalidAsset(format!(
                    "ODF mimetype mismatch: expected '{expected_mime}'"
                )));
            }
        }
        _ => {}
    }

    Ok(())
}

fn current_workspace_used_bytes(assets_root: &Path) -> Result<u64, AssetError> {
    let mut used: u64 = 0;
    for cat in AssetCategory::ALL {
        let dir = assets_root.join(cat.as_str());
        if !dir.is_dir() {
            continue;
        }
        let entries = fs::read_dir(&dir)
            .map_err(|e| AssetError::Io(format!("failed to read category dir: {e}")))?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if is_tmp_upload_name(name_str) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            used = used.saturating_add(meta.len());
        }
    }
    Ok(used)
}

fn split_stem_ext(filename: &str) -> (&str, Option<&str>) {
    match filename.rsplit_once('.') {
        Some((s, e)) => (s, Some(e)),
        None => (filename, None),
    }
}

fn candidate_renamed(filename: &str, idx: u32) -> String {
    let (stem, ext) = split_stem_ext(filename);
    match ext {
        Some(e) => format!("{stem}-{idx}.{e}"),
        None => format!("{stem}-{idx}"),
    }
}

fn pick_renamed_filename(cat_dir: &Path, filename: &str) -> Result<String, AssetError> {
    for idx in 1_u32..=9999 {
        let candidate = candidate_renamed(filename, idx);
        match fs::symlink_metadata(cat_dir.join(&candidate)) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(candidate),
            Err(e) => return Err(AssetError::Io(format!("stat candidate failed: {e}"))),
            Ok(_) => {}
        }
    }
    Err(AssetError::Conflict(
        "could not allocate unique renamed filename".to_string(),
    ))
}

fn check_existing_target(path: &Path) -> Result<Option<fs::Metadata>, AssetError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(AssetError::Boundary(
            "symlinked target asset is forbidden".to_string(),
        )),
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(AssetError::Io(format!("stat target failed: {e}"))),
    }
}

fn publish_no_overwrite(
    cat_dir: &Path,
    tmp_path: &Path,
    base_filename: &str,
    policy: ConflictPolicy,
) -> Result<String, AssetError> {
    match policy {
        ConflictPolicy::Reject => {
            let final_target = cat_dir.join(base_filename);
            match fs::hard_link(tmp_path, &final_target) {
                Ok(()) => {
                    mcp_studio_core::remove_temp_file(tmp_path);
                    Ok(base_filename.to_string())
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(AssetError::Conflict(
                    format!("asset '{base_filename}' already exists"),
                )),
                Err(e) => Err(AssetError::Io(format!("failed to publish asset: {e}"))),
            }
        }
        ConflictPolicy::Rename => {
            for idx in 0_u32..=9999 {
                let candidate = if idx == 0 {
                    base_filename.to_string()
                } else {
                    candidate_renamed(base_filename, idx)
                };
                let final_target = cat_dir.join(&candidate);
                match fs::hard_link(tmp_path, &final_target) {
                    Ok(()) => {
                        mcp_studio_core::remove_temp_file(tmp_path);
                        return Ok(candidate);
                    }
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                    Err(e) => {
                        return Err(AssetError::Io(format!("failed to publish asset: {e}")));
                    }
                }
            }
            Err(AssetError::Conflict(
                "could not allocate unique renamed filename".to_string(),
            ))
        }
        ConflictPolicy::Overwrite => {
            let final_target = cat_dir.join(base_filename);
            fs::rename(tmp_path, &final_target)
                .map_err(|e| AssetError::Io(format!("failed to publish asset: {e}")))?;
            Ok(base_filename.to_string())
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AssetIngestOptions<'a> {
    pub conflict_policy: ConflictPolicy,
    pub expected_sha256: Option<&'a str>,
    pub quota_bytes: u64,
}

pub fn ingest_asset_stream<R: Read>(
    project_dir: &Path,
    knowledge_dir: &str,
    category: AssetCategory,
    raw_filename: &str,
    opts: AssetIngestOptions<'_>,
    mut reader: R,
) -> Result<AssetEntry, AssetError> {
    let kdir = effective_knowledge_dir(knowledge_dir);
    let filename = sanitize_filename(raw_filename)?;
    let spec = lookup_spec(category, &filename)?;
    let cat_max_bytes = category.max_bytes_for_ext(spec.ext);

    let assets_root = ensure_raw_assets_dirs(project_dir, knowledge_dir)?;
    let cat_dir = assets_root.join(category.as_str());
    let canon_cat = fs::canonicalize(&cat_dir)
        .map_err(|e| AssetError::Boundary(format!("failed to canonicalize category dir: {e}")))?;
    if !canon_cat.starts_with(&assets_root) {
        return Err(AssetError::Boundary(
            "category directory escapes raw-assets boundary".to_string(),
        ));
    }

    let existing_target = canon_cat.join(&filename);
    let existing_meta = check_existing_target(&existing_target)?;

    let planned_filename = match (existing_meta.is_some(), opts.conflict_policy) {
        (true, ConflictPolicy::Reject) => {
            return Err(AssetError::Conflict(format!(
                "asset '{filename}' already exists in {}",
                category.as_str()
            )));
        }
        (true, ConflictPolicy::Overwrite) => filename.clone(),
        (true, ConflictPolicy::Rename) => pick_renamed_filename(&canon_cat, &filename)?,
        (false, _) => filename.clone(),
    };

    let replaced_bytes = if opts.conflict_policy == ConflictPolicy::Overwrite {
        existing_meta.map(|m| m.len()).unwrap_or(0)
    } else {
        0
    };
    let used_bytes = current_workspace_used_bytes(&assets_root)?;
    let base_used = used_bytes.saturating_sub(replaced_bytes);

    let seq = UPLOAD_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        "{TMP_UPLOAD_PREFIX}{}-{seq}{TMP_UPLOAD_SUFFIX}",
        std::process::id()
    );
    let tmp_path = canon_cat.join(&tmp_name);

    let write_res = (|| -> Result<(u64, String, Vec<u8>, Option<String>), AssetError> {
        let mut out = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| AssetError::Io(format!("failed to create temp asset file: {e}")))?;
        let mut hasher = Sha256::new();
        let mut buf = [0_u8; STREAM_COPY_BUF_BYTES];
        let mut total_bytes: u64 = 0;
        let mut sample = Vec::with_capacity(64);
        let full_utf8_check = matches!(
            spec.kind,
            SpecKind::Svg | SpecKind::Html | SpecKind::Utf8Text
        );
        // Bounded by category limits: SVG 2 MiB, HTML 5 MiB, raws text 10 MiB.
        let mut utf8_buf: Vec<u8> = Vec::new();

        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| AssetError::Io(format!("failed reading upload stream: {e}")))?;
            if n == 0 {
                break;
            }
            total_bytes = total_bytes.saturating_add(n as u64);
            if total_bytes > cat_max_bytes {
                return Err(AssetError::PayloadTooLarge(format!(
                    "asset exceeds maximum size of {cat_max_bytes} bytes for category '{}'",
                    category.as_str()
                )));
            }
            if base_used.saturating_add(total_bytes) > opts.quota_bytes {
                return Err(AssetError::QuotaExceeded(format!(
                    "workspace raw-assets quota ({} bytes) exceeded",
                    opts.quota_bytes
                )));
            }
            if sample.len() < 64 {
                let take = (64 - sample.len()).min(n);
                sample.extend_from_slice(&buf[..take]);
            }
            if full_utf8_check {
                utf8_buf.extend_from_slice(&buf[..n]);
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])
                .map_err(|e| AssetError::Io(format!("failed writing temp asset: {e}")))?;
        }
        out.sync_all()
            .map_err(|e| AssetError::Io(format!("failed syncing temp asset: {e}")))?;
        let validated_utf8 = if full_utf8_check {
            let s = String::from_utf8(utf8_buf).map_err(|_| {
                AssetError::InvalidAsset("text asset must be valid UTF-8".to_string())
            })?;
            Some(s)
        } else {
            None
        };
        Ok((
            total_bytes,
            hex::encode(hasher.finalize()),
            sample,
            validated_utf8,
        ))
    })();

    let (size_bytes, sha256, sample, validated_utf8) = match write_res {
        Ok(v) => v,
        Err(e) => {
            mcp_studio_core::remove_temp_file(&tmp_path);
            return Err(e);
        }
    };

    if let Some(expected) = opts.expected_sha256 {
        let exp_norm = expected.trim().to_ascii_lowercase();
        if exp_norm != sha256 {
            mcp_studio_core::remove_temp_file(&tmp_path);
            return Err(AssetError::InvalidAsset(
                "asset SHA-256 checksum mismatch".to_string(),
            ));
        }
    }

    if let Err(e) = verify_magic_bytes(spec.kind, &sample, validated_utf8.as_deref()) {
        mcp_studio_core::remove_temp_file(&tmp_path);
        return Err(e);
    }

    if matches!(
        spec.kind,
        SpecKind::OoxmlDocx
            | SpecKind::OoxmlPptx
            | SpecKind::OoxmlXlsx
            | SpecKind::OdfOdt
            | SpecKind::OdfOdp
            | SpecKind::OdfOds
    ) && let Err(e) = verify_zip_archive_guards(&tmp_path, spec.kind, size_bytes)
    {
        mcp_studio_core::remove_temp_file(&tmp_path);
        return Err(e);
    }

    let final_filename = match publish_no_overwrite(
        &canon_cat,
        &tmp_path,
        &planned_filename,
        opts.conflict_policy,
    ) {
        Ok(name) => name,
        Err(e) => {
            mcp_studio_core::remove_temp_file(&tmp_path);
            return Err(e);
        }
    };
    let final_target = canon_cat.join(&final_filename);

    #[cfg(unix)]
    if let Ok(d) = File::open(&canon_cat) {
        mcp_studio_core::sync_dir_best_effort(&d);
    }

    let updated_at_ms = file_updated_at_ms(&final_target)?;

    Ok(AssetEntry {
        category,
        filename: final_filename.clone(),
        path: format!(
            "{kdir}/{RAW_ASSETS_DIR}/{}/{final_filename}",
            category.as_str()
        ),
        mime_type: spec.mime.to_string(),
        size_bytes,
        sha256,
        updated_at_ms,
    })
}

pub fn delete_asset(
    project_dir: &Path,
    knowledge_dir: &str,
    raw_rel_path: &str,
) -> Result<AssetEntry, AssetError> {
    let (norm_path, category, canon_file) =
        resolve_asset_path(project_dir, knowledge_dir, raw_rel_path)?;
    let filename = canon_file
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| AssetError::InvalidParams("invalid asset filename".to_string()))?
        .to_string();
    let spec = lookup_spec(category, &filename)?;
    let (sha256, size_bytes) = sha256_file_hex(&canon_file)?;
    let updated_at_ms = file_updated_at_ms(&canon_file)?;

    fs::remove_file(&canon_file)
        .map_err(|e| AssetError::Io(format!("failed to delete asset: {e}")))?;

    #[cfg(unix)]
    if let Some(parent) = canon_file.parent()
        && let Ok(d) = File::open(parent)
    {
        mcp_studio_core::sync_dir_best_effort(&d);
    }

    Ok(AssetEntry {
        category,
        filename,
        path: norm_path,
        mime_type: spec.mime.to_string(),
        size_bytes,
        sha256,
        updated_at_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn temp_project(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mcp-raw-assets-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_minimal_zip_with_sizes(entries: &[(&str, &[u8], u32, u32)]) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut central = Vec::new();
        for (name, payload, comp_size, uncomp_size) in entries {
            let local_offset = buf.len() as u32;
            let name_bytes = name.as_bytes();
            // Local file header (30-byte fixed header, store method = 0)
            buf.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]); // 0..4 sig
            buf.extend_from_slice(&20_u16.to_le_bytes()); // 4..6 version needed
            buf.extend_from_slice(&0_u16.to_le_bytes()); // 6..8 flags
            buf.extend_from_slice(&0_u16.to_le_bytes()); // 8..10 method
            buf.extend_from_slice(&0_u16.to_le_bytes()); // 10..12 mod time
            buf.extend_from_slice(&0_u16.to_le_bytes()); // 12..14 mod date
            buf.extend_from_slice(&0_u32.to_le_bytes()); // 14..18 crc32
            buf.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // 18..22 comp
            buf.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // 22..26 uncomp
            buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes()); // 26..28 name len
            buf.extend_from_slice(&0_u16.to_le_bytes()); // 28..30 extra len
            buf.extend_from_slice(name_bytes);
            buf.extend_from_slice(payload);

            // Central directory entry (exact 46-byte fixed header before name)
            central.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]); // 0..4 sig
            central.extend_from_slice(&20_u16.to_le_bytes()); // 4..6 version made by
            central.extend_from_slice(&20_u16.to_le_bytes()); // 6..8 version needed
            central.extend_from_slice(&0_u16.to_le_bytes()); // 8..10 flags
            central.extend_from_slice(&0_u16.to_le_bytes()); // 10..12 method
            central.extend_from_slice(&0_u16.to_le_bytes()); // 12..14 mod time
            central.extend_from_slice(&0_u16.to_le_bytes()); // 14..16 mod date
            central.extend_from_slice(&0_u32.to_le_bytes()); // 16..20 crc32
            central.extend_from_slice(&comp_size.to_le_bytes()); // 20..24 comp size
            central.extend_from_slice(&uncomp_size.to_le_bytes()); // 24..28 uncomp size
            central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes()); // 28..30 name len
            central.extend_from_slice(&0_u16.to_le_bytes()); // 30..32 extra len
            central.extend_from_slice(&0_u16.to_le_bytes()); // 32..34 comment len
            central.extend_from_slice(&0_u16.to_le_bytes()); // 34..36 disk start
            central.extend_from_slice(&0_u16.to_le_bytes()); // 36..38 internal attrs
            central.extend_from_slice(&0_u32.to_le_bytes()); // 38..42 external attrs
            central.extend_from_slice(&local_offset.to_le_bytes()); // 42..46 local header offset
            central.extend_from_slice(name_bytes);
        }
        let cd_offset = buf.len() as u32;
        let cd_size = central.len() as u32;
        buf.extend_from_slice(&central);
        // EOCD (22 bytes)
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

    fn build_minimal_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let sized: Vec<(&str, &[u8], u32, u32)> = entries
            .iter()
            .map(|(n, p)| (*n, *p, p.len() as u32, p.len() as u32))
            .collect();
        build_minimal_zip_with_sizes(&sized)
    }

    #[test]
    fn ingest_accepts_valid_categories_and_conflict_policies() {
        let proj = temp_project("valid");
        let png = b"\x89PNG\r\n\x1a\nfake-png-body";
        let e1 = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Images,
            "logo.png",
            AssetIngestOptions {
                conflict_policy: ConflictPolicy::Reject,
                expected_sha256: None,
                quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
            },
            Cursor::new(png),
        )
        .unwrap();
        assert_eq!(e1.path, ".knowledges/raw-assets/images/logo.png");
        assert_eq!(e1.mime_type, "image/png");

        // Default conflict rejects with Conflict.
        let err = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Images,
            "logo.png",
            AssetIngestOptions {
                conflict_policy: ConflictPolicy::Reject,
                expected_sha256: None,
                quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
            },
            Cursor::new(png),
        )
        .unwrap_err();
        assert!(matches!(err, AssetError::Conflict(_)));

        // Rename creates logo-1.png.
        let e2 = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Images,
            "logo.png",
            AssetIngestOptions {
                conflict_policy: ConflictPolicy::Rename,
                expected_sha256: None,
                quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
            },
            Cursor::new(png),
        )
        .unwrap();
        assert_eq!(e2.filename, "logo-1.png");

        // Overwrite succeeds.
        let e3 = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Images,
            "logo.png",
            AssetIngestOptions {
                conflict_policy: ConflictPolicy::Overwrite,
                expected_sha256: None,
                quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
            },
            Cursor::new(png),
        )
        .unwrap();
        assert_eq!(e3.filename, "logo.png");

        // Valid .mov video and .xlsx spreadsheet.
        let mov = b"\x00\x00\x00\x14ftypqt  \x00\x00\x02\x00";
        let ev = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Videos,
            "clip.mov",
            AssetIngestOptions {
                conflict_policy: ConflictPolicy::Reject,
                expected_sha256: None,
                quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
            },
            Cursor::new(mov),
        )
        .unwrap();
        assert_eq!(ev.mime_type, "video/quicktime");

        let xlsx = build_minimal_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("xl/workbook.xml", b"<workbook/>"),
        ]);
        let ex = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Raws,
            "sheet.xlsx",
            AssetIngestOptions {
                conflict_policy: ConflictPolicy::Reject,
                expected_sha256: None,
                quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
            },
            Cursor::new(xlsx),
        )
        .unwrap();
        assert_eq!(ex.category, AssetCategory::Raws);

        // Excluded from knowledges::list_knowledge_files_in.
        let knl_files = crate::knowledges::list_knowledge_files_in(&proj, ".knowledges").unwrap();
        assert!(
            knl_files.is_empty(),
            "raw-assets must be excluded: {knl_files:?}"
        );

        mcp_studio_core::remove_temp_dir(&proj);
    }

    #[test]
    fn ingest_rejects_binaries_macros_spoofing_and_traversal() {
        let proj = temp_project("reject");
        // Executable / archive denied.
        let err = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Raws,
            "payload.exe",
            AssetIngestOptions {
                conflict_policy: ConflictPolicy::Reject,
                expected_sha256: None,
                quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
            },
            Cursor::new(b"MZ-fake"),
        )
        .unwrap_err();
        assert!(matches!(err, AssetError::UnsupportedMediaType(_)));

        // Macro-enabled OOXML rejected.
        let macro_docx = build_minimal_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", b"<doc/>"),
            ("word/vbaProject.bin", b"macro"),
        ]);
        let err = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Raws,
            "bad.docx",
            AssetIngestOptions {
                conflict_policy: ConflictPolicy::Reject,
                expected_sha256: None,
                quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
            },
            Cursor::new(macro_docx),
        )
        .unwrap_err();
        assert!(
            matches!(err, AssetError::InvalidAsset(ref m) if m.contains("macro")),
            "expected macro rejection, got: {err:?}"
        );

        // Spoofed PNG rejected.
        let err = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Images,
            "fake.png",
            AssetIngestOptions {
                conflict_policy: ConflictPolicy::Reject,
                expected_sha256: None,
                quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
            },
            Cursor::new(b"not-a-png"),
        )
        .unwrap_err();
        assert!(matches!(err, AssetError::InvalidAsset(_)));

        // Path traversal in filename rejected.
        let err = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Images,
            "../evil.png",
            AssetIngestOptions {
                conflict_policy: ConflictPolicy::Reject,
                expected_sha256: None,
                quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
            },
            Cursor::new(b"\x89PNG\r\n\x1a\n"),
        )
        .unwrap_err();
        assert!(matches!(err, AssetError::InvalidParams(_)));

        mcp_studio_core::remove_temp_dir(&proj);
    }

    #[test]
    fn cleanup_orphan_tmp_and_delete_asset() {
        let proj = temp_project("tmp-del");
        let assets_root = ensure_raw_assets_dirs(&proj, ".knowledges").unwrap();
        let orphan = assets_root.join("images/.upload-999-1.tmp");
        fs::write(&orphan, b"partial").unwrap();
        let removed =
            cleanup_orphan_temp_files(&proj, ".knowledges", Duration::from_secs(0)).unwrap();
        assert_eq!(removed, 1);
        assert!(!orphan.exists());

        let entry = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Svgs,
            "icon.svg",
            AssetIngestOptions {
                conflict_policy: ConflictPolicy::Reject,
                expected_sha256: None,
                quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
            },
            Cursor::new(b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"),
        )
        .unwrap();
        let (list, quota) = list_assets(
            &proj,
            ".knowledges",
            None,
            None,
            None,
            DEFAULT_WORKSPACE_QUOTA_BYTES,
        )
        .unwrap();
        assert_eq!(list.len(), 1);
        assert!(quota.used_bytes > 0);

        let deleted = delete_asset(&proj, ".knowledges", &entry.path).unwrap();
        assert_eq!(deleted.path, entry.path);
        assert!(!Path::new(&assets_root).join("svgs/icon.svg").exists());

        mcp_studio_core::remove_temp_dir(&proj);
    }

    #[test]
    fn ingest_enforces_category_limits_and_workspace_quota() {
        let proj = temp_project("quota");
        let big_svg = vec![b'a'; (MAX_SVG_BYTES as usize) + 1];
        let err = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Svgs,
            "too-big.svg",
            AssetIngestOptions {
                conflict_policy: ConflictPolicy::Reject,
                expected_sha256: None,
                quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
            },
            Cursor::new(big_svg),
        )
        .unwrap_err();
        assert!(matches!(err, AssetError::PayloadTooLarge(_)));

        let png = b"\x89PNG\r\n\x1a\n12345678";
        let err = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Images,
            "logo.png",
            AssetIngestOptions {
                conflict_policy: ConflictPolicy::Reject,
                expected_sha256: None,
                quota_bytes: 4,
            },
            Cursor::new(png),
        )
        .unwrap_err();
        assert!(matches!(err, AssetError::QuotaExceeded(_)));

        mcp_studio_core::remove_temp_dir(&proj);
    }

    #[test]
    fn t42_1_zip_bombs_odf_mimetype_utf8_svg_rename_symlink_and_knl_exclusion() {
        let proj = temp_project("t42-1-extra");
        let opts = AssetIngestOptions {
            conflict_policy: ConflictPolicy::Reject,
            expected_sha256: None,
            quota_bytes: DEFAULT_WORKSPACE_QUOTA_BYTES,
        };

        // Valid ODF spreadsheet (.ods) accepted; mismatched mimetype rejected.
        let valid_ods = build_minimal_zip(&[
            (
                "mimetype",
                b"application/vnd.oasis.opendocument.spreadsheet",
            ),
            ("content.xml", b"<office:document-content/>"),
        ]);
        ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Raws,
            "data.ods",
            opts,
            Cursor::new(valid_ods),
        )
        .unwrap();

        let bad_ods = build_minimal_zip(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text"),
            ("content.xml", b"<office:document-content/>"),
        ]);
        let err = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Raws,
            "wrong.ods",
            opts,
            Cursor::new(bad_ods),
        )
        .unwrap_err();
        assert!(matches!(err, AssetError::InvalidAsset(ref m) if m.contains("mimetype")));

        // Zip bomb: single entry > 16 MiB.
        let bomb_entry = build_minimal_zip_with_sizes(&[
            ("[Content_Types].xml", b"<Types/>", 10, 10),
            ("xl/big.xml", b"x", 1000, (16 * 1024 * 1024) + 1),
        ]);
        let err = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Raws,
            "bomb-entry.xlsx",
            opts,
            Cursor::new(bomb_entry),
        )
        .unwrap_err();
        assert!(matches!(err, AssetError::InvalidAsset(ref m) if m.contains("entry exceeds")));

        // Zip bomb: compression ratio > 100:1.
        let bomb_ratio = build_minimal_zip_with_sizes(&[
            ("[Content_Types].xml", b"<Types/>", 10, 10),
            ("word/document.xml", b"x", 10, 20_000),
        ]);
        let err = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Raws,
            "bomb-ratio.docx",
            opts,
            Cursor::new(bomb_ratio),
        )
        .unwrap_err();
        assert!(matches!(err, AssetError::InvalidAsset(ref m) if m.contains("ratio")));

        // Zip bomb: entry count > 2048.
        let many: Vec<(String, &'static [u8])> = (0..2049)
            .map(|i| (format!("xl/s{i}.xml"), b"a".as_slice()))
            .collect();
        let many_refs: Vec<(&str, &[u8])> = many.iter().map(|(n, p)| (n.as_str(), *p)).collect();
        let bomb_count = build_minimal_zip(&many_refs);
        let err = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Raws,
            "bomb-count.xlsx",
            opts,
            Cursor::new(bomb_count),
        )
        .unwrap_err();
        assert!(matches!(err, AssetError::InvalidAsset(ref m) if m.contains("entry count")));

        // ZIP entry path traversal rejected.
        let bad_zip = build_minimal_zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/../evil.xml", b"x"),
        ]);
        let err = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Raws,
            "trav.docx",
            opts,
            Cursor::new(bad_zip),
        )
        .unwrap_err();
        assert!(matches!(err, AssetError::InvalidAsset(ref m) if m.contains("unsafe path")));

        // SVG with >64-byte comment before <svg and multibyte UTF-8 across byte 64 succeeds.
        let svg_doc = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!-- {} ééé --><svg xmlns=\"http://www.w3.org/2000/svg\"/>",
            "x".repeat(70)
        );
        ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Svgs,
            "long-header.svg",
            opts,
            Cursor::new(svg_doc.as_bytes()),
        )
        .unwrap();

        // Rename asset works and rejects extension change / conflict.
        let (_, renamed) = rename_asset(
            &proj,
            ".knowledges",
            ".knowledges/raw-assets/svgs/long-header.svg",
            "renamed.svg",
        )
        .unwrap();
        assert_eq!(renamed.filename, "renamed.svg");
        let err = rename_asset(&proj, ".knowledges", &renamed.path, "bad.png").unwrap_err();
        assert!(matches!(
            err,
            AssetError::UnsupportedMediaType(_) | AssetError::InvalidParams(_)
        ));

        // Legacy Office (.doc, .xls, .ppt) & macro (.docm, .xlsm, .pptm) & archives rejected.
        for bad in [
            "a.doc", "a.xls", "a.ppt", "a.docm", "a.xlsm", "a.pptm", "a.zip", "a.elf",
        ] {
            let err = ingest_asset_stream(
                &proj,
                ".knowledges",
                AssetCategory::Raws,
                bad,
                opts,
                Cursor::new(b"data"),
            )
            .unwrap_err();
            assert!(
                matches!(err, AssetError::UnsupportedMediaType(_)),
                "failed for {bad}"
            );
        }

        // MP4 with bogus brand rejected; valid isom accepted.
        let bad_mp4 = b"\x00\x00\x00\x14ftypFAKE\x00\x00\x02\x00";
        let err = ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Videos,
            "bad.mp4",
            opts,
            Cursor::new(bad_mp4),
        )
        .unwrap_err();
        assert!(matches!(err, AssetError::InvalidAsset(_)));

        let good_mp4 = b"\x00\x00\x00\x14ftypisom\x00\x00\x02\x00";
        ingest_asset_stream(
            &proj,
            ".knowledges",
            AssetCategory::Videos,
            "ok.mp4",
            opts,
            Cursor::new(good_mp4),
        )
        .unwrap();

        // Symlink escape rejected.
        #[cfg(unix)]
        {
            let outside = temp_project("outside-secret");
            let secret_file = outside.join("secret.png");
            fs::write(&secret_file, b"\x89PNG\r\n\x1a\nsecret").unwrap();
            let link = proj.join(".knowledges/raw-assets/images/escape.png");
            std::os::unix::fs::symlink(&secret_file, &link).unwrap();
            let err = resolve_asset_path(&proj, ".knowledges", "raw-assets/images/escape.png")
                .unwrap_err();
            assert!(matches!(err, AssetError::Boundary(_)));
            mcp_studio_core::remove_temp_dir(&outside);
        }

        // Level-1 raw-assets excluded from knowledges::list_knowledge_files_in,
        // while nested .knowledges/docs/raw-assets/keep.md stays visible.
        fs::create_dir_all(proj.join(".knowledges/docs/raw-assets")).unwrap();
        fs::write(proj.join(".knowledges/docs/raw-assets/keep.md"), "# keep").unwrap();
        let knl_files = crate::knowledges::list_knowledge_files_in(&proj, ".knowledges").unwrap();
        assert_eq!(knl_files, vec![".knowledges/docs/raw-assets/keep.md"]);

        mcp_studio_core::remove_temp_dir(&proj);
    }
}
