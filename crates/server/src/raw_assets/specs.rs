use std::fs;
use std::path::{Path, PathBuf};

use super::{AssetCategory, AssetError, AssetResponseHeaders, ExtractorStatus};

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
    !matches!(
        filename
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .as_deref(),
        Some("pdf" | "txt" | "md" | "csv")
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AllowedSpec {
    pub(super) ext: &'static str,
    pub(super) mime: &'static str,
    pub(super) kind: SpecKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolvedSpec {
    pub(super) ext: String,
    pub(super) mime: &'static str,
    pub(super) kind: SpecKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SpecKind {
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
    Glb,
    Custom,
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
    AllowedSpec {
        ext: "glb",
        mime: "model/gltf-binary",
        kind: SpecKind::Glb,
    },
];

pub const MAX_EXTRA_RAW_EXTENSIONS: usize = 64;
pub const MAX_RAW_EXT_LEN: usize = 12;

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAssetsConfigFile {
    #[serde(default)]
    extra_raw_extensions: Vec<String>,
}

pub fn default_allowed_extensions() -> Vec<&'static str> {
    ALLOWED_SPECS.iter().map(|s| s.ext).collect()
}

/// Normalize and validate operator-configured custom extensions for `raws`.
///
/// Rejects invalid syntax, extensions exceeding [`MAX_RAW_EXT_LEN`], lists exceeding
/// [`MAX_EXTRA_RAW_EXTENSIONS`], and any extension listed in `EXPLICIT_DENIED_EXTS`.
/// Built-in extensions are omitted from the returned sorted, deduplicated list.
pub fn normalize_extra_extensions(raw: &[String]) -> Result<Vec<String>, AssetError> {
    let mut out = Vec::new();
    for item in raw {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ext = trimmed
            .strip_prefix('.')
            .unwrap_or(trimmed)
            .to_ascii_lowercase();
        if ext.is_empty()
            || ext.len() > MAX_RAW_EXT_LEN
            || !ext.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(AssetError::InvalidParams(format!(
                "invalid custom raw asset extension '{trimmed}': use 1..={MAX_RAW_EXT_LEN} ASCII letters/digits"
            )));
        }
        if EXPLICIT_DENIED_EXTS.contains(&ext.as_str()) {
            return Err(AssetError::InvalidParams(format!(
                "extension '.{ext}' is explicitly denied and cannot be enabled for raw-assets"
            )));
        }
        if ALLOWED_SPECS.iter().any(|s| s.ext == ext) {
            continue;
        }
        out.push(ext);
    }
    out.sort();
    out.dedup();
    if out.len() > MAX_EXTRA_RAW_EXTENSIONS {
        return Err(AssetError::InvalidParams(format!(
            "too many custom raw asset extensions (max {MAX_EXTRA_RAW_EXTENSIONS})"
        )));
    }
    Ok(out)
}

/// Read `<knowledge_dir>/raw-assets-config.json` if present.
/// Never creates `<knowledge_dir>/` or `project-profile.md`.
pub fn load_extra_raw_extensions(
    project_dir: &Path,
    knowledge_dir: &str,
) -> Result<Vec<String>, AssetError> {
    let Some(raw) = crate::knowledges::read_optional_knowledge_file(
        project_dir,
        knowledge_dir,
        mcp_studio_core::profile::RAW_ASSETS_CONFIG_REL_PATH,
    )
    .map_err(AssetError::Boundary)?
    else {
        return Ok(Vec::new());
    };
    let kdir = crate::knowledges::effective_knowledge_dir(knowledge_dir);
    let rel = format!(
        "{kdir}/{}",
        mcp_studio_core::profile::RAW_ASSETS_CONFIG_REL_PATH
    );
    let cfg: RawAssetsConfigFile = serde_json::from_str(&raw)
        .map_err(|e| AssetError::InvalidParams(format!("invalid {rel}: {e}")))?;
    normalize_extra_extensions(&cfg.extra_raw_extensions)
}

/// Validate and persist custom raw asset extensions atomically to
/// `<knowledge_dir>/raw-assets-config.json`.
pub fn save_extra_raw_extensions(
    project_dir: &Path,
    knowledge_dir: &str,
    raw: &[String],
) -> Result<Vec<String>, AssetError> {
    let normalized = normalize_extra_extensions(raw)?;
    let kdir = crate::knowledges::effective_knowledge_dir(knowledge_dir);
    let rel = format!(
        "{kdir}/{}",
        mcp_studio_core::profile::RAW_ASSETS_CONFIG_REL_PATH
    );
    let (_, abs) = crate::knowledges::resolve_knowledge_path_in(project_dir, &kdir, &rel, false)
        .map_err(AssetError::Boundary)?;
    let payload = RawAssetsConfigFile {
        extra_raw_extensions: normalized.clone(),
    };
    let pretty = serde_json::to_string_pretty(&payload)
        .map_err(|e| AssetError::Io(format!("failed to serialize {rel}: {e}")))?;
    crate::knowledges::atomic_write(&abs, format!("{pretty}\n").as_bytes())
        .map_err(AssetError::Io)?;
    Ok(normalized)
}

const EXPLICIT_DENIED_EXTS: &[&str] = &[
    "exe", "msi", "elf", "dll", "so", "dylib", "bin", "wasm", "app", "apk", "dmg", "deb", "rpm",
    "sh", "bash", "bat", "ps1", "cmd", "js", "mjs", "cjs", "vbs", "zip", "tar", "gz", "tgz", "bz2",
    "xz", "7z", "rar", "docm", "xlsm", "pptm", "dotm", "xlam", "ppam", "doc", "xls", "ppt",
];

pub(super) fn lookup_spec(
    category: AssetCategory,
    filename: &str,
    extra_raw_exts: &[String],
) -> Result<ResolvedSpec, AssetError> {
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

    if let Some(spec) = ALLOWED_SPECS.iter().copied().find(|s| s.ext == ext) {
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
                    | SpecKind::Glb
            ),
        };

        if !matches_category {
            return Err(AssetError::UnsupportedMediaType(format!(
                "extension '.{ext}' does not belong in category '{}'",
                category.as_str()
            )));
        }

        return Ok(ResolvedSpec {
            ext: spec.ext.to_string(),
            mime: spec.mime,
            kind: spec.kind,
        });
    }

    if extra_raw_exts.iter().any(|e| e == &ext) {
        if category != AssetCategory::Raws {
            return Err(AssetError::UnsupportedMediaType(format!(
                "custom extension '.{ext}' must be uploaded to category 'raws'"
            )));
        }
        return Ok(ResolvedSpec {
            ext,
            mime: "application/octet-stream",
            kind: SpecKind::Custom,
        });
    }

    Err(AssetError::UnsupportedMediaType(format!(
        "unsupported asset extension '.{ext}'"
    )))
}
