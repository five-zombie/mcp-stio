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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AllowedSpec {
    pub(super) ext: &'static str,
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

pub(super) fn lookup_spec(
    category: AssetCategory,
    filename: &str,
) -> Result<AllowedSpec, AssetError> {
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
