use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::knowledges::effective_knowledge_dir;

use super::specs::lookup_spec;

use super::{
    AssetCategory, AssetError, RAW_ASSETS_DIR, STREAM_COPY_BUF_BYTES, TMP_UPLOAD_PREFIX,
    TMP_UPLOAD_SUFFIX,
};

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

pub(super) fn resolve_existing_assets_root(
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
    let extra_raw_exts = super::load_extra_raw_extensions(project_dir, knowledge_dir)?;
    let _spec = lookup_spec(category, &filename, &extra_raw_exts)?;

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

pub(super) fn sha256_file_hex(path: &Path) -> Result<(String, u64), AssetError> {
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

pub(super) fn system_time_to_ms(st: SystemTime) -> i64 {
    st.duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

pub(super) fn file_updated_at_ms(path: &Path) -> Result<i64, AssetError> {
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

pub(super) fn detect_git_large_asset_warning(
    project_dir: &Path,
    kdir: &str,
    used_bytes: u64,
) -> Option<String> {
    if !project_dir.join(".git").exists() {
        return None;
    }
    if super::git_helper::has_raw_assets_git_rule(project_dir, kdir) {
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
