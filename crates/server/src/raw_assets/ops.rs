use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};

use crate::knowledges::effective_knowledge_dir;

use super::paths::{
    detect_git_large_asset_warning, file_updated_at_ms, resolve_existing_assets_root,
    sha256_file_hex, system_time_to_ms,
};
use super::specs::{SpecKind, lookup_spec};
use super::validation::{verify_magic_bytes, verify_zip_archive_guards};
use super::{
    AssetCategory, AssetEntry, AssetError, AssetIngestOptions, AssetQuotaSummary, ConflictPolicy,
    RAW_ASSETS_DIR, STREAM_COPY_BUF_BYTES, TMP_UPLOAD_PREFIX, TMP_UPLOAD_SUFFIX,
    ensure_raw_assets_dirs, is_tmp_upload_name, resolve_asset_path, sanitize_filename,
};

static UPLOAD_SEQ: AtomicU64 = AtomicU64::new(0);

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
    let extra_raw_exts = super::load_extra_raw_extensions(project_dir, knowledge_dir)?;
    let spec = lookup_spec(category, &filename, &extra_raw_exts)?;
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
    let extra_raw_exts = super::load_extra_raw_extensions(project_dir, knowledge_dir)?;
    let old_spec = lookup_spec(category, &old_filename, &extra_raw_exts)?;

    let new_filename = sanitize_filename(raw_new_filename)?;
    let new_spec = lookup_spec(category, &new_filename, &extra_raw_exts)?;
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
    let extra_raw_exts = super::load_extra_raw_extensions(project_dir, knowledge_dir)?;
    list_assets_with_extra(
        project_dir,
        knowledge_dir,
        category_filter,
        query,
        limit,
        quota_bytes,
        &extra_raw_exts,
    )
}

pub(crate) fn list_assets_with_extra(
    project_dir: &Path,
    knowledge_dir: &str,
    category_filter: Option<AssetCategory>,
    query: Option<&str>,
    limit: Option<usize>,
    quota_bytes: u64,
    extra_raw_exts: &[String],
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
                let Ok(spec) = lookup_spec(cat, filename, extra_raw_exts) else {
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
    let extra_raw_exts = super::load_extra_raw_extensions(project_dir, knowledge_dir)?;
    let spec = lookup_spec(category, &filename, &extra_raw_exts)?;
    let cat_max_bytes = category.max_bytes_for_ext(&spec.ext);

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
    let extra_raw_exts = super::load_extra_raw_extensions(project_dir, knowledge_dir)?;
    let spec = lookup_spec(category, &filename, &extra_raw_exts)?;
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
