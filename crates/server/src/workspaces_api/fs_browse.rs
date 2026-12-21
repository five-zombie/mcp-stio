//! Trusted-root directory browsing, folder creation, and git/knowledge bootstrapping.

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::control::{ApiError, ApiJson, audit_conn_target, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use mcp_studio_storage::workspaces;

use super::crud::resolve_project_dir;
use super::map_ws_err;

const MAX_BROWSE_ENTRIES: usize = 250;

#[derive(Deserialize, Default)]
pub struct FsBrowseQuery {
    pub path: Option<String>,
}

#[derive(Deserialize)]
pub struct FsMkdirBody {
    pub name: String,
    #[serde(default)]
    pub root: Option<String>,
}

#[derive(Deserialize)]
pub struct FsBootstrapBody {
    pub path: String,
    #[serde(default)]
    pub knowledge_dir: Option<String>,
}

/// `GET /api/v1/fs/browse?path=...` — directory picker for the web dashboard.
/// When `trusted_dir_projects` is set, navigation is restricted to those roots.
pub async fn fs_browse(
    State(state): State<SharedState>,
    Query(q): Query<FsBrowseQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;

    let trusted = state.runtime.trusted_dir_projects.clone();
    let requested = q.path.unwrap_or_default().trim().to_string();

    let payload = tokio::task::spawn_blocking(move || browse_dirs(&trusted, &requested))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to read directory",
            )
        })??;

    Ok(Json(json!({ "data": payload })).into_response())
}

/// `POST /api/v1/fs/mkdir` — create a top-level project directory inside a configured trusted root.
pub async fn fs_mkdir(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<FsMkdirBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let trusted = state.runtime.trusted_dir_projects.clone();
    let raw_name = body.name;
    let raw_root = body.root;

    let (name, created_path, root_path) = tokio::task::spawn_blocking(move || {
        create_project_dir_in_trusted_root(&trusted, raw_root.as_deref(), &raw_name)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to create project directory",
        )
    })??;

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "fs.project_dir.create",
            Some("fs"),
            Some(&created_path),
            now,
        );
    }

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "data": {
                "name": name,
                "path": created_path,
                "root": root_path,
            }
        })),
    )
        .into_response())
}

/// `POST /api/v1/fs/bootstrap` — idempotently initialize `.git` and `.knowledges/` (`README.md`, `map.json`)
/// inside a validated project directory.
pub async fn fs_bootstrap(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<FsBootstrapBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let trimmed = body.path.trim();
    if trimmed.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_project_dir",
            "path must not be empty",
        ));
    }
    let canonical = resolve_project_dir(&state, trimmed)?;
    let kdir = match body.knowledge_dir.as_deref() {
        Some(raw) => workspaces::normalize_knowledge_dir(raw).map_err(map_ws_err)?,
        None => workspaces::DEFAULT_KNOWLEDGE_DIR.to_string(),
    };

    let canon_for_io = canonical.clone();
    let kdir_for_io = kdir.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        bootstrap_project_dir_on_disk(std::path::Path::new(&canon_for_io), &kdir_for_io)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to bootstrap project directory",
        )
    })??;

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "fs.project_dir.bootstrap",
            Some("fs"),
            Some(&canonical),
            now,
        );
    }

    Ok(Json(json!({ "data": outcome })).into_response())
}

fn write_file_if_missing_no_follow(
    path: &std::path::Path,
    content: &[u8],
) -> Result<bool, ApiError> {
    use std::io::Write;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_knowledge_path",
                    "target knowledge entry is a symlink or non-regular file",
                ));
            }
            return Ok(false);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "io_error",
                "failed to inspect knowledge file metadata",
            ));
        }
    }

    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "permission_denied",
                "permission denied when writing knowledge bootstrap file",
            ));
        }
        Err(_) => {
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "io_error",
                "failed to create knowledge bootstrap file",
            ));
        }
    };
    file.write_all(content).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "io_error",
            "failed to write knowledge bootstrap file",
        )
    })?;
    Ok(true)
}

pub(super) fn bootstrap_project_dir_on_disk(
    canon_dir: &std::path::Path,
    knowledge_dir: &str,
) -> Result<Value, ApiError> {
    if !canon_dir.is_dir() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_project_dir",
            "project directory does not exist",
        ));
    }

    // 1. Idempotent `git init` via array args (no shell).
    let dot_git = canon_dir.join(".git");
    let (git_initialized, git_already_present) = if dot_git.exists() {
        (false, true)
    } else {
        let output = std::process::Command::new("git")
            .arg("init")
            .current_dir(canon_dir)
            .output()
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "git_init_failed",
                    "failed to invoke git init",
                )
            })?;
        if !output.status.success() {
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "git_init_failed",
                "git init exited with non-zero status",
            ));
        }
        (true, false)
    };

    // 2. Idempotent `<knowledge_dir>/` skeleton (`README.md` + `map.json`) with symlink containment guard.
    let kdir_path = canon_dir.join(knowledge_dir);
    if let Ok(meta) = std::fs::symlink_metadata(&kdir_path)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_knowledge_path",
            "knowledge directory path is a symlink or non-directory",
        ));
    }
    std::fs::create_dir_all(&kdir_path).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => ApiError::new(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "permission denied when creating knowledge directory",
        ),
        _ => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "io_error",
            "failed to create knowledge directory",
        ),
    })?;

    let canon_kdir = std::fs::canonicalize(&kdir_path).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "io_error",
            "failed to resolve knowledge directory",
        )
    })?;
    if !canon_kdir.starts_with(canon_dir) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "untrusted_project_dir",
            "knowledge directory escaped project boundary",
        ));
    }

    let project_title = canon_dir
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Project");

    let mut created_files: Vec<String> = Vec::new();
    let mut existing_files: Vec<String> = Vec::new();

    let readme_rel = format!("{knowledge_dir}/README.md");
    let readme_content = format!(
        "# {project_title} Knowledge Base

Central technical, feature, and roadmap documentation for `{project_title}`.

## Structure

- `docs/` — Technical architecture, data model, and decisions.
- `features/<name>_prd.md` — Product requirements per feature.
- `features/<name>_plan.md` — Implementation plan per feature.
- `roadmap.md` — Project roadmap.
"
    );
    if write_file_if_missing_no_follow(&canon_kdir.join("README.md"), readme_content.as_bytes())? {
        created_files.push(readme_rel);
    } else {
        existing_files.push(readme_rel);
    }

    let map_rel = format!("{knowledge_dir}/map.json");
    let map_json = serde_json::to_string_pretty(&json!({
        "title": project_title,
        "sections": {
            "docs": {
                "title": "Docs",
                "order": 1,
                "docs": {}
            },
            "features": {
                "title": "Features",
                "order": 2,
                "docs": {}
            }
        },
        "roadmap": "roadmap.md"
    }))
    .unwrap_or_else(|_| "{}".to_string());
    if write_file_if_missing_no_follow(
        &canon_kdir.join("map.json"),
        format!(
            "{map_json}
"
        )
        .as_bytes(),
    )? {
        created_files.push(map_rel);
    } else {
        existing_files.push(map_rel);
    }

    Ok(json!({
        "path": canon_dir.to_string_lossy(),
        "knowledge_dir": knowledge_dir,
        "git_initialized": git_initialized,
        "git_already_present": git_already_present,
        "created_files": created_files,
        "existing_files": existing_files,
    }))
}

fn validate_project_folder_name(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    let invalid = || {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_folder_name",
            "folder name must be 1..80 characters, start with a letter or digit, and contain only letters, digits, hyphens (-), underscores (_), or single dots (.)",
        )
    };
    if name.is_empty() || name.len() > 80 {
        return Err(invalid());
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric()
        || name.ends_with('.')
        || name.contains("..")
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(invalid());
    }
    let stem = name.split('.').next().unwrap_or("");
    if matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err(invalid());
    }
    let mut comps = std::path::Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(seg)), None) if seg == std::ffi::OsStr::new(name) => {
            Ok(name.to_string())
        }
        _ => Err(invalid()),
    }
}

pub(super) fn create_project_dir_in_trusted_root(
    trusted: &[std::path::PathBuf],
    requested_root: Option<&str>,
    raw_name: &str,
) -> Result<(String, String, String), ApiError> {
    let name = validate_project_folder_name(raw_name)?;
    if trusted.is_empty() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "trusted_root_required",
            "trusted_dir_projects must be configured to create a project directory",
        ));
    }
    let canon_roots: Vec<std::path::PathBuf> = trusted
        .iter()
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .filter(|p| p.is_dir())
        .collect();
    if canon_roots.is_empty() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "trusted_root_required",
            "no accessible trusted root directory is available",
        ));
    }

    let target_root = match requested_root.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_root) => {
            let req_canon = std::fs::canonicalize(raw_root).map_err(|_| {
                ApiError::new(
                    StatusCode::FORBIDDEN,
                    "untrusted_project_dir",
                    "requested root is outside trusted_dir_projects",
                )
            })?;
            if let Some(exact) = canon_roots.iter().find(|r| **r == req_canon) {
                exact.clone()
            } else if canon_roots.iter().any(|r| req_canon.starts_with(r)) {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "not_trusted_root",
                    "project directories can only be created directly under a trusted root directory",
                ));
            } else {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "untrusted_project_dir",
                    "requested root is outside trusted_dir_projects",
                ));
            }
        }
        None => {
            if canon_roots.len() == 1 {
                canon_roots[0].clone()
            } else {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "trusted_root_ambiguous",
                    "multiple trusted roots are configured; select a trusted root directory first",
                ));
            }
        }
    };

    let candidate = target_root.join(&name);
    if candidate.parent() != Some(target_root.as_path()) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_folder_name",
            "folder must be a direct child of the trusted root",
        ));
    }

    std::fs::create_dir(&candidate).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => ApiError::new(
            StatusCode::CONFLICT,
            "folder_already_exists",
            "a folder or file with that name already exists in the trusted root",
        ),
        std::io::ErrorKind::PermissionDenied => ApiError::new(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "permission denied when creating folder in trusted root",
        ),
        _ => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "io_error",
            "failed to create project folder",
        ),
    })?;

    let canon_created = std::fs::canonicalize(&candidate).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "io_error",
            "failed to resolve created project folder",
        )
    })?;
    if !canon_created.starts_with(&target_root)
        || canon_created.parent() != Some(target_root.as_path())
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "untrusted_project_dir",
            "created path escaped trusted root boundary",
        ));
    }

    Ok((
        name,
        canon_created.to_string_lossy().into_owned(),
        target_root.to_string_lossy().into_owned(),
    ))
}

pub(super) fn default_home_dir() -> std::path::PathBuf {
    if let Ok(h) = std::env::var("HOME")
        && !h.trim().is_empty()
    {
        return std::path::PathBuf::from(h);
    }
    if let Ok(h) = std::env::var("USERPROFILE")
        && !h.trim().is_empty()
    {
        return std::path::PathBuf::from(h);
    }
    std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."))
}

pub(super) fn browse_dirs(
    trusted: &[std::path::PathBuf],
    requested: &str,
) -> Result<Value, ApiError> {
    let restricted = !trusted.is_empty();
    let canon_roots: Vec<std::path::PathBuf> = trusted
        .iter()
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .filter(|p| p.is_dir())
        .collect();

    // When restricted and path is empty, show the trusted roots (or go straight in if only 1).
    if restricted && requested.is_empty() {
        if canon_roots.len() == 1 {
            return list_single_dir(&canon_roots[0], &canon_roots, true);
        }
        let entries: Vec<Value> = canon_roots
            .iter()
            .map(|p| {
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| p.to_string_lossy().into_owned());
                json!({
                    "name": name,
                    "path": p.to_string_lossy(),
                    "hidden": false,
                })
            })
            .collect();
        return Ok(json!({
            "current": "",
            "parent": Value::Null,
            "restricted": true,
            "roots": canon_roots.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
            "entries": entries,
            "truncated": false,
        }));
    }

    let target = if requested.is_empty() {
        let home = default_home_dir();
        std::fs::canonicalize(&home).unwrap_or(home)
    } else {
        let p = std::path::Path::new(requested);
        if restricted {
            mcp_studio_core::policy::validate_project_dir(p, trusted).map_err(|_| {
                ApiError::new(
                    StatusCode::FORBIDDEN,
                    "untrusted_project_dir",
                    "directory is outside trusted_dir_projects",
                )
            })?
        } else {
            let c = std::fs::canonicalize(p).map_err(|_| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "directory not found")
            })?;
            if !c.is_dir() {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_project_dir",
                    "path is not a directory",
                ));
            }
            c
        }
    };

    list_single_dir(&target, &canon_roots, restricted)
}

fn list_single_dir(
    dir: &std::path::Path,
    canon_roots: &[std::path::PathBuf],
    restricted: bool,
) -> Result<Value, ApiError> {
    let rd = std::fs::read_dir(dir).map_err(|_| {
        ApiError::new(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "cannot read directory contents",
        )
    })?;

    let mut dirs: Vec<(bool, String, String)> = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        // Check whether it is a directory (skip broken entries/symlinks).
        let is_dir = std::fs::metadata(&path)
            .map(|m| m.is_dir())
            .unwrap_or(false);
        if !is_dir {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let hidden = name.starts_with('.');
        let canon = std::fs::canonicalize(&path).unwrap_or(path);
        if restricted && !canon_roots.iter().any(|r| canon.starts_with(r)) {
            continue;
        }
        dirs.push((hidden, name, canon.to_string_lossy().into_owned()));
    }

    dirs.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.to_ascii_lowercase().cmp(&b.1.to_ascii_lowercase()))
    });
    let truncated = dirs.len() > MAX_BROWSE_ENTRIES;
    dirs.truncate(MAX_BROWSE_ENTRIES);

    let parent: Option<String> = dir.parent().and_then(|p| {
        if restricted {
            if canon_roots.iter().any(|r| p.starts_with(r)) {
                Some(p.to_string_lossy().into_owned())
            } else if canon_roots.len() > 1 {
                Some(String::new())
            } else {
                None
            }
        } else {
            Some(p.to_string_lossy().into_owned())
        }
    });

    let entries: Vec<Value> = dirs
        .into_iter()
        .map(|(hidden, name, path)| {
            json!({
                "name": name,
                "path": path,
                "hidden": hidden,
            })
        })
        .collect();

    Ok(json!({
        "current": dir.to_string_lossy(),
        "parent": parent,
        "restricted": restricted,
        "roots": canon_roots.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
        "entries": entries,
        "truncated": truncated,
    }))
}
