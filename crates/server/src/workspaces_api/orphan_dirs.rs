//! Orphan project directory discovery and double-confirmed deletion under `trusted_dir_projects`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::control::{ApiError, ApiJson, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use crate::logging::{Logger, field};
use mcp_studio_storage::workspaces;

const MAX_ORPHAN_ENTRIES: usize = 250;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrphanDirEntry {
    pub name: String,
    pub path: String,
    pub root: String,
    pub modified_at_ms: i64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteOrphanDirBody {
    pub path: String,
    pub confirm_name: String,
    pub acknowledged: bool,
}

fn dir_modified_at_ms(meta: &fs::Metadata, path: &Path, logger: &Logger) -> i64 {
    let modified = match meta.modified() {
        Ok(t) => t,
        Err(e) => {
            logger.warn(
                "failed to read orphan directory modification time",
                &[
                    field("path", &path.to_string_lossy()),
                    field("error", &e.to_string()),
                ],
            );
            return 0;
        }
    };
    match modified.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis().min(i64::MAX as u128) as i64,
        Err(e) => {
            logger.warn(
                "orphan directory modification time precedes UNIX epoch",
                &[
                    field("path", &path.to_string_lossy()),
                    field("error", &e.to_string()),
                ],
            );
            0
        }
    }
}

fn canonicalize_active_dirs(raw_dirs: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(raw_dirs.len());
    for raw in raw_dirs {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let p = PathBuf::from(trimmed);
        out.push(fs::canonicalize(&p).unwrap_or(p));
    }
    out
}

fn overlaps_active_workspace(candidate: &Path, active_dirs: &[PathBuf]) -> bool {
    active_dirs.iter().any(|ws_dir| {
        ws_dir == candidate || ws_dir.starts_with(candidate) || candidate.starts_with(ws_dir)
    })
}

fn canonical_trusted_roots(trusted_roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for root in trusted_roots {
        let Ok(meta) = fs::symlink_metadata(root) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if let Ok(canon) = fs::canonicalize(root)
            && !roots.iter().any(|existing| existing == &canon)
        {
            roots.push(canon);
        }
    }
    roots
}

fn load_active_workspace_dirs(state: &SharedState) -> Result<Vec<String>, ApiError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    let list = workspaces::list(conn.conn()).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "database error",
        )
    })?;
    Ok(list.into_iter().map(|ws| ws.project_dir).collect())
}

pub(super) fn list_orphan_project_dirs(
    trusted_roots: &[PathBuf],
    raw_active_dirs: &[String],
    logger: &Logger,
) -> Result<(Vec<OrphanDirEntry>, Vec<String>), ApiError> {
    let roots = canonical_trusted_roots(trusted_roots);
    let active_dirs = canonicalize_active_dirs(raw_active_dirs);
    let mut entries = Vec::new();

    for root in &roots {
        let read_dir = fs::read_dir(root).map_err(|e| {
            ApiError::owned(
                StatusCode::INTERNAL_SERVER_ERROR,
                "io_error",
                format!("failed to read trusted root '{}': {e}", root.display()),
            )
        })?;
        for item in read_dir {
            let Ok(entry) = item else {
                continue;
            };
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let Ok(canon) = fs::canonicalize(&path) else {
                continue;
            };
            if canon == *root || canon.parent() != Some(root.as_path()) || !canon.starts_with(root)
            {
                continue;
            }
            if overlaps_active_workspace(&canon, &active_dirs) {
                continue;
            }
            entries.push(OrphanDirEntry {
                name: name.to_string(),
                path: canon.to_string_lossy().into_owned(),
                root: root.to_string_lossy().into_owned(),
                modified_at_ms: dir_modified_at_ms(&meta, &canon, logger),
            });
        }
    }

    entries.sort_by(|a, b| a.root.cmp(&b.root).then_with(|| a.name.cmp(&b.name)));
    entries.truncate(MAX_ORPHAN_ENTRIES);
    let root_strings = roots
        .into_iter()
        .map(|r| r.to_string_lossy().into_owned())
        .collect();
    Ok((entries, root_strings))
}

pub(super) fn delete_orphan_project_dir(
    trusted_roots: &[PathBuf],
    raw_active_dirs: &[String],
    body: &DeleteOrphanDirBody,
    logger: &Logger,
) -> Result<OrphanDirEntry, ApiError> {
    if !body.acknowledged {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "acknowledgment_required",
            "final permanent-deletion acknowledgment is required",
        ));
    }
    let raw_path = body.path.trim();
    if raw_path.is_empty() || raw_path.contains('\0') {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_path",
            "path must be a non-empty directory path",
        ));
    }
    let roots = canonical_trusted_roots(trusted_roots);
    if roots.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "trusted_roots_missing",
            "trusted_dir_projects must be configured to delete orphan directories",
        ));
    }

    let target = Path::new(raw_path);
    let meta = fs::symlink_metadata(target).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "orphan directory does not exist",
            )
        } else {
            ApiError::owned(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_path",
                format!("failed to inspect directory: {e}"),
            )
        }
    })?;
    if meta.file_type().is_symlink() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "symlink_forbidden",
            "refusing to delete symlink target",
        ));
    }
    if !meta.is_dir() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "not_a_directory",
            "target path is not a directory",
        ));
    }

    let canon_target = fs::canonicalize(target).map_err(|e| {
        ApiError::owned(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_path",
            format!("failed to resolve directory: {e}"),
        )
    })?;
    let Some(matched_root) = roots.iter().find(|root| {
        canon_target != **root
            && canon_target.parent() == Some(root.as_path())
            && canon_target.starts_with(root)
    }) else {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "outside_trusted_root",
            "target must be a direct subdirectory inside a configured trusted_dir_projects root",
        ));
    };

    let Some(name) = canon_target.file_name().and_then(|n| n.to_str()) else {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_path",
            "directory name is not valid UTF-8",
        ));
    };
    if name.starts_with('.') {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_path",
            "hidden dot-prefixed directories cannot be deleted here",
        ));
    }
    if body.confirm_name.trim() != name {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "confirm_name_mismatch",
            "confirm_name must exactly match the directory name",
        ));
    }

    let active_dirs = canonicalize_active_dirs(raw_active_dirs);
    if overlaps_active_workspace(&canon_target, &active_dirs) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "directory_in_use",
            "directory is still referenced by (or overlaps with) an active workspace",
        ));
    }

    let deleted = OrphanDirEntry {
        name: name.to_string(),
        path: canon_target.to_string_lossy().into_owned(),
        root: matched_root.to_string_lossy().into_owned(),
        modified_at_ms: dir_modified_at_ms(&meta, &canon_target, logger),
    };

    fs::remove_dir_all(&canon_target).map_err(|e| {
        ApiError::owned(
            StatusCode::INTERNAL_SERVER_ERROR,
            "io_error",
            format!("failed to delete orphan directory: {e}"),
        )
    })?;
    Ok(deleted)
}

/// `GET /api/v1/workspaces/orphan-dirs` — list direct subdirectories under `trusted_dir_projects`
/// not attached to any active workspace.
pub async fn workspaces_orphan_dirs_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let trusted_roots = state.runtime.trusted_dir_projects.clone();
    let active_dirs = load_active_workspace_dirs(&state)?;
    let configured = !trusted_roots.is_empty();

    let logger = state.control.logger.clone();
    let (items, roots) = tokio::task::spawn_blocking(move || {
        list_orphan_project_dirs(&trusted_roots, &active_dirs, &logger)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to scan orphan directories",
        )
    })??;

    Ok(Json(json!({
        "data": {
            "trusted_roots_configured": configured,
            "trusted_roots": roots,
            "items": items,
        }
    }))
    .into_response())
}

/// `DELETE /api/v1/workspaces/orphan-dirs` — permanently remove one orphan directory after
/// CSRF check, typed name match, final acknowledgment, trusted-root check, and SQLite re-check.
pub async fn workspaces_orphan_dirs_delete(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<DeleteOrphanDirBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let uid = auth.user_id.to_string();

    let trusted_roots = state.runtime.trusted_dir_projects.clone();
    let active_dirs = load_active_workspace_dirs(&state)?;

    let logger = state.control.logger.clone();
    let deleted = tokio::task::spawn_blocking(move || {
        delete_orphan_project_dir(&trusted_roots, &active_dirs, &body, &logger)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to delete orphan directory",
        )
    })??;

    let meta = json!({
        "actor_user_id": auth.user_id,
        "name": deleted.name,
        "path": deleted.path,
        "root": deleted.root,
    })
    .to_string();
    let conn = mcp_studio_core::lock(&state.runtime.db);
    if let Err(e) = mcp_studio_storage::tickets::audit(
        conn.conn(),
        "user",
        Some(&uid),
        "workspace.orphan_dir_deleted",
        None,
        Some("orphan_dir"),
        Some(&deleted.path),
        &meta,
        now,
    ) {
        state
            .runtime
            .metrics
            .persist_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        state.control.logger.warn(
            "failed to write workspace.orphan_dir_deleted audit row",
            &[field("error", &e.to_string())],
        );
    }

    Ok(Json(json!({ "data": deleted })).into_response())
}
