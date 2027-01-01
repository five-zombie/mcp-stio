//! Control plane system info, settings, backup/restore (F18), and
//! cross-machine replication (F21) endpoints.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use crate::VERSION;
use crate::http::SharedState;

use super::{ApiError, ApiJson, audit_conn_target, now_ms, require_csrf, session_from};

// ---------------------------------------------------------------- system info

pub(super) async fn system_info(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let schema_version = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        match conn.query_int("SELECT COALESCE(MAX(version), 0) FROM schema_migrations;") {
            Ok(Some(v)) => v.max(0) as u32,
            Ok(None) => 0,
            Err(e) => {
                state.control.logger.warn(
                    "failed querying schema_version for system/info",
                    &[crate::logging::field("error", &e.to_string())],
                );
                return Err(ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "failed to query database schema version",
                ));
            }
        }
    };
    let max_schema_version = mcp_studio_storage::db::MIGRATIONS
        .last()
        .map_or(0, |m| m.version);
    let update_status = super::updates::cached_update_status_summary(&state, now);
    Ok(Json(json!({
        "data": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "version": VERSION,
            "uptime_ms": now.saturating_sub(state.control.started_at_ms),
            "tls": state.control.tls_mode.label(),
            "schema_epoch": mcp_studio_storage::db::SCHEMA_EPOCH,
            "schema_version": schema_version,
            "max_schema_version": max_schema_version,
            "release_repo": mcp_studio_core::versioning::DEFAULT_RELEASE_REPO,
            "update_status": update_status,
        }
    }))
    .into_response())
}

pub(super) async fn system_settings(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    Ok(Json(json!({ "data": { "instance": state.control.instance.to_json() } })).into_response())
}

fn valid_backup_bundle_name(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 64
        || s == "."
        || s == ".."
        || s.contains("..")
        || s.contains('/')
        || s.contains('\\')
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    Some(s.to_string())
}

fn map_backup_err(e: &mcp_studio_storage::db::BackupError) -> ApiError {
    use mcp_studio_storage::db::BackupError;
    match e {
        BackupError::InvalidPath(_) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_path",
            "invalid backup bundle name",
        ),
        BackupError::TargetExists(_) => ApiError::new(
            StatusCode::CONFLICT,
            "backup_exists",
            "backup bundle already exists",
        ),
        BackupError::MissingFile(_) => ApiError::new(
            StatusCode::NOT_FOUND,
            "backup_not_found",
            "backup bundle or required file not found",
        ),
        BackupError::InvalidManifest(_) | BackupError::UnsupportedFormatVersion(_) => {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_backup",
                "invalid or unsupported backup manifest",
            )
        }
        BackupError::SchemaEpochMismatch { .. } | BackupError::SchemaVersionUnsupported { .. } => {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "schema_mismatch",
                "backup schema epoch or version is incompatible",
            )
        }
        BackupError::ChecksumMismatch { .. } | BackupError::CorruptSnapshot(_) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "corrupt_backup",
            "backup snapshot checksum or integrity check failed",
        ),
        BackupError::KeyVersionMismatch { .. } | BackupError::MasterKeyMismatch => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "key_mismatch",
            "master key or key_version does not match backup",
        ),
        BackupError::Io(_) | BackupError::Sqlite(_) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "backup_failed",
            "backup or restore operation failed",
        ),
    }
}

#[derive(Deserialize, Default)]
pub(super) struct SystemBackupBody {
    #[serde(default)]
    name: Option<String>,
}

pub(super) async fn system_backup(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<SystemBackupBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let name = match body.name.as_deref() {
        Some(raw) if !raw.trim().is_empty() => valid_backup_bundle_name(raw).ok_or_else(|| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_path",
                "backup bundle name must be 1..64 safe filename characters without path separators",
            )
        })?,
        _ => format!("backup-{now}"),
    };

    let backups_root = std::path::PathBuf::from(&state.control.instance.data_dir).join("backups");
    let bundle_dir = backups_root.join(&name);
    let non_secret_cfg = state.control.instance.to_json();

    let rep = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let rep =
            mcp_studio_storage::db::create_backup_bundle(&conn, &bundle_dir, non_secret_cfg, now)
                .map_err(|e| map_backup_err(&e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "system.backup.create",
            Some("system"),
            Some(&name),
            now,
        );
        rep
    };

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "data": {
                "name": name,
                "bundle_dir": rep.bundle_dir.to_string_lossy(),
                "manifest": rep.manifest,
            }
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
pub(super) struct SystemRestoreBody {
    name: String,
}

pub(super) async fn system_restore(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<SystemRestoreBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let name = valid_backup_bundle_name(&body.name).ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_path",
            "backup bundle name must be 1..64 safe filename characters without path separators",
        )
    })?;

    let backups_root = std::path::PathBuf::from(&state.control.instance.data_dir).join("backups");
    let bundle_dir = backups_root.join(&name);

    let rep = {
        let mut conn = mcp_studio_core::lock(&state.runtime.db);
        let expected_kv = Some(
            mcp_studio_storage::secrets::current_key_version(conn.conn()).map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to read current key_version before restore",
                )
            })?,
        );
        let rep = mcp_studio_storage::db::restore_backup_bundle(
            &mut conn,
            &bundle_dir,
            expected_kv,
            Some(&state.runtime.master_key.key),
            Some(&backups_root),
            now,
        )
        .map_err(|e| map_backup_err(&e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "system.backup.restore",
            Some("system"),
            Some(&name),
            now,
        );
        rep
    };

    Ok(Json(json!({
        "data": {
            "name": name,
            "manifest": rep.manifest,
            "verified_secrets": rep.verified_secrets,
            "pre_restore_backup": rep.pre_restore_backup,
        }
    }))
    .into_response())
}

// ---------------------------------------------------------------- F21 (T-21.2) cross-machine replication

fn map_replication_err(e: &mcp_studio_storage::replication::ReplicationError) -> ApiError {
    use mcp_studio_storage::replication::ReplicationError as E;
    match e {
        E::InvalidSyncKey(_) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_sync_key",
            "sync_key must be at least 8 characters",
        ),
        E::InvalidEnvelope(_) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_replication_bundle",
            "replication envelope is invalid or corrupted",
        ),
        E::UnsupportedFormat { .. } | E::SchemaEpochMismatch { .. } => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "incompatible_replication_bundle",
            "replication bundle format or schema_epoch is incompatible",
        ),
        E::AuthFailed => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "replication_auth_failed",
            "replication decryption failed: wrong sync_key or tampered envelope",
        ),
        E::ConflictAborted(_) => ApiError::new(
            StatusCode::CONFLICT,
            "replication_conflict",
            "replication aborted due to conflict(s) under abort_on_conflict strategy",
        ),
        E::Db(_) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "replication database operation failed",
        ),
    }
}

#[derive(Deserialize)]
pub(super) struct ReplicationExportBody {
    sync_key: String,
    #[serde(default)]
    source_machine_id: Option<String>,
    #[serde(default)]
    since_ts: i64,
}

pub(super) async fn system_replication_export(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<ReplicationExportBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let machine_id = body
        .source_machine_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("mcp-studio-{}", state.control.instance.control_plane_port));

    let (envelope, summary) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let res = mcp_studio_storage::replication::export_replication(
            conn.conn(),
            &body.sync_key,
            &machine_id,
            body.since_ts.max(0),
            now,
        )
        .map_err(|e| map_replication_err(&e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "system.replication.export",
            Some("system"),
            Some(&machine_id),
            now,
        );
        res
    };

    Ok(Json(json!({
        "data": {
            "envelope": envelope,
            "summary": summary,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
pub(super) struct ReplicationPreviewBody {
    sync_key: String,
    envelope: mcp_studio_storage::replication::ReplicationEnvelope,
}

pub(super) async fn system_replication_preview(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<ReplicationPreviewBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let report = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::replication::preview_replication(
            conn.conn(),
            &body.envelope,
            &body.sync_key,
        )
        .map_err(|e| map_replication_err(&e))?
    };

    Ok(Json(json!({ "data": { "report": report } })).into_response())
}

#[derive(Deserialize)]
pub(super) struct ReplicationApplyBody {
    sync_key: String,
    envelope: mcp_studio_storage::replication::ReplicationEnvelope,
    #[serde(default)]
    strategy: Option<String>,
}

pub(super) async fn system_replication_apply(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<ReplicationApplyBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let strategy = match body.strategy.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            mcp_studio_storage::replication::ConflictStrategy::parse(raw).ok_or_else(|| {
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_strategy",
                    "strategy must be preview, prefer_local, prefer_remote, or abort_on_conflict",
                )
            })?
        }
        _ => mcp_studio_storage::replication::ConflictStrategy::AbortOnConflict,
    };

    let report = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let rep = mcp_studio_storage::replication::apply_replication(
            conn.conn(),
            &body.envelope,
            &body.sync_key,
            strategy,
            now,
        )
        .map_err(|e| map_replication_err(&e))?;
        if rep.applied {
            let uid_s = auth.user_id.to_string();
            audit_conn_target(
                &state.control.logger,
                conn.conn(),
                "user",
                Some(&uid_s),
                "system.replication.apply",
                Some("system"),
                Some(&rep.source_machine_id),
                now,
            );
        }
        rep
    };
    if report.applied {
        state.runtime.invalidate_all_workspace_meta();
        state.runtime.clear_all_workspace_counters();
    }

    Ok(Json(json!({ "data": { "report": report } })).into_response())
}
