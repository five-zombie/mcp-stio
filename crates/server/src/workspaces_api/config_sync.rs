//! Workspace config-as-code (`mcp-studio.workspace.json`) diff, export, and apply.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::control::{ApiError, audit_conn_target, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use mcp_studio_storage::workspaces::{self, Workspace, WorkspaceError, WorkspacePatch};

use super::crud::{
    contains_forbidden_secret_key, default_knowledge_dir, default_mcp_version,
    default_symbol_source, default_tool_list_mode,
};
use super::{map_ws_err, workspace_detail_json};

pub const WORKSPACE_CONFIG_FILENAME: &str = "mcp-studio.workspace.json";
pub const WORKSPACE_CONFIG_FORMAT_VERSION: u32 = 1;

fn default_ws_config_version() -> u32 {
    WORKSPACE_CONFIG_FORMAT_VERSION
}
fn default_ws_config_cors() -> Value {
    json!({ "mode": "auto" })
}
fn default_ws_config_obj() -> Value {
    json!({})
}

/// Unified declarative workspace gate toggles (`T-43.7` / `T-44.7` / `T-44.8`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct WorkspaceGatesConfig {
    #[serde(default)]
    pub srp_gate: mcp_studio_core::srp::SrpGateMode,
    #[serde(default)]
    pub auto_git_commit: bool,
}

/// Declarative, non-secret workspace configuration stored in `<project_dir>/mcp-studio.workspace.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkspaceConfigFile {
    #[serde(default = "default_ws_config_version")]
    pub format_version: u32,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub mcp_name: String,
    #[serde(default = "default_mcp_version")]
    pub mcp_version: String,
    #[serde(default)]
    pub mcp_instructions: String,
    #[serde(default = "default_symbol_source")]
    pub symbol_source: String,
    #[serde(default)]
    pub require_plan_approval: bool,
    #[serde(default = "default_knowledge_dir")]
    pub knowledge_dir: String,
    #[serde(default = "default_tool_list_mode")]
    pub tool_list_mode: String,
    #[serde(default)]
    pub gates: WorkspaceGatesConfig,
    #[serde(default)]
    pub ignored_paths: Vec<String>,
    #[serde(default = "default_ws_config_cors")]
    pub cors: Value,
    #[serde(default = "default_ws_config_obj")]
    pub response_headers: Value,
    #[serde(default)]
    pub require_headers: Vec<String>,
    #[serde(default)]
    pub policy_dsl: mcp_studio_core::policy::PolicyRuleSet,
    #[serde(default)]
    pub quotas: mcp_studio_core::policy::WorkspaceQuotaConfig,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ConfigSyncDiffEntry {
    pub field: String,
    pub current: Value,
    pub incoming: Value,
}

pub fn build_workspace_config_file(
    conn: &rusqlite::Connection,
    workspace_id: &str,
) -> Result<WorkspaceConfigFile, WorkspaceError> {
    let ws = workspaces::get(conn, workspace_id)
        .map_err(|e| WorkspaceError::Db(e.to_string()))?
        .ok_or(WorkspaceError::NotFound)?;
    let (srp_gate, auto_git_commit, _) =
        super::read_workspace_gate_snapshot(&ws.project_dir, &ws.knowledge_dir);
    let bundle = workspaces::export_portable_bundle(conn, workspace_id)?;
    Ok(WorkspaceConfigFile {
        format_version: WORKSPACE_CONFIG_FORMAT_VERSION,
        title: bundle.title,
        description: bundle.description,
        mcp_name: bundle.mcp_name,
        mcp_version: bundle.mcp_version,
        mcp_instructions: bundle.mcp_instructions,
        symbol_source: bundle.symbol_source,
        require_plan_approval: bundle.require_plan_approval,
        knowledge_dir: bundle.knowledge_dir,
        tool_list_mode: bundle.tool_list_mode,
        gates: WorkspaceGatesConfig {
            srp_gate,
            auto_git_commit,
        },
        ignored_paths: bundle.ignored_paths,
        cors: bundle.cors,
        response_headers: bundle.response_headers,
        require_headers: bundle.require_headers,
        policy_dsl: bundle.policy_dsl,
        quotas: bundle.quotas,
    })
}

pub fn compute_config_sync_diff(
    current: &WorkspaceConfigFile,
    incoming: &WorkspaceConfigFile,
) -> Vec<ConfigSyncDiffEntry> {
    let cur = serde_json::to_value(current).unwrap_or_else(|_| json!({}));
    let inc = serde_json::to_value(incoming).unwrap_or_else(|_| json!({}));
    let fields = [
        "format_version",
        "title",
        "description",
        "mcp_name",
        "mcp_version",
        "mcp_instructions",
        "symbol_source",
        "require_plan_approval",
        "knowledge_dir",
        "tool_list_mode",
        "gates",
        "ignored_paths",
        "cors",
        "response_headers",
        "require_headers",
        "policy_dsl",
        "quotas",
    ];
    let mut changes = Vec::new();
    for field in fields {
        let c = cur.get(field).cloned().unwrap_or(Value::Null);
        let i = inc.get(field).cloned().unwrap_or(Value::Null);
        if c != i {
            changes.push(ConfigSyncDiffEntry {
                field: field.to_string(),
                current: c,
                incoming: i,
            });
        }
    }
    changes
}

pub fn resolve_workspace_config_file_path(
    project_dir: &str,
    trusted_dirs: &[std::path::PathBuf],
) -> Result<std::path::PathBuf, ApiError> {
    let trimmed = project_dir.trim();
    if trimmed.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_project_dir",
            "workspace has no project_dir configured",
        ));
    }
    let p = std::path::Path::new(trimmed);
    let canon_dir = if !trusted_dirs.is_empty() {
        mcp_studio_core::policy::validate_project_dir(p, trusted_dirs).map_err(|_| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "untrusted_project_dir",
                "project_dir invalid or outside trusted_dir_projects",
            )
        })?
    } else {
        let c = std::fs::canonicalize(p).map_err(|_| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_project_dir",
                "project_dir does not exist or is not accessible",
            )
        })?;
        if !c.is_dir() {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_project_dir",
                "project_dir is not a directory",
            ));
        }
        c
    };

    let target = canon_dir.join(WORKSPACE_CONFIG_FILENAME);
    if let Ok(meta) = std::fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "symlink_escape",
                "mcp-studio.workspace.json must not be a symlink",
            ));
        }
        if !meta.is_file() {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config_file",
                "mcp-studio.workspace.json must be a regular file",
            ));
        }
        let canon_target = std::fs::canonicalize(&target).map_err(|_| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config_file",
                "failed to canonicalize mcp-studio.workspace.json",
            )
        })?;
        if !canon_target.starts_with(&canon_dir) {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "symlink_escape",
                "mcp-studio.workspace.json resolves outside project_dir",
            ));
        }
    }
    Ok(target)
}

pub fn read_workspace_config_from_disk(
    target: &std::path::Path,
) -> Result<WorkspaceConfigFile, ApiError> {
    if !target.exists() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "config_file_not_found",
            "mcp-studio.workspace.json not found in project_dir",
        ));
    }
    let raw_text = std::fs::read_to_string(target).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config_file",
            "failed to read mcp-studio.workspace.json",
        )
    })?;
    let raw_val: Value = serde_json::from_str(&raw_text).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config_file",
            "mcp-studio.workspace.json is not valid JSON",
        )
    })?;
    if !raw_val.is_object() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config_file",
            "mcp-studio.workspace.json must be a JSON object",
        ));
    }
    if contains_forbidden_secret_key(&raw_val) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "secret_field_forbidden",
            "mcp-studio.workspace.json must not contain secret, token, password, or key fields",
        ));
    }
    let cfg: WorkspaceConfigFile = serde_json::from_value(raw_val).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config_file",
            "mcp-studio.workspace.json does not match workspace config schema",
        )
    })?;
    if cfg.format_version != WORKSPACE_CONFIG_FORMAT_VERSION {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config_file",
            "unsupported mcp-studio.workspace.json format_version",
        ));
    }
    cfg.policy_dsl.validate().map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_policy",
            "mcp-studio.workspace.json contains an invalid policy_dsl",
        )
    })?;
    if !workspaces::valid_tool_list_mode(cfg.tool_list_mode.trim()) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config_file",
            "mcp-studio.workspace.json tool_list_mode must be 'grouped' or 'flat'",
        ));
    }
    if !cfg.cors.is_object() || !cfg.response_headers.is_object() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config_file",
            "cors and response_headers must be JSON objects",
        ));
    }
    Ok(cfg)
}

pub fn export_workspace_config_to_disk(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    trusted_dirs: &[std::path::PathBuf],
) -> Result<(std::path::PathBuf, WorkspaceConfigFile), ApiError> {
    let ws = workspaces::get(conn, workspace_id)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "database error",
            )
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found"))?;
    let target = resolve_workspace_config_file_path(&ws.project_dir, trusted_dirs)?;
    let cfg = build_workspace_config_file(conn, &ws.id).map_err(map_ws_err)?;
    let val = serde_json::to_value(&cfg).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to serialize workspace config",
        )
    })?;
    if contains_forbidden_secret_key(&val) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "secret_field_forbidden",
            "workspace config contains forbidden secret keys and cannot be exported",
        ));
    }
    let mut rendered = serde_json::to_string_pretty(&cfg).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to format workspace config JSON",
        )
    })?;
    rendered.push('\n');

    let tmp_name = format!(".{WORKSPACE_CONFIG_FILENAME}.tmp.{}", std::process::id());
    let tmp_path = target
        .parent()
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| std::path::PathBuf::from(&tmp_name));
    std::fs::write(&tmp_path, rendered.as_bytes()).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "io_error",
            "failed to write temporary workspace config file",
        )
    })?;
    if let Err(_e) = std::fs::rename(&tmp_path, &target) {
        // Best-effort cleanup of temp file before returning the I/O error.
        mcp_studio_core::remove_temp_file(&tmp_path);
        return Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "io_error",
            "failed to replace mcp-studio.workspace.json",
        ));
    }
    Ok((target, cfg))
}

pub fn apply_workspace_config_from_disk(
    conn: &rusqlite::Connection,
    workspace_id: &str,
    trusted_dirs: &[std::path::PathBuf],
    now: i64,
) -> Result<(std::path::PathBuf, Vec<ConfigSyncDiffEntry>, Workspace), ApiError> {
    let ws = workspaces::get(conn, workspace_id)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "database error",
            )
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found"))?;
    let target = resolve_workspace_config_file_path(&ws.project_dir, trusted_dirs)?;
    let incoming = read_workspace_config_from_disk(&target)?;
    let current = build_workspace_config_file(conn, &ws.id).map_err(map_ws_err)?;
    let changes = compute_config_sync_diff(&current, &incoming);

    let ignored_json =
        serde_json::to_string(&incoming.ignored_paths).unwrap_or_else(|_| "[]".into());
    let patch = WorkspacePatch {
        title: Some(incoming.title.clone()),
        description: Some(incoming.description.clone()),
        mcp_name: Some(incoming.mcp_name.clone()),
        mcp_version: Some(incoming.mcp_version.clone()),
        mcp_instructions: Some(incoming.mcp_instructions.clone()),
        symbol_source: Some(incoming.symbol_source.clone()),
        ignored_paths_json: Some(ignored_json),
        require_plan_approval: Some(incoming.require_plan_approval),
        knowledge_dir: Some(incoming.knowledge_dir.clone()),
        tool_list_mode: Some(incoming.tool_list_mode.clone()),
        ..Default::default()
    };
    workspaces::update(conn, &ws.id, &patch, now).map_err(map_ws_err)?;

    let resp_json =
        serde_json::to_string(&incoming.response_headers).unwrap_or_else(|_| "{}".into());
    let req_json = serde_json::to_string(&incoming.require_headers).unwrap_or_else(|_| "[]".into());
    let cors_json =
        serde_json::to_string(&incoming.cors).unwrap_or_else(|_| r#"{"mode":"auto"}"#.into());
    let policy_json = serde_json::to_string(&incoming.policy_dsl)
        .unwrap_or_else(|_| workspaces::DEFAULT_POLICY_DSL_JSON.into());

    workspaces::set_headers(conn, &ws.id, Some(&resp_json), Some(&req_json), now).map_err(
        |_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "database error",
            )
        },
    )?;
    workspaces::set_cors(conn, &ws.id, &cors_json, now).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "database error",
        )
    })?;
    workspaces::set_policy_dsl(conn, &ws.id, &policy_json, now).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "database error",
        )
    })?;
    workspaces::set_quotas(conn, &ws.id, &incoming.quotas, now).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "database error",
        )
    })?;

    let updated = workspaces::get(conn, &ws.id)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "database error",
            )
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found"))?;

    let srp_changed = current.gates.srp_gate != incoming.gates.srp_gate;
    let auto_git_changed = current.gates.auto_git_commit != incoming.gates.auto_git_commit;
    if srp_changed || auto_git_changed {
        let (prev_mode, prev_auto_git) = super::persist_workspace_gate_updates(
            &updated.project_dir,
            &updated.knowledge_dir,
            srp_changed.then_some(incoming.gates.srp_gate),
            auto_git_changed.then_some(incoming.gates.auto_git_commit),
            now,
        )?;
        if srp_changed {
            let meta = json!({
                "source": "config_sync",
                "field": "srp_gate",
                "before": prev_mode.as_str(),
                "after": incoming.gates.srp_gate.as_str(),
            })
            .to_string();
            mcp_studio_storage::tickets::audit(
                conn,
                "system",
                None,
                "workspace.gates_updated",
                Some(&updated.id),
                Some("workspace"),
                Some(&updated.id),
                &meta,
                now,
            )
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to audit workspace.gates_updated",
                )
            })?;
        }
        if auto_git_changed {
            let meta = json!({
                "source": "config_sync",
                "field": "auto_git_commit",
                "before": prev_auto_git,
                "after": incoming.gates.auto_git_commit,
            })
            .to_string();
            mcp_studio_storage::tickets::audit(
                conn,
                "system",
                None,
                "workspace.gates_updated",
                Some(&updated.id),
                Some("workspace"),
                Some(&updated.id),
                &meta,
                now,
            )
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to audit workspace.gates_updated",
                )
            })?;
        }
    }

    Ok((target, changes, updated))
}

/// `GET /api/v1/workspaces/{id}/config-sync/diff` — deterministic diff preview between DB and `mcp-studio.workspace.json`.
pub async fn workspaces_config_sync_diff(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;

    let (ws, current) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ws = workspaces::get(conn.conn(), &id)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "database error",
                )
            })?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found")
            })?;
        let current = build_workspace_config_file(conn.conn(), &ws.id).map_err(map_ws_err)?;
        (ws, current)
    };

    let target =
        resolve_workspace_config_file_path(&ws.project_dir, &state.runtime.trusted_dir_projects)?;
    if !target.exists() {
        return Ok(Json(json!({
            "data": {
                "file_path": target.to_string_lossy(),
                "file_exists": false,
                "in_sync": false,
                "current": current,
                "incoming": Value::Null,
                "changes": [],
            }
        }))
        .into_response());
    }

    let incoming = read_workspace_config_from_disk(&target)?;
    let changes = compute_config_sync_diff(&current, &incoming);
    Ok(Json(json!({
        "data": {
            "file_path": target.to_string_lossy(),
            "file_exists": true,
            "in_sync": changes.is_empty(),
            "current": current,
            "incoming": incoming,
            "changes": changes,
        }
    }))
    .into_response())
}

/// `POST /api/v1/workspaces/{id}/config-sync/export` — write `<project_dir>/mcp-studio.workspace.json` without secrets.
pub async fn workspaces_config_sync_export(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let (target, cfg) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let res =
            export_workspace_config_to_disk(conn.conn(), &id, &state.runtime.trusted_dir_projects)?;
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "workspace.config_sync.export",
            Some("workspace"),
            Some(&id),
            now,
        );
        res
    };

    Ok(Json(json!({
        "data": {
            "file_path": target.to_string_lossy(),
            "config": cfg,
        }
    }))
    .into_response())
}

/// `POST /api/v1/workspaces/{id}/config-sync/apply` — apply `<project_dir>/mcp-studio.workspace.json` into DB.
pub async fn workspaces_config_sync_apply(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let (target, changes, ws, rt) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let (target, changes, ws) = apply_workspace_config_from_disk(
            conn.conn(),
            &id,
            &state.runtime.trusted_dir_projects,
            now,
        )?;
        let rt = workspaces::get_runtime(conn.conn(), &ws.id)
            .map_err(|e| map_ws_err(workspaces::WorkspaceError::Db(e.to_string())))?;
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "workspace.config_sync.apply",
            Some("workspace"),
            Some(&ws.id),
            now,
        );
        (target, changes, ws, rt)
    };

    Ok(Json(json!({
        "data": {
            "file_path": target.to_string_lossy(),
            "applied_changes": changes,
            "workspace": workspace_detail_json(&state, &ws, rt.as_ref()),
        }
    }))
    .into_response())
}
