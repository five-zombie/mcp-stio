//! Dashboard-only Control Plane API for per-workspace named command execution
//! (`workspace_commands`), auto-start on boot, and live process management.
//!
//! Security boundary:
//! - Creating, editing, and deleting commands is strictly limited to authenticated
//!   Control Plane dashboard sessions (session cookie + CSRF token).
//! - MCP agents can never add/modify command strings; they only invoke registered
//!   aliases via `cmd.exec` / `cmd.kill` / `cmd.status` / `cmd.list`.

use std::path::{Path, PathBuf};

use axum::Json;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::control::{ApiError, ApiJson, audit_conn_target, now_ms, require_csrf, session_from};
use crate::http::{AppState, SharedState};
use crate::logging::field;
use mcp_studio_core::commands::{
    CommandExecError, CommandRuntimeSnapshot, StartWorkspaceCommandReq,
};
use mcp_studio_storage::commands as cmd_repo;
use mcp_studio_storage::commands::{
    CommandStoreError, NewWorkspaceCommand, WorkspaceCommand, WorkspaceCommandPatch,
};
use mcp_studio_storage::workspaces as ws_repo;

fn map_store_err(e: CommandStoreError) -> ApiError {
    match e {
        CommandStoreError::NotFound => ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "workspace command not found",
        ),
        CommandStoreError::DuplicateAlias => ApiError::new(
            StatusCode::CONFLICT,
            "duplicate_alias",
            "a command with that alias already exists in this workspace",
        ),
        CommandStoreError::InvalidAlias => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "invalid alias (1..=64 chars, alphanumeric start, [a-zA-Z0-9._-])",
        ),
        CommandStoreError::InvalidCommand => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "command must be non-empty and <= 4096 bytes",
        ),
        CommandStoreError::InvalidCwdRel => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "cwd_rel must be a safe relative subfolder inside project_dir",
        ),
        CommandStoreError::InvalidMode => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "mode must be 'service' or 'oneshot'",
        ),
        CommandStoreError::InvalidTimeout => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "timeout_ms must be between 1000 and 3600000",
        ),
        CommandStoreError::InvalidDescription => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "description must be <= 512 bytes",
        ),
        CommandStoreError::Db(_) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "database error",
        ),
    }
}

fn map_exec_err(e: CommandExecError) -> ApiError {
    match e {
        CommandExecError::AlreadyRunning(_) => ApiError::new(
            StatusCode::CONFLICT,
            "already_running",
            "command is already running (use Restart to replace the active process)",
        ),
        CommandExecError::InvalidCommand(_) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "invalid command string",
        ),
        CommandExecError::InvalidCwd(_) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "working directory does not exist or is invalid",
        ),
        CommandExecError::SpawnFailed(_) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "spawn_failed",
            "failed to spawn workspace command process",
        ),
    }
}

fn ensure_workspace(state: &AppState, ws_id: &str) -> Result<ws_repo::Workspace, ApiError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    ws_repo::get(conn.conn(), ws_id)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "database error",
            )
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found"))
}

/// Resolve and validate the effective working directory (`project_dir` + optional `cwd_rel`)
/// against `trusted_dir_projects` (when configured) and ensure symlinks cannot escape `project_dir`.
pub fn resolve_command_cwd(
    project_dir: &str,
    cwd_rel: &str,
    trusted_dirs: &[PathBuf],
) -> Result<PathBuf, String> {
    let trimmed = project_dir.trim();
    if trimmed.is_empty() {
        return Err("workspace project_dir is not configured".into());
    }
    let root = Path::new(trimmed);
    let canon_root = if !trusted_dirs.is_empty() {
        mcp_studio_core::policy::validate_project_dir(root, trusted_dirs)
            .map_err(|e| e.to_string())?
    } else {
        let c = std::fs::canonicalize(root)
            .map_err(|e| format!("project_dir '{trimmed}' is not accessible: {e}"))?;
        if !c.is_dir() {
            return Err(format!("project_dir '{trimmed}' is not a directory"));
        }
        c
    };

    let rel = cwd_rel.trim();
    if rel.is_empty() || rel == "." {
        return Ok(canon_root);
    }

    let clean_rel = cmd_repo::normalize_cwd_rel(rel).map_err(|e| e.to_string())?;
    let candidate = canon_root.join(&clean_rel);
    let canon_target = std::fs::canonicalize(&candidate)
        .map_err(|e| format!("working directory '{clean_rel}' is not accessible: {e}"))?;
    if !canon_target.is_dir() {
        return Err(format!(
            "working directory '{clean_rel}' is not a directory"
        ));
    }
    if !canon_target.starts_with(&canon_root) {
        return Err(format!(
            "working directory '{clean_rel}' escapes workspace project_dir"
        ));
    }
    Ok(canon_target)
}

pub fn runtime_snapshot_json(snap: &CommandRuntimeSnapshot, include_output: bool) -> Value {
    let mut obj = json!({
        "status": snap.status.as_str(),
        "running": snap.status.is_running(),
        "pid": snap.pid,
        "exit_code": snap.exit_code,
        "started_at": snap.started_at_ms,
        "finished_at": snap.finished_at_ms,
        "updated_at": snap.updated_at_ms,
        "elapsed_ms": snap.elapsed_ms,
        "trigger": snap.trigger,
        "output_truncated": snap.output_truncated,
        "error": snap.error,
    });
    if include_output && let Some(map) = obj.as_object_mut() {
        map.insert("output_tail".into(), json!(snap.output_tail));
    }
    obj
}

pub fn command_item_json(
    cmd: &WorkspaceCommand,
    snap: &CommandRuntimeSnapshot,
    include_output: bool,
) -> Value {
    json!({
        "id": cmd.id,
        "workspace_id": cmd.workspace_id,
        "alias": cmd.alias,
        "command": cmd.command,
        "cwd_rel": cmd.cwd_rel,
        "mode": cmd.mode,
        "auto_start": cmd.auto_start,
        "enabled": cmd.enabled,
        "require_for_ticket_done": cmd.require_for_ticket_done,
        "timeout_ms": cmd.timeout_ms,
        "description": cmd.description,
        "created_at": cmd.created_at,
        "updated_at": cmd.updated_at,
        "runtime": runtime_snapshot_json(snap, include_output),
    })
}

/// Start all enabled workspace commands marked `auto_start = true` when MCP Studio boots.
/// Each command starts independently so one failure never blocks the rest.
pub async fn start_auto_commands(state: &SharedState) {
    let list = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        match cmd_repo::list_auto_start(db.conn()) {
            Ok(v) => v,
            Err(e) => {
                state.control.logger.warn(
                    "failed to query auto-start workspace commands",
                    &[field("error", &e.to_string())],
                );
                return;
            }
        }
    };

    for item in list {
        let cmd = item.command;
        let cwd = match resolve_command_cwd(
            &item.project_dir,
            &cmd.cwd_rel,
            &state.runtime.trusted_dir_projects,
        ) {
            Ok(d) => d,
            Err(msg) => {
                state.control.logger.warn(
                    "skipped auto-start command due to invalid working directory",
                    &[
                        field("workspace_id", &cmd.workspace_id),
                        field("workspace", &item.workspace_slug),
                        field("alias", &cmd.alias),
                        field("error", &msg),
                    ],
                );
                continue;
            }
        };

        let req = StartWorkspaceCommandReq {
            workspace_id: cmd.workspace_id.clone(),
            alias: cmd.alias.clone(),
            command: cmd.command.clone(),
            cwd,
            is_service: cmd.mode == "service",
            timeout_ms: cmd.timeout_ms,
            trigger: "auto_start".into(),
            restart_if_running: false,
        };
        match state.runtime.commands.start(req).await {
            Ok(snap) => {
                state.control.logger.info(
                    "auto-started workspace command",
                    &[
                        field("workspace_id", &cmd.workspace_id),
                        field("workspace", &item.workspace_slug),
                        field("alias", &cmd.alias),
                        field("mode", &cmd.mode),
                        field("pid", &snap.pid.map(|p| p.to_string()).unwrap_or_default()),
                    ],
                );
            }
            Err(e) => {
                state.control.logger.warn(
                    "failed to auto-start workspace command",
                    &[
                        field("workspace_id", &cmd.workspace_id),
                        field("workspace", &item.workspace_slug),
                        field("alias", &cmd.alias),
                        field("error", &e.to_string()),
                    ],
                );
            }
        }
    }
}

// ---------------------------------------------------------------- Control Plane Handlers

fn default_mode() -> String {
    "service".into()
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
pub struct CreateCommandBody {
    pub alias: String,
    pub command: String,
    #[serde(default)]
    pub cwd_rel: String,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub auto_start: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub require_for_ticket_done: bool,
    #[serde(default)]
    pub timeout_ms: Option<i64>,
    #[serde(default)]
    pub description: String,
}

#[derive(Deserialize)]
pub struct PatchCommandBody {
    pub alias: Option<String>,
    pub command: Option<String>,
    pub cwd_rel: Option<String>,
    pub mode: Option<String>,
    pub auto_start: Option<bool>,
    pub enabled: Option<bool>,
    pub require_for_ticket_done: Option<bool>,
    pub timeout_ms: Option<Option<i64>>,
    pub description: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct StartCommandBody {
    #[serde(default)]
    pub restart: bool,
    #[serde(default)]
    pub ticket_id: Option<String>,
}

/// `GET /api/v1/workspaces/{id}/commands`
pub async fn commands_list(
    State(state): State<SharedState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    ensure_workspace(&state, &id)?;

    let cmds = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        cmd_repo::list(conn.conn(), &id).map_err(map_store_err)?
    };
    let snaps = state.runtime.commands.workspace_snapshots(&id);
    let items: Vec<Value> = cmds
        .iter()
        .map(|c| {
            let snap = snaps
                .get(&c.alias)
                .cloned()
                .unwrap_or_else(|| CommandRuntimeSnapshot::idle(&id, &c.alias));
            command_item_json(c, &snap, false)
        })
        .collect();
    let running_count = items
        .iter()
        .filter(|v| v["runtime"]["running"].as_bool().unwrap_or(false))
        .count();
    Ok(Json(json!({
        "data": {
            "commands": items,
            "running_count": running_count,
        }
    }))
    .into_response())
}

/// `POST /api/v1/workspaces/{id}/commands`
pub async fn commands_create(
    State(state): State<SharedState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CreateCommandBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    ensure_workspace(&state, &id)?;

    let spec = NewWorkspaceCommand {
        alias: body.alias,
        command: body.command,
        cwd_rel: body.cwd_rel,
        mode: body.mode,
        auto_start: body.auto_start,
        enabled: body.enabled,
        timeout_ms: body.timeout_ms,
        description: body.description,
        require_for_ticket_done: body.require_for_ticket_done,
    };

    let created = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let cmd = cmd_repo::create(conn.conn(), &id, &spec, now).map_err(map_store_err)?;
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "workspace.command.create",
            Some("workspace"),
            Some(&id),
            now,
        );
        cmd
    };

    let snap = state.runtime.commands.status(&id, &created.alias);
    Ok((
        StatusCode::CREATED,
        Json(json!({ "data": command_item_json(&created, &snap, false) })),
    )
        .into_response())
}

/// `PATCH /api/v1/workspaces/{id}/commands/{cmd_id}`
pub async fn commands_patch(
    State(state): State<SharedState>,
    AxumPath((id, cmd_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<PatchCommandBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    ensure_workspace(&state, &id)?;

    let patch = WorkspaceCommandPatch {
        alias: body.alias,
        command: body.command,
        cwd_rel: body.cwd_rel,
        mode: body.mode,
        auto_start: body.auto_start,
        enabled: body.enabled,
        timeout_ms: body.timeout_ms,
        description: body.description,
        require_for_ticket_done: body.require_for_ticket_done,
    };

    let (old_alias, updated) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let existing = cmd_repo::get_by_id(conn.conn(), &id, &cmd_id)
            .map_err(map_store_err)?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    "workspace command not found",
                )
            })?;
        let upd =
            cmd_repo::update(conn.conn(), &id, &cmd_id, &patch, now).map_err(map_store_err)?;
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "workspace.command.update",
            Some("workspace"),
            Some(&id),
            now,
        );
        (existing.alias, upd)
    };

    if old_alias != updated.alias {
        state
            .runtime
            .commands
            .rename_alias(&id, &old_alias, &updated.alias);
    }

    let snap = state.runtime.commands.status(&id, &updated.alias);
    Ok(Json(json!({ "data": command_item_json(&updated, &snap, false) })).into_response())
}

/// `DELETE /api/v1/workspaces/{id}/commands/{cmd_id}`
pub async fn commands_delete(
    State(state): State<SharedState>,
    AxumPath((id, cmd_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    ensure_workspace(&state, &id)?;

    let removed = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let del = cmd_repo::delete(conn.conn(), &id, &cmd_id).map_err(map_store_err)?;
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "workspace.command.delete",
            Some("workspace"),
            Some(&id),
            now,
        );
        del
    };

    state
        .runtime
        .commands
        .remove_alias(&id, &removed.alias)
        .await;

    Ok(
        Json(json!({ "data": { "deleted": true, "id": removed.id, "alias": removed.alias } }))
            .into_response(),
    )
}

/// `POST /api/v1/workspaces/{id}/commands/{cmd_id}/start`
pub async fn commands_start(
    State(state): State<SharedState>,
    AxumPath((id, cmd_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    raw_body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = ensure_workspace(&state, &id)?;
    let parsed: StartCommandBody = if raw_body.is_empty() {
        StartCommandBody::default()
    } else {
        serde_json::from_slice(&raw_body).map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "invalid JSON request body",
            )
        })?
    };
    let restart = parsed.restart;

    let cmd = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        cmd_repo::get_by_id(conn.conn(), &id, &cmd_id)
            .map_err(map_store_err)?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    "workspace command not found",
                )
            })?
    };
    if !cmd.enabled {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "command_disabled",
            "command is disabled",
        ));
    }

    let cwd = resolve_command_cwd(
        &ws.project_dir,
        &cmd.cwd_rel,
        &state.runtime.trusted_dir_projects,
    )
    .map_err(|msg| {
        state.control.logger.warn(
            "invalid command working directory",
            &[
                field("workspace_id", &id),
                field("alias", &cmd.alias),
                field("error", &msg),
            ],
        );
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "workspace project_dir or cwd_rel is missing or outside trusted_dir_projects",
        )
    })?;

    let target_tickets: Vec<String> = if let Some(tid) = parsed
        .ticket_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        vec![tid.to_string()]
    } else {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::tickets::list_tickets(conn.conn(), &id, Some("in_progress"))
            .unwrap_or_default()
            .into_iter()
            .map(|t| t.id)
            .collect()
    };
    state
        .runtime
        .bind_command_tickets(&id, &cmd.alias, target_tickets);

    let snap = state
        .runtime
        .commands
        .start(StartWorkspaceCommandReq {
            workspace_id: id.clone(),
            alias: cmd.alias.clone(),
            command: cmd.command.clone(),
            cwd,
            is_service: cmd.mode == "service",
            timeout_ms: cmd.timeout_ms,
            trigger: "dashboard".into(),
            restart_if_running: restart,
        })
        .await
        .map_err(map_exec_err)?;

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            if restart {
                "workspace.command.restart"
            } else {
                "workspace.command.start"
            },
            Some("workspace"),
            Some(&id),
            now,
        );
    }

    Ok(Json(json!({ "data": command_item_json(&cmd, &snap, true) })).into_response())
}

/// `POST /api/v1/workspaces/{id}/commands/{cmd_id}/kill`
pub async fn commands_kill(
    State(state): State<SharedState>,
    AxumPath((id, cmd_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    ensure_workspace(&state, &id)?;

    let cmd = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        cmd_repo::get_by_id(conn.conn(), &id, &cmd_id)
            .map_err(map_store_err)?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    "workspace command not found",
                )
            })?
    };

    let snap = state.runtime.commands.kill(&id, &cmd.alias).await;

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "workspace.command.kill",
            Some("workspace"),
            Some(&id),
            now,
        );
    }

    Ok(Json(json!({ "data": command_item_json(&cmd, &snap, true) })).into_response())
}

/// `GET /api/v1/workspaces/{id}/commands/{cmd_id}/logs`
pub async fn commands_logs(
    State(state): State<SharedState>,
    AxumPath((id, cmd_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    ensure_workspace(&state, &id)?;

    let cmd = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        cmd_repo::get_by_id(conn.conn(), &id, &cmd_id)
            .map_err(map_store_err)?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    "workspace command not found",
                )
            })?
    };
    let snap = state.runtime.commands.status(&id, &cmd.alias);
    Ok(Json(json!({ "data": command_item_json(&cmd, &snap, true) })).into_response())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::auth;
    use crate::config::{Config, Level};
    use crate::http;
    use crate::logging::Logger;
    use crate::tools::ToolRuntime;
    use mcp_studio_storage::{commands as cmd_repo, db, workspaces};

    use super::*;

    fn test_state() -> (SharedState, String, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-cmd-api-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let database = db::Db::open(&db_path).unwrap();
        db::migrate(&database, &db_path, &dir.join("b"), 1).unwrap();
        let ws = workspaces::create(
            database.conn(),
            &workspaces::NewWorkspace {
                slug: "cmd-ws".into(),
                title: "Command Workspace".into(),
                description: String::new(),
                project_dir: dir.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "cmd-ws".into(),
                mcp_version: "0.1.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            },
            100,
        )
        .unwrap();
        let rt = ToolRuntime::new_with_options(
            database,
            60_000,
            crate::tools::DEV_PEPPER.to_vec(),
            mcp_studio_storage::secrets::MasterKey::ephemeral([0x5Au8; 32], 1),
            vec![dir.clone()],
        );
        rt.start_queue();
        let cfg = Config::default();
        let logger = Arc::new(Logger::new(Level::Error));
        let st = http::build_state(&cfg, &dir.to_string_lossy(), rt, None, logger);
        (st, ws.id, dir)
    }

    #[tokio::test]
    async fn mcp_cmd_tools_and_autostart_end_to_end() {
        let (st, ws_id, _dir) = test_state();

        // Scope checks
        assert_eq!(auth::required_scope("cmd.list"), "tools:read");
        assert_eq!(auth::required_scope("cmd.status"), "tools:read");
        assert_eq!(auth::required_scope("cmd.exec"), "tools:job");
        assert_eq!(auth::required_scope("cmd.kill"), "tools:job");

        // Register commands via storage (Dashboard-only surface)
        {
            let conn = mcp_studio_core::lock(&st.runtime.db);
            cmd_repo::create(
                conn.conn(),
                &ws_id,
                &NewWorkspaceCommand {
                    alias: "alias_start".into(),
                    command: "echo auto-booted && sleep 30".into(),
                    cwd_rel: String::new(),
                    mode: "service".into(),
                    auto_start: true,
                    enabled: true,
                    timeout_ms: None,
                    description: "Auto-started dev service".into(),
                    require_for_ticket_done: false,
                },
                1000,
            )
            .unwrap();
            cmd_repo::create(
                conn.conn(),
                &ws_id,
                &NewWorkspaceCommand {
                    alias: "build".into(),
                    command: "GREETING=ok; echo \"build-$GREETING\"".into(),
                    cwd_rel: String::new(),
                    mode: "oneshot".into(),
                    auto_start: false,
                    enabled: true,
                    timeout_ms: Some(15_000),
                    description: "One-shot build".into(),
                    require_for_ticket_done: false,
                },
                1001,
            )
            .unwrap();
            cmd_repo::create(
                conn.conn(),
                &ws_id,
                &NewWorkspaceCommand {
                    alias: "disabled_cmd".into(),
                    command: "echo nope".into(),
                    cwd_rel: String::new(),
                    mode: "oneshot".into(),
                    auto_start: true,
                    enabled: false,
                    timeout_ms: None,
                    description: String::new(),
                    require_for_ticket_done: false,
                },
                1002,
            )
            .unwrap();
        }

        // Boot auto-start runs only enabled auto_start commands
        start_auto_commands(&st).await;
        let auto_snap = st.runtime.commands.status(&ws_id, "alias_start");
        assert!(auto_snap.status.is_running());
        assert!(
            !st.runtime
                .commands
                .status(&ws_id, "build")
                .status
                .is_running()
        );
        assert!(
            !st.runtime
                .commands
                .status(&ws_id, "disabled_cmd")
                .status
                .is_running()
        );

        // MCP cmd.list shows all registered aliases & live running status
        let list_res = st
            .runtime
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                None,
                &json!({ "name": "cmd.list", "arguments": {} }),
            )
            .await
            .unwrap();
        let cmds = list_res["commands"].as_array().unwrap();
        assert_eq!(cmds.len(), 3);
        let start_entry = cmds.iter().find(|c| c["alias"] == "alias_start").unwrap();
        assert_eq!(start_entry["running"], true);

        // MCP cmd.exec runs 'build' by alias and waits for completion
        let exec_res = st
            .runtime
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                None,
                &json!({
                    "name": "cmd.exec",
                    "arguments": { "alias": "build", "wait_ms": 5000 }
                }),
            )
            .await
            .unwrap();
        assert_eq!(exec_res["status"], "succeeded");
        assert_eq!(exec_res["exit_code"], 0);
        assert!(
            exec_res["output_tail"]
                .as_str()
                .unwrap()
                .contains("build-ok")
        );

        // Unregistered raw shell command is rejected
        let err_unknown = st
            .runtime
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                None,
                &json!({ "name": "cmd.exec", "arguments": { "alias": "rm -rf /" } }),
            )
            .await
            .unwrap_err();
        assert_eq!(err_unknown.code, "not_found");

        // Disabled command is rejected
        let err_disabled = st
            .runtime
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                None,
                &json!({ "name": "cmd.exec", "arguments": { "alias": "disabled_cmd" } }),
            )
            .await
            .unwrap_err();
        assert_eq!(err_disabled.code, "policy_denied");

        // MCP cmd.kill cleanly stops the auto-started service
        let kill_res = st
            .runtime
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                None,
                &json!({ "name": "cmd.kill", "arguments": { "alias": "alias_start" } }),
            )
            .await
            .unwrap();
        assert_eq!(kill_res["status"], "stopped");
        assert_eq!(kill_res["running"], false);

        // MCP cmd.status reflects stopped state
        let status_res = st
            .runtime
            .call_in_workspace_with_session(
                &ws_id,
                "agent-1",
                None,
                &json!({ "name": "cmd.status", "arguments": { "alias": "alias_start" } }),
            )
            .await
            .unwrap();
        assert_eq!(status_res["status"], "stopped");
    }
}
