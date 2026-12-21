//! Control Plane API for workspace CRUD, lifecycle, port fallback, clone,
//! and async operations (F4b: T-4.3–T-4.5, T-4.14; docs/control-plane-api.md §5.3).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::control::{ApiError, ApiJson, audit_conn_target, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use crate::lifecycle::WorkspaceSupervisor;
use mcp_studio_storage::operations::{self, Operation, OperationError};
use mcp_studio_storage::workspaces::{
    self, NewWorkspace, Workspace, WorkspaceError, WorkspacePatch, WorkspaceRuntime,
};

#[cfg(test)]
mod tests;

fn map_ws_err(e: WorkspaceError) -> ApiError {
    match e {
        WorkspaceError::InvalidSlug => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "invalid workspace slug (lowercase letters, digits, hyphens)",
        ),
        WorkspaceError::InvalidTitle => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "workspace name must be at least 5 characters",
        ),
        WorkspaceError::ReservedTitle => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "reserved_name",
            "workspace name is reserved and not allowed (mcp, mpc, pcm, mpc-studio, mcp-studio, mcp studio, studio mcp, stio mcp, mcp stio)",
        ),
        WorkspaceError::InvalidPort => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "workspace port must be in range 1024..65535",
        ),
        WorkspaceError::InvalidAuthMode => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "auth_mode must be bearer, oauth, or none",
        ),
        WorkspaceError::InsecureAuthNone => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "insecure_config",
            "auth_mode 'none' is only allowed on loopback host",
        ),
        WorkspaceError::InvalidSymbolSource => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "symbol_source must be auto, knl-view, lsp, or treesitter",
        ),
        WorkspaceError::InvalidKnowledgeDir => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "knowledge_dir must be a safe relative subfolder (default '.knowledges', dot-prefixed recommended) and cannot be root, absolute, or reserved (.git, .github, .vscode, .idea, .venv, node_modules, target, .knl-data)",
        ),
        WorkspaceError::InvalidToolListMode => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "tool_list_mode must be grouped or flat",
        ),
        WorkspaceError::InvalidJson => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "invalid JSON config format",
        ),
        WorkspaceError::DuplicateSlug => ApiError::new(
            StatusCode::CONFLICT,
            "duplicate_slug",
            "workspace slug already in use",
        ),
        WorkspaceError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found")
        }
        WorkspaceError::Db(_) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "workspace database error",
        ),
    }
}

fn map_op_err(e: OperationError) -> ApiError {
    match e {
        OperationError::Busy(_) => ApiError::new(
            StatusCode::CONFLICT,
            "workspace_busy",
            "workspace is running another operation",
        ),
        OperationError::InvalidState => ApiError::new(
            StatusCode::CONFLICT,
            "invalid_state",
            "operation not in a valid state",
        ),
        OperationError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "operation not found")
        }
        OperationError::Db(_) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "operation database error",
        ),
    }
}

fn runtime_json(rt: Option<&WorkspaceRuntime>) -> Value {
    match rt {
        Some(r) => json!({
            "status": r.status,
            "actual_port": r.actual_port,
            "pid": r.pid,
            "started_at": r.started_at,
            "last_error": r.last_error,
            "updated_at": r.updated_at,
        }),
        None => json!({
            "status": "stopped",
            "actual_port": null,
            "pid": null,
            "started_at": null,
            "last_error": null,
            "updated_at": 0,
        }),
    }
}

fn workspace_detail_json(
    state: &SharedState,
    ws: &Workspace,
    rt: Option<&WorkspaceRuntime>,
) -> Value {
    // Render workspace details even when `ignored_paths_json` is corrupt so the operator
    // can still open Settings and repair it; surface the corruption explicitly and count it.
    let (ignored, ignored_paths_corrupt, ignored_paths_warning) = match state
        .runtime
        .parse_workspace_ignored_paths(&ws.ignored_paths_json)
    {
        Ok(v) => (v, false, Value::Null),
        Err(e) => {
            state.control.logger.warn(
                "corrupt workspace ignored_paths_json",
                &[
                    crate::logging::field("workspace_id", &ws.id),
                    crate::logging::field("error", &e.message),
                ],
            );
            (Vec::new(), true, Value::String(e.message))
        }
    };
    let status = rt.map(|r| r.status.as_str()).unwrap_or("stopped");
    let actual_port = rt.and_then(|r| r.actual_port);
    json!({
        "id": ws.id,
        "slug": ws.slug,
        "title": ws.title,
        "description": ws.description,
        "project_dir": ws.project_dir,
        "host": ws.host,
        "preferred_port": ws.preferred_port,
        "actual_port": actual_port,
        "status": status,
        "mcp_name": ws.mcp_name,
        "mcp_version": ws.mcp_version,
        "mcp_instructions": ws.mcp_instructions,
        "auth_mode": ws.auth_mode,
        "enabled": ws.enabled,
        "auto_start": ws.auto_start,
        "maintenance": ws.maintenance,
        "symbol_source": ws.symbol_source,
        "require_plan_approval": ws.require_plan_approval,
        "knowledge_dir": ws.knowledge_dir,
        "knowledge_dir_warning": workspaces::knowledge_dir_warning(&ws.knowledge_dir),
        "tool_list_mode": ws.tool_list_mode,
        "tool_list_counts": {
            "groups": crate::tools::groups::TOOL_GROUPS.len(),
            "grouped": crate::tools::groups::TOOL_GROUPS.len()
                + crate::tools::groups::UNGROUPED_TOOLS.len(),
            "flat": crate::tools::TOOLS.len(),
        },
        "ignored_paths": ignored,
        "ignored_paths_corrupt": ignored_paths_corrupt,
        "ignored_paths_warning": ignored_paths_warning,
        "runtime": runtime_json(rt),
        "created_at": ws.created_at,
        "updated_at": ws.updated_at,
    })
}

fn op_json(op: &Operation) -> Value {
    json!({
        "id": op.id,
        "operation_id": op.id,
        "workspace_id": op.workspace_id,
        "kind": op.kind,
        "state": op.state,
        "error_code": op.error_code,
        "error_message": op.error_message,
        "created_at": op.created_at,
        "updated_at": op.updated_at,
        "finished_at": op.finished_at,
    })
}

// ---------------------------------------------------------------- CRUD

#[derive(Deserialize)]
pub struct CreateWorkspaceBody {
    #[serde(default)]
    pub slug: Option<String>,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub project_dir: String,
    #[serde(default = "default_host")]
    pub host: String,
    pub preferred_port: Option<u16>,
    #[serde(default)]
    pub mcp_name: String,
    #[serde(default = "default_mcp_version")]
    pub mcp_version: String,
    #[serde(default)]
    pub mcp_instructions: String,
    #[serde(default = "default_auth_mode")]
    pub auth_mode: String,
    #[serde(default)]
    pub auto_start: bool,
    #[serde(default = "default_symbol_source")]
    pub symbol_source: String,
    #[serde(default)]
    pub ignored_paths: Vec<String>,
    #[serde(default)]
    pub knowledge_dir: Option<String>,
    #[serde(default)]
    pub tool_list_mode: Option<String>,
    /// Optional workspace template preset id (`rust-service`, `web-ts`, `python-uv`, `godot-game`, `proxy-gateway`).
    #[serde(default)]
    pub template: Option<String>,
}

fn default_host() -> String {
    mcp_studio_core::DEFAULT_BIND_HOST.into()
}
fn default_mcp_version() -> String {
    crate::VERSION.into()
}
fn default_auth_mode() -> String {
    "bearer".into()
}
fn default_symbol_source() -> String {
    "auto".into()
}
fn default_knowledge_dir() -> String {
    workspaces::DEFAULT_KNOWLEDGE_DIR.into()
}
fn default_tool_list_mode() -> String {
    workspaces::DEFAULT_TOOL_LIST_MODE.into()
}

fn resolve_project_dir(state: &SharedState, raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let p = std::path::Path::new(trimmed);
    if !state.runtime.trusted_dir_projects.is_empty() {
        let canon =
            mcp_studio_core::policy::validate_project_dir(p, &state.runtime.trusted_dir_projects)
                .map_err(|_| {
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "untrusted_project_dir",
                    "project_dir invalid or outside trusted_dir_projects",
                )
            })?;
        Ok(canon.to_string_lossy().into_owned())
    } else {
        let canon = std::fs::canonicalize(p).map_err(|_| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_project_dir",
                "project_dir not found",
            )
        })?;
        if !canon.is_dir() {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_project_dir",
                "project_dir is not a directory",
            ));
        }
        Ok(canon.to_string_lossy().into_owned())
    }
}

fn auto_slug(
    conn: &rusqlite::Connection,
    title: &str,
) -> Result<String, workspaces::WorkspaceError> {
    let mut base = String::new();
    let mut prev_dash = false;
    for ch in title.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            base.push(lower);
            prev_dash = false;
        } else if !base.is_empty() && !prev_dash {
            base.push('-');
            prev_dash = true;
        }
        if base.len() >= 32 {
            break;
        }
    }
    let base = base.trim_matches('-').to_string();
    let base = if base.is_empty() {
        "ws".to_string()
    } else {
        base
    };
    if workspaces::get_by_slug(conn, &base)
        .map_err(|e| workspaces::WorkspaceError::Db(e.to_string()))?
        .is_none()
    {
        return Ok(base);
    }
    for _ in 0..8 {
        let mut b = [0u8; 2];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut b);
        let candidate = format!("{base}-{}", hex::encode(b));
        if workspaces::get_by_slug(conn, &candidate)
            .map_err(|e| workspaces::WorkspaceError::Db(e.to_string()))?
            .is_none()
        {
            return Ok(candidate);
        }
    }
    Ok(format!("{base}-{}", now_ms() % 100_000))
}

/// `POST /api/v1/workspaces` — create a new workspace (`201 Created`).
pub async fn workspaces_create(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CreateWorkspaceBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let tpl = match body
        .template
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(tid) => Some(workspaces::find_template(tid).ok_or_else(|| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_template",
                "unknown workspace template preset",
            )
        })?),
        None => None,
    };

    // Validate `project_dir` against `trusted_dir_projects` when configured.
    let canonical_dir = resolve_project_dir(&state, &body.project_dir)?;
    let custom_knowledge_dir = match body.knowledge_dir.as_deref() {
        Some(raw) => Some(workspaces::normalize_knowledge_dir(raw).map_err(map_ws_err)?),
        None => None,
    };
    let custom_tool_list_mode = match body.tool_list_mode.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            if !workspaces::valid_tool_list_mode(raw) {
                return Err(map_ws_err(WorkspaceError::InvalidToolListMode));
            }
            Some(raw.to_string())
        }
        _ => None,
    };

    let explicit_slug = body
        .slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);

    let ignored_paths = if body.ignored_paths.is_empty()
        && let Some(t) = tpl
    {
        t.ignored_paths.iter().map(|s| (*s).to_string()).collect()
    } else {
        body.ignored_paths
    };
    let mcp_instructions = if body.mcp_instructions.trim().is_empty()
        && let Some(t) = tpl
    {
        t.mcp_instructions.to_string()
    } else {
        body.mcp_instructions
    };
    let description = if body.description.trim().is_empty()
        && let Some(t) = tpl
    {
        t.description.to_string()
    } else {
        body.description
    };

    let (ws, rt, shared_dir_count) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let slug = match explicit_slug {
            Some(s) => s,
            None => auto_slug(conn.conn(), &body.title).map_err(map_ws_err)?,
        };
        let spec = NewWorkspace {
            slug,
            title: body.title,
            description,
            project_dir: canonical_dir.clone(),
            host: body.host,
            preferred_port: body.preferred_port,
            mcp_name: body.mcp_name,
            mcp_version: body.mcp_version,
            mcp_instructions,
            auth_mode: body.auth_mode,
            auto_start: body.auto_start,
            symbol_source: body.symbol_source,
            ignored_paths_json: serde_json::to_string(&ignored_paths)
                .unwrap_or_else(|_| "[]".into()),
        };
        let mut ws = workspaces::create(conn.conn(), &spec, now).map_err(map_ws_err)?;
        if custom_knowledge_dir
            .as_ref()
            .is_some_and(|kdir| kdir != &ws.knowledge_dir)
            || custom_tool_list_mode
                .as_ref()
                .is_some_and(|m| m != &ws.tool_list_mode)
        {
            ws = workspaces::update(
                conn.conn(),
                &ws.id,
                &workspaces::WorkspacePatch {
                    knowledge_dir: custom_knowledge_dir.clone(),
                    tool_list_mode: custom_tool_list_mode.clone(),
                    ..Default::default()
                },
                now,
            )
            .map_err(map_ws_err)?;
        }
        if let Some(t) = tpl {
            if t.require_plan_approval {
                workspaces::update(
                    conn.conn(),
                    &ws.id,
                    &workspaces::WorkspacePatch {
                        require_plan_approval: Some(true),
                        ..Default::default()
                    },
                    now,
                )
                .map_err(map_ws_err)?;
                ws.require_plan_approval = true;
            }
            if t.default_max_tool_calls_per_minute > 0 {
                let q = mcp_studio_core::policy::WorkspaceQuotaConfig {
                    max_tool_calls_per_minute: t.default_max_tool_calls_per_minute,
                    ..Default::default()
                };
                workspaces::set_quotas(conn.conn(), &ws.id, &q, now)
                    .map_err(|e| map_ws_err(workspaces::WorkspaceError::Db(e.to_string())))?;
            }
        }
        let rt = workspaces::get_runtime(conn.conn(), &ws.id)
            .map_err(|e| map_ws_err(workspaces::WorkspaceError::Db(e.to_string())))?;
        let shared = if !canonical_dir.is_empty() {
            workspaces::find_by_project_dir(conn.conn(), &canonical_dir)
                .map(|v| v.len())
                .unwrap_or(1)
        } else {
            1
        };
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "workspace.create",
            Some("workspace"),
            Some(&ws.id),
            now,
        );
        (ws, rt, shared)
    };

    let mut warnings: Vec<&str> = Vec::new();
    if shared_dir_count > 1 {
        warnings.push("project_dir is used by more than one workspace; watch for write conflicts");
    }

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "data": workspace_detail_json(&state, &ws, rt.as_ref()),
            "meta": { "warnings": warnings },
        })),
    )
        .into_response())
}

/// `GET /api/v1/workspaces/{id}` — detail config + runtime.
pub async fn workspaces_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let (ws, rt, active_sessions) = {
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
        let rt = workspaces::get_runtime(conn.conn(), &ws.id)
            .map_err(|e| map_ws_err(workspaces::WorkspaceError::Db(e.to_string())))?;
        let active_sessions =
            mcp_studio_storage::mcp_sessions::list_active_sessions(conn.conn(), &ws.id, now)
                .map(|v| v.len())
                .unwrap_or(0);
        (ws, rt, active_sessions)
    };
    let mut detail = workspace_detail_json(&state, &ws, rt.as_ref());
    if let Some(obj) = detail.as_object_mut() {
        obj.insert("connected_sessions".into(), json!(active_sessions));
    }
    Ok(Json(json!({ "data": detail })).into_response())
}

#[derive(Deserialize)]
pub struct PatchWorkspaceBody {
    pub title: Option<String>,
    pub description: Option<String>,
    pub project_dir: Option<String>,
    pub host: Option<String>,
    pub preferred_port: Option<Option<u16>>,
    pub mcp_name: Option<String>,
    pub mcp_version: Option<String>,
    pub mcp_instructions: Option<String>,
    pub enabled: Option<bool>,
    pub auto_start: Option<bool>,
    pub maintenance: Option<bool>,
    pub symbol_source: Option<String>,
    pub ignored_paths: Option<Vec<String>>,
    pub require_plan_approval: Option<bool>,
    pub knowledge_dir: Option<String>,
    pub tool_list_mode: Option<String>,
}

/// `PATCH /api/v1/workspaces/{id}` — change the safe workspace config.
pub async fn workspaces_patch(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<PatchWorkspaceBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let resolved_dir = match &body.project_dir {
        Some(raw) => Some(resolve_project_dir(&state, raw)?),
        None => None,
    };

    let patch = WorkspacePatch {
        title: body.title,
        description: body.description,
        project_dir: resolved_dir,
        host: body.host,
        preferred_port: body.preferred_port,
        mcp_name: body.mcp_name,
        mcp_version: body.mcp_version,
        mcp_instructions: body.mcp_instructions,
        enabled: body.enabled,
        auto_start: body.auto_start,
        maintenance: body.maintenance,
        symbol_source: body.symbol_source,
        ignored_paths_json: body
            .ignored_paths
            .map(|v| serde_json::to_string(&v).unwrap_or_else(|_| "[]".into())),
        require_plan_approval: body.require_plan_approval,
        knowledge_dir: body.knowledge_dir,
        tool_list_mode: body.tool_list_mode,
    };

    let (ws, rt) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ws = workspaces::update(conn.conn(), &id, &patch, now).map_err(map_ws_err)?;
        let rt = workspaces::get_runtime(conn.conn(), &ws.id)
            .map_err(|e| map_ws_err(workspaces::WorkspaceError::Db(e.to_string())))?;
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "workspace.update",
            Some("workspace"),
            Some(&id),
            now,
        );
        (ws, rt)
    };

    Ok(Json(json!({ "data": workspace_detail_json(&state, &ws, rt.as_ref()) })).into_response())
}

#[derive(Deserialize)]
pub struct DeleteWorkspaceBody {
    pub confirm_slug: String,
}

/// `DELETE /api/v1/workspaces/{id}` — stop the listener then delete;
/// requires `{ "confirm_slug": "<slug>" }`. Never deletes `project_dir`.
pub async fn workspaces_delete(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<DeleteWorkspaceBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let ws = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        workspaces::get(conn.conn(), &id)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "database error",
                )
            })?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found")
            })?
    };

    if body.confirm_slug.trim() != ws.slug {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "confirm_slug does not match the workspace slug",
        ));
    }

    // Stop any supervised workspace commands and the listener if running.
    state.runtime.commands.stop_workspace(&ws.id).await;
    state.control.supervisor.stop(&state, &ws.id, now).await;

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        workspaces::delete(conn.conn(), &ws.id).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to delete workspace",
            )
        })?;
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "workspace.delete",
            Some("workspace"),
            Some(&id),
            now,
        );
    }

    Ok(Json(json!({ "data": { "deleted": true, "id": ws.id } })).into_response())
}

#[derive(Deserialize, Default)]
pub struct CloneWorkspaceBody {
    pub slug: Option<String>,
    pub preferred_port: Option<u16>,
}

/// `POST /api/v1/workspaces/{id}/clone` — duplicate safe config without secrets/tokens.
pub async fn workspaces_clone(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CloneWorkspaceBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let (ws, rt) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ws = workspaces::clone_workspace(
            conn.conn(),
            &id,
            body.slug.as_deref(),
            body.preferred_port,
            now,
        )
        .map_err(map_ws_err)?;
        let rt = workspaces::get_runtime(conn.conn(), &ws.id)
            .map_err(|e| map_ws_err(workspaces::WorkspaceError::Db(e.to_string())))?;
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "workspace.clone",
            Some("workspace"),
            Some(&ws.id),
            now,
        );
        (ws, rt)
    };

    Ok((
        StatusCode::CREATED,
        Json(json!({ "data": workspace_detail_json(&state, &ws, rt.as_ref()) })),
    )
        .into_response())
}

// ---------------------------------------------------------------------------
// Stack Auto-Detect, Workspace Templates & Portable Clone Bundle (F19: T-19.2, T-19.3)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct DetectStackBody {
    pub path: String,
}

/// `POST /api/v1/fs/detect-stack` — inspect `project_dir` and recommend language/PM/template/ignores.
pub async fn fs_detect_stack(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<DetectStackBody>,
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
    let detected = mcp_studio_core::policy::detect_project_stack(std::path::Path::new(&canonical))
        .map_err(|_| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_project_dir",
                "failed to inspect project directory",
            )
        })?;

    Ok(Json(json!({
        "data": {
            "path": canonical,
            "stack": detected,
        }
    }))
    .into_response())
}

/// `GET /api/v1/workspace-templates` — list built-in workspace preset templates.
pub async fn workspace_templates_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    Ok(Json(json!({ "data": workspaces::WORKSPACE_TEMPLATES })).into_response())
}

/// `GET /api/v1/workspaces/{id}/portable-bundle` — export cross-machine clone bundle without secrets.
pub async fn workspaces_portable_bundle(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let bundle = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        workspaces::export_portable_bundle(conn.conn(), &id).map_err(map_ws_err)?
    };
    Ok(Json(json!({ "data": bundle })).into_response())
}

const FORBIDDEN_BUNDLE_SECRET_KEYS: &[&str] = &[
    "token",
    "tokens",
    "secret",
    "secrets",
    "password",
    "master_key",
    "client_secret",
    "api_key",
    "private_key",
    "signing_secret",
    "totp_secret",
    "recovery_codes",
];

pub fn contains_forbidden_secret_key(v: &Value) -> bool {
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                let low = k.to_ascii_lowercase();
                if FORBIDDEN_BUNDLE_SECRET_KEYS.contains(&low.as_str()) {
                    return true;
                }
                if contains_forbidden_secret_key(val) {
                    return true;
                }
            }
            false
        }
        Value::Array(arr) => arr.iter().any(contains_forbidden_secret_key),
        _ => false,
    }
}

#[derive(Deserialize)]
pub struct ImportBundleBody {
    pub bundle: Value,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub project_dir: String,
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default)]
    pub preferred_port: Option<u16>,
}

/// `POST /api/v1/workspaces/import-bundle` — import a portable cross-machine clone bundle (`201 Created`).
pub async fn workspaces_import_bundle(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<ImportBundleBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    if contains_forbidden_secret_key(&body.bundle) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "secret_field_forbidden",
            "portable workspace bundle must not contain secret, token, or password fields",
        ));
    }

    let bundle: workspaces::PortableWorkspaceBundle =
        serde_json::from_value(body.bundle).map_err(|_| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_bundle",
                "invalid portable workspace bundle format",
            )
        })?;

    if bundle.format_version != workspaces::PORTABLE_BUNDLE_FORMAT_VERSION {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_bundle",
            "unsupported portable workspace bundle format_version",
        ));
    }
    bundle.policy_dsl.validate().map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_policy",
            "portable bundle contains an invalid policy_dsl",
        )
    })?;

    let canonical_dir = resolve_project_dir(&state, &body.project_dir)?;
    let title = body
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| bundle.title.clone());
    let requested_slug = body
        .slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let (ws, rt) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let slug = match requested_slug {
            Some(s) => s,
            None => {
                if workspaces::get_by_slug(conn.conn(), &bundle.slug)
                    .map_err(|e| map_ws_err(workspaces::WorkspaceError::Db(e.to_string())))?
                    .is_none()
                    && workspaces::valid_slug(&bundle.slug)
                {
                    bundle.slug.clone()
                } else {
                    auto_slug(conn.conn(), &title).map_err(map_ws_err)?
                }
            }
        };
        let spec = NewWorkspace {
            slug,
            title,
            description: bundle.description.clone(),
            project_dir: canonical_dir,
            host: body.host,
            preferred_port: body.preferred_port,
            mcp_name: bundle.mcp_name.clone(),
            mcp_version: bundle.mcp_version.clone(),
            mcp_instructions: bundle.mcp_instructions.clone(),
            auth_mode: bundle.auth_mode.clone(),
            auto_start: false,
            symbol_source: bundle.symbol_source.clone(),
            ignored_paths_json: serde_json::to_string(&bundle.ignored_paths)
                .unwrap_or_else(|_| "[]".into()),
        };
        let ws = workspaces::create(conn.conn(), &spec, now).map_err(map_ws_err)?;
        workspaces::apply_portable_bundle_policies(conn.conn(), &ws.id, &bundle, now)
            .map_err(map_ws_err)?;
        let reloaded = workspaces::get(conn.conn(), &ws.id)
            .map_err(|e| map_ws_err(workspaces::WorkspaceError::Db(e.to_string())))?
            .unwrap_or(ws);
        let rt = workspaces::get_runtime(conn.conn(), &reloaded.id)
            .map_err(|e| map_ws_err(workspaces::WorkspaceError::Db(e.to_string())))?;
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid),
            "workspace.import_bundle",
            Some("workspace"),
            Some(&reloaded.id),
            now,
        );
        (reloaded, rt)
    };

    Ok((
        StatusCode::CREATED,
        Json(json!({ "data": workspace_detail_json(&state, &ws, rt.as_ref()) })),
    )
        .into_response())
}

/// `GET /api/v1/workspaces/{id}/export` — export config JSON without secrets.
pub async fn workspaces_export(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        workspaces::get(conn.conn(), &id)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "database error",
                )
            })?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found")
            })?
    };
    let exp = workspaces::export_config(&ws);
    let ignored = state
        .runtime
        .parse_workspace_ignored_paths(&exp.ignored_paths_json)
        .map_err(|f| ApiError::owned(StatusCode::INTERNAL_SERVER_ERROR, "db_error", f.message))?;
    let resp_headers: Value = serde_json::from_str(&exp.response_headers_json).map_err(|e| {
        state
            .runtime
            .metrics
            .persist_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        ApiError::owned(
            StatusCode::INTERNAL_SERVER_ERROR,
            "db_error",
            format!("corrupt response_headers_json: {e}"),
        )
    })?;
    let req_headers: Vec<String> =
        serde_json::from_str(&exp.require_headers_json).map_err(|e| {
            state
                .runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            ApiError::owned(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                format!("corrupt require_headers_json: {e}"),
            )
        })?;
    let cors: Value = serde_json::from_str(&exp.cors_json).map_err(|e| {
        state
            .runtime
            .metrics
            .persist_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        ApiError::owned(
            StatusCode::INTERNAL_SERVER_ERROR,
            "db_error",
            format!("corrupt cors_json: {e}"),
        )
    })?;

    Ok(Json(json!({
        "data": {
            "slug": exp.slug,
            "title": exp.title,
            "description": exp.description,
            "project_dir": exp.project_dir,
            "host": exp.host,
            "preferred_port": exp.preferred_port,
            "mcp_name": exp.mcp_name,
            "mcp_version": exp.mcp_version,
            "mcp_instructions": exp.mcp_instructions,
            "auth_mode": exp.auth_mode,
            "auto_start": exp.auto_start,
            "symbol_source": exp.symbol_source,
            "tool_list_mode": exp.tool_list_mode,
            "ignored_paths": ignored,
            "response_headers": resp_headers,
            "require_headers": req_headers,
            "cors": cors,
        }
    }))
    .into_response())
}

// ---------------------------------------------------------------------------
// Config-as-Code Sync (`mcp-studio.workspace.json`, F19: T-19.4)
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------- Lifecycle actions (202)

#[derive(Deserialize)]
pub struct StartActionBody {
    /// When true (default), automatically pick a free port when preferred_port clashes.
    #[serde(default = "default_true")]
    pub port_fallback: bool,
}

impl Default for StartActionBody {
    fn default() -> Self {
        Self {
            port_fallback: true,
        }
    }
}

#[derive(Deserialize)]
pub struct RestartActionBody {
    /// When true (default), automatically pick a free port when the target port clashes.
    #[serde(default = "default_true")]
    pub port_fallback: bool,
    /// When true, keep the actual port currently running before restart.
    #[serde(default)]
    pub keep_port: bool,
    /// When true, ignore the old port / preferred_port and pick a new random port.
    #[serde(default)]
    pub force_new_port: bool,
}

impl Default for RestartActionBody {
    fn default() -> Self {
        Self {
            port_fallback: true,
            keep_port: false,
            force_new_port: false,
        }
    }
}

fn default_true() -> bool {
    true
}

fn parse_optional_json<T: serde::de::DeserializeOwned + Default>(
    bytes: &axum::body::Bytes,
) -> Result<T, ApiError> {
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(T::default());
    }
    serde_json::from_slice(bytes)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_json", "invalid JSON body"))
}

/// `POST /api/v1/workspaces/{id}/actions/start`
pub async fn action_start(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let parsed: StartActionBody = parse_optional_json(&body)?;
    let port_fallback = parsed.port_fallback;

    ensure_workspace_exists(&state, &id)?;
    let op = enqueue_op(&state, &id, "workspace.start", now)?;
    mark_op_running(&state, &op.id, now);

    match state
        .control
        .supervisor
        .start(&state, &id, port_fallback, now)
        .await
    {
        Ok(outcome) => {
            let done_at = now_ms();
            finish_op(&state, &op.id, "succeeded", None, None, done_at);
            write_ws_audit(&state, auth.user_id, &id, "workspace.start", done_at);
            Ok((
                StatusCode::ACCEPTED,
                Json(json!({
                    "data": {
                        "operation_id": op.id,
                        "state": "succeeded",
                        "actual_port": outcome.actual_port,
                        "fallback_used": outcome.fallback_used,
                    }
                })),
            )
                .into_response())
        }
        Err(err) => {
            let done_at = now_ms();
            finish_op(
                &state,
                &op.id,
                "failed",
                Some(err.code),
                Some(&err.message),
                done_at,
            );
            Ok((
                StatusCode::ACCEPTED,
                Json(json!({
                    "data": {
                        "operation_id": op.id,
                        "state": "failed",
                        "error_code": err.code,
                        "error_message": err.message,
                    }
                })),
            )
                .into_response())
        }
    }
}

/// `POST /api/v1/workspaces/{id}/actions/stop`
pub async fn action_stop(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    ensure_workspace_exists(&state, &id)?;
    let op = enqueue_op(&state, &id, "workspace.stop", now)?;
    mark_op_running(&state, &op.id, now);

    state.control.supervisor.stop(&state, &id, now).await;
    let done_at = now_ms();
    finish_op(&state, &op.id, "succeeded", None, None, done_at);
    write_ws_audit(&state, auth.user_id, &id, "workspace.stop", done_at);

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "data": {
                "operation_id": op.id,
                "state": "succeeded",
            }
        })),
    )
        .into_response())
}

/// `POST /api/v1/workspaces/{id}/actions/restart`
pub async fn action_restart(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let parsed: RestartActionBody = parse_optional_json(&body)?;
    let opts = crate::lifecycle::RestartOptions {
        port_fallback: parsed.port_fallback,
        keep_port: parsed.keep_port,
        force_new_port: parsed.force_new_port,
    };

    ensure_workspace_exists(&state, &id)?;
    let op = enqueue_op(&state, &id, "workspace.restart", now)?;
    mark_op_running(&state, &op.id, now);

    match state
        .control
        .supervisor
        .restart(&state, &id, opts, now)
        .await
    {
        Ok((outcome, prev_port)) => {
            let done_at = now_ms();
            finish_op(&state, &op.id, "succeeded", None, None, done_at);
            write_ws_audit(&state, auth.user_id, &id, "workspace.restart", done_at);
            Ok((
                StatusCode::ACCEPTED,
                Json(json!({
                    "data": {
                        "operation_id": op.id,
                        "state": "succeeded",
                        "previous_port": prev_port,
                        "actual_port": outcome.actual_port,
                        "fallback_used": outcome.fallback_used,
                    }
                })),
            )
                .into_response())
        }
        Err(err) => {
            let done_at = now_ms();
            finish_op(
                &state,
                &op.id,
                "failed",
                Some(err.code),
                Some(&err.message),
                done_at,
            );
            Ok((
                StatusCode::ACCEPTED,
                Json(json!({
                    "data": {
                        "operation_id": op.id,
                        "state": "failed",
                        "error_code": err.code,
                        "error_message": err.message,
                    }
                })),
            )
                .into_response())
        }
    }
}

/// `POST /api/v1/workspaces/{id}/actions/reload`
pub async fn action_reload(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    ensure_workspace_exists(&state, &id)?;
    let op = enqueue_op(&state, &id, "workspace.reload", now)?;
    mark_op_running(&state, &op.id, now);

    match state.control.supervisor.reload(&state, &id, now) {
        Ok(()) => {
            let done_at = now_ms();
            finish_op(&state, &op.id, "succeeded", None, None, done_at);
            write_ws_audit(&state, auth.user_id, &id, "workspace.reload", done_at);
            Ok((
                StatusCode::ACCEPTED,
                Json(json!({
                    "data": {
                        "operation_id": op.id,
                        "state": "succeeded",
                    }
                })),
            )
                .into_response())
        }
        Err(err) => {
            let done_at = now_ms();
            finish_op(
                &state,
                &op.id,
                "failed",
                Some(err.code),
                Some(&err.message),
                done_at,
            );
            Ok((
                StatusCode::ACCEPTED,
                Json(json!({
                    "data": {
                        "operation_id": op.id,
                        "state": "failed",
                        "error_code": err.code,
                        "error_message": err.message,
                    }
                })),
            )
                .into_response())
        }
    }
}

/// `GET /api/v1/workspaces/{id}/status` — concise runtime status.
pub async fn workspace_status(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let (ws, rt) = {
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
        let rt = workspaces::get_runtime(conn.conn(), &ws.id)
            .map_err(|e| map_ws_err(workspaces::WorkspaceError::Db(e.to_string())))?;
        (ws, rt)
    };
    let live = state.control.supervisor.is_running(&ws.id);
    Ok(Json(json!({
        "data": {
            "workspace_id": ws.id,
            "slug": ws.slug,
            "preferred_port": ws.preferred_port,
            "actual_port": rt.as_ref().and_then(|r| r.actual_port),
            "status": rt.as_ref().map(|r| r.status.as_str()).unwrap_or("stopped"),
            "live": live,
            "last_error": rt.as_ref().and_then(|r| r.last_error.as_deref()),
        }
    }))
    .into_response())
}

#[derive(Deserialize, Default)]
pub struct PortCheckBody {
    pub port: Option<u16>,
}

/// `POST /api/v1/workspaces/{id}/port/check` — check port availability.
pub async fn workspace_port_check(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let parsed: PortCheckBody = parse_optional_json(&body)?;
    let ws = ensure_workspace_exists(&state, &id)?;
    let port = parsed
        .port
        .or_else(|| ws.preferred_port.map(|p| p as u16))
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config",
                "port is required when preferred_port is empty",
            )
        })?;
    if !workspaces::valid_port(port) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "port must be in range 1024..65535",
        ));
    }

    let available = WorkspaceSupervisor::check_port(&ws.host, port)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "port_check_failed",
                "failed to check port availability",
            )
        })?;
    Ok(Json(json!({
        "data": {
            "host": ws.host,
            "port": port,
            "available": available,
        }
    }))
    .into_response())
}

// ---------------------------------------------------------------- Operations API

#[derive(Deserialize, Default)]
pub struct ListOpsQuery {
    pub workspace_id: Option<String>,
    pub limit: Option<usize>,
}

/// `GET /api/v1/operations`
pub async fn operations_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(q): Query<ListOpsQuery>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let items = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        operations::list(
            conn.conn(),
            q.workspace_id.as_deref(),
            q.limit.unwrap_or(50),
        )
        .map_err(map_op_err)?
    };
    let data: Vec<Value> = items.iter().map(op_json).collect();
    Ok(Json(json!({ "data": data })).into_response())
}

/// `GET /api/v1/operations/{id}`
pub async fn operations_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let op = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        operations::get(conn.conn(), &id)
            .map_err(map_op_err)?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "operation not found")
            })?
    };
    Ok(Json(json!({ "data": op_json(&op) })).into_response())
}

// ---------------------------------------------------------------- helpers

fn ensure_workspace_exists(state: &SharedState, id: &str) -> Result<Workspace, ApiError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    workspaces::get(conn.conn(), id)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "database error",
            )
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found"))
}

fn enqueue_op(
    state: &SharedState,
    ws_id: &str,
    kind: &str,
    now: i64,
) -> Result<Operation, ApiError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    operations::enqueue(conn.conn(), Some(ws_id), kind, now).map_err(map_op_err)
}

fn mark_op_running(state: &SharedState, op_id: &str, now: i64) {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    if let Err(e) = operations::mark_running(conn.conn(), op_id, now) {
        state.control.logger.warn(
            "failed to mark operation running",
            &[crate::logging::field("error", &e.to_string())],
        );
    }
}

fn finish_op(
    state: &SharedState,
    op_id: &str,
    op_state: &str,
    code: Option<&str>,
    msg: Option<&str>,
    now: i64,
) {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    if let Err(e) = operations::mark_finished(conn.conn(), op_id, op_state, code, msg, now) {
        state.control.logger.warn(
            "failed to mark operation finished",
            &[crate::logging::field("error", &e.to_string())],
        );
    }
}

fn write_ws_audit(state: &SharedState, user_id: i64, workspace_id: &str, action: &str, now: i64) {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    let uid = user_id.to_string();
    audit_conn_target(
        &state.control.logger,
        conn.conn(),
        "user",
        Some(&uid),
        action,
        Some("workspace"),
        Some(workspace_id),
        now,
    );
}

// ---------------------------------------------------------------- fs browse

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

fn bootstrap_project_dir_on_disk(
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

fn create_project_dir_in_trusted_root(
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

fn default_home_dir() -> std::path::PathBuf {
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

fn browse_dirs(trusted: &[std::path::PathBuf], requested: &str) -> Result<Value, ApiError> {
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
