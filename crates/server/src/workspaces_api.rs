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

fn workspace_detail_json(ws: &Workspace, rt: Option<&WorkspaceRuntime>) -> Value {
    let ignored: Vec<String> = serde_json::from_str(&ws.ignored_paths_json).unwrap_or_default();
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
            "data": workspace_detail_json(&ws, rt.as_ref()),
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
    let mut detail = workspace_detail_json(&ws, rt.as_ref());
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

    Ok(Json(json!({ "data": workspace_detail_json(&ws, rt.as_ref()) })).into_response())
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
        Json(json!({ "data": workspace_detail_json(&ws, rt.as_ref()) })),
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
        Json(json!({ "data": workspace_detail_json(&ws, rt.as_ref()) })),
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
    let ignored: Vec<String> = serde_json::from_str(&exp.ignored_paths_json).unwrap_or_default();
    let resp_headers: Value =
        serde_json::from_str(&exp.response_headers_json).unwrap_or_else(|_| json!({}));
    let req_headers: Vec<String> =
        serde_json::from_str(&exp.require_headers_json).unwrap_or_default();
    let cors: Value = serde_json::from_str(&exp.cors_json).unwrap_or_else(|_| json!({}));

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
            "workspace": workspace_detail_json(&ws, rt.as_ref()),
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

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode, header};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;
    use crate::config::Config;
    use crate::control;
    use crate::http::{self, SharedState};
    use crate::logging::Logger;
    use crate::tools::ToolRuntime;

    const CP_HOST: &str = "127.0.0.1:8787";

    fn setup_state() -> (std::path::PathBuf, SharedState, String, String) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-f4b-{}-{n}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let proj = dir.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        let rt = ToolRuntime::new(db, 60_000);
        let cfg = Config::default();
        let logger = Arc::new(Logger::new(crate::config::Level::Error));
        let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);

        // Create account + session directly via storage
        let h = mcp_studio_storage::accounts::hash_password("kobar-strong-2026").unwrap();
        let (tok, csrf) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::accounts::create_user(db.conn(), "admin", "Admin", &h, 10).unwrap();
            let t = mcp_studio_storage::accounts::new_token();
            let c = mcp_studio_storage::accounts::new_token();
            let th = mcp_studio_storage::accounts::token_hash(&t);
            let ch = mcp_studio_storage::accounts::token_hash(&c);
            mcp_studio_storage::accounts::insert_session(
                db.conn(),
                &mcp_studio_storage::accounts::NewSession {
                    token_hash: &th,
                    csrf_hash: &ch,
                    user_id: 1,
                    now: now_ms(),
                    expires_at: now_ms() + 3_600_000,
                    ip: Some("127.0.0.1"),
                    user_agent: None,
                },
            )
            .unwrap();
            (t, c)
        };
        (dir, state, format!("mcp_studio_session={tok}"), csrf)
    }

    async fn read_json(res: Response) -> Value {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn f4b_crud_lifecycle_port_fallback_identity_clone_and_delete() {
        let (dir, state, cookie, csrf) = setup_state();
        let proj = dir.join("proj");
        let app = control::router(state.clone());

        // Bind a temporary port to simulate a preferred port clash
        let blocker = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let busy_port = blocker.local_addr().unwrap().port();

        // 1. Create workspace with preferred_port = busy_port + custom MCP identity
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/workspaces")
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        json!({
                            "slug": "kobar-game",
                            "title": "Kobar Game",
                            "project_dir": proj.to_string_lossy(),
                            "host": "127.0.0.1",
                            "preferred_port": busy_port,
                            "mcp_name": "kobar-mcp",
                            "mcp_version": "2.3.4",
                            "mcp_instructions": "Use the mid-poly asset.",
                            "auth_mode": "none",
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let created = read_json(res).await;
        let ws_id = created["data"]["id"].as_str().unwrap().to_string();
        assert_eq!(created["data"]["status"], "stopped");
        assert_eq!(created["data"]["preferred_port"], busy_port);

        // 2. Port check reports busy_port unavailable
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/port/check"))
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(read_json(res).await["data"]["available"], false);

        // 3. Start workspace → falls back to a free port + operation_id recorded
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/actions/start"))
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(r#"{"port_fallback":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        let start_json = read_json(res).await;
        assert_eq!(start_json["data"]["state"], "succeeded");
        assert_eq!(start_json["data"]["fallback_used"], true);
        let actual_port = start_json["data"]["actual_port"].as_u64().unwrap() as u16;
        assert_ne!(actual_port, busy_port);
        let op_id = start_json["data"]["operation_id"]
            .as_str()
            .unwrap()
            .to_string();

        // The operation can be read via GET /api/v1/operations/{id}
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/operations/{op_id}"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(read_json(res).await["data"]["state"], "succeeded");

        // 4. Send MCP `initialize` straight to the actual listener → verify mcp_name/version/instructions (T-4.5)
        let init_resp: Value = tokio::task::spawn_blocking(move || {
            let host = "127.0.0.1";
            let url = format!("http://{host}:{actual_port}/mcp");
            let r = ureq::post(&url)
                .set("content-type", "application/json")
                .send_string(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
                .unwrap();
            serde_json::from_str(&r.into_string().unwrap()).unwrap()
        })
        .await
        .unwrap();
        assert_eq!(init_resp["result"]["serverInfo"]["name"], "kobar-mcp");
        assert_eq!(init_resp["result"]["serverInfo"]["version"], "2.3.4");
        let instr = init_resp["result"]["instructions"].as_str().unwrap();
        assert!(instr.starts_with("Use the mid-poly asset."));
        assert!(instr.contains("session_id"));
        if crate::knowledges::is_knl_view_installed() {
            assert!(instr.contains("knl-view"));
        }

        // 5. Add a bearer token to the source workspace then CLONE → the clone does NOT carry the token (T-4.14)
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::auth::create_token(
                db.conn(),
                &ws_id,
                &["tools:read".into()],
                None,
                now_ms(),
                &state.runtime.token_pepper,
            )
            .unwrap();
        }
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/clone"))
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let cloned = read_json(res).await;
        let clone_id = cloned["data"]["id"].as_str().unwrap().to_string();
        assert_eq!(cloned["data"]["slug"], "kobar-game-copy");
        assert_eq!(cloned["data"]["status"], "stopped");
        assert!(cloned["data"]["preferred_port"].is_null());
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            assert!(
                mcp_studio_storage::auth::list_tokens(db.conn(), &clone_id)
                    .unwrap()
                    .is_empty()
            );
        }

        // 5b. Restart with keep_port=true keeps actual_port; force_new_port=true changes the port
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/actions/restart"))
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        r#"{"port_fallback":true,"keep_port":true,"force_new_port":false}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        let keep_json = read_json(res).await;
        assert_eq!(keep_json["data"]["state"], "succeeded");
        assert_eq!(keep_json["data"]["previous_port"], actual_port);
        assert_eq!(keep_json["data"]["actual_port"], actual_port);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/actions/restart"))
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        r#"{"port_fallback":true,"keep_port":false,"force_new_port":true}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        let new_json = read_json(res).await;
        assert_eq!(new_json["data"]["state"], "succeeded");
        assert_eq!(new_json["data"]["previous_port"], actual_port);
        let reset_port = new_json["data"]["actual_port"].as_u64().unwrap() as u16;
        assert_ne!(reset_port, actual_port);
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let persisted = workspaces::get(db.conn(), &ws_id).unwrap().unwrap();
            assert_eq!(persisted.preferred_port, Some(i64::from(reset_port)));
        }

        // 6. Stop workspace asal
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/actions/stop"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);

        // 7. Delete with wrong confirm_slug → 422; correct confirm_slug → remove DB, project directory remains
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/api/v1/workspaces/{ws_id}"))
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(r#"{"confirm_slug":"wrong"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/api/v1/workspaces/{ws_id}"))
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(r#"{"confirm_slug":"kobar-game"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(proj.is_dir()); // the project directory is NEVER deleted

        drop(blocker);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn f7_multi_port_isolated_identity_health_independent_failure_and_separate_domain_cors() {
        let (dir, state, cookie, csrf) = setup_state();
        state.runtime.start_queue();
        let app = control::router(state.clone());

        let proj_a = dir.join("proj-alpha");
        let proj_b = dir.join("proj-beta");
        let proj_missing = dir.join("proj-does-not-exist");
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::create_dir_all(&proj_b).unwrap();
        std::fs::create_dir_all(&proj_missing).unwrap();

        // 1. Create two healthy workspaces (A & B) and one broken workspace (C, dir missing)
        let mk_ws = |slug: &str, title: &str, pdir: &std::path::Path| {
            json!({
                "slug": slug,
                "title": title,
                "project_dir": pdir.to_string_lossy(),
                "host": "127.0.0.1",
                "auth_mode": "bearer",
                "mcp_name": title,
                "mcp_version": "1.0.0",
            })
        };

        let mut ids = Vec::new();
        for (slug, title, pdir) in [
            ("alpha-ws", "Project Alpha", proj_a.as_path()),
            ("beta-ws", "Project Beta", proj_b.as_path()),
            ("broken-ws", "Project Broken", proj_missing.as_path()),
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/workspaces")
                        .header(header::HOST, CP_HOST)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::from(mk_ws(slug, title, pdir).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::CREATED);
            let j = read_json(res).await;
            ids.push(j["data"]["id"].as_str().unwrap().to_string());
        }
        let (id_a, id_b, id_c) = (&ids[0], &ids[1], &ids[2]);

        // 2. Start A and B on two separate ports at the same time
        let start_a = state
            .control
            .supervisor
            .start(&state, id_a, true, now_ms())
            .await
            .unwrap();
        let start_b = state
            .control
            .supervisor
            .start(&state, id_b, true, now_ms())
            .await
            .unwrap();
        assert_ne!(start_a.actual_port, start_b.actual_port);

        // 3. Delete dir C then start → failure isolated without taking down A or B
        std::fs::remove_dir_all(&proj_missing).unwrap();
        let err_c = state
            .control
            .supervisor
            .start(&state, id_c, true, now_ms())
            .await;
        assert!(err_c.is_err());
        assert!(state.control.supervisor.is_running(id_a));
        assert!(state.control.supervisor.is_running(id_b));

        // 4. Verify GET / and GET /health on both ports return their own title & project_dir
        let port_a = start_a.actual_port;
        let port_b = start_b.actual_port;
        let (root_a, health_b) = tokio::task::spawn_blocking(move || {
            let ra_s = ureq::get(&format!("http://127.0.0.1:{port_a}/"))
                .call()
                .unwrap()
                .into_string()
                .unwrap();
            let ra: Value = serde_json::from_str(&ra_s).unwrap();
            let hb_s = ureq::get(&format!("http://127.0.0.1:{port_b}/health"))
                .call()
                .unwrap()
                .into_string()
                .unwrap();
            let hb: Value = serde_json::from_str(&hb_s).unwrap();
            (ra, hb)
        })
        .await
        .unwrap();
        let canon_a = std::fs::canonicalize(&proj_a).unwrap();
        let canon_b = std::fs::canonicalize(&proj_b).unwrap();
        assert_eq!(root_a["title"], "Project Alpha");
        assert_eq!(root_a["slug"], "alpha-ws");
        assert_eq!(root_a["project_dir"], canon_a.to_string_lossy().as_ref());
        assert_eq!(health_b["title"], "Project Beta");
        assert_eq!(health_b["slug"], "beta-ws");
        assert_eq!(health_b["project_dir"], canon_b.to_string_lossy().as_ref());

        // 5. Token & ticket isolation between the two ports
        let (tok_a, tok_b) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let scopes = vec![
                "tools:read".to_string(),
                "virtual:write".to_string(),
                "tickets:read".to_string(),
                "tickets:write".to_string(),
            ];
            let ta = mcp_studio_storage::auth::create_token(
                db.conn(),
                id_a,
                &scopes,
                None,
                now_ms(),
                &state.runtime.token_pepper,
            )
            .unwrap()
            .plaintext;
            let tb = mcp_studio_storage::auth::create_token(
                db.conn(),
                id_b,
                &scopes,
                None,
                now_ms(),
                &state.runtime.token_pepper,
            )
            .unwrap()
            .plaintext;
            (ta, tb)
        };

        let planner_sid_a = "aaaaaaaa-1111-4222-8333-444444444444".to_string();
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let now = now_ms();
            mcp_studio_storage::mcp_sessions::upsert_session(
                db.conn(),
                id_a,
                &planner_sid_a,
                mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
                Some("planner-a"),
                "2025-06-18",
                mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
                now,
            )
            .unwrap();
            mcp_studio_storage::mcp_sessions::set_ticket_create_delegate(
                db.conn(),
                id_a,
                &planner_sid_a,
                true,
                "user",
                Some("operator"),
                now,
            )
            .unwrap()
            .unwrap();
        }
        let ta_clone = tok_a.clone();
        let tb_clone = tok_b.clone();
        let (cross_status, b_ticket_count) = tokio::task::spawn_blocking(move || {
            let init_body =
                json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string();
            // Token A creates a ticket on port A
            let init_a = ureq::post(&format!("http://127.0.0.1:{port_a}/mcp"))
                .set("Content-Type", "application/json")
                .set("Authorization", &format!("Bearer {ta_clone}"))
                .send_string(&init_body)
                .unwrap();
            let sid_a = init_a.header("mcp-session-id").unwrap().to_string();
            let _ = ureq::post(&format!("http://127.0.0.1:{port_a}/mcp"))
                .set("Content-Type", "application/json")
                .set("Authorization", &format!("Bearer {ta_clone}"))
                .set("Mcp-Session-Id", &sid_a)
                .send_string(
                    &json!({
                        "jsonrpc":"2.0","id":2,"method":"tools/call",
                        "params":{"name":"ticket.create","arguments":{"session_id":planner_sid_a,"title":"Special Alpha"}}
                    })
                    .to_string(),
                )
                .unwrap();

            // Token A rejected (401) on port B
            let cross = ureq::post(&format!("http://127.0.0.1:{port_b}/mcp"))
                .set("Content-Type", "application/json")
                .set("Authorization", &format!("Bearer {ta_clone}"))
                .send_string(&init_body);
            let cross_code = match cross {
                Err(ureq::Error::Status(code, _)) => code,
                _ => 200,
            };

            // Token B on port B does not see A's tickets
            let init_b = ureq::post(&format!("http://127.0.0.1:{port_b}/mcp"))
                .set("Content-Type", "application/json")
                .set("Authorization", &format!("Bearer {tb_clone}"))
                .send_string(&init_body)
                .unwrap();
            let sid_b = init_b.header("mcp-session-id").unwrap().to_string();
            let list_b_s = ureq::post(&format!("http://127.0.0.1:{port_b}/mcp"))
                .set("Content-Type", "application/json")
                .set("Authorization", &format!("Bearer {tb_clone}"))
                .set("Mcp-Session-Id", &sid_b)
                .send_string(
                    &json!({
                        "jsonrpc":"2.0","id":2,"method":"tools/call",
                        "params":{"name":"ticket.list","arguments":{"session_id":null}}
                    })
                    .to_string(),
                )
                .unwrap()
                .into_string()
                .unwrap();
            let list_b: Value = serde_json::from_str(&list_b_s).unwrap();
            let text_b = list_b["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("{}");
            let inner_b: Value = serde_json::from_str(text_b).unwrap_or(Value::Null);
            let count = inner_b.as_array().map(|a| a.len()).unwrap_or(99);
            (cross_code, count)
        })
        .await
        .unwrap();
        assert_eq!(cross_status, 401);
        assert_eq!(b_ticket_count, 0);

        // 6. T-7.5: Independent domain & CORS per workspace
        for (ws_id, host, url) in [
            (
                id_a.as_str(),
                "alpha.example.com",
                "https://alpha.example.com",
            ),
            (
                id_b.as_str(),
                "beta.example.com",
                "https://beta.example.com",
            ),
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::PUT)
                        .uri(format!("/api/v1/workspaces/{ws_id}/tunnel"))
                        .header(header::HOST, CP_HOST)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::from(
                            json!({
                                "provider": "external",
                                "hostname": host,
                                "public_url": url
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
        }

        let (a_ok, a_on_b, b_ok) = tokio::task::spawn_blocking(move || {
            let r1 = ureq::request("OPTIONS", &format!("http://127.0.0.1:{port_a}/mcp"))
                .set("Origin", "https://alpha.example.com")
                .set("Access-Control-Request-Method", "POST")
                .call()
                .unwrap();
            let a_allow = r1
                .header("access-control-allow-origin")
                .unwrap_or("")
                .to_string();

            let r2 = ureq::request("OPTIONS", &format!("http://127.0.0.1:{port_b}/mcp"))
                .set("Origin", "https://alpha.example.com")
                .set("Access-Control-Request-Method", "POST")
                .call();
            let a_on_b_code = match r2 {
                Err(ureq::Error::Status(code, _)) => code,
                _ => 200,
            };

            let r3 = ureq::request("OPTIONS", &format!("http://127.0.0.1:{port_b}/mcp"))
                .set("Origin", "https://beta.example.com")
                .set("Access-Control-Request-Method", "POST")
                .call()
                .unwrap();
            let b_allow = r3
                .header("access-control-allow-origin")
                .unwrap_or("")
                .to_string();
            (a_allow, a_on_b_code, b_allow)
        })
        .await
        .unwrap();
        assert_eq!(a_ok, "https://alpha.example.com");
        assert_eq!(a_on_b, 403);
        assert_eq!(b_ok, "https://beta.example.com");

        // 7. shared_project_dir warning on GET /api/v1/listeners
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/workspaces")
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        mk_ws("alpha-dup", "Alpha Shared", proj_a.as_path()).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/listeners")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let lj = read_json(res).await;
        assert_eq!(lj["data"]["active_count"], 2);
        let alpha_entry = lj["data"]["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["slug"] == "alpha-ws")
            .unwrap();
        assert_eq!(alpha_entry["shared_project_dir_warning"], true);
        let beta_entry = lj["data"]["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["slug"] == "beta-ws")
            .unwrap();
        assert_eq!(beta_entry["shared_project_dir_warning"], false);

        // 8. Port is permanently locked after the first start (persists across force-close/boot),
        //    and only changes on Reset Port (force_new_port = true).
        let persisted_a = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            workspaces::get(db.conn(), id_a)
                .unwrap()
                .unwrap()
                .preferred_port
        };
        assert_eq!(persisted_a, Some(i64::from(port_a)));

        state.control.supervisor.stop(&state, id_a, now_ms()).await;
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            workspaces::reconcile_runtime_on_boot(db.conn(), now_ms()).unwrap();
        }
        let restart_after_boot = state
            .control
            .supervisor
            .start(&state, id_a, true, now_ms())
            .await
            .unwrap();
        assert_eq!(restart_after_boot.actual_port, port_a);

        state.control.supervisor.stop(&state, id_a, now_ms()).await;
        state.control.supervisor.stop(&state, id_b, now_ms()).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn fs_browse_and_patch_project_dir_works_and_enforces_trusted_dir() {
        let (dir, state, cookie, csrf) = setup_state();
        let proj_v1 = dir.join("proj");
        let proj_v2 = dir.join("proj-v2");
        let outside = std::env::temp_dir();
        std::fs::create_dir_all(&proj_v2).unwrap();
        std::fs::write(dir.join("not-dir.txt"), "hi").unwrap();
        let app = control::router(state.clone());

        // 1. GET /api/v1/fs/browse?path=<dir> returns only subfolders
        let uri = format!(
            "/api/v1/fs/browse?path={}",
            dir.to_string_lossy().replace(' ', "%20")
        );
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(&uri)
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bj = read_json(res).await;
        let names: Vec<&str> = bj["data"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["name"].as_str())
            .collect();
        assert!(names.contains(&"proj"));
        assert!(names.contains(&"proj-v2"));
        assert!(!names.contains(&"not-dir.txt"));
        assert_eq!(bj["data"]["restricted"], false);

        // 2. Create workspace with proj_v1 then PATCH project_dir -> proj_v2
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/workspaces")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "slug": "patch-dir-ws",
                            "title": "Patch Dir",
                            "project_dir": proj_v1.to_string_lossy(),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let cj = read_json(res).await;
        let ws_id = cj["data"]["id"].as_str().unwrap().to_string();

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(format!("/api/v1/workspaces/{ws_id}"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "project_dir": proj_v2.to_string_lossy() }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let pj = read_json(res).await;
        let canon_v2 = std::fs::canonicalize(&proj_v2).unwrap();
        assert_eq!(
            pj["data"]["project_dir"],
            canon_v2.to_string_lossy().as_ref()
        );

        // Missing path rejected 422
        let bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(format!("/api/v1/workspaces/{ws_id}"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "project_dir": dir.join("does-not-exist").to_string_lossy() })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // 2b. POST /api/v1/workspaces with only `title` (no slug) auto-generates a unique slug
        let r_auto1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/workspaces")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "title": "My Quick App" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_auto1.status(), StatusCode::CREATED);
        let j_auto1 = read_json(r_auto1).await;
        assert_eq!(j_auto1["data"]["slug"], "my-quick-app");

        let r_auto2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/workspaces")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "title": "My Quick App" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_auto2.status(), StatusCode::CREATED);
        let j_auto2 = read_json(r_auto2).await;
        assert_ne!(j_auto1["data"]["id"], j_auto2["data"]["id"]);
        assert_ne!(j_auto1["data"]["slug"], j_auto2["data"]["slug"]);

        // 2c. POST /api/v1/workspaces rejects forbidden names and titles shorter than 5 chars
        for banned in [
            "mcp",
            "mpc",
            "pcm",
            "mpc-studio",
            "mcp-studio",
            "mcp studio",
            "studio mcp",
            "stio mcp",
            "mcp stio",
        ] {
            let r_ban = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/workspaces")
                        .header(header::HOST, CP_HOST)
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(json!({ "title": banned }).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                r_ban.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "banned={banned}"
            );
            let j_ban = read_json(r_ban).await;
            assert_eq!(j_ban["error"]["code"], "reserved_name", "banned={banned}");
        }
        let r_short = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/workspaces")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "title": "app1" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_short.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(read_json(r_short).await["error"]["code"], "invalid_config");

        // 3. browse_dirs in restricted mode rejects paths outside the trusted root
        let trusted = vec![dir.clone()];
        let ok_root = browse_dirs(&trusted, "").ok().unwrap();
        assert_eq!(ok_root["restricted"], true);
        let err_out = browse_dirs(&trusted, &outside.to_string_lossy());
        assert!(err_out.is_err());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn f19_stack_detect_templates_and_portable_bundle_roundtrip() {
        let (dir, state, cookie, csrf) = setup_state();
        let proj = dir.join("sample-rust-app");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(proj.join("Cargo.toml"), "[package]\nname = \"sample\"\n").unwrap();
        let app = control::router(state.clone());

        // 1. POST /api/v1/fs/detect-stack identifies Rust/Cargo and recommends rust-service
        let det = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/fs/detect-stack")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "path": proj.to_string_lossy() }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(det.status(), StatusCode::OK);
        let det_j = read_json(det).await;
        assert_eq!(det_j["data"]["stack"]["primary_language"], "rust");
        assert_eq!(det_j["data"]["stack"]["package_manager"], "cargo");
        assert_eq!(
            det_j["data"]["stack"]["recommended_template"],
            "rust-service"
        );

        // 2. GET /api/v1/workspace-templates returns all 5 preset templates
        let tpls = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/workspace-templates")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tpls.status(), StatusCode::OK);
        let tpls_j = read_json(tpls).await;
        assert_eq!(tpls_j["data"].as_array().unwrap().len(), 5);

        // 3. Create workspace from `rust-service` template (auto-applies ignored_paths + quotas)
        let create = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/workspaces")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "slug": "rust-tpl-ws",
                            "title": "Rust Template WS",
                            "project_dir": proj.to_string_lossy(),
                            "template": "rust-service"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create.status(), StatusCode::CREATED);
        let created_j = read_json(create).await;
        let ws_id = created_j["data"]["id"].as_str().unwrap().to_string();
        let ignores = created_j["data"]["ignored_paths"].as_array().unwrap();
        assert!(ignores.iter().any(|v| v == "target"));

        // Seed a secret on source workspace to prove portable bundle never leaks it
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::secrets::put_secret(
                conn.conn(),
                &state.runtime.master_key.key,
                1,
                mcp_studio_storage::secrets::SecretOwnerType::Tunnel,
                &ws_id,
                "token",
                b"super-secret-must-not-export",
                now_ms(),
            )
            .unwrap();
        }

        // 4. Export portable bundle -> contains quotas/ignores, zero secret leakage
        let exp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/portable-bundle"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(exp.status(), StatusCode::OK);
        let exp_j = read_json(exp).await;
        assert!(!exp_j.to_string().contains("super-secret-must-not-export"));
        assert_eq!(exp_j["data"]["quotas"]["max_tool_calls_per_minute"], 120);
        let bundle_val = exp_j["data"].clone();

        // 5. Importing a bundle with a smuggled secret field is rejected 422 secret_field_forbidden
        let mut bad_bundle = bundle_val.clone();
        bad_bundle["token"] = json!("leaked-tok");
        let bad_imp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/workspaces/import-bundle")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": bad_bundle,
                            "slug": "bad-import",
                            "title": "Bad Import"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_imp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            read_json(bad_imp).await["error"]["code"],
            "secret_field_forbidden"
        );

        // 6. Valid portable bundle import creates a new workspace with matching policies & quotas
        let imp = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/workspaces/import-bundle")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "bundle": bundle_val,
                            "slug": "rust-imported",
                            "title": "Rust Imported WS",
                            "project_dir": proj.to_string_lossy()
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(imp.status(), StatusCode::CREATED);
        let imp_j = read_json(imp).await;
        let imported_id = imp_j["data"]["id"].as_str().unwrap().to_string();
        assert_eq!(imp_j["data"]["slug"], "rust-imported");
        let imported_q = {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            workspaces::get_quotas(conn.conn(), &imported_id).unwrap()
        };
        assert_eq!(imported_q.max_tool_calls_per_minute, 120);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn f19_config_as_code_diff_export_apply_and_security_guards() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-f19-sync-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let trusted_root = dir.join("trusted");
        let proj = trusted_root.join("svc-config-sync");
        let untrusted_proj = dir.join("outside-untrusted");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&untrusted_proj).unwrap();

        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        let rt = ToolRuntime::new_with_options(
            db,
            60_000,
            b"test-pepper-f19".to_vec(),
            mcp_studio_storage::secrets::MasterKey::ephemeral([0x5Au8; 32], 1),
            vec![trusted_root.clone()],
        );
        let cfg = Config {
            trusted_dir_projects: vec![trusted_root.clone()],
            ..Default::default()
        };
        let logger = Arc::new(Logger::new(crate::config::Level::Error));
        let restricted_state =
            http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);
        let h = mcp_studio_storage::accounts::hash_password("kobar-strong-2026").unwrap();
        let (tok, csrf) = {
            let db = mcp_studio_core::lock(&restricted_state.runtime.db);
            mcp_studio_storage::accounts::create_user(db.conn(), "admin", "Admin", &h, 10).unwrap();
            let t = mcp_studio_storage::accounts::new_token();
            let c = mcp_studio_storage::accounts::new_token();
            let th = mcp_studio_storage::accounts::token_hash(&t);
            let ch = mcp_studio_storage::accounts::token_hash(&c);
            mcp_studio_storage::accounts::insert_session(
                db.conn(),
                &mcp_studio_storage::accounts::NewSession {
                    token_hash: &th,
                    csrf_hash: &ch,
                    user_id: 1,
                    now: now_ms(),
                    expires_at: now_ms() + 3_600_000,
                    ip: Some("127.0.0.1"),
                    user_agent: None,
                },
            )
            .unwrap();
            (t, c)
        };
        let cookie = format!("mcp_studio_session={tok}");
        let app = control::router(restricted_state.clone());

        // 1. Create workspace inside trusted_root
        let create = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/workspaces")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "slug": "cfg-sync-ws",
                            "title": "Config Sync Alpha",
                            "description": "Initial description",
                            "project_dir": proj.to_string_lossy(),
                            "mcp_name": "cfg-sync-mcp",
                            "mcp_version": "1.0.0",
                            "symbol_source": "auto"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create.status(), StatusCode::CREATED);
        let ws_id = read_json(create).await["data"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        // 2. Diff before file exists -> file_exists = false, in_sync = false
        let diff0 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/diff"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(diff0.status(), StatusCode::OK);
        let diff0_j = read_json(diff0).await;
        assert_eq!(diff0_j["data"]["file_exists"], false);
        assert_eq!(diff0_j["data"]["in_sync"], false);

        // 3. Export -> writes <project_dir>/mcp-studio.workspace.json
        let exp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/export"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(exp.status(), StatusCode::OK);
        let cfg_path = proj.join(WORKSPACE_CONFIG_FILENAME);
        assert!(cfg_path.is_file());

        // 4. Diff immediately after export -> file_exists = true, in_sync = true, 0 changes
        let diff1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/diff"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(diff1.status(), StatusCode::OK);
        let diff1_j = read_json(diff1).await;
        assert_eq!(diff1_j["data"]["file_exists"], true);
        assert_eq!(diff1_j["data"]["in_sync"], true);
        assert!(diff1_j["data"]["changes"].as_array().unwrap().is_empty());

        // 5. Mutate mcp-studio.workspace.json on disk -> diff detects exact fields
        let mut disk_val: Value =
            serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        disk_val["title"] = json!("Config Sync Beta");
        disk_val["description"] = json!("Updated via Git");
        disk_val["require_plan_approval"] = json!(true);
        disk_val["ignored_paths"] = json!(["target", "dist"]);
        disk_val["quotas"]["max_daily_tokens"] = json!(250_000);
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&disk_val).unwrap()).unwrap();

        let diff2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/diff"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(diff2.status(), StatusCode::OK);
        let diff2_j = read_json(diff2).await;
        assert_eq!(diff2_j["data"]["in_sync"], false);
        let changed_fields: Vec<&str> = diff2_j["data"]["changes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["field"].as_str().unwrap())
            .collect();
        assert_eq!(
            changed_fields,
            vec![
                "title",
                "description",
                "require_plan_approval",
                "ignored_paths",
                "quotas"
            ]
        );

        // 6. Apply from disk -> updates DB and subsequent diff is in_sync = true
        let apply = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/apply"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(apply.status(), StatusCode::OK);
        let apply_j = read_json(apply).await;
        assert_eq!(apply_j["data"]["workspace"]["title"], "Config Sync Beta");
        assert_eq!(apply_j["data"]["workspace"]["require_plan_approval"], true);
        {
            let conn = mcp_studio_core::lock(&restricted_state.runtime.db);
            let q = workspaces::get_quotas(conn.conn(), &ws_id).unwrap();
            assert_eq!(q.max_daily_tokens, 250_000);
        }

        let diff3 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/diff"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(diff3.status(), StatusCode::OK);
        assert_eq!(read_json(diff3).await["data"]["in_sync"], true);

        // 7. Hard-reject forbidden secret keys in mcp-studio.workspace.json on both diff and apply
        let mut bad_secret = disk_val.clone();
        bad_secret["api_key"] = json!("sk-live-secret-123");
        std::fs::write(
            &cfg_path,
            serde_json::to_string_pretty(&bad_secret).unwrap(),
        )
        .unwrap();

        let bad_diff = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/diff"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_diff.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            read_json(bad_diff).await["error"]["code"],
            "secret_field_forbidden"
        );

        let bad_apply = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/apply"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_apply.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            read_json(bad_apply).await["error"]["code"],
            "secret_field_forbidden"
        );

        // 8. Symlink escape guard: replacing mcp-studio.workspace.json with a symlink is rejected
        #[cfg(unix)]
        {
            let outside_file = dir.join("outside-secret.json");
            std::fs::write(&outside_file, "{}").unwrap();
            std::fs::remove_file(&cfg_path).unwrap();
            std::os::unix::fs::symlink(&outside_file, &cfg_path).unwrap();
            let sym_res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/export"))
                        .header(header::HOST, CP_HOST)
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(sym_res.status(), StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(read_json(sym_res).await["error"]["code"], "symlink_escape");
        }

        // 9. Path outside trusted_dir_projects is rejected with 422 untrusted_project_dir
        let untrusted_ws_id = {
            let conn = mcp_studio_core::lock(&restricted_state.runtime.db);
            let spec = NewWorkspace {
                slug: "untrusted-ws".into(),
                title: "Untrusted Path WS".into(),
                description: String::new(),
                project_dir: untrusted_proj.to_string_lossy().into_owned(),
                host: "127.0.0.1".into(),
                preferred_port: None,
                mcp_name: "untrusted-mcp".into(),
                mcp_version: "1.0.0".into(),
                mcp_instructions: String::new(),
                auth_mode: "bearer".into(),
                auto_start: false,
                symbol_source: "auto".into(),
                ignored_paths_json: "[]".into(),
            };
            workspaces::create(conn.conn(), &spec, now_ms()).unwrap().id
        };
        let untrusted_res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{untrusted_ws_id}/config-sync/export"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(untrusted_res.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            read_json(untrusted_res).await["error"]["code"],
            "untrusted_project_dir"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn fs_mkdir_creates_project_dir_in_trusted_root_and_enforces_security_guards() {
        // 1. Unrestricted instance (empty trusted_dir_projects) rejects mkdir with 403
        let (unrestricted_dir, unrestricted_state, u_cookie, u_csrf) = setup_state();
        let unrestricted_app = control::router(unrestricted_state);
        let no_trust_res = unrestricted_app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/fs/mkdir")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &u_cookie)
                    .header("x-csrf-token", &u_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "name": "new-project" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_trust_res.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            read_json(no_trust_res).await["error"]["code"],
            "trusted_root_required"
        );
        std::fs::remove_dir_all(&unrestricted_dir).ok();

        // 2. Restricted instance with two trusted roots + one outside directory
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-fs-mkdir-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root_a = dir.join("projects-a");
        let root_b = dir.join("projects-b");
        let existing_sub = root_a.join("existing-sub");
        let outside = dir.join("outside");
        std::fs::create_dir_all(&existing_sub).unwrap();
        std::fs::create_dir_all(&root_b).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        let rt = ToolRuntime::new_with_options(
            db,
            60_000,
            b"test-pepper-mkdir".to_vec(),
            mcp_studio_storage::secrets::MasterKey::ephemeral([0x3Cu8; 32], 1),
            vec![root_a.clone(), root_b.clone()],
        );
        let cfg = Config {
            trusted_dir_projects: vec![root_a.clone(), root_b.clone()],
            ..Default::default()
        };
        let logger = Arc::new(Logger::new(crate::config::Level::Error));
        let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);
        let h = mcp_studio_storage::accounts::hash_password("kobar-strong-2026").unwrap();
        let (tok, csrf) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::accounts::create_user(db.conn(), "admin", "Admin", &h, 10).unwrap();
            let t = mcp_studio_storage::accounts::new_token();
            let c = mcp_studio_storage::accounts::new_token();
            let th = mcp_studio_storage::accounts::token_hash(&t);
            let ch = mcp_studio_storage::accounts::token_hash(&c);
            mcp_studio_storage::accounts::insert_session(
                db.conn(),
                &mcp_studio_storage::accounts::NewSession {
                    token_hash: &th,
                    csrf_hash: &ch,
                    user_id: 1,
                    now: now_ms(),
                    expires_at: now_ms() + 3_600_000,
                    ip: Some("127.0.0.1"),
                    user_agent: None,
                },
            )
            .unwrap();
            (t, c)
        };
        let cookie = format!("mcp_studio_session={tok}");
        let app = control::router(state.clone());

        // 2a. Unauthenticated -> 401; missing CSRF -> 403
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/fs/mkdir")
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "name": "alpha" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let no_csrf = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/fs/mkdir")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "name": "alpha" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);
        assert_eq!(read_json(no_csrf).await["error"]["code"], "csrf_invalid");

        // 2b. Multiple trusted roots without explicit `root` -> 422 trusted_root_ambiguous
        let ambig = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/fs/mkdir")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "name": "alpha" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ambig.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            read_json(ambig).await["error"]["code"],
            "trusted_root_ambiguous"
        );

        // 2c. Invalid folder names (traversal, separators, dot-prefix, spaces, reserved) -> 422
        for bad_name in [
            "",
            "   ",
            ".",
            "..",
            "../escape",
            "nested/child",
            "nested\\child",
            ".hidden",
            "-leading-dash",
            "trailing-dot.",
            "two..dots",
            "has space",
            "CON",
        ] {
            let bad = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/fs/mkdir")
                        .header(header::HOST, CP_HOST)
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "name": bad_name,
                                "root": root_a.to_string_lossy(),
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                bad.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "bad_name={bad_name:?}"
            );
            assert_eq!(
                read_json(bad).await["error"]["code"],
                "invalid_folder_name",
                "bad_name={bad_name:?}"
            );
        }

        // 2d. Nested subdirectory inside trusted root rejected -> 422 not_trusted_root
        let nested_root = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/fs/mkdir")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "inside-sub",
                            "root": existing_sub.to_string_lossy(),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(nested_root.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            read_json(nested_root).await["error"]["code"],
            "not_trusted_root"
        );

        // 2e. Untrusted root outside trusted_dir_projects rejected -> 403 untrusted_project_dir
        let outside_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/fs/mkdir")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "escaped",
                            "root": outside.to_string_lossy(),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(outside_res.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            read_json(outside_res).await["error"]["code"],
            "untrusted_project_dir"
        );
        assert!(!outside.join("escaped").exists());

        // 2f. Valid creation under root_a -> 201 Created, exists on disk, audit logged
        let created_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/fs/mkdir")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "my-new-service_v1",
                            "root": root_a.to_string_lossy(),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created_res.status(), StatusCode::CREATED);
        let created_json = read_json(created_res).await;
        let canon_root_a = std::fs::canonicalize(&root_a).unwrap();
        let expected_created = canon_root_a.join("my-new-service_v1");
        assert!(expected_created.is_dir());
        assert_eq!(created_json["data"]["name"], "my-new-service_v1");
        assert_eq!(
            created_json["data"]["path"],
            expected_created.to_string_lossy().as_ref()
        );
        assert_eq!(
            created_json["data"]["root"],
            canon_root_a.to_string_lossy().as_ref()
        );

        // Duplicate creation returns 409 folder_already_exists
        let dup_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/fs/mkdir")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "my-new-service_v1",
                            "root": root_a.to_string_lossy(),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup_res.status(), StatusCode::CONFLICT);
        assert_eq!(
            read_json(dup_res).await["error"]["code"],
            "folder_already_exists"
        );

        // Audit entry recorded for fs.project_dir.create
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            let count: i64 = conn
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'fs.project_dir.create'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(count, 1);
        }

        // Single-root helper defaults automatically when `root` is omitted
        let single_trusted = vec![root_b.clone()];
        let (name_b, path_b, _) =
            create_project_dir_in_trusted_root(&single_trusted, None, "auto-root-proj")
                .ok()
                .unwrap();
        assert_eq!(name_b, "auto-root-proj");
        assert!(std::path::Path::new(&path_b).is_dir());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn f30_fs_bootstrap_initializes_git_and_knowledges_idempotently_and_enforces_guards() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-fs-bootstrap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let trusted_root = dir.join("trusted");
        let greenfield = trusted_root.join("fresh-service");
        let outside = dir.join("outside");
        std::fs::create_dir_all(&greenfield).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        let rt = ToolRuntime::new_with_options(
            db,
            60_000,
            b"test-pepper-bootstrap".to_vec(),
            mcp_studio_storage::secrets::MasterKey::ephemeral([0x5Au8; 32], 1),
            vec![trusted_root.clone()],
        );
        let cfg = Config {
            trusted_dir_projects: vec![trusted_root.clone()],
            ..Default::default()
        };
        let logger = Arc::new(Logger::new(crate::config::Level::Error));
        let state = http::build_state(&cfg, &dir.to_string_lossy(), rt, Some("tok-1"), logger);
        let h = mcp_studio_storage::accounts::hash_password("kobar-strong-2026").unwrap();
        let (tok, csrf) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::accounts::create_user(db.conn(), "admin", "Admin", &h, 10).unwrap();
            let t = mcp_studio_storage::accounts::new_token();
            let c = mcp_studio_storage::accounts::new_token();
            let th = mcp_studio_storage::accounts::token_hash(&t);
            let ch = mcp_studio_storage::accounts::token_hash(&c);
            mcp_studio_storage::accounts::insert_session(
                db.conn(),
                &mcp_studio_storage::accounts::NewSession {
                    token_hash: &th,
                    csrf_hash: &ch,
                    user_id: 1,
                    now: now_ms(),
                    expires_at: now_ms() + 3_600_000,
                    ip: Some("127.0.0.1"),
                    user_agent: None,
                },
            )
            .unwrap();
            (t, c)
        };
        let cookie = format!("mcp_studio_session={tok}");
        let app = control::router(state.clone());

        // 1. Unauthenticated -> 401; missing CSRF -> 403
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/fs/bootstrap")
                    .header(header::HOST, CP_HOST)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "path": greenfield.to_string_lossy() }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let no_csrf = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/fs/bootstrap")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "path": greenfield.to_string_lossy() }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

        // 2. Outside trusted_dir_projects -> 422 untrusted_project_dir
        let untrusted_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/fs/bootstrap")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "path": outside.to_string_lossy() }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(untrusted_res.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            read_json(untrusted_res).await["error"]["code"],
            "untrusted_project_dir"
        );
        assert!(!outside.join(".git").exists());
        assert!(!outside.join(".knowledges").exists());

        // 3. First bootstrap on greenfield directory initializes .git + .knowledges/{README.md,map.json}
        let first_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/fs/bootstrap")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "path": greenfield.to_string_lossy() }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(first_res.status(), StatusCode::OK);
        let first_j = read_json(first_res).await;
        assert_eq!(first_j["data"]["git_initialized"], true);
        assert_eq!(first_j["data"]["git_already_present"], false);
        let created_files = first_j["data"]["created_files"].as_array().unwrap();
        assert_eq!(created_files.len(), 2);
        assert!(greenfield.join(".git").exists());
        assert!(greenfield.join(".knowledges/README.md").is_file());
        assert!(greenfield.join(".knowledges/map.json").is_file());

        // 4. Customize README.md and re-run bootstrap -> strictly idempotent (never overwrites existing files)
        let custom_readme = "# Custom Existing README
";
        std::fs::write(greenfield.join(".knowledges/README.md"), custom_readme).unwrap();
        let second_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/fs/bootstrap")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "path": greenfield.to_string_lossy() }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(second_res.status(), StatusCode::OK);
        let second_j = read_json(second_res).await;
        assert_eq!(second_j["data"]["git_initialized"], false);
        assert_eq!(second_j["data"]["git_already_present"], true);
        assert!(
            second_j["data"]["created_files"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            second_j["data"]["existing_files"].as_array().unwrap().len(),
            2
        );
        assert_eq!(
            std::fs::read_to_string(greenfield.join(".knowledges/README.md")).unwrap(),
            custom_readme
        );

        // Audit entries recorded for fs.project_dir.bootstrap
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            let count: i64 = conn
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = 'fs.project_dir.bootstrap'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(count, 2);
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn g4a_workspace_tool_list_mode_api_and_config_sync() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-g4a-tlm-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let proj = dir.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        let rt = ToolRuntime::new_with_options(
            db,
            60_000,
            b"test-pepper-g4a".to_vec(),
            mcp_studio_storage::secrets::MasterKey::ephemeral([0x5Bu8; 32], 1),
            vec![dir.clone()],
        );
        let cfg = Config {
            trusted_dir_projects: vec![dir.clone()],
            ..Default::default()
        };
        let state = http::build_state(
            &cfg,
            &dir.to_string_lossy(),
            rt,
            Some("tok-g4a"),
            Arc::new(Logger::new(crate::config::Level::Error)),
        );
        let h = mcp_studio_storage::accounts::hash_password("kobar-strong-2026").unwrap();
        let (tok, csrf) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::accounts::create_user(db.conn(), "admin", "Admin", &h, 10).unwrap();
            let t = mcp_studio_storage::accounts::new_token();
            let c = mcp_studio_storage::accounts::new_token();
            let th = mcp_studio_storage::accounts::token_hash(&t);
            let ch = mcp_studio_storage::accounts::token_hash(&c);
            mcp_studio_storage::accounts::insert_session(
                db.conn(),
                &mcp_studio_storage::accounts::NewSession {
                    token_hash: &th,
                    csrf_hash: &ch,
                    user_id: 1,
                    now: now_ms(),
                    expires_at: now_ms() + 3_600_000,
                    ip: Some("127.0.0.1"),
                    user_agent: None,
                },
            )
            .unwrap();
            (t, c)
        };
        let cookie = format!("mcp_studio_session={tok}");
        let app = control::router(state.clone());

        // 1. Create workspace -> defaults to tool_list_mode = "grouped"
        let create_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/workspaces")
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "title": "Tool List Mode WS",
                            "project_dir": proj.to_string_lossy(),
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_res.status(), StatusCode::CREATED);
        let created = read_json(create_res).await;
        let ws_id = created["data"]["id"].as_str().unwrap().to_string();
        assert_eq!(created["data"]["tool_list_mode"], "grouped");

        // 2. PATCH with invalid tool_list_mode -> 422 invalid_config
        let bad_patch = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(format!("/api/v1/workspaces/{ws_id}"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "tool_list_mode": "bogus" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_patch.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            read_json(bad_patch).await["error"]["code"],
            "invalid_config"
        );

        // 3. PATCH to "flat" -> persisted in GET detail and list
        let ok_patch = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(format!("/api/v1/workspaces/{ws_id}"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "tool_list_mode": "flat" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_patch.status(), StatusCode::OK);
        assert_eq!(read_json(ok_patch).await["data"]["tool_list_mode"], "flat");

        let get_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_res.status(), StatusCode::OK);
        assert_eq!(read_json(get_res).await["data"]["tool_list_mode"], "flat");

        // 4. Config-as-Code export writes tool_list_mode, diff detects change, apply restores "grouped"
        let exp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/export"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(exp.status(), StatusCode::OK);
        let cfg_path = proj.join(WORKSPACE_CONFIG_FILENAME);
        let mut disk_val: Value =
            serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(disk_val["tool_list_mode"], "flat");

        disk_val["tool_list_mode"] = json!("grouped");
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&disk_val).unwrap()).unwrap();

        let diff = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/diff"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(diff.status(), StatusCode::OK);
        let diff_j = read_json(diff).await;
        assert_eq!(diff_j["data"]["changes"].as_array().unwrap().len(), 1);
        assert_eq!(diff_j["data"]["changes"][0]["field"], "tool_list_mode");

        let apply = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/apply"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(apply.status(), StatusCode::OK);
        assert_eq!(
            read_json(apply).await["data"]["workspace"]["tool_list_mode"],
            "grouped"
        );

        // 5. Invalid tool_list_mode in mcp-studio.workspace.json is rejected on diff/apply
        disk_val["tool_list_mode"] = json!("unsupported");
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&disk_val).unwrap()).unwrap();
        let bad_disk = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_id}/config-sync/diff"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_disk.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            read_json(bad_disk).await["error"]["code"],
            "invalid_config_file"
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
