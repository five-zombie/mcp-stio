//! Workspace lifecycle actions (start/stop/restart/reload), port check, and operation polling.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::control::{ApiError, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use crate::lifecycle::WorkspaceSupervisor;
use mcp_studio_storage::operations;
use mcp_studio_storage::workspaces;

use super::{
    enqueue_op, ensure_workspace_exists, finish_op, map_op_err, map_ws_err, mark_op_running,
    op_json, write_ws_audit,
};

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
