//! Workspace CRUD, clone, stack detection, templates, and portable bundle endpoints.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::control::{ApiError, ApiJson, audit_conn_target, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use mcp_studio_storage::workspaces::{self, NewWorkspace, WorkspaceError, WorkspacePatch};

use super::{map_ws_err, workspace_detail_json};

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
pub(super) fn default_mcp_version() -> String {
    crate::VERSION.into()
}
fn default_auth_mode() -> String {
    "bearer".into()
}
pub(super) fn default_symbol_source() -> String {
    "auto".into()
}
pub(super) fn default_knowledge_dir() -> String {
    workspaces::DEFAULT_KNOWLEDGE_DIR.into()
}
pub(super) fn default_tool_list_mode() -> String {
    workspaces::DEFAULT_TOOL_LIST_MODE.into()
}

pub(super) fn resolve_project_dir(state: &SharedState, raw: &str) -> Result<String, ApiError> {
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

pub(super) fn auto_slug(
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
    state.runtime.invalidate_workspace_meta(&ws.id);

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

/// Unified workspace gates patch aligned with `workspace.gates` (`T-43.7` / `T-44.7` / `T-44.8`).
/// Uses `deny_unknown_fields` so attempting to disable hard-locked invariants fails closed.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceGatesPatch {
    pub srp_gate: Option<String>,
    pub commit_parity_gate: Option<bool>,
    pub lsp_diagnostic_gate: Option<bool>,
    pub verification_gate: Option<bool>,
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
    pub extra_raw_extensions: Option<Vec<String>>,
    pub require_plan_approval: Option<bool>,
    pub knowledge_dir: Option<String>,
    pub tool_list_mode: Option<String>,
    pub srp_gate_mode: Option<String>,
    pub gates: Option<WorkspaceGatesPatch>,
    pub git_name: Option<String>,
    pub git_email: Option<String>,
    pub git_organisation: Option<String>,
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

    let parsed_top_srp = body
        .srp_gate_mode
        .as_deref()
        .map(mcp_studio_core::srp::SrpGateMode::parse)
        .transpose()
        .map_err(|e| ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_config", e))?;
    let parsed_nested_srp = body
        .gates
        .as_ref()
        .and_then(|g| g.srp_gate.as_deref())
        .map(mcp_studio_core::srp::SrpGateMode::parse)
        .transpose()
        .map_err(|e| ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_config", e))?;
    let requested_srp_mode = match (parsed_top_srp, parsed_nested_srp) {
        (Some(a), Some(b)) if a != b => {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config",
                "srp_gate_mode and gates.srp_gate conflict",
            ));
        }
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let requested_commit_parity = body.gates.as_ref().and_then(|g| g.commit_parity_gate);
    let requested_lsp_diag = body.gates.as_ref().and_then(|g| g.lsp_diagnostic_gate);
    let requested_verification = body.gates.as_ref().and_then(|g| g.verification_gate);
    let has_gate_update = requested_srp_mode.is_some()
        || requested_commit_parity.is_some()
        || requested_lsp_diag.is_some()
        || requested_verification.is_some();

    let has_git_fields =
        body.git_name.is_some() || body.git_email.is_some() || body.git_organisation.is_some();
    let requested_git_identity = if has_git_fields {
        let name = body.git_name.as_deref().unwrap_or("");
        let email = body.git_email.as_deref().unwrap_or("");
        let org = body.git_organisation.as_deref();
        Some(
            crate::git_ops::validate_git_identity(name, email, org).map_err(|e| {
                ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_git_identity", e)
            })?,
        )
    } else {
        None
    };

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

    let uid = auth.user_id.to_string();
    let (ws, rt) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ws = workspaces::update(conn.conn(), &id, &patch, now).map_err(map_ws_err)?;
        let rt = workspaces::get_runtime(conn.conn(), &ws.id)
            .map_err(|e| map_ws_err(workspaces::WorkspaceError::Db(e.to_string())))?;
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
    state.runtime.invalidate_workspace_meta(&id);

    if has_gate_update {
        let (prev_gates, next_gates) = super::persist_workspace_gates(
            &ws.project_dir,
            &ws.knowledge_dir,
            |g| {
                if let Some(m) = requested_srp_mode {
                    g.srp_gate = m;
                }
                if let Some(v) = requested_commit_parity {
                    g.commit_parity_gate = v;
                }
                if let Some(v) = requested_lsp_diag {
                    g.lsp_diagnostic_gate = v;
                }
                if let Some(v) = requested_verification {
                    g.verification_gate = v;
                }
            },
            now,
        )?;
        let diffs = prev_gates.diff_entries(&next_gates);
        if !diffs.is_empty() {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            for (field, before, after) in diffs {
                let meta = json!({
                    "actor_user_id": auth.user_id,
                    "field": field,
                    "before": before,
                    "after": after,
                })
                .to_string();
                if let Err(e) = mcp_studio_storage::tickets::audit(
                    conn.conn(),
                    "user",
                    Some(&uid),
                    "workspace.gates_updated",
                    Some(&ws.id),
                    Some("workspace"),
                    Some(&ws.id),
                    &meta,
                    now,
                ) {
                    state
                        .runtime
                        .metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    state.control.logger.warn(
                        "failed to write workspace.gates_updated audit row",
                        &[crate::logging::field("error", &e.to_string())],
                    );
                }
            }
        }
    }

    if let Some(raw_exts) = body.extra_raw_extensions.as_deref() {
        let trimmed_dir = ws.project_dir.trim();
        if trimmed_dir.is_empty() {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_project_dir",
                "workspace project_dir must be configured before changing raw asset extensions",
            ));
        }
        let dir = std::path::Path::new(trimmed_dir);
        let prev_result = crate::raw_assets::load_extra_raw_extensions(dir, &ws.knowledge_dir);
        let prev_audit = match &prev_result {
            Ok(v) => json!(v),
            Err(e) => {
                state.control.logger.warn(
                    "existing raw-assets-config.json could not be parsed before update",
                    &[
                        crate::logging::field("workspace_id", &ws.id),
                        crate::logging::field("error", &e.to_string()),
                    ],
                );
                json!({ "load_error": e.to_string() })
            }
        };
        let next = crate::raw_assets::save_extra_raw_extensions(dir, &ws.knowledge_dir, raw_exts)
            .map_err(|e| {
            ApiError::owned(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_raw_asset_extensions",
                e.to_string(),
            )
        })?;
        let changed = match &prev_result {
            Ok(prev) => prev != &next,
            Err(_) => true,
        };
        if changed {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            let meta = json!({
                "actor_user_id": auth.user_id,
                "before": prev_audit,
                "after": next,
            })
            .to_string();
            if let Err(e) = mcp_studio_storage::tickets::audit(
                conn.conn(),
                "user",
                Some(&uid),
                "workspace.raw_assets_config_updated",
                Some(&ws.id),
                Some("workspace"),
                Some(&ws.id),
                &meta,
                now,
            ) {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to write workspace.raw_assets_config_updated audit row",
                    &[crate::logging::field("error", &e.to_string())],
                );
            }
        }
    }

    let mut git_setup_meta: Option<crate::git_ops::GitSetupOutcome> = None;
    if let Some(git_id) = requested_git_identity {
        let dir_for_io = ws.project_dir.clone();
        let trusted_for_io = state.runtime.trusted_dir_projects.clone();
        let id_for_io = git_id.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            crate::git_ops::sync_workspace_git_identity(&dir_for_io, &trusted_for_io, &id_for_io)
        })
        .await
        .map_err(|e| {
            ApiError::owned(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                format!("failed to run git identity sync task: {e}"),
            )
        })?;

        if !outcome.ok {
            let err_msg = outcome
                .error
                .clone()
                .unwrap_or_else(|| "unknown git setup error".to_string());
            state.control.logger.warn(
                "workspace settings saved, but git setup failed",
                &[
                    crate::logging::field("workspace_id", &ws.id),
                    crate::logging::field("error", &err_msg),
                ],
            );
            let meta = json!({
                "actor_user_id": auth.user_id,
                "error": err_msg,
                "git_available": outcome.identity.git_available,
            })
            .to_string();
            let conn = mcp_studio_core::lock(&state.runtime.db);
            if let Err(e) = mcp_studio_storage::tickets::audit(
                conn.conn(),
                "user",
                Some(&uid),
                "workspace.git_setup_failed",
                Some(&ws.id),
                Some("workspace"),
                Some(&ws.id),
                &meta,
                now,
            ) {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to write workspace.git_setup_failed audit row",
                    &[crate::logging::field("error", &e.to_string())],
                );
            }
        } else if outcome.git_initialized || outcome.config_updated {
            let meta = json!({
                "actor_user_id": auth.user_id,
                "git_initialized": outcome.git_initialized,
                "config_updated": outcome.config_updated,
                "name": git_id.name,
                "email": git_id.email,
                "organisation": git_id.organisation,
            })
            .to_string();
            let conn = mcp_studio_core::lock(&state.runtime.db);
            if let Err(e) = mcp_studio_storage::tickets::audit(
                conn.conn(),
                "user",
                Some(&uid),
                "workspace.git_configured",
                Some(&ws.id),
                Some("workspace"),
                Some(&ws.id),
                &meta,
                now,
            ) {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to write workspace.git_configured audit row",
                    &[crate::logging::field("error", &e.to_string())],
                );
            }
        }
        git_setup_meta = Some(outcome);
    }

    let detail = workspace_detail_json(&state, &ws, rt.as_ref());
    if let Some(git_setup) = git_setup_meta {
        Ok(Json(json!({ "data": detail, "meta": { "git_setup": git_setup } })).into_response())
    } else {
        Ok(Json(json!({ "data": detail })).into_response())
    }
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
    state.runtime.invalidate_workspace_meta(&ws.id);
    state.runtime.clear_workspace_counters(&ws.id);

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
    state.runtime.invalidate_workspace_meta(&ws.id);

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
    state.runtime.invalidate_workspace_meta(&ws.id);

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
