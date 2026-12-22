//! Control plane User & Project Profile (F23 / D41) and read-only
//! workspace knowledge viewer endpoints.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::http::SharedState;

use super::{
    ApiError, ApiJson, audit_conn, audit_conn_target, now_ms, require_csrf, session_from,
    workspace_or_404,
};

// ---------------------------------------------------------------- F23 User & Project Profile

#[derive(Deserialize)]
pub(super) struct UserProfileBody {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    engineering_maturity: Option<String>,
    #[serde(default)]
    autonomy_level: Option<String>,
    #[serde(default)]
    tradeoff_bias: Option<String>,
    #[serde(default)]
    communication_style: Option<String>,
    #[serde(default)]
    pushback_level: Option<String>,
    #[serde(default)]
    negative_constraints: Option<Vec<String>>,
}

pub(super) async fn account_profile_get(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, _auth) = session_from(&state, &headers, now)?;
    let (profile, skipped) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let p = mcp_studio_storage::profile::get_user_profile(conn.conn()).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "failed to load user profile",
            )
        })?;
        let sk = mcp_studio_storage::profile::is_user_profile_skipped(conn.conn()).unwrap_or(false);
        (p, sk)
    };
    Ok(Json(json!({
        "data": {
            "user_profile": profile,
            "configured": profile.is_some(),
            "user_profile_skipped": skipped,
        }
    }))
    .into_response())
}

pub(super) async fn account_profile_delete(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::profile::clear_user_profile(conn.conn(), now).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "db_error",
                "failed to clear user profile",
            )
        })?;
        let uid_s = auth.user_id.to_string();
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "account.profile.clear",
            now,
        );
    }
    Ok(Json(json!({
        "data": {
            "user_profile": Value::Null,
            "configured": false,
            "user_profile_skipped": false,
        }
    }))
    .into_response())
}

fn profile_lookup_err(
    state: &SharedState,
    code: &'static str,
    msg: &'static str,
    err: impl std::fmt::Display,
) -> ApiError {
    state
        .runtime
        .metrics
        .persist_errors
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    state
        .control
        .logger
        .warn(msg, &[crate::logging::field("error", &err.to_string())]);
    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, code, msg)
}

pub(super) async fn account_profile_put(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<UserProfileBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let mut profile = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::profile::get_user_profile(conn.conn())
            .map_err(|e| profile_lookup_err(&state, "db_error", "failed to load user profile", e))?
            .unwrap_or_default()
    };
    if let Some(v) = req.role {
        profile.role = v.trim().to_string();
    }
    if let Some(v) = req.engineering_maturity {
        profile.engineering_maturity = v.trim().to_string();
    }
    if let Some(v) = req.autonomy_level {
        profile.autonomy_level =
            mcp_studio_core::profile::AutonomyLevel::parse(&v).map_err(|_| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_params",
                    "invalid autonomy_level",
                )
            })?;
    }
    if let Some(v) = req.tradeoff_bias {
        profile.tradeoff_bias = v.trim().to_string();
    }
    if let Some(v) = req.communication_style {
        profile.communication_style = v.trim().to_string();
    }
    if let Some(v) = req.pushback_level {
        profile.pushback_level = v.trim().to_string();
    }
    if let Some(list) = req.negative_constraints {
        profile.negative_constraints = list
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    profile.validate().map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_params",
            "user profile validation failed",
        )
    })?;

    let saved = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let saved = mcp_studio_storage::profile::upsert_user_profile(conn.conn(), &profile, now)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "failed to save user profile",
                )
            })?;
        let uid_s = auth.user_id.to_string();
        audit_conn(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "account.profile.update",
            now,
        );
        saved
    };

    Ok(Json(json!({
        "data": {
            "user_profile": saved,
            "configured": true,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
pub(super) struct ProjectProfileBody {
    #[serde(default)]
    project_type: Option<String>,
    #[serde(default)]
    phase: Option<String>,
    #[serde(default)]
    stack_familiarity: Option<String>,
    #[serde(default)]
    principles: Option<Vec<String>>,
    #[serde(default)]
    audit_cadence: Option<String>,
    #[serde(default)]
    audit_every_n: Option<u32>,
    #[serde(default)]
    audit_skills_source: Option<String>,
    #[serde(default)]
    audit_skills: Option<Vec<String>>,
    #[serde(default)]
    install_audit_skills: Option<bool>,
    #[serde(default)]
    dod_preset: Option<String>,
    #[serde(default)]
    dod_items: Option<Vec<String>>,
    #[serde(default)]
    vision: Option<String>,
    #[serde(default)]
    v1_target: Option<String>,
    #[serde(default)]
    future_potential: Option<String>,
    #[serde(default)]
    hard_constraints: Option<Vec<String>>,
    #[serde(default)]
    non_goals: Option<Vec<String>>,
    #[serde(default)]
    project_constraints: Option<Vec<String>>,
}

pub(super) async fn ws_profile_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, _auth) = session_from(&state, &headers, now)?;
    let (ws, user_profile, changes_since_audit, deferral, profiling_skipped) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ws = mcp_studio_storage::workspaces::get(conn.conn(), &id)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "failed to query workspace",
                )
            })?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found")
            })?;
        let user_profile =
            mcp_studio_storage::profile::get_user_profile(conn.conn()).map_err(|e| {
                profile_lookup_err(&state, "db_error", "failed to load user profile", e)
            })?;
        let changes =
            mcp_studio_storage::profile::get_workspace_audit_changes(conn.conn(), &id).unwrap_or(0);
        let deferral = mcp_studio_storage::profile::get_workspace_audit_deferral(conn.conn(), &id)
            .unwrap_or_default();
        let skipped = mcp_studio_storage::profile::is_workspace_profiling_skipped(conn.conn(), &id)
            .unwrap_or(false);
        (ws, user_profile, changes, deferral, skipped)
    };
    let project_mode = if !ws.project_dir.trim().is_empty()
        && crate::knowledges::is_brownfield_project_in(
            std::path::Path::new(&ws.project_dir),
            &ws.knowledge_dir,
        ) {
        "brownfield"
    } else {
        "greenfield"
    };
    let project_profile = if ws.project_dir.trim().is_empty() {
        None
    } else {
        crate::knowledges::read_project_profile_in(
            std::path::Path::new(&ws.project_dir),
            &ws.knowledge_dir,
        )
        .map_err(|e| {
            profile_lookup_err(&state, "profile_error", "failed to read project profile", e)
        })?
    };
    let audit_deferred = deferral.is_active(changes_since_audit);
    let audit_due = mcp_studio_core::profile::is_audit_due(
        project_profile.as_ref(),
        changes_since_audit,
        deferral.deferred_until_changes,
    );
    let compact_digest = mcp_studio_core::profile::build_compact_constitution_digest(
        user_profile.as_ref(),
        project_profile.as_ref(),
        audit_due,
    );
    let recommended = mcp_studio_core::profile::recommended_audit_skills(
        project_profile
            .as_ref()
            .map(|p| p.stack_familiarity.as_str())
            .unwrap_or(""),
        project_profile
            .as_ref()
            .map(|p| p.project_type.as_str())
            .unwrap_or("service"),
    );

    Ok(Json(json!({
        "data": {
            "workspace_id": id,
            "project_mode": project_mode,
            "profiling_skipped": profiling_skipped,
            "project_profile": project_profile,
            "configured": project_profile.is_some(),
            "compact_digest": compact_digest,
            "changes_since_audit": changes_since_audit,
            "audit_due": audit_due,
            "audit_deferred": audit_deferred,
            "audit_deferred_until_changes": deferral.deferred_until_changes,
            "audit_deferred_reason": deferral.reason,
            "recommended_audit_skills": recommended,
        }
    }))
    .into_response())
}

pub(super) async fn ws_profile_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<ProjectProfileBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let ws = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::get(conn.conn(), &id)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "failed to query workspace",
                )
            })?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found")
            })?
    };
    if ws.project_dir.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_params",
            "workspace project_dir is not configured",
        ));
    }
    let dir = std::path::PathBuf::from(&ws.project_dir);
    let mut profile = crate::knowledges::read_project_profile_in(&dir, &ws.knowledge_dir)
        .map_err(|e| {
            profile_lookup_err(&state, "profile_error", "failed to read project profile", e)
        })?
        .unwrap_or_default();

    let clean_vec = |v: Vec<String>| -> Vec<String> {
        v.into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    };

    if let Some(v) = req.project_type {
        profile.project_type = v.trim().to_string();
    }
    if let Some(v) = req.phase {
        profile.phase = mcp_studio_core::profile::ProjectPhase::parse(&v).map_err(|_| {
            ApiError::new(StatusCode::BAD_REQUEST, "invalid_params", "invalid phase")
        })?;
    }
    if let Some(v) = req.stack_familiarity {
        profile.stack_familiarity = v.trim().to_string();
    }
    if let Some(v) = req.principles {
        profile.principles = clean_vec(v);
    }
    if let Some(v) = req.audit_cadence {
        profile.audit_cadence =
            mcp_studio_core::profile::AuditCadence::parse(&v).map_err(|_| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_params",
                    "invalid audit_cadence",
                )
            })?;
    }
    if let Some(v) = req.audit_every_n {
        profile.audit_every_n = v.clamp(1, 100);
    }
    if let Some(v) = req.audit_skills_source {
        profile.audit_skills_source = v.trim().to_string();
    }
    if let Some(v) = req.audit_skills {
        profile.audit_skills = clean_vec(v);
    }
    if let Some(v) = req.dod_preset {
        let preset = mcp_studio_core::profile::DodPreset::parse(&v).map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_params",
                "invalid dod_preset",
            )
        })?;
        profile.dod_preset = preset;
        if req.dod_items.is_none() && preset != mcp_studio_core::profile::DodPreset::Custom {
            profile.dod_items = preset.default_items();
        }
    }
    if let Some(v) = req.dod_items {
        profile.dod_items = clean_vec(v);
    }
    if let Some(v) = req.vision {
        profile.vision = v.trim().to_string();
    }
    if let Some(v) = req.v1_target {
        profile.v1_target = v.trim().to_string();
    }
    if let Some(v) = req.future_potential {
        profile.future_potential = v.trim().to_string();
    }
    if let Some(v) = req.hard_constraints {
        profile.hard_constraints = clean_vec(v);
    }
    if let Some(v) = req.non_goals {
        profile.non_goals = clean_vec(v);
    }
    if let Some(v) = req.project_constraints {
        profile.project_constraints = clean_vec(v);
    }

    let (path, recalibration_hint, warnings) =
        crate::knowledges::write_project_profile_in(&dir, &ws.knowledge_dir, &profile, now)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_params",
                    "failed to write project profile",
                )
            })?;

    let sync_skills = req
        .install_audit_skills
        .unwrap_or(!profile.audit_skills.is_empty());
    let audit_skills_sync = if sync_skills {
        Some(crate::knowledges::sync_audit_skills_offline_safe(
            &dir,
            &profile.audit_skills_source,
            &profile.audit_skills,
        ))
    } else {
        None
    };

    profile.updated_at = now;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "workspace.profile.update",
            Some("workspace"),
            Some(&id),
            now,
        );
    }

    Ok(Json(json!({
        "data": {
            "workspace_id": id,
            "path": path,
            "project_profile": profile,
            "phase_recalibration_hint": recalibration_hint,
            "audit_skills_sync": audit_skills_sync,
            "warnings": warnings,
        }
    }))
    .into_response())
}

pub(super) async fn ws_profile_mark_audit_done(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        mcp_studio_storage::workspaces::get(conn.conn(), &id)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "failed to query workspace",
                )
            })?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found")
            })?;
        mcp_studio_storage::profile::reset_workspace_audit_counter(conn.conn(), &id, now).map_err(
            |_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "db_error",
                    "failed to reset audit counter",
                )
            },
        )?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "workspace.profile.audit_done",
            Some("workspace"),
            Some(&id),
            now,
        );
    }
    Ok(Json(json!({
        "data": {
            "workspace_id": id,
            "changes_since_audit": 0,
            "audit_due": false,
            "reset_at": now,
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
pub(super) struct KnowledgeFileQuery {
    path: String,
}

pub(super) async fn ws_knowledges_list(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = workspace_or_404(&state, &id)?;
    let kdir = crate::knowledges::effective_knowledge_dir(&ws.knowledge_dir);
    let kdir_warning = mcp_studio_storage::workspaces::knowledge_dir_warning(&kdir);
    if ws.project_dir.trim().is_empty() {
        return Ok(Json(json!({
            "data": {
                "workspace_id": id,
                "configured": false,
                "knowledge_dir": kdir,
                "knowledge_dir_warning": kdir_warning,
                "project_mode": "greenfield",
                "project_profile_ready": false,
                "tier1_ready": false,
                "files": [],
            }
        }))
        .into_response());
    }
    let dir = std::path::Path::new(&ws.project_dir);
    let files = crate::knowledges::list_knowledge_files_in(dir, &kdir).map_err(|e| {
        profile_lookup_err(
            &state,
            "knowledge_error",
            "failed to list knowledge files",
            e,
        )
    })?;
    let tiers = crate::knowledges::inspect_knowledge_tiers_in(dir, &kdir).map_err(|e| {
        profile_lookup_err(
            &state,
            "knowledge_error",
            "failed to inspect knowledge tiers",
            e,
        )
    })?;
    let is_brownfield = crate::knowledges::is_brownfield_project_in(dir, &kdir);
    let project_profile_ready = crate::knowledges::read_project_profile_in(dir, &kdir)
        .map_err(|e| {
            profile_lookup_err(&state, "profile_error", "failed to read project profile", e)
        })?
        .is_some();
    Ok(Json(json!({
        "data": {
            "workspace_id": id,
            "configured": true,
            "knowledge_dir": kdir,
            "knowledge_dir_warning": kdir_warning,
            "project_mode": if is_brownfield { "brownfield" } else { "greenfield" },
            "project_profile_ready": project_profile_ready,
            "tier1_ready": tiers.tier1_ready,
            "files": files,
        }
    }))
    .into_response())
}

pub(super) async fn ws_knowledges_file(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    Query(query): Query<KnowledgeFileQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = workspace_or_404(&state, &id)?;
    if ws.project_dir.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_params",
            "workspace project_dir is not configured",
        ));
    }
    let dir = std::path::Path::new(&ws.project_dir);
    let (norm_path, content) =
        crate::knowledges::read_knowledge_file_in(dir, &ws.knowledge_dir, &query.path).map_err(
            |msg| {
                let lower = msg.to_ascii_lowercase();
                if lower.contains("not found")
                    || lower.contains("no such file")
                    || lower.contains("does not exist")
                    || lower.contains("does not have")
                {
                    ApiError::new(
                        StatusCode::NOT_FOUND,
                        "not_found",
                        "knowledge file not found",
                    )
                } else if lower.contains("exceeds") {
                    ApiError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "payload_too_large",
                        "knowledge file exceeds maximum readable size",
                    )
                } else if lower.contains("utf-8") {
                    ApiError::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "invalid_encoding",
                        "knowledge file is not valid UTF-8",
                    )
                } else {
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_params",
                        "invalid knowledge file path",
                    )
                }
            },
        )?;
    Ok(Json(json!({
        "data": {
            "workspace_id": id,
            "path": norm_path,
            "bytes": content.len(),
            "content": content,
        }
    }))
    .into_response())
}
