//! Control Plane REST API for workspace capability policy (`T-37.1` / `T-39.1`)
//! and bounded capability probe CRUD (`T-40.2`).
//!
//! Security boundary (`D21`):
//! - All endpoints require an authenticated Control Plane operator session cookie.
//! - All mutating endpoints (`PUT`, `POST`, `PATCH`, `DELETE`) require a valid `x-csrf-token`.
//! - Agents cannot invoke these endpoints; they can only trigger operator-registered probes
//!   via `session.run_probe`.
//! - Every query is strictly scoped to `workspace_id`.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::control::{ApiError, ApiJson, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use mcp_studio_core::capability::{ReasoningEffort, WorkspaceCapabilityPolicy};
use mcp_studio_core::probes::{
    DEFAULT_PROBE_REPUTATION_BYPASS_MIN_SAMPLES, DEFAULT_PROBE_REPUTATION_BYPASS_RATE,
    DEFAULT_PROBE_TTL_MS, MAX_PROBE_TTL_MS,
};
use mcp_studio_storage::capability::{self as cap_repo, CapabilityError};
use mcp_studio_storage::commands::{self as cmd_repo, WorkspaceCommand};
use mcp_studio_storage::probes::{
    self as probe_repo, CapabilityProbe, CapabilityProbePatch, NewCapabilityProbe, ProbeError,
    SessionProbeResult,
};
use mcp_studio_storage::workspaces as ws_repo;

#[derive(Deserialize, Default)]
pub struct CapabilityPolicyPatchBody {
    pub on_prem_providers: Option<Vec<String>>,
    pub on_prem_endpoint_prefixes: Option<Vec<String>>,
    pub on_prem_credential_tags: Option<Vec<String>>,
    pub xs_claim_window_ms: Option<i64>,
    pub s_claim_window_ms: Option<i64>,
    pub m_claim_window_ms: Option<i64>,
    pub m_max_claim_extends: Option<i64>,
    pub allow_self_claim_effort_l: Option<bool>,
    pub reputation_decay_days: Option<i64>,
    pub reputation_cold_start_rate: Option<f64>,
    pub reputation_min_samples: Option<u64>,
    pub dispute_voting_window_ms: Option<i64>,
    pub dispute_quorum_min_voters: Option<u32>,
    pub disputes_per_wave_cap: Option<u32>,
}

#[derive(Deserialize, Default)]
pub struct ProbesQuery {
    #[serde(default)]
    pub enabled_only: bool,
    pub limit: Option<usize>,
}

#[derive(Deserialize)]
pub struct CreateProbeBody {
    pub probe_key: String,
    pub command_id: String,
    #[serde(default)]
    pub description: String,
    pub min_reasoning: Option<String>,
    pub reputation_bypass_rate: Option<f64>,
    pub reputation_bypass_min_samples: Option<u64>,
    pub ttl_ms: Option<i64>,
    pub enabled: Option<bool>,
}

#[derive(Deserialize, Default)]
pub struct PatchProbeBody {
    pub probe_key: Option<String>,
    pub command_id: Option<String>,
    pub description: Option<String>,
    pub min_reasoning: Option<String>,
    pub reputation_bypass_rate: Option<f64>,
    pub reputation_bypass_min_samples: Option<u64>,
    pub ttl_ms: Option<i64>,
    pub enabled: Option<bool>,
}

fn db_err() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "db_error",
        "database error",
    )
}

fn ensure_workspace(state: &SharedState, ws_id: &str) -> Result<String, ApiError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    let found = ws_repo::get(conn.conn(), ws_id).map_err(|_| db_err())?;
    match found {
        Some(w) => Ok(w.id),
        None => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "workspace_not_found",
            "workspace not found",
        )),
    }
}

fn operator_actor_id(state: &SharedState, user_id: i64) -> Result<String, ApiError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    let user = mcp_studio_storage::accounts::get_user(conn.conn()).map_err(|_| db_err())?;
    Ok(user
        .map(|u| u.username)
        .unwrap_or_else(|| format!("user:{user_id}")))
}

fn map_cap_err(e: CapabilityError) -> ApiError {
    match e {
        CapabilityError::Validation(msg) => {
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_params", msg)
        }
        CapabilityError::Db(_) => db_err(),
    }
}

fn map_probe_err(e: ProbeError) -> ApiError {
    match e {
        ProbeError::NotFound => ApiError::new(
            StatusCode::NOT_FOUND,
            "probe_not_found",
            "capability probe not found",
        ),
        ProbeError::CommandNotFound => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "command_not_found",
            "bound workspace command not found in this workspace",
        ),
        ProbeError::DuplicateKey => ApiError::new(
            StatusCode::CONFLICT,
            "duplicate_probe_key",
            "capability probe_key already exists in this workspace",
        ),
        ProbeError::Disabled => ApiError::new(
            StatusCode::CONFLICT,
            "probe_disabled",
            "capability probe is disabled",
        ),
        ProbeError::Validation(msg) => {
            ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_params", msg)
        }
        ProbeError::Db(_) => db_err(),
    }
}

fn clean_allowlist_entries(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn probe_defaults_json() -> Value {
    json!({
        "min_reasoning": ReasoningEffort::Low.as_str(),
        "reputation_bypass_rate": DEFAULT_PROBE_REPUTATION_BYPASS_RATE,
        "reputation_bypass_min_samples": DEFAULT_PROBE_REPUTATION_BYPASS_MIN_SAMPLES,
        "ttl_ms": DEFAULT_PROBE_TTL_MS,
        "max_ttl_ms": MAX_PROBE_TTL_MS,
    })
}

fn probe_json(probe: &CapabilityProbe, cmd: Option<&WorkspaceCommand>) -> Value {
    json!({
        "id": probe.id,
        "workspace_id": probe.workspace_id,
        "probe_key": probe.probe_key,
        "command_id": probe.command_id,
        "command_alias": cmd.map(|c| c.alias.as_str()),
        "command_mode": cmd.map(|c| c.mode.as_str()),
        "command_enabled": cmd.map(|c| c.enabled),
        "description": probe.description,
        "min_reasoning": probe.min_reasoning.as_str(),
        "reputation_bypass_rate": probe.reputation_bypass_rate,
        "reputation_bypass_min_samples": probe.reputation_bypass_min_samples,
        "ttl_ms": probe.ttl_ms,
        "enabled": probe.enabled,
        "created_at": probe.created_at,
        "updated_at": probe.updated_at,
    })
}

fn probe_result_json(r: &SessionProbeResult, probe_key: Option<&str>) -> Value {
    json!({
        "id": r.id,
        "workspace_id": r.workspace_id,
        "probe_id": r.probe_id,
        "probe_key": probe_key,
        "session_key": r.session_key,
        "model_entry_key": r.model_entry_key,
        "exit_code": r.exit_code,
        "passed": r.passed,
        "elapsed_ms": r.elapsed_ms,
        "output_sha256": r.output_sha256,
        "output_tail": r.output_tail,
        "ran_at": r.ran_at,
        "expires_at": r.expires_at,
    })
}

fn parse_optional_reasoning(raw: Option<&str>) -> Result<Option<ReasoningEffort>, ApiError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => ReasoningEffort::parse(v)
            .map(Some)
            .map_err(|e| ApiError::owned(StatusCode::UNPROCESSABLE_ENTITY, "invalid_params", e)),
        None => Ok(None),
    }
}

/// `GET /api/v1/workspaces/{id}/capability-policy` — read effective policy and canonical defaults.
pub async fn capability_policy_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws_id = ensure_workspace(&state, &id)?;

    let policy = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        cap_repo::get_workspace_policy(conn.conn(), &ws_id).map_err(map_cap_err)?
    };
    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "workspace_id": ws_id,
                "policy": policy,
                "defaults": WorkspaceCapabilityPolicy::default(),
            }
        })),
    )
        .into_response())
}

/// `PUT /api/v1/workspaces/{id}/capability-policy` — validate and persist full or partial policy.
pub async fn capability_policy_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CapabilityPolicyPatchBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws_id = ensure_workspace(&state, &id)?;
    let actor = operator_actor_id(&state, auth.user_id)?;

    let saved = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let mut next = cap_repo::get_workspace_policy(conn.conn(), &ws_id).map_err(map_cap_err)?;
        if let Some(items) = body.on_prem_providers {
            next.on_prem_providers = clean_allowlist_entries(items);
        }
        if let Some(items) = body.on_prem_endpoint_prefixes {
            next.on_prem_endpoint_prefixes = clean_allowlist_entries(items);
        }
        if let Some(items) = body.on_prem_credential_tags {
            next.on_prem_credential_tags = clean_allowlist_entries(items);
        }
        if let Some(v) = body.xs_claim_window_ms {
            next.xs_claim_window_ms = v;
        }
        if let Some(v) = body.s_claim_window_ms {
            next.s_claim_window_ms = v;
        }
        if let Some(v) = body.m_claim_window_ms {
            next.m_claim_window_ms = v;
        }
        if let Some(v) = body.m_max_claim_extends {
            next.m_max_claim_extends = v;
        }
        if let Some(v) = body.allow_self_claim_effort_l {
            next.allow_self_claim_effort_l = v;
        }
        if let Some(v) = body.reputation_decay_days {
            next.reputation_decay_days = v;
        }
        if let Some(v) = body.reputation_cold_start_rate {
            next.reputation_cold_start_rate = v;
        }
        if let Some(v) = body.reputation_min_samples {
            next.reputation_min_samples = v;
        }
        if let Some(v) = body.dispute_voting_window_ms {
            next.dispute_voting_window_ms = v;
        }
        if let Some(v) = body.dispute_quorum_min_voters {
            next.dispute_quorum_min_voters = v;
        }
        if let Some(v) = body.disputes_per_wave_cap {
            next.disputes_per_wave_cap = v;
        }
        cap_repo::set_workspace_policy(conn.conn(), &ws_id, &next, "user", Some(&actor), now)
            .map_err(map_cap_err)?
    };

    state.control.publish_event(
        "workspace.capability_policy_updated",
        json!({ "workspace_id": ws_id, "policy": saved }).to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "workspace_id": ws_id,
                "policy": saved,
                "defaults": WorkspaceCapabilityPolicy::default(),
            }
        })),
    )
        .into_response())
}

/// `GET /api/v1/workspaces/{id}/capability-probes` — list workspace probes and recent run outcomes.
pub async fn capability_probes_list(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<ProbesQuery>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws_id = ensure_workspace(&state, &id)?;
    let limit = q.limit.unwrap_or(25).clamp(1, 200);

    let (probes_json, results_json) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let probes =
            probe_repo::list_probes(conn.conn(), &ws_id, q.enabled_only).map_err(map_probe_err)?;
        let cmds = cmd_repo::list(conn.conn(), &ws_id).map_err(|_| db_err())?;
        let cmd_map: BTreeMap<String, WorkspaceCommand> =
            cmds.into_iter().map(|c| (c.id.clone(), c)).collect();
        let probe_key_map: BTreeMap<String, String> = probes
            .iter()
            .map(|p| (p.id.clone(), p.probe_key.clone()))
            .collect();
        let probes_json: Vec<Value> = probes
            .iter()
            .map(|p| probe_json(p, cmd_map.get(&p.command_id)))
            .collect();
        let results = probe_repo::list_probe_results(conn.conn(), &ws_id, None, None, limit)
            .map_err(map_probe_err)?;
        let results_json: Vec<Value> = results
            .iter()
            .map(|r| probe_result_json(r, probe_key_map.get(&r.probe_id).map(String::as_str)))
            .collect();
        (probes_json, results_json)
    };

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "workspace_id": ws_id,
                "probes": probes_json,
                "recent_results": results_json,
                "defaults": probe_defaults_json(),
            }
        })),
    )
        .into_response())
}

/// `GET /api/v1/workspaces/{id}/capability-probes/{probe_id}` — inspect one probe and its history.
pub async fn capability_probe_get(
    State(state): State<SharedState>,
    Path((id, probe_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws_id = ensure_workspace(&state, &id)?;

    let (probe_val, results_val) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let probe = probe_repo::get_probe(conn.conn(), &ws_id, &probe_id)
            .map_err(map_probe_err)?
            .ok_or_else(|| map_probe_err(ProbeError::NotFound))?;
        let cmd =
            cmd_repo::get_by_id(conn.conn(), &ws_id, &probe.command_id).map_err(|_| db_err())?;
        let results =
            probe_repo::list_probe_results(conn.conn(), &ws_id, None, Some(&probe.id), 50)
                .map_err(map_probe_err)?;
        let probe_val = probe_json(&probe, cmd.as_ref());
        let results_val: Vec<Value> = results
            .iter()
            .map(|r| probe_result_json(r, Some(&probe.probe_key)))
            .collect();
        (probe_val, results_val)
    };

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "probe": probe_val,
                "results": results_val,
            }
        })),
    )
        .into_response())
}

/// `POST /api/v1/workspaces/{id}/capability-probes` — register a probe bound to a workspace command.
pub async fn capability_probe_create(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CreateProbeBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws_id = ensure_workspace(&state, &id)?;
    let actor = operator_actor_id(&state, auth.user_id)?;

    let min_reasoning =
        parse_optional_reasoning(body.min_reasoning.as_deref())?.unwrap_or(ReasoningEffort::Low);
    let spec = NewCapabilityProbe {
        probe_key: body.probe_key,
        command_id: body.command_id,
        description: body.description,
        min_reasoning,
        reputation_bypass_rate: body
            .reputation_bypass_rate
            .unwrap_or(DEFAULT_PROBE_REPUTATION_BYPASS_RATE),
        reputation_bypass_min_samples: body
            .reputation_bypass_min_samples
            .unwrap_or(DEFAULT_PROBE_REPUTATION_BYPASS_MIN_SAMPLES),
        ttl_ms: body.ttl_ms.unwrap_or(DEFAULT_PROBE_TTL_MS),
        enabled: body.enabled.unwrap_or(true),
    };

    let created_json = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let probe = probe_repo::create_probe(conn.conn(), &ws_id, &spec, "user", Some(&actor), now)
            .map_err(map_probe_err)?;
        let cmd =
            cmd_repo::get_by_id(conn.conn(), &ws_id, &probe.command_id).map_err(|_| db_err())?;
        probe_json(&probe, cmd.as_ref())
    };

    state.control.publish_event(
        "workspace.capability_probes_updated",
        json!({
            "workspace_id": ws_id,
            "action": "created",
            "probe_id": created_json.get("id"),
        })
        .to_string(),
    );

    Ok((
        StatusCode::CREATED,
        Json(json!({ "data": { "probe": created_json } })),
    )
        .into_response())
}

/// `PATCH /api/v1/workspaces/{id}/capability-probes/{probe_id}` — partially update a probe.
pub async fn capability_probe_patch(
    State(state): State<SharedState>,
    Path((id, probe_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<PatchProbeBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws_id = ensure_workspace(&state, &id)?;
    let actor = operator_actor_id(&state, auth.user_id)?;

    let patch = CapabilityProbePatch {
        probe_key: body.probe_key,
        command_id: body.command_id,
        description: body.description,
        min_reasoning: parse_optional_reasoning(body.min_reasoning.as_deref())?,
        reputation_bypass_rate: body.reputation_bypass_rate,
        reputation_bypass_min_samples: body.reputation_bypass_min_samples,
        ttl_ms: body.ttl_ms,
        enabled: body.enabled,
    };

    let updated_json = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let probe = probe_repo::update_probe(
            conn.conn(),
            &ws_id,
            &probe_id,
            &patch,
            "user",
            Some(&actor),
            now,
        )
        .map_err(map_probe_err)?;
        let cmd =
            cmd_repo::get_by_id(conn.conn(), &ws_id, &probe.command_id).map_err(|_| db_err())?;
        probe_json(&probe, cmd.as_ref())
    };

    state.control.publish_event(
        "workspace.capability_probes_updated",
        json!({
            "workspace_id": ws_id,
            "action": "updated",
            "probe_id": probe_id,
        })
        .to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({ "data": { "probe": updated_json } })),
    )
        .into_response())
}

/// `DELETE /api/v1/workspaces/{id}/capability-probes/{probe_id}` — remove a probe and its history.
pub async fn capability_probe_delete(
    State(state): State<SharedState>,
    Path((id, probe_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws_id = ensure_workspace(&state, &id)?;
    let actor = operator_actor_id(&state, auth.user_id)?;

    let deleted = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        probe_repo::delete_probe(conn.conn(), &ws_id, &probe_id, "user", Some(&actor), now)
            .map_err(map_probe_err)?
    };

    state.control.publish_event(
        "workspace.capability_probes_updated",
        json!({
            "workspace_id": ws_id,
            "action": "deleted",
            "probe_id": deleted.id,
        })
        .to_string(),
    );

    Ok((
        StatusCode::OK,
        Json(json!({
            "data": {
                "deleted_id": deleted.id,
                "probe_key": deleted.probe_key,
            }
        })),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Arc;

    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{Method, Request, header};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use crate::config::{Config, Level};
    use crate::control;
    use crate::http::build_state;
    use crate::logging::Logger;
    use crate::tools::ToolRuntime;
    use mcp_studio_storage::commands::NewWorkspaceCommand;

    const CP_HOST: &str = "127.0.0.1:8787";

    async fn read_json(res: Response) -> Value {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn read_text(res: Response) -> String {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    async fn setup_app() -> (
        std::path::PathBuf,
        SharedState,
        axum::Router,
        String,
        String,
        String,
        String,
    ) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-cap-api-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let proj_a = dir.join("ws-a");
        let proj_b = dir.join("ws-b");
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::create_dir_all(&proj_b).unwrap();

        let db_path = dir.join("cap-api.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        let now = now_ms();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("backups"), now).unwrap();
        mcp_studio_storage::db::seed_dev_workspace(db.conn()).unwrap();

        let (ws_a_id, ws_b_id) = {
            let conn = db.conn();
            let wa = ws_repo::create(
                conn,
                &ws_repo::NewWorkspace {
                    slug: "cap-api-a".into(),
                    title: "Cap API A".into(),
                    description: String::new(),
                    project_dir: proj_a.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "cap-a".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "treesitter".into(),
                    ignored_paths_json: "[]".into(),
                },
                now,
            )
            .unwrap();
            let wb = ws_repo::create(
                conn,
                &ws_repo::NewWorkspace {
                    slug: "cap-api-b".into(),
                    title: "Cap API B".into(),
                    description: String::new(),
                    project_dir: proj_b.to_string_lossy().into_owned(),
                    host: "127.0.0.1".into(),
                    preferred_port: None,
                    mcp_name: "cap-b".into(),
                    mcp_version: "0.1.0".into(),
                    mcp_instructions: String::new(),
                    auth_mode: "bearer".into(),
                    auto_start: false,
                    symbol_source: "treesitter".into(),
                    ignored_paths_json: "[]".into(),
                },
                now,
            )
            .unwrap();
            (wa.id, wb.id)
        };

        let rt = ToolRuntime::new_with_options(
            db,
            60_000,
            crate::tools::DEV_PEPPER.to_vec(),
            mcp_studio_storage::secrets::MasterKey::ephemeral([0x42u8; 32], 1),
            vec![proj_a, proj_b],
        );
        rt.start_queue();
        let state = build_state(
            &Config::default(),
            &dir.to_string_lossy(),
            rt,
            Some("tok-cap-api"),
            Arc::new(Logger::new(Level::Error)),
        );
        let app = control::router(state.clone());

        let mut setup_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/setup")
            .header(header::HOST, CP_HOST)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-setup-token", "tok-cap-api")
            .body(Body::from(
                json!({
                    "username": "operator",
                    "display_name": "Operator",
                    "password": "password-cap-api-2026"
                })
                .to_string(),
            ))
            .unwrap();
        setup_req
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 45040))));
        let setup_res = app.clone().oneshot(setup_req).await.unwrap();
        assert_eq!(setup_res.status(), StatusCode::CREATED);
        let cookie = setup_res
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let csrf = read_json(setup_res).await["data"]["csrf_token"]
            .as_str()
            .unwrap()
            .to_string();

        (dir, state, app, ws_a_id, ws_b_id, cookie, csrf)
    }

    #[tokio::test]
    async fn capability_policy_api_enforces_auth_csrf_validation_and_isolation() {
        let (dir, state, app, ws_a, ws_b, cookie, csrf) = setup_app().await;

        // Unauthenticated GET is rejected.
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_a}/capability-policy"))
                    .header(header::HOST, CP_HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Missing CSRF token on PUT is rejected.
        let no_csrf = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/workspaces/{ws_a}/capability-policy"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"allow_self_claim_effort_l":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

        // Initial GET returns canonical defaults.
        let get0 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_a}/capability-policy"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get0.status(), StatusCode::OK);
        let j0 = read_json(get0).await;
        assert_eq!(j0["data"]["policy"], j0["data"]["defaults"]);

        // Invalid endpoint prefix rejected with 422.
        let bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/workspaces/{ws_a}/capability-policy"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "on_prem_endpoint_prefixes": ["ftp://vllm.local"] }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // Full update trims allowlist entries and persists all policy groups.
        let put_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/workspaces/{ws_a}/capability-policy"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "on_prem_providers": [" local-vllm ", ""],
                            "on_prem_endpoint_prefixes": ["https://vllm.local"],
                            "on_prem_credential_tags": ["corp-vllm"],
                            "xs_claim_window_ms": 240000,
                            "s_claim_window_ms": 2400000,
                            "m_claim_window_ms": 3600000,
                            "m_max_claim_extends": 6,
                            "allow_self_claim_effort_l": true,
                            "reputation_decay_days": 45,
                            "reputation_cold_start_rate": 0.4,
                            "reputation_min_samples": 5,
                            "dispute_voting_window_ms": 7200000,
                            "dispute_quorum_min_voters": 4,
                            "disputes_per_wave_cap": 3
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_ok.status(), StatusCode::OK);
        let j_put = read_json(put_ok).await;
        let pol = &j_put["data"]["policy"];
        assert_eq!(pol["on_prem_providers"], json!(["local-vllm"]));
        assert_eq!(pol["allow_self_claim_effort_l"], true);
        assert_eq!(pol["dispute_quorum_min_voters"], 4);
        assert_eq!(pol["reputation_decay_days"], 45);

        // Partial update clearing allowlist preserves unrelated fields.
        let put_clear = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/workspaces/{ws_a}/capability-policy"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "on_prem_providers": [] }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_clear.status(), StatusCode::OK);
        let j_clr = read_json(put_clear).await;
        assert_eq!(j_clr["data"]["policy"]["on_prem_providers"], json!([]));
        assert_eq!(j_clr["data"]["policy"]["dispute_quorum_min_voters"], 4);

        // D21 isolation: ws_b stays on defaults.
        let get_b = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_b}/capability-policy"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_b.status(), StatusCode::OK);
        let j_b = read_json(get_b).await;
        assert_eq!(j_b["data"]["policy"], j_b["data"]["defaults"]);

        let audit_cnt: i64 = {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            conn.conn()
                .query_row(
                    "SELECT COUNT(*) FROM audit_log
                     WHERE workspace_id = ?1 AND action = 'workspace.capability_policy_update'",
                    rusqlite::params![ws_a],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!(audit_cnt, 2);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn capability_probes_crud_results_csrf_and_d21_isolation() {
        let (dir, state, app, ws_a, ws_b, cookie, csrf) = setup_app().await;

        let (cmd_a_id, cmd_b_id) = {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            let now = now_ms();
            let ca = cmd_repo::create(
                conn.conn(),
                &ws_a,
                &NewWorkspaceCommand {
                    alias: "rust-probe".into(),
                    command: "cargo check".into(),
                    cwd_rel: String::new(),
                    mode: "oneshot".into(),
                    auto_start: false,
                    enabled: true,
                    timeout_ms: Some(30_000),
                    description: "ws-a probe".into(),
                    require_for_ticket_done: false,
                },
                now,
            )
            .unwrap();
            let cb = cmd_repo::create(
                conn.conn(),
                &ws_b,
                &NewWorkspaceCommand {
                    alias: "wsb-probe".into(),
                    command: "echo b".into(),
                    cwd_rel: String::new(),
                    mode: "oneshot".into(),
                    auto_start: false,
                    enabled: true,
                    timeout_ms: Some(10_000),
                    description: "ws-b probe".into(),
                    require_for_ticket_done: false,
                },
                now,
            )
            .unwrap();
            (ca.id, cb.id)
        };

        // Missing CSRF on POST rejected.
        let no_csrf = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_a}/capability-probes"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "probe_key": "p1", "command_id": cmd_a_id }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

        // Cross-workspace command binding rejected with 422.
        let cross_cmd = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_a}/capability-probes"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "probe_key": "cross", "command_id": cmd_b_id }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_cmd.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // Create probe succeeds (201) with alias enrichment.
        let created_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_a}/capability-probes"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "probe_key": "Rust-Check",
                            "command_id": cmd_a_id,
                            "description": "Bounded cargo check probe",
                            "min_reasoning": "medium",
                            "reputation_bypass_rate": 0.85,
                            "reputation_bypass_min_samples": 4,
                            "ttl_ms": 300000,
                            "enabled": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created_res.status(), StatusCode::CREATED);
        let created_j = read_json(created_res).await;
        let probe_id = created_j["data"]["probe"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(created_j["data"]["probe"]["probe_key"], "rust-check");
        assert_eq!(created_j["data"]["probe"]["command_alias"], "rust-probe");

        // Duplicate key rejected (409).
        let dup = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/workspaces/{ws_a}/capability-probes"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "probe_key": "rust-check", "command_id": cmd_a_id }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup.status(), StatusCode::CONFLICT);

        // Seed one run result and verify GET list + GET detail return it.
        {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            let p = probe_repo::get_probe(conn.conn(), &ws_a, &probe_id)
                .unwrap()
                .unwrap();
            probe_repo::record_probe_result(
                conn.conn(),
                &ws_a,
                &p,
                "s-api-probe",
                Some("google/gemini@medium"),
                Some(0),
                true,
                42,
                "ok",
                now_ms(),
                Some("agent"),
            )
            .unwrap();
        }
        let list_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_a}/capability-probes"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_res.status(), StatusCode::OK);
        let list_j = read_json(list_res).await;
        assert_eq!(list_j["data"]["probes"].as_array().unwrap().len(), 1);
        assert_eq!(
            list_j["data"]["recent_results"].as_array().unwrap().len(),
            1
        );
        assert_eq!(
            list_j["data"]["recent_results"][0]["probe_key"],
            "rust-check"
        );

        // D21 isolation: ws_b cannot read/patch/delete ws_a's probe.
        let b_list = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_b}/capability-probes"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(b_list.status(), StatusCode::OK);
        assert!(
            read_json(b_list).await["data"]["probes"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let b_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_b}/capability-probes/{probe_id}"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(b_get.status(), StatusCode::NOT_FOUND);
        let b_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_b}/capability-probes/{probe_id}"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(b_del.status(), StatusCode::NOT_FOUND);

        // PATCH updates fields cleanly.
        let patch_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_a}/capability-probes/{probe_id}"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "min_reasoning": "high",
                            "enabled": false,
                            "description": "Updated probe"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(patch_res.status(), StatusCode::OK);
        let patch_j = read_json(patch_res).await;
        assert_eq!(patch_j["data"]["probe"]["min_reasoning"], "high");
        assert_eq!(patch_j["data"]["probe"]["enabled"], false);
        assert_eq!(patch_j["data"]["probe"]["description"], "Updated probe");

        // GET enabled_only excludes paused probe.
        let en_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_a}/capability-probes?enabled_only=true"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(en_res.status(), StatusCode::OK);
        assert!(
            read_json(en_res).await["data"]["probes"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        // DELETE removes probe and cascades results.
        let del_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!(
                        "/api/v1/workspaces/{ws_a}/capability-probes/{probe_id}"
                    ))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_res.status(), StatusCode::OK);
        assert_eq!(
            read_json(del_res).await["data"]["deleted_id"],
            json!(probe_id)
        );
        let after_list = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{ws_a}/capability-probes"))
                    .header(header::HOST, CP_HOST)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let after_j = read_json(after_list).await;
        assert!(after_j["data"]["probes"].as_array().unwrap().is_empty());
        assert!(
            after_j["data"]["recent_results"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        // Dashboard HTML and JS assets expose the new CSP-safe cards cleanly.
        let html_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::HOST, CP_HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(html_res.status(), StatusCode::OK);
        let html = read_text(html_res).await;
        for needle in [
            r#"id="ws-capability-policy-card""#,
            r#"id="ws-capability-policy-form""#,
            r#"id="ws-capability-probes-card""#,
            r#"id="ws-capability-probe-form""#,
            r#"id="ws-capability-probes-list""#,
            r#"id="ws-capability-probe-results-list""#,
        ] {
            assert!(html.contains(needle), "index.html missing {needle}");
        }

        let governance_js = read_text(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/assets/js/tickets-governance.js")
                        .header(header::HOST, CP_HOST)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        for needle in [
            "loadCapabilityPolicy",
            "loadCapabilityProbes",
            "populateProbeCommandOptions",
        ] {
            assert!(
                governance_js.contains(needle),
                "tickets-governance.js missing {needle}"
            );
        }

        let live_js = read_text(
            app.oneshot(
                Request::builder()
                    .uri("/assets/js/tickets-live.js")
                    .header(header::HOST, CP_HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
        )
        .await;
        for needle in [
            "workspace.capability_policy_updated",
            "workspace.capability_probes_updated",
        ] {
            assert!(live_js.contains(needle), "tickets-live.js missing {needle}");
        }

        std::fs::remove_dir_all(&dir).ok();
    }
}
