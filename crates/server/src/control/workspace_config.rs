//! Control plane workspace configuration endpoints: headers, CORS, quotas,
//! policy DSL, auth modes, API tokens, OAuth config/clients/tokens, diagnostics, and snippets.

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::http::{AppState, SharedState};
use crate::logging::field;
use mcp_studio_storage::auth as token_repo;
use mcp_studio_storage::workspaces as ws_repo;

use super::{ApiError, ApiJson, audit_conn_target, now_ms, require_csrf, session_from};

// ---------------------------------------------------------------- F4c workspaces

/// Hop-by-hop / server-managed headers: must not be set by the operator.
const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
];
/// Authentication headers must not be required for entry.
const AUTH_HEADERS: &[&str] = &["authorization", "cookie"];

fn invalid_header(msg: &'static str) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid_header", msg)
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn check_response_header(name: &str, value: &str) -> Result<(), ApiError> {
    if !valid_header_name(name) {
        return Err(invalid_header("invalid response header name"));
    }
    if FORBIDDEN_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
        return Err(invalid_header(
            "header forbidden for operator configuration",
        ));
    }
    if value.contains('\r') || value.contains('\n') {
        return Err(invalid_header("header value contains CR/LF"));
    }
    if value.len() > 4096 {
        return Err(invalid_header("header value too long"));
    }
    Ok(())
}

pub(super) fn workspace_or_404(state: &AppState, id: &str) -> Result<ws_repo::Workspace, ApiError> {
    let conn = mcp_studio_core::lock(&state.runtime.db);
    ws_repo::get(conn.conn(), id)
        .map_err(|e| map_ws_err(state, &e))?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "workspace_not_found",
                "workspace not found",
            )
        })
}

fn map_ws_err(state: &AppState, e: &mcp_studio_storage::db::DbError) -> ApiError {
    state
        .control
        .logger
        .error("workspace repo error", &[field("detail", &e.to_string())]);
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal_error",
        "internal error",
    )
}

fn parse_json_or<'a>(raw: &'a str, fallback: &'a Value) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|_| fallback.clone())
}

pub(super) async fn ws_headers_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = workspace_or_404(&state, &id)?;
    let resp = parse_json_or(&ws.response_headers_json, &json!({}));
    let req = parse_json_or(&ws.require_headers_json, &json!([]));
    Ok(Json(json!({
        "data": { "response_headers": resp, "require_headers": req }
    }))
    .into_response())
}

#[derive(Deserialize)]
pub(super) struct HeadersBody {
    #[serde(default)]
    response_headers: Option<Value>,
    #[serde(default)]
    require_headers: Option<Vec<String>>,
}

pub(super) async fn ws_headers_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<HeadersBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = workspace_or_404(&state, &id)?;

    let resp_json = match &body.response_headers {
        None => ws.response_headers_json.clone(),
        Some(v) => {
            let obj = v
                .as_object()
                .ok_or_else(|| invalid_header("response_headers must be an object"))?;
            for (k, val) in obj {
                let s = val
                    .as_str()
                    .ok_or_else(|| invalid_header("header value must be a string"))?;
                check_response_header(k, s)?;
            }
            serde_json::to_string(v).unwrap_or_else(|_| "{}".to_string())
        }
    };
    let req_json = match &body.require_headers {
        None => ws.require_headers_json.clone(),
        Some(list) => {
            for n in list {
                if !valid_header_name(n) {
                    return Err(invalid_header("invalid required header name"));
                }
                if AUTH_HEADERS.contains(&n.to_ascii_lowercase().as_str()) {
                    return Err(invalid_header("auth header must not be required"));
                }
            }
            serde_json::to_string(list).unwrap_or_else(|_| "[]".to_string())
        }
    };

    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        ws_repo::set_headers(conn.conn(), &id, Some(&resp_json), Some(&req_json), now)
            .map_err(|e| map_ws_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "workspace.headers.update",
            Some("workspace"),
            Some(&id),
            now,
        );
    }
    state.runtime.invalidate_workspace_meta(&id);
    let resp = parse_json_or(&resp_json, &json!({}));
    let req = parse_json_or(&req_json, &json!([]));
    Ok(Json(json!({
        "data": { "response_headers": resp, "require_headers": req }
    }))
    .into_response())
}

pub(super) async fn ws_cors_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = workspace_or_404(&state, &id)?;
    let cors = parse_json_or(&ws.cors_json, &json!({"mode": "auto"}));
    Ok(Json(json!({ "data": { "cors": cors } })).into_response())
}

pub(super) async fn ws_cors_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<Value>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    workspace_or_404(&state, &id)?;

    validate_cors(&body)?;
    let cors_json =
        serde_json::to_string(&body).unwrap_or_else(|_| "{\"mode\":\"auto\"}".to_string());
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        ws_repo::set_cors(conn.conn(), &id, &cors_json, now).map_err(|e| map_ws_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "workspace.cors.update",
            Some("workspace"),
            Some(&id),
            now,
        );
    }
    state.runtime.invalidate_workspace_meta(&id);
    Ok(Json(json!({ "data": { "cors": body } })).into_response())
}

fn policy_dsl_err_msg(e: &mcp_studio_core::policy::PolicyDslError) -> &'static str {
    use mcp_studio_core::policy::PolicyDslError;
    match e {
        PolicyDslError::InvalidJson(_) => "invalid policy DSL JSON",
        PolicyDslError::TooManyRules(_) => "policy DSL exceeds maximum allowed rule count",
        PolicyDslError::EmptyRuleId => "policy rule id must not be empty",
        PolicyDslError::InvalidRuleId(_) => "policy rule id contains disallowed characters",
        PolicyDslError::DuplicateRuleId(_) => "duplicate policy rule id",
        PolicyDslError::InvalidPattern { .. } => "policy rule contains an invalid match pattern",
        PolicyDslError::InvalidSessionSource { .. } => {
            "policy rule has an invalid session_source (expected mcp_header, body_uuid, or wildcard)"
        }
        PolicyDslError::InvalidUtcWindow { .. } => "policy rule has an invalid utc_window (HH:MM)",
    }
}

pub(super) async fn ws_quotas_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    workspace_or_404(&state, &id)?;
    let quotas = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        ws_repo::get_quotas(conn.conn(), &id).map_err(|e| map_ws_err(&state, &e))?
    };
    Ok(Json(json!({ "data": { "quotas": quotas } })).into_response())
}

pub(super) async fn ws_quotas_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<mcp_studio_core::policy::WorkspaceQuotaConfig>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    workspace_or_404(&state, &id)?;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        ws_repo::set_quotas(conn.conn(), &id, &body, now).map_err(|e| map_ws_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "workspace.quotas.update",
            Some("workspace"),
            Some(&id),
            now,
        );
    }
    state.runtime.invalidate_workspace_meta(&id);
    Ok(Json(json!({ "data": { "quotas": body } })).into_response())
}

pub(super) async fn ws_policy_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    workspace_or_404(&state, &id)?;
    let raw = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        ws_repo::get_policy_dsl(conn.conn(), &id).map_err(|e| map_ws_err(&state, &e))?
    };
    let policy = mcp_studio_core::policy::parse_policy_dsl(&raw).map_err(|e| {
        state
            .runtime
            .metrics
            .persist_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        state.control.logger.error(
            "stored workspace policy DSL is invalid",
            &[field("workspace_id", &id), field("error", &e.to_string())],
        );
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_stored_policy",
            policy_dsl_err_msg(&e),
        )
    })?;
    Ok(Json(json!({ "data": { "policy": policy } })).into_response())
}

pub(super) async fn ws_policy_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<mcp_studio_core::policy::PolicyRuleSet>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    workspace_or_404(&state, &id)?;

    body.validate().map_err(|e| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_policy",
            policy_dsl_err_msg(&e),
        )
    })?;
    let serialized = serde_json::to_string(&body).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to serialize policy DSL",
        )
    })?;
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        ws_repo::set_policy_dsl(conn.conn(), &id, &serialized, now)
            .map_err(|e| map_ws_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "workspace.policy.update",
            Some("workspace"),
            Some(&id),
            now,
        );
    }
    Ok(Json(json!({ "data": { "policy": body } })).into_response())
}

#[derive(Deserialize)]
pub(super) struct PolicyTestBody {
    tool: String,
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    session_source: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    now_ms: Option<i64>,
    /// Optional unsaved ruleset override for dry-run testing before saving.
    #[serde(default)]
    policy: Option<mcp_studio_core::policy::PolicyRuleSet>,
}

pub(super) async fn ws_policy_test(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<PolicyTestBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    workspace_or_404(&state, &id)?;

    if body.tool.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_input",
            "tool must not be empty",
        ));
    }

    let ruleset = if let Some(candidate) = body.policy {
        candidate.validate().map_err(|e| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_policy",
                policy_dsl_err_msg(&e),
            )
        })?;
        candidate
    } else {
        let raw = {
            let conn = mcp_studio_core::lock(&state.runtime.db);
            ws_repo::get_policy_dsl(conn.conn(), &id).map_err(|e| map_ws_err(&state, &e))?
        };
        mcp_studio_core::policy::parse_policy_dsl(&raw).map_err(|e| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_policy",
                policy_dsl_err_msg(&e),
            )
        })?
    };

    let ctx = mcp_studio_core::policy::PolicyContext {
        agent_id: body.agent_id.as_deref(),
        session_source: body.session_source.as_deref(),
        tool: body.tool.trim(),
        path: body.path.as_deref(),
        branch: body.branch.as_deref(),
        now_ms: body.now_ms.unwrap_or(now),
    };
    let decision = ruleset.evaluate(&ctx);
    Ok(Json(json!({ "data": { "decision": decision } })).into_response())
}

/// CORS validation: known modes; wildcard origin + credentials forbidden
/// (control-plane-api.md §5.4, features/tunnel-domain.md).
fn validate_cors(body: &Value) -> Result<(), ApiError> {
    let obj = body.as_object().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_cors",
            "cors must be an object",
        )
    })?;
    let mode = obj.get("mode").and_then(|v| v.as_str()).unwrap_or("auto");
    if !["off", "auto", "custom"].contains(&mode) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_cors",
            "cors mode must be off/auto/custom",
        ));
    }
    let creds = obj
        .get("allow_credentials")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if creds {
        let wildcard = obj
            .get("allowed_origins")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().any(|x| x.as_str() == Some("*")))
            .unwrap_or(false);
        if wildcard {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_cors",
                "origin '*' must not be combined with allow_credentials",
            ));
        }
    }
    Ok(())
}

fn oauth_config_json(cfg: &token_repo::OAuthConfig) -> Value {
    json!({
        "issuer": cfg.issuer,
        "client_id": cfg.client_id,
        "scopes": cfg.scopes,
        "audience": cfg.audience,
        "resource": cfg.resource,
        "pkce_required": cfg.pkce_required,
        "jwks_cache_ttl_ms": cfg.jwks_cache_ttl_ms,
        "introspection": cfg.introspection,
        "access_token_ttl_secs": cfg.access_token_ttl_secs,
        "effective_access_token_ttl_secs": cfg
            .access_token_ttl_secs
            .unwrap_or(token_repo::DEFAULT_OAUTH_ACCESS_TTL_SECS),
        "updated_at": cfg.updated_at,
    })
}

fn token_json(t: &token_repo::ApiToken) -> Value {
    json!({
        "id": t.id,
        "prefix": t.prefix,
        "scopes": t.scopes,
        "expires_at": t.expires_at,
        "last_used_at": t.last_used_at,
        "revoked_at": t.revoked_at,
        "created_at": t.created_at,
    })
}

fn workspace_json(w: &ws_repo::Workspace) -> Value {
    json!({
        "id": w.id,
        "slug": w.slug,
        "title": w.title,
        "auth_mode": w.auth_mode,
        "project_dir": w.project_dir,
        "host": w.host,
        "preferred_port": w.preferred_port,
        "tool_list_mode": w.tool_list_mode,
    })
}

fn build_workspace_entries(state: &SharedState) -> Result<Vec<Value>, ApiError> {
    let (list, statuses, session_counts) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let list = ws_repo::list(conn.conn()).map_err(|e| map_ws_err(state, &e))?;
        let statuses =
            ws_repo::list_entry_statuses(conn.conn()).map_err(|e| map_ws_err(state, &e))?;
        let session_counts = mcp_studio_storage::mcp_sessions::count_active_sessions_by_workspace(
            conn.conn(),
            now_ms(),
        )
        .map_err(|e| map_ws_err(state, &e))?;
        (list, statuses, session_counts)
    };

    // Count usage of the same `project_dir` for the write-conflict warning (multi-port-gui.md).
    let mut dir_counts: HashMap<String, usize> = HashMap::new();
    for w in &list {
        let p = w.project_dir.trim();
        if !p.is_empty() {
            *dir_counts.entry(p.to_string()).or_insert(0) += 1;
        }
    }

    let mut out = Vec::with_capacity(list.len());
    for w in &list {
        let st = statuses.get(&w.id);
        let live_port = state.control.supervisor.actual_port(&w.id);
        let shared_dir = !w.project_dir.trim().is_empty()
            && dir_counts.get(w.project_dir.trim()).copied().unwrap_or(0) > 1;
        let (ws_gates, _) =
            crate::workspaces_api::read_workspace_gates(&w.project_dir, &w.knowledge_dir);
        let disabled_gates = ws_gates.disabled_primary_gates();
        let mut item = workspace_json(w);
        if let Some(obj) = item.as_object_mut() {
            obj.insert("gates".into(), json!(ws_gates));
            obj.insert("disabled_primary_gates".into(), json!(disabled_gates));
            obj.insert(
                "runtime".into(),
                json!({
                    "status": if live_port.is_some() {
                        "running"
                    } else {
                        st.map(|s| s.runtime_status.as_str()).unwrap_or("stopped")
                    },
                    "actual_port": live_port.map(i64::from).or_else(|| st.and_then(|s| s.actual_port)),
                    "last_error": st.and_then(|s| s.last_error.clone()),
                }),
            );
            obj.insert(
                "tunnel".into(),
                json!({
                    "provider": st.map(|s| s.tunnel_provider.as_str()).unwrap_or("none"),
                    "public_url": st.and_then(|s| s.tunnel_public_url.clone()),
                    "status": st.map(|s| s.tunnel_runtime_status.as_str()).unwrap_or("stopped"),
                }),
            );
            obj.insert("shared_project_dir_warning".into(), Value::Bool(shared_dir));
            obj.insert(
                "connected_sessions".into(),
                json!(session_counts.get(&w.id).copied().unwrap_or(0)),
            );
        }
        out.push(item);
    }
    Ok(out)
}

pub(super) async fn workspaces_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let items = build_workspace_entries(&state)?;
    Ok(Json(json!({ "data": items })).into_response())
}

/// `GET /api/v1/listeners` — registry of all listeners/workspaces (F7: T-7.1, T-7.4).
pub(super) async fn listeners_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let items = build_workspace_entries(&state)?;
    let active = state.control.supervisor.list_active();
    Ok(Json(json!({
        "data": {
            "active_count": active.len(),
            "listeners": items,
        }
    }))
    .into_response())
}

pub(super) async fn ws_auth_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = workspace_or_404(&state, &id)?;
    let (auth_methods, tokens, oauth) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let auth_methods = token_repo::list_auth_methods(conn.conn(), &id)
            .map_err(|e| map_auth_err(&state, &e))?;
        let tokens =
            token_repo::list_tokens(conn.conn(), &id).map_err(|e| map_auth_err(&state, &e))?;
        let oauth =
            token_repo::get_oauth_config(conn.conn(), &id).map_err(|e| map_auth_err(&state, &e))?;
        (auth_methods, tokens, oauth)
    };
    Ok(Json(json!({
        "data": {
            "mode": ws.auth_mode,
            "auth_methods": auth_methods,
            "tokens": tokens.iter().map(token_json).collect::<Vec<_>>(),
            "oauth": oauth.as_ref().map(oauth_config_json),
        }
    }))
    .into_response())
}

#[derive(Deserialize)]
pub(super) struct AuthMethodInput {
    method: String,
    #[serde(default = "default_applies_to")]
    applies_to: String,
    #[serde(default = "default_enabled_true")]
    enabled: bool,
}

fn default_applies_to() -> String {
    "all".to_string()
}

fn default_enabled_true() -> bool {
    true
}

#[derive(Deserialize)]
pub(super) struct AuthModeBody {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    auth_methods: Option<Vec<AuthMethodInput>>,
}

pub(super) async fn ws_auth_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<AuthModeBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let ws = workspace_or_404(&state, &id)?;

    let desired_methods: Vec<token_repo::AuthMethodConfig> = if let Some(list) = body.auth_methods {
        if list.is_empty() {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config",
                "at least one auth method is required",
            ));
        }
        let mut out = Vec::with_capacity(list.len());
        for item in list {
            let method = item.method.trim().to_ascii_lowercase();
            let applies_to = item.applies_to.trim().to_ascii_lowercase();
            token_repo::validate_auth_method(&method, &applies_to).map_err(|_| {
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_config",
                    "invalid auth method or applies_to (none requires local_only)",
                )
            })?;
            if method == "none" && item.enabled && !is_loopback(&ws.host) {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_config",
                    "auth 'none' is only for loopback host",
                ));
            }
            out.push(token_repo::AuthMethodConfig {
                method,
                applies_to,
                enabled: item.enabled,
                updated_at: now,
            });
        }
        out
    } else if let Some(raw_mode) = body.mode {
        let mode = raw_mode.trim().to_ascii_lowercase();
        if !["bearer", "oauth", "none"].contains(&mode.as_str()) {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config",
                "auth_mode must be bearer/oauth/none",
            ));
        }
        if mode == "none" && !is_loopback(&ws.host) {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config",
                "auth 'none' is only for loopback host",
            ));
        }
        let applies_to = if mode == "none" { "local_only" } else { "all" };
        vec![token_repo::AuthMethodConfig {
            method: mode,
            applies_to: applies_to.to_string(),
            enabled: true,
            updated_at: now,
        }]
    } else {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "auth_methods or mode is required",
        ));
    };

    let saved_methods = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let saved = token_repo::set_workspace_auth_methods(conn.conn(), &id, &desired_methods, now)
            .map_err(|e| map_auth_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "workspace.auth_mode",
            Some("workspace"),
            Some(&id),
            now,
        );
        saved
    };
    state.runtime.invalidate_workspace_meta(&id);
    let summary_mode = token_repo::summarize_auth_mode(&saved_methods);
    Ok(Json(json!({
        "data": {
            "mode": summary_mode,
            "auth_methods": saved_methods,
        }
    }))
    .into_response())
}

fn is_loopback(host: &str) -> bool {
    mcp_studio_core::is_loopback_host(host)
}

fn map_auth_err(state: &AppState, e: &mcp_studio_storage::auth::AuthError) -> ApiError {
    use mcp_studio_storage::auth::AuthError;
    match e {
        AuthError::InvalidScope(_) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "unknown scope",
        ),
        AuthError::Invalid(_) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "invalid auth configuration",
        ),
        AuthError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found")
        }
        AuthError::TokenNotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "token not found")
        }
        AuthError::TokenRevoked | AuthError::TokenExpired => ApiError::new(
            StatusCode::CONFLICT,
            "invalid_state",
            "token is no longer active",
        ),
        AuthError::Db(e) => {
            state
                .control
                .logger
                .error("auth repo error", &[field("detail", &e.to_string())]);
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "internal error",
            )
        }
    }
}

pub(super) async fn tokens_list(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    workspace_or_404(&state, &id)?;
    let list = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        token_repo::list_tokens(conn.conn(), &id).map_err(|e| map_auth_err(&state, &e))?
    };
    Ok(Json(json!({ "data": list.iter().map(token_json).collect::<Vec<_>>() })).into_response())
}

#[derive(Deserialize)]
pub(super) struct TokenCreateBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    expires_in_days: Option<i64>,
}

fn expires_at_from(now: i64, days: Option<i64>) -> Result<Option<i64>, ApiError> {
    // AUD-20: blank/omitted expiry defaults to 1 year (365 days), never permanent NULL.
    match days {
        None => Ok(Some(now.saturating_add(
            token_repo::DEFAULT_TOKEN_EXPIRY_DAYS.saturating_mul(86_400_000),
        ))),
        Some(d) if d <= 0 => Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "expires_in_days must be > 0",
        )),
        Some(d) => Ok(Some(now.saturating_add(d.saturating_mul(86_400_000)))),
    }
}

pub(super) async fn tokens_create(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<TokenCreateBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    workspace_or_404(&state, &id)?;
    let expires_at = expires_at_from(now, body.expires_in_days)?;
    let created = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let c = token_repo::create_token(
            conn.conn(),
            &id,
            &body.scopes,
            expires_at,
            now,
            &state.runtime.token_pepper,
        )
        .map_err(|e| map_auth_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "token.create",
            Some("api_token"),
            Some(&c.token.id),
            now,
        );
        c
    };
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "data": {
                "id": created.token.id,
                "prefix": created.token.prefix,
                "token": created.plaintext,
                "scopes": created.token.scopes,
                "expires_at": created.token.expires_at,
            },
            "meta": { "name": body.name }
        })),
    )
        .into_response())
}

pub(super) async fn token_rotate(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let created = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let c = token_repo::rotate_token(conn.conn(), &id, now, &state.runtime.token_pepper)
            .map_err(|e| map_auth_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "token.rotate",
            Some("api_token"),
            Some(&c.token.id),
            now,
        );
        c
    };
    Ok(Json(json!({
        "data": {
            "id": created.token.id,
            "prefix": created.token.prefix,
            "token": created.plaintext,
            "scopes": created.token.scopes,
            "expires_at": created.token.expires_at,
        }
    }))
    .into_response())
}

pub(super) async fn token_revoke(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    let removed = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let r = token_repo::revoke_token(conn.conn(), &id, now)
            .map_err(|e| map_auth_err(&state, &e))?;
        if r {
            let uid_s = auth.user_id.to_string();
            audit_conn_target(
                &state.control.logger,
                conn.conn(),
                "user",
                Some(&uid_s),
                "token.revoke",
                Some("api_token"),
                Some(&id),
                now,
            );
        }
        r
    };
    if !removed {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "token not found or already revoked",
        ));
    }
    Ok((StatusCode::NO_CONTENT, Json(json!({}))).into_response())
}

pub(super) async fn ws_oauth_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    workspace_or_404(&state, &id)?;
    let cfg = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        token_repo::get_oauth_config(conn.conn(), &id).map_err(|e| map_auth_err(&state, &e))?
    };
    Ok(Json(json!({ "data": cfg.as_ref().map(oauth_config_json) })).into_response())
}

#[derive(Deserialize)]
pub(super) struct OAuthBody {
    issuer: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    audience: Option<String>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    pkce_required: Option<bool>,
    #[serde(default)]
    jwks_cache_ttl_ms: Option<i64>,
    #[serde(default)]
    introspection: Option<bool>,
    #[serde(default)]
    access_token_ttl_secs: Option<i64>,
}

fn valid_url(u: &str) -> bool {
    u.starts_with("https://") || u.starts_with("http://")
}

pub(super) async fn ws_oauth_put(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<OAuthBody>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    workspace_or_404(&state, &id)?;

    if !valid_url(&body.issuer) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "issuer must be http(s)",
        ));
    }
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        if let Ok(Some(t)) = mcp_studio_storage::tunnels::get_config(conn.conn(), &id)
            && t.provider != "none"
            && let Some(h) = t
                .hostname
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            let expected_origin = format!("https://{h}");
            let matches_registered = body.issuer == expected_origin
                || body
                    .issuer
                    .strip_prefix(&expected_origin)
                    .is_some_and(|rest| rest.starts_with('/'));
            if !matches_registered {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_config",
                    "issuer must use a registered workspace hostname",
                ));
            }
        }
    }
    if let Some(r) = &body.resource
        && !valid_url(r)
    {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "resource must be http(s)",
        ));
    }
    // Validate token scopes so typos do not slip through (fail early).
    token_repo::normalize_scopes(&body.scopes).map_err(|e| map_auth_err(&state, &e))?;
    let ttl = body.jwks_cache_ttl_ms.unwrap_or(600_000);
    if ttl < 1000 {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "jwks_cache_ttl_ms minimal 1000",
        ));
    }
    if let Some(at_ttl) = body.access_token_ttl_secs
        && at_ttl < 60
    {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "access_token_ttl_secs must be >= 60",
        ));
    }

    let cfg = token_repo::OAuthConfig {
        workspace_id: id.clone(),
        issuer: body.issuer.clone(),
        client_id: body.client_id.clone(),
        scopes: body.scopes.clone(),
        audience: body.audience.clone(),
        resource: body.resource.clone(),
        pkce_required: body.pkce_required.unwrap_or(true),
        jwks_cache_ttl_ms: ttl,
        introspection: body.introspection.unwrap_or(false),
        access_token_ttl_secs: body.access_token_ttl_secs,
        updated_at: now,
    };
    {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        token_repo::upsert_oauth_config(conn.conn(), &cfg, now)
            .map_err(|e| map_auth_err(&state, &e))?;
        let uid_s = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            conn.conn(),
            "user",
            Some(&uid_s),
            "workspace.oauth.update",
            Some("workspace"),
            Some(&id),
            now,
        );
    }
    Ok(Json(json!({ "data": oauth_config_json(&cfg) })).into_response())
}

pub(super) async fn ws_oauth_refresh_tokens_list(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    workspace_or_404(&state, &id)?;
    let list = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        token_repo::list_refresh_tokens(conn.conn(), &id).map_err(|e| map_auth_err(&state, &e))?
    };
    Ok(Json(json!({ "data": list })).into_response())
}

pub(super) async fn ws_oauth_refresh_token_revoke(
    State(state): State<SharedState>,
    Path((id, token_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    workspace_or_404(&state, &id)?;
    let revoked = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ok = token_repo::revoke_refresh_token_by_id(conn.conn(), &id, &token_id, now)
            .map_err(|e| map_auth_err(&state, &e))?;
        if ok {
            let uid_s = auth.user_id.to_string();
            audit_conn_target(
                &state.control.logger,
                conn.conn(),
                "user",
                Some(&uid_s),
                "workspace.oauth.refresh_token.revoke",
                Some("workspace"),
                Some(&id),
                now,
            );
        }
        ok
    };
    if !revoked {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "refresh token not found or already revoked",
        ));
    }
    Ok(Json(json!({ "data": { "revoked": true } })).into_response())
}

pub(super) async fn ws_oauth_clients_list(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    workspace_or_404(&state, &id)?;
    let list = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        token_repo::list_dynamic_clients(conn.conn(), &id).map_err(|e| map_auth_err(&state, &e))?
    };
    Ok(Json(json!({ "data": list })).into_response())
}

pub(super) async fn ws_oauth_client_delete(
    State(state): State<SharedState>,
    Path((id, client_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    workspace_or_404(&state, &id)?;
    let deleted = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let ok = token_repo::delete_dynamic_client(conn.conn(), &id, &client_id)
            .map_err(|e| map_auth_err(&state, &e))?;
        if ok {
            let uid_s = auth.user_id.to_string();
            audit_conn_target(
                &state.control.logger,
                conn.conn(),
                "user",
                Some(&uid_s),
                "workspace.oauth.client.delete",
                Some("workspace"),
                Some(&id),
                now,
            );
        }
        ok
    };
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "oauth dynamic client not found",
        ));
    }
    Ok(Json(json!({ "data": { "deleted": true } })).into_response())
}

pub(super) async fn ws_diagnostics(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = workspace_or_404(&state, &id)?;

    let mut checks: Vec<Value> = Vec::new();

    // Project directory
    if ws.project_dir.is_empty() {
        checks.push(json!({"name": "project_dir", "status": "warn", "detail": "not set yet"}));
    } else {
        let dir = std::path::Path::new(&ws.project_dir);
        let status = if dir.is_dir() { "ok" } else { "error" };
        checks.push(json!({
            "name": "project_dir",
            "status": status,
            "detail": ws.project_dir
        }));
        let trusted_ok =
            mcp_studio_core::policy::validate_project_dir(dir, &state.runtime.trusted_dir_projects)
                .is_ok();
        checks.push(json!({
            "name": "trusted_dir",
            "status": if trusted_ok { "ok" } else { "warn" },
            "detail": if trusted_ok {
                "inside trusted_dir_projects"
            } else {
                "outside trusted_dir_projects (mutation rejected)"
            }
        }));
        let git = dir.join(".git").exists();
        checks.push(json!({
            "name": "git",
            "status": if git { "ok" } else { "warn" },
            "detail": if git { "git repo detected" } else { "not a git repo" }
        }));
    }

    // Port
    match ws.preferred_port {
        None => checks.push(json!({"name": "port", "status": "ok", "detail": "auto-assign"})),
        Some(p) if !(1024..=65535).contains(&p) => checks
            .push(json!({"name": "port", "status": "error", "detail": "port outside 1024-65535"})),
        Some(p) => {
            let bind = tokio::net::TcpListener::bind((ws.host.as_str(), p as u16)).await;
            checks.push(match bind {
                Ok(l) => {
                    drop(l);
                    json!({"name": "port", "status": "ok", "detail": p})
                }
                Err(_) => {
                    json!({"name": "port", "status": "error", "detail": "port cannot be bound"})
                }
            });
        }
    }

    // Grammar Rust (tree-sitter)
    let grammar = mcp_studio_ast_engine::check_syntax("fn _diagnostic() {}");
    checks.push(match grammar {
        Ok(()) => json!({"name": "grammar", "status": "ok", "detail": "tree-sitter Rust"}),
        Err(e) => json!({"name": "grammar", "status": "error", "detail": e.to_string()}),
    });

    // MCP wiring self-test: parse + protocol version.
    let handshake = crate::mcp::parse(
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
    );
    checks.push(match handshake {
        Ok(p) if p.method == "initialize" => json!({
            "name": "mcp_initialize",
            "status": "ok",
            "detail": crate::mcp::PROTOCOL_VERSION
        }),
        _ => {
            json!({"name": "mcp_initialize", "status": "error", "detail": "invalid handshake"})
        }
    });

    let ok = checks
        .iter()
        .all(|c| c.get("status").and_then(|s| s.as_str()) != Some("error"));
    Ok(Json(json!({ "data": { "ok": ok, "checks": checks } })).into_response())
}

pub(super) async fn ws_snippets(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = workspace_or_404(&state, &id)?;
    let (tunnel_pub_url, rt_port) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let pub_url = mcp_studio_storage::tunnels::get_config(conn.conn(), &ws.id)
            .map_err(|e| {
                state.control.logger.error(
                    "tunnel config repo error",
                    &[field("detail", &e.to_string())],
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "internal error",
                )
            })?
            .filter(|t| t.provider != "none")
            .and_then(|t| t.public_url)
            .filter(|u| !u.trim().is_empty());
        let rt_p = ws_repo::get_runtime(conn.conn(), &ws.id)
            .map_err(|e| map_ws_err(&state, &e))?
            .and_then(|r| r.actual_port);
        (pub_url, rt_p)
    };
    let port = state
        .control
        .supervisor
        .actual_port(&ws.id)
        .map(i64::from)
        .or(rt_port)
        .or(ws.preferred_port);
    let base = tunnel_pub_url
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .unwrap_or_else(|| match port {
            Some(p) => format!("http://{}:{}", ws.host, p),
            None => format!("http://{}", ws.host),
        });

    Ok(Json(json!({
        "data": {
            "base_url": base,
            "auth_mode": ws.auth_mode,
            "streamable": {
                "transport": "streamable-http",
                "url": format!("{base}/mcp"),
                "headers": { "Accept": "application/json, text/event-stream" }
            },
            "sse": {
                "transport": "sse",
                "url": format!("{base}/sse"),
                "available": false,
                "note": "legacy HTTP+SSE not yet served by the listener (F4c)"
            },
            "mcp_servers": {
                ws.slug.clone(): {
                    "url": format!("{base}/mcp"),
                    "transport": "streamable-http"
                }
            }
        }
    }))
    .into_response())
}

/// `GET /api/v1/workspaces/{id}/client-config` — metadata for the One-Click MCP Client Onboarding drawer.
/// Never loads or returns stored plaintext API tokens or secrets.
pub(super) async fn ws_client_config(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let ws = workspace_or_404(&state, &id)?;

    let (rt_port, active_public_urls, auth_methods, oauth_cfg, active_token_count) = {
        let conn = mcp_studio_core::lock(&state.runtime.db);
        let rt_p = ws_repo::get_runtime(conn.conn(), &ws.id)
            .map_err(|e| map_ws_err(&state, &e))?
            .and_then(|r| r.actual_port);
        let pub_urls = mcp_studio_storage::tunnels::list_active_public_urls(conn.conn(), &ws.id)
            .unwrap_or_default();
        let methods = token_repo::list_auth_methods(conn.conn(), &ws.id)
            .map_err(|e| map_auth_err(&state, &e))?;
        let oauth = token_repo::get_oauth_config(conn.conn(), &ws.id)
            .map_err(|e| map_auth_err(&state, &e))?;
        let tok_count = token_repo::list_tokens(conn.conn(), &ws.id)
            .map_err(|e| map_auth_err(&state, &e))?
            .into_iter()
            .filter(|t| t.revoked_at.is_none())
            .count();
        (rt_p, pub_urls, methods, oauth, tok_count)
    };

    let live_port = state.control.supervisor.actual_port(&ws.id);
    let listener_running = live_port.is_some();
    let effective_port = live_port.map(i64::from).or(rt_port).or(ws.preferred_port);
    let host_disp = super::host_bracket(&ws.host);
    let local_base = match effective_port {
        Some(p) => format!("http://{host_disp}:{p}"),
        None => format!("http://{host_disp}"),
    };

    let normalized_public_urls: Vec<String> = active_public_urls
        .into_iter()
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .filter(|u| !u.is_empty())
        .collect();
    let public_obj = normalized_public_urls.first().map(|primary| {
        json!({
            "base_url": primary,
            "streamable_url": format!("{primary}/mcp"),
            "sse_url": format!("{primary}/sse"),
            "all_base_urls": normalized_public_urls,
        })
    });

    let oauth_info = oauth_cfg.as_ref().map(|cfg| {
        let issuer = cfg.issuer.trim().trim_end_matches('/').to_string();
        json!({
            "issuer": issuer,
            "authorization_server_metadata": format!("{issuer}/.well-known/oauth-authorization-server"),
            "protected_resource_metadata": format!("{issuer}/.well-known/oauth-protected-resource"),
            "client_id": cfg.client_id,
            "scopes": cfg.scopes,
        })
    });

    Ok(Json(json!({
        "data": {
            "target_type": "workspace",
            "id": ws.id,
            "slug": ws.slug,
            "title": ws.title,
            "listener_running": listener_running,
            "effective_port": effective_port,
            "local": {
                "base_url": local_base,
                "streamable_url": format!("{local_base}/mcp"),
                "sse_url": format!("{local_base}/sse"),
            },
            "public": public_obj,
            "auth": {
                "summary_mode": ws.auth_mode,
                "methods": auth_methods,
                "active_token_count": active_token_count,
                "token_placeholder": "<PASTE_YOUR_MCS_TOKEN>",
                "oauth": oauth_info,
            },
            "transports": {
                "streamable": {
                    "transport": "streamable-http",
                    "path": "/mcp",
                    "headers": {
                        "Accept": "application/json, text/event-stream"
                    }
                },
                "sse": {
                    "transport": "sse",
                    "path": "/sse",
                    "headers": {
                        "Accept": "text/event-stream"
                    }
                }
            }
        }
    }))
    .into_response())
}
