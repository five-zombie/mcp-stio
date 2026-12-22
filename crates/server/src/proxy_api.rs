//! Control Plane API for Upstream Connections / Proxy (F6: T-6.8;
//! docs/control-plane-api.md 5.6).

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::control::{ApiError, ApiJson, audit_conn_target, now_ms, require_csrf, session_from};
use crate::http::SharedState;
use crate::proxy::SECRET_HEADER_PREFIX;
use mcp_studio_core::proxy::{has_crlf, is_forbidden_upstream_header, is_sensitive_header_name};
use mcp_studio_storage::secrets::{self, SecretOwnerType};
use mcp_studio_storage::upstreams::{self, NewUpstream, UpstreamConnection, UpstreamError};
use mcp_studio_storage::workspaces;

fn map_upstream_err(e: UpstreamError) -> ApiError {
    match e {
        UpstreamError::UnsafeUrl(_) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsafe_upstream",
            "upstream URL is forbidden (SSRF guard)",
        ),
        UpstreamError::InvalidName => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "upstream name is invalid or reserved",
        ),
        UpstreamError::InvalidTransport => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "transport must be streamable or sse",
        ),
        UpstreamError::InvalidAuthMode => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "auth_mode must be none, bearer, or header",
        ),
        UpstreamError::InvalidTimeout => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "timeout_ms must be between 1000 and 600000",
        ),
        UpstreamError::InvalidHeader(_) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "upstream header is forbidden or invalid",
        ),
        UpstreamError::DuplicateName => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            "upstream name already exists in this workspace",
        ),
        UpstreamError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "connection not found")
        }
        UpstreamError::Db(_) => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "upstream database error",
        ),
    }
}

fn ensure_ws(state: &SharedState, id: &str) -> Result<workspaces::Workspace, ApiError> {
    let db = mcp_studio_core::lock(&state.runtime.db);
    workspaces::get(db.conn(), id)
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", "db"))?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "workspace not found"))
}

fn new_conn_id() -> String {
    let mut buf = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut buf);
    format!("conn_{}", hex::encode(buf))
}

type SplitHeaders = (BTreeMap<String, String>, Vec<(String, String)>);

fn split_headers(raw: &BTreeMap<String, String>) -> Result<SplitHeaders, ApiError> {
    let mut plain = BTreeMap::new();
    let mut secret_hdrs = Vec::new();
    for (k, v) in raw {
        if is_forbidden_upstream_header(k) || has_crlf(k) || has_crlf(v) {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_config",
                "upstream header is forbidden or invalid",
            ));
        }
        if is_sensitive_header_name(k) {
            secret_hdrs.push((k.to_ascii_lowercase(), v.clone()));
        } else {
            plain.insert(k.clone(), v.clone());
        }
    }
    Ok((plain, secret_hdrs))
}

fn connection_view(state: &SharedState, conn: &UpstreamConnection) -> Result<Value, ApiError> {
    let (rt, secret_names) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let rt = upstreams::get_runtime(db.conn(), &conn.id).map_err(map_upstream_err)?;
        let meta =
            secrets::list_secret_meta(db.conn(), SecretOwnerType::UpstreamConnection, &conn.id)
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "failed to load upstream secret metadata",
                    )
                })?;
        let names: Vec<String> = meta
            .into_iter()
            .filter_map(|m| {
                m.name
                    .strip_prefix(SECRET_HEADER_PREFIX)
                    .map(|s| s.to_string())
            })
            .collect();
        (rt, names)
    };

    let mut headers_masked = Map::new();
    for (k, v) in &conn.headers {
        headers_masked.insert(k.clone(), Value::String(v.clone()));
    }
    for sk in &secret_names {
        headers_masked.insert(sk.clone(), Value::String("••••".to_string()));
    }

    let metrics = state.control.proxy.snapshot_upstream(&conn.id);
    Ok(json!({
        "id": conn.id,
        "workspace_id": conn.workspace_id,
        "name": conn.name,
        "url": conn.url,
        "transport": conn.transport,
        "auth_mode": conn.auth_mode,
        "headers": headers_masked,
        "secret_header_names": secret_names,
        "timeout_ms": conn.timeout_ms,
        "health_path": conn.health_path,
        "enabled": conn.enabled,
        "runtime": {
            "status": rt.as_ref().map(|r| r.status.as_str()).unwrap_or("unknown"),
            "latency_ms": rt.as_ref().and_then(|r| r.latency_ms),
            "last_checked_at": rt.as_ref().and_then(|r| r.last_checked_at),
            "last_error": rt.as_ref().and_then(|r| r.last_error.clone()),
        },
        "metrics": metrics,
        "created_at": conn.created_at,
        "updated_at": conn.updated_at,
    }))
}

/// `GET /api/v1/workspaces/{id}/connections`
pub async fn connections_list(
    State(state): State<SharedState>,
    Path(ws_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    ensure_ws(&state, &ws_id)?;
    let conns = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        upstreams::list_by_workspace(db.conn(), &ws_id).map_err(map_upstream_err)?
    };
    let items: Vec<Value> = conns
        .iter()
        .map(|c| connection_view(&state, c))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "data": { "connections": items } })).into_response())
}

#[derive(Deserialize)]
pub struct CreateConnectionReq {
    pub name: String,
    pub url: String,
    #[serde(default = "default_transport")]
    pub transport: String,
    #[serde(default = "default_auth_mode")]
    pub auth_mode: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub bearer_token: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: i64,
    #[serde(default = "default_health_path")]
    pub health_path: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_transport() -> String {
    "streamable".to_string()
}
fn default_auth_mode() -> String {
    "none".to_string()
}
fn default_timeout_ms() -> i64 {
    60_000
}
fn default_health_path() -> String {
    "/health".to_string()
}
fn default_true() -> bool {
    true
}

/// `POST /api/v1/workspaces/{id}/connections`
pub async fn connections_create(
    State(state): State<SharedState>,
    Path(ws_id): Path<String>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<CreateConnectionReq>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;
    ensure_ws(&state, &ws_id)?;

    let (plain_headers, mut secret_headers) = split_headers(&req.headers)?;
    if let Some(tok) = req.bearer_token.as_deref() {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            if has_crlf(trimmed) {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_config",
                    "bearer_token contains illegal characters",
                ));
            }
            secret_headers.push(("authorization".to_string(), format!("Bearer {trimmed}")));
        }
    }

    let id = new_conn_id();
    let policy = state.control.proxy.ssrf_policy();

    let created = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let kv = if secret_headers.is_empty() {
            None
        } else {
            Some(secrets::current_key_version(db.conn()).map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "secret_error",
                    "failed to read current key_version",
                )
            })?)
        };
        let conn = upstreams::create(
            db.conn(),
            &NewUpstream {
                id: &id,
                workspace_id: &ws_id,
                name: req.name.trim(),
                url: req.url.trim(),
                transport: req.transport.trim(),
                auth_mode: req.auth_mode.trim(),
                headers: &plain_headers,
                timeout_ms: req.timeout_ms,
                health_path: req.health_path.trim(),
                enabled: req.enabled,
                now,
            },
            policy,
        )
        .map_err(map_upstream_err)?;

        if let Some(kv) = kv {
            for (hk, hv) in &secret_headers {
                let sname = format!("{SECRET_HEADER_PREFIX}{hk}");
                secrets::put_secret(
                    db.conn(),
                    &state.runtime.master_key.key,
                    kv,
                    SecretOwnerType::UpstreamConnection,
                    &conn.id,
                    &sname,
                    hv.as_bytes(),
                    now,
                )
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "secret_error",
                        "failed to save upstream secret header",
                    )
                })?;
            }
        }
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            db.conn(),
            "user",
            Some(&uid),
            "connection.created",
            Some("upstream_connection"),
            Some(&conn.id),
            now,
        );
        conn
    };

    let data = connection_view(&state, &created)?;
    Ok((StatusCode::CREATED, Json(json!({ "data": data }))).into_response())
}

/// `GET /api/v1/connections/{id}`
pub async fn connections_get(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    session_from(&state, &headers, now)?;
    let conn = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        upstreams::get(db.conn(), &id)
            .map_err(map_upstream_err)?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "connection not found")
            })?
    };
    let data = connection_view(&state, &conn)?;
    Ok(Json(json!({ "data": data })).into_response())
}

#[derive(Deserialize)]
pub struct PatchConnectionReq {
    pub name: Option<String>,
    pub url: Option<String>,
    pub transport: Option<String>,
    pub auth_mode: Option<String>,
    pub headers: Option<BTreeMap<String, String>>,
    pub bearer_token: Option<String>,
    pub timeout_ms: Option<i64>,
    pub health_path: Option<String>,
    pub enabled: Option<bool>,
}

/// `PATCH /api/v1/connections/{id}`
pub async fn connections_patch(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<PatchConnectionReq>,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let policy = state.control.proxy.ssrf_policy();

    let updated = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let mut current = upstreams::get(db.conn(), &id)
            .map_err(map_upstream_err)?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "connection not found")
            })?;

        if let Some(n) = req.name {
            current.name = n.trim().to_string();
        }
        if let Some(u) = req.url {
            current.url = u.trim().to_string();
        }
        if let Some(t) = req.transport {
            current.transport = t.trim().to_string();
        }
        if let Some(a) = req.auth_mode {
            current.auth_mode = a.trim().to_string();
        }
        if let Some(ms) = req.timeout_ms {
            current.timeout_ms = ms;
        }
        if let Some(hp) = req.health_path {
            current.health_path = hp.trim().to_string();
        }
        if let Some(en) = req.enabled {
            current.enabled = en;
        }
        current.updated_at = now;

        let mut secret_hdrs = Vec::new();
        if let Some(hdrs) = req.headers {
            let (plain, sec) = split_headers(&hdrs)?;
            current.headers = plain;
            secret_hdrs.extend(sec);
        }
        if let Some(tok) = req.bearer_token.as_deref() {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                if has_crlf(trimmed) {
                    return Err(ApiError::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "invalid_config",
                        "bearer_token contains illegal characters",
                    ));
                }
                secret_hdrs.push(("authorization".to_string(), format!("Bearer {trimmed}")));
            }
        }

        let kv = if secret_hdrs.is_empty() {
            None
        } else {
            Some(secrets::current_key_version(db.conn()).map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "secret_error",
                    "failed to read current key_version",
                )
            })?)
        };
        let saved = upstreams::update(db.conn(), &current, policy).map_err(map_upstream_err)?;
        if let Some(kv) = kv {
            for (hk, hv) in &secret_hdrs {
                let sname = format!("{SECRET_HEADER_PREFIX}{hk}");
                secrets::put_secret(
                    db.conn(),
                    &state.runtime.master_key.key,
                    kv,
                    SecretOwnerType::UpstreamConnection,
                    &saved.id,
                    &sname,
                    hv.as_bytes(),
                    now,
                )
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "secret_error",
                        "failed to save upstream secret header",
                    )
                })?;
            }
        }
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            db.conn(),
            "user",
            Some(&uid),
            "connection.updated",
            Some("upstream_connection"),
            Some(&saved.id),
            now,
        );
        saved
    };
    state.control.proxy.invalidate_upstream(&updated.id);
    let data = connection_view(&state, &updated)?;
    Ok(Json(json!({ "data": data })).into_response())
}

/// `DELETE /api/v1/connections/{id}`
pub async fn connections_delete(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let deleted = upstreams::delete(db.conn(), &id).map_err(map_upstream_err)?;
        if !deleted {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "connection not found",
            ));
        }
        let uid = auth.user_id.to_string();
        audit_conn_target(
            &state.control.logger,
            db.conn(),
            "user",
            Some(&uid),
            "connection.deleted",
            Some("upstream_connection"),
            Some(&id),
            now,
        );
    }
    state.control.proxy.invalidate_upstream(&id);
    Ok(Json(json!({ "data": { "deleted": true, "id": id } })).into_response())
}

/// `POST /api/v1/connections/{id}/test`
pub async fn connections_test(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = now_ms();
    let (_, auth) = session_from(&state, &headers, now)?;
    require_csrf(&headers, &auth)?;

    let state_bg = state.clone();
    let id_bg = id.clone();
    let res = tokio::task::spawn_blocking(move || {
        state_bg
            .control
            .proxy
            .test_connection(&state_bg, &id_bg, now)
    })
    .await;

    match res {
        Ok(Ok(out)) => Ok(Json(json!({
            "data": {
                "connection_id": out.connection_id,
                "target_url": out.target_url,
                "status": out.status,
                "latency_ms": out.latency_ms,
                "protocol_version": out.protocol_version,
                "tool_count": out.tool_count,
                "tools": out.tools,
            }
        }))
        .into_response()),
        Ok(Err(e)) => {
            let status = StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_GATEWAY);
            Ok((
                status,
                Json(json!({ "error": { "code": e.code, "message": e.message } })),
            )
                .into_response())
        }
        Err(_) => Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to run the upstream test task",
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use axum::Router;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use axum::routing::post;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;
    use crate::config::{Config, Level};
    use crate::control;
    use crate::http::{build_state, mcp_router_for_workspace};
    use crate::logging::Logger;
    use crate::tools::ToolRuntime;
    use mcp_studio_storage::db::Db;
    use mcp_studio_storage::tickets::DEFAULT_WORKSPACE;

    fn setup_state() -> (std::path::PathBuf, SharedState, String, String) {
        let dir = std::env::temp_dir().join(format!("mcs_f6_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("s.db");
        let db = Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("bak"), 1000).unwrap();
        mcp_studio_storage::db::seed_dev_workspace(db.conn()).unwrap();
        let rt = ToolRuntime::new(db, 60_000);
        let cfg = Config::default();
        let logger = Arc::new(Logger::new(Level::Error));
        let state = build_state(&cfg, &dir.to_string_lossy(), rt, None, logger);

        let (tok, csrf) = {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let h = mcp_studio_storage::accounts::hash_password("SafePassF6_99!").unwrap();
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

    async fn spawn_mock_upstream(
        tag: &'static str,
        as_sse: bool,
        fail_flag: Arc<AtomicBool>,
        call_counter: Arc<AtomicUsize>,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let app = Router::new().route(
            "/mcp",
            post(move |headers: HeaderMap, body: axum::body::Bytes| {
                let fail = fail_flag.clone();
                let counter = call_counter.clone();
                async move {
                    if fail.load(Ordering::SeqCst) {
                        return (StatusCode::SERVICE_UNAVAILABLE, "down").into_response();
                    }
                    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let id = req.get("id").cloned().unwrap_or(json!(1));
                    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    let payload = match method {
                        "initialize" => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "protocolVersion": "2025-03-26",
                                "serverInfo": { "name": tag, "version": "1.0.0" },
                                "capabilities": { "tools": {} }
                            }
                        }),
                        "tools/list" => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "tools": [
                                    {
                                        "name": "search",
                                        "description": "search data",
                                        "annotations": { "readOnlyHint": true },
                                        "inputSchema": { "type": "object" }
                                    },
                                    {
                                        "name": "mutate",
                                        "description": "mutate data",
                                        "annotations": { "readOnlyHint": false },
                                        "inputSchema": { "type": "object" }
                                    }
                                ]
                            }
                        }),
                        "tools/call" => {
                            counter.fetch_add(1, Ordering::SeqCst);
                            let auth_seen = headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "from": tag,
                                    "auth_present": !auth_seen.is_empty(),
                                    "api_key": "upstream-secret-must-be-redacted"
                                }
                            })
                        }
                        _ => json!({"jsonrpc": "2.0", "id": id, "result": {}}),
                    };
                    if as_sse {
                        let body = format!("event: message\ndata: {payload}\n\n");
                        (
                            StatusCode::OK,
                            [("content-type", "text/event-stream")],
                            body,
                        )
                            .into_response()
                    } else {
                        (StatusCode::OK, Json(payload)).into_response()
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (port, handle)
    }

    #[tokio::test]
    async fn f6_proxy_ssrf_masking_aggregation_namespace_cache_failover_and_metrics() {
        let (dir, state, cookie, csrf) = setup_state();
        let ctrl = control::router(state.clone());

        // 1. The SSRF guard rejects the metadata URL with 422 unsafe_upstream
        let meta_url = format!("{}://{}/latest/meta-data", "http", "169.254.169.254");
        let res = ctrl
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{DEFAULT_WORKSPACE}/connections"
                    ))
                    .header("host", "127.0.0.1:8787")
                    .header("cookie", &cookie)
                    .header("x-csrf-token", &csrf)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "name": "badmeta",
                            "url": meta_url,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = read_json(res).await;
        assert_eq!(body["error"]["code"], "unsafe_upstream");

        // 2. Enable dev mode to test two local mock upstreams (streamable + SSE)
        state.control.proxy.set_allow_private_dev(true);
        let fail_a = Arc::new(AtomicBool::new(false));
        let calls_a = Arc::new(AtomicUsize::new(0));
        let fail_b = Arc::new(AtomicBool::new(false));
        let calls_b = Arc::new(AtomicUsize::new(0));

        let (port_a, h_a) =
            spawn_mock_upstream("up_a", false, fail_a.clone(), calls_a.clone()).await;
        let (port_b, h_b) =
            spawn_mock_upstream("up_b", true, fail_b.clone(), calls_b.clone()).await;
        let url_a = format!("{}://127.0.0.1:{port_a}/mcp", "http");
        let url_b = format!("{}://127.0.0.1:{port_b}/mcp", "http");

        // Create upstream A (streamable + Bearer secret)
        let res = ctrl
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{DEFAULT_WORKSPACE}/connections"
                    ))
                    .header("host", "127.0.0.1:8787")
                    .header("cookie", &cookie)
                    .header("x-csrf-token", &csrf)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "name": "alpha",
                            "url": url_a,
                            "transport": "streamable",
                            "auth_mode": "bearer",
                            "bearer_token": "tok-super-secret-a",
                            "headers": { "X-Tenant": "t1" }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let ca = read_json(res).await;
        let id_a = ca["data"]["id"].as_str().unwrap().to_string();
        // The secret header must be masked; the plaintext must not leak
        assert_eq!(ca["data"]["headers"]["authorization"], "••••");
        assert!(!ca.to_string().contains("tok-super-secret-a"));

        // Create upstream B (HTTP+SSE)
        let res = ctrl
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{DEFAULT_WORKSPACE}/connections"
                    ))
                    .header("host", "127.0.0.1:8787")
                    .header("cookie", &cookie)
                    .header("x-csrf-token", &csrf)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "name": "beta",
                            "url": url_b,
                            "transport": "sse",
                            "auth_mode": "none"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let cb = read_json(res).await;
        let id_b = cb["data"]["id"].as_str().unwrap().to_string();

        // 3. Test both connections (initialize + tools/list)
        for cid in [&id_a, &id_b] {
            let res = ctrl
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/connections/{cid}/test"))
                        .header("host", "127.0.0.1:8787")
                        .header("cookie", &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            let tj = read_json(res).await;
            assert_eq!(tj["data"]["status"], "healthy");
            assert_eq!(tj["data"]["tool_count"], 2);
        }

        // 4. A single MCP endpoint aggregates tools from both upstreams without namespace collisions
        let mcp_app = mcp_router_for_workspace(DEFAULT_WORKSPACE.to_string(), state.max_body)
            .with_state(state.clone());
        let init_res = mcp_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(init_res.status(), StatusCode::OK);
        let sid = init_res
            .headers()
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let list_res = mcp_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header("content-type", "application/json")
                    .header("mcp-session-id", &sid)
                    .body(Body::from(
                        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let list_body = read_json(list_res).await;
        let tools_arr = list_body["result"]["tools"].as_array().unwrap();
        let names: Vec<String> = tools_arr
            .iter()
            .filter_map(|t| t["name"].as_str().map(|s| s.to_string()))
            .collect();
        assert!(
            names.contains(&"group.upstream".to_string()),
            "expected group.upstream in grouped tools/list: {names:?}"
        );
        let upstream_actions: Vec<String> = tools_arr
            .iter()
            .find(|t| t["name"] == "group.upstream")
            .unwrap()["inputSchema"]["properties"]["action"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect();
        assert!(upstream_actions.contains(&"alpha.search".to_string()));
        assert!(upstream_actions.contains(&"beta.search".to_string()));
        assert!(upstream_actions.contains(&"alpha.mutate".to_string()));

        // Calling through `group.upstream` routes to the same canonical upstream tool + cache
        let grp_call_res = mcp_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header("content-type", "application/json")
                    .header("mcp-session-id", &sid)
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 22,
                            "method": "tools/call",
                            "params": {
                                "name": "group.upstream",
                                "arguments": {
                                    "session_id": null,
                                    "action": "alpha.search",
                                    "arguments": { "q": "hello" }
                                }
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let grp_cb = read_json(grp_call_res).await;
        assert_eq!(grp_cb["result"]["from"], "up_a");
        assert_eq!(grp_cb["result"]["auth_present"], true);
        assert_eq!(grp_cb["result"]["api_key"], "[REDACTED]");

        // 5. Call `alpha.search` twice → the second call hits the read-only cache + the secret is redacted
        for req_id in [3, 4] {
            let call_res = mcp_app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/mcp")
                        .header("content-type", "application/json")
                        .header("mcp-session-id", &sid)
                        .body(Body::from(
                            json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "method": "tools/call",
                                "params": { "name": "alpha.search", "arguments": {"session_id": null, "q": "hello"} }
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            let cb = read_json(call_res).await;
            assert_eq!(cb["result"]["from"], "up_a");
            assert_eq!(cb["result"]["auth_present"], true);
            assert_eq!(cb["result"]["api_key"], "[REDACTED]");
        }
        assert_eq!(calls_a.load(Ordering::SeqCst), 1); // the 2nd call hits the cache!

        // 6. Failover: take upstream A down → call `alpha.search` with new arguments → routed to B
        fail_a.store(true, Ordering::SeqCst);
        let fo_res = mcp_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mcp")
                    .header("content-type", "application/json")
                    .header("mcp-session-id", &sid)
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 5,
                            "method": "tools/call",
                            "params": { "name": "alpha.search", "arguments": {"session_id": null, "q": "failover"} }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let fo_body = read_json(fo_res).await;
        assert_eq!(fo_body["result"]["from"], "up_b");
        assert!(calls_b.load(Ordering::SeqCst) >= 1);

        // 7. Per-upstream metrics are available in workspace_metrics
        let m_res = ctrl
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/workspaces/{DEFAULT_WORKSPACE}/metrics"))
                    .header("host", "127.0.0.1:8787")
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(m_res.status(), StatusCode::OK);
        let mj = read_json(m_res).await;
        assert_eq!(
            mj["data"]["proxy"]["upstreams"].as_array().unwrap().len(),
            2
        );
        assert!(mj["data"]["proxy"]["cache"]["hits"].as_u64().unwrap() >= 1);

        h_a.abort();
        h_b.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn connections_create_and_patch_fail_closed_on_corrupt_key_version() {
        let (dir, state, cookie, csrf) = setup_state();
        state.control.proxy.set_allow_private_dev(true);
        let ctrl = control::router(state.clone());
        let local_mcp_url = |port: u16| format!("{}://127.0.0.1:{port}/mcp", "http");

        // Seed an existing connection with a valid secret before corrupting key_version.
        let seed_res = ctrl
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{DEFAULT_WORKSPACE}/connections"
                    ))
                    .header("host", "127.0.0.1:8787")
                    .header("cookie", &cookie)
                    .header("x-csrf-token", &csrf)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "name": "existing",
                            "url": local_mcp_url(9122),
                            "transport": "streamable",
                            "auth_mode": "bearer",
                            "bearer_token": "tok-initial"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(seed_res.status(), StatusCode::CREATED);
        let seed_body = read_json(seed_res).await;
        let existing_id = seed_body["data"]["id"].as_str().unwrap().to_string();

        // Corrupt app_meta.key_version.
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            db.conn()
                .execute(
                    "UPDATE app_meta SET value = 'bad-kv' WHERE key = 'key_version'",
                    [],
                )
                .unwrap();
        }

        // 1. POST with a secret fails closed before inserting a partial upstream row.
        let create_res = ctrl
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{DEFAULT_WORKSPACE}/connections"
                    ))
                    .header("host", "127.0.0.1:8787")
                    .header("cookie", &cookie)
                    .header("x-csrf-token", &csrf)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "name": "blocked",
                            "url": local_mcp_url(9123),
                            "transport": "streamable",
                            "auth_mode": "bearer",
                            "bearer_token": "tok-blocked"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let create_body = read_json(create_res).await;
        assert_eq!(create_body["error"]["code"], "secret_error");
        assert!(
            create_body["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("key_version"),
            "unexpected error body: {create_body}"
        );
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let rows = upstreams::list_by_workspace(db.conn(), DEFAULT_WORKSPACE).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].name, "existing");
        }

        // 2. PATCH with a secret fails closed before renaming/mutating the existing upstream row.
        let patch_res = ctrl
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(format!("/api/v1/connections/{existing_id}"))
                    .header("host", "127.0.0.1:8787")
                    .header("cookie", &cookie)
                    .header("x-csrf-token", &csrf)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "name": "should-not-rename",
                            "bearer_token": "tok-updated"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(patch_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let patch_body = read_json(patch_res).await;
        assert_eq!(patch_body["error"]["code"], "secret_error");
        assert!(
            patch_body["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("key_version"),
            "unexpected error body: {patch_body}"
        );
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            let row = upstreams::get(db.conn(), &existing_id).unwrap().unwrap();
            assert_eq!(row.name, "existing");
        }

        // 3. POST without secrets does not depend on key_version and succeeds cleanly.
        let nosec_res = ctrl
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/v1/workspaces/{DEFAULT_WORKSPACE}/connections"
                    ))
                    .header("host", "127.0.0.1:8787")
                    .header("cookie", &cookie)
                    .header("x-csrf-token", &csrf)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "name": "nosecret",
                            "url": local_mcp_url(9124),
                            "transport": "streamable",
                            "auth_mode": "none"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(nosec_res.status(), StatusCode::CREATED);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
