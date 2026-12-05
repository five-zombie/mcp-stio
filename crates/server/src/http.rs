//! Router axum: control plane (healthz + metrics) + MCP listener
//! (T-0.4/T-0.5/T-1.8). Control plane dan data plane tidak pernah satu port.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};

use crate::VERSION;
use crate::auth::{self, AuthDenied, AuthResult};
use crate::config::Config;
use crate::mcp::{self, SESSION_HEADER};
use crate::tools::{self, ToolRuntime};
use mcp_studio_core::sessions::Sessions;

pub struct AppState {
    pub sessions: Sessions,
    pub max_body: usize,
    pub runtime: Arc<ToolRuntime>,
    pub control: crate::control::ControlState,
}

pub type SharedState = Arc<AppState>;

/// TTL idle sesi MCP default (30 menit dalam milidetik).
pub const DEFAULT_MCP_SESSION_IDLE_MS: i64 = 30 * 60 * 1000;

pub fn build_state(
    cfg: &Config,
    data_dir: &str,
    runtime: Arc<ToolRuntime>,
    setup_token: Option<&str>,
    logger: Arc<crate::logging::Logger>,
) -> SharedState {
    let started_at_ms = now_ms();
    let instance = crate::control::InstanceView::from_config(cfg, data_dir);
    Arc::new(AppState {
        sessions: Sessions::new(DEFAULT_MCP_SESSION_IDLE_MS),
        max_body: cfg.max_body_bytes,
        runtime,
        control: crate::control::ControlState::new(
            instance,
            started_at_ms,
            started_at_ms,
            setup_token,
            logger,
        ),
    })
}

/// MCP listener default workspace: POST /mcp; metadata OAuth publik; sisanya 404 JSON.
pub fn mcp_router() -> Router<SharedState> {
    mcp_router_for_workspace(auth::default_workspace().to_string())
}

/// MCP listener terikat ke satu `workspace_id` (F4b: T-4.4, T-4.5; F5: T-5.6–T-5.7; F7: T-7.1).
pub fn mcp_router_for_workspace(workspace_id: String) -> Router<SharedState> {
    let ws_post = workspace_id.clone();
    let ws_opt = workspace_id.clone();
    let ws_meta = workspace_id.clone();
    let ws_root = workspace_id.clone();
    let ws_health = workspace_id.clone();
    let ws_healthz = workspace_id;
    Router::new()
        .route(
            "/",
            get(move |state| {
                let ws = ws_root.clone();
                async move { workspace_health_for(state, ws).await }
            }),
        )
        .route(
            "/health",
            get(move |state| {
                let ws = ws_health.clone();
                async move { workspace_health_for(state, ws).await }
            }),
        )
        .route(
            "/healthz",
            get(move |state| {
                let ws = ws_healthz.clone();
                async move { workspace_health_for(state, ws).await }
            }),
        )
        .route(
            "/mcp",
            post(move |state, headers, body| {
                let ws = ws_post.clone();
                async move { mcp_post_for(state, ws, headers, body).await }
            })
            .options(move |state, headers| {
                let ws = ws_opt.clone();
                async move { mcp_options_for(state, ws, headers).await }
            }),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(move |state, headers| {
                let ws = ws_meta.clone();
                async move { protected_resource_for(state, ws, headers).await }
            }),
        )
        .fallback(mcp_fallback)
}

/// Identitas & health publik listener workspace (`/` / `/health` / `/healthz`, F7: T-7.1).
/// Tidak pernah memuat token/secret.
async fn workspace_health_for(State(state): State<SharedState>, workspace_id: String) -> Response {
    let (ws, rt) = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        let ws = mcp_studio_storage::workspaces::get(db.conn(), &workspace_id)
            .ok()
            .flatten();
        let rt = mcp_studio_storage::workspaces::get_runtime(db.conn(), &workspace_id)
            .ok()
            .flatten();
        (ws, rt)
    };
    let live_port = state.control.supervisor.actual_port(&workspace_id);
    match ws {
        Some(w) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ok",
                "version": VERSION,
                "workspace_id": w.id,
                "slug": w.slug,
                "title": w.title,
                "project_dir": w.project_dir,
                "mcp_name": if w.mcp_name.is_empty() { w.title.clone() } else { w.mcp_name },
                "mcp_version": if w.mcp_version.is_empty() { VERSION.to_string() } else { w.mcp_version },
                "auth_mode": w.auth_mode,
                "host": w.host,
                "preferred_port": w.preferred_port,
                "actual_port": live_port.map(i64::from).or_else(|| rt.and_then(|r| r.actual_port)),
            })),
        )
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": { "code": "not_found", "message": "workspace tidak ditemukan" }
            })),
        )
            .into_response(),
    }
}

/// Metadata resource server RFC 9728 (tanpa auth; hanya memuat info publik).
async fn protected_resource_for(
    State(state): State<SharedState>,
    workspace_id: String,
    headers: HeaderMap,
) -> Response {
    let base = resource_base(&state, &workspace_id, &headers);
    match auth::protected_resource_metadata(&state.runtime, &workspace_id, &base) {
        Some(v) => (StatusCode::OK, Json(v)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": { "code": "not_found", "message": "OAuth workspace belum dikonfigurasi" }
            })),
        )
            .into_response(),
    }
}

async fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": { "code": "not_found", "message": "endpoint MCP tidak dikenal" }
        })),
    )
        .into_response()
}

/// Preflight `OPTIONS /mcp`: dijawab TANPA auth sesuai T-5.7; origin asing → 403 tanpa ACAO.
async fn mcp_options_for(
    State(state): State<SharedState>,
    workspace_id: String,
    headers: HeaderMap,
) -> Response {
    let decision = evaluate_workspace_cors(&state.runtime, &workspace_id, &headers, true);
    let status = if decision.allowed {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::FORBIDDEN
    };
    let resp = Response::builder()
        .status(status)
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    apply_response_headers(resp, &decision.headers)
}

fn evaluate_workspace_cors(
    runtime: &ToolRuntime,
    workspace_id: &str,
    headers: &HeaderMap,
    is_preflight: bool,
) -> mcp_studio_core::cors::CorsDecision {
    let origin = headers.get("origin").and_then(|v| v.to_str().ok());
    let (cors_cfg, req_headers, public_url) = {
        let db = mcp_studio_core::lock(&runtime.db);
        let ws = mcp_studio_storage::workspaces::get(db.conn(), workspace_id)
            .ok()
            .flatten();
        let tunnel = mcp_studio_storage::tunnels::get_config(db.conn(), workspace_id)
            .ok()
            .flatten();
        let cfg = ws
            .as_ref()
            .map(|w| mcp_studio_core::cors::CorsConfig::from_json(&w.cors_json))
            .unwrap_or_default();
        let req_h: Vec<String> = ws
            .as_ref()
            .and_then(|w| serde_json::from_str(&w.require_headers_json).ok())
            .unwrap_or_default();
        let pub_u = tunnel.and_then(|t| t.public_url);
        (cfg, req_h, pub_u)
    };
    mcp_studio_core::cors::evaluate_cors(
        &cors_cfg,
        origin,
        public_url.as_deref(),
        &req_headers,
        is_preflight,
    )
}

async fn mcp_post_for(
    State(state): State<SharedState>,
    workspace_id: String,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    // Evaluasi CORS untuk request browser (bila Origin hadir). Auth tetap wajib setelahnya.
    let cors_decision = evaluate_workspace_cors(&state.runtime, &workspace_id, &headers, false);
    if headers.contains_key("origin") && !cors_decision.allowed {
        return apply_response_headers(
            to_response(mcp::HandleResult::error(
                403,
                None,
                -32001,
                "origin tidak diizinkan oleh kebijakan CORS workspace",
            )),
            &cors_decision.headers,
        );
    }

    if body.len() > state.max_body {
        return apply_response_headers(
            to_response(mcp::HandleResult::error(
                413,
                None,
                -32600,
                "payload too large",
            )),
            &cors_decision.headers,
        );
    }
    if let Err(e) = mcp::check_content_type(&headers) {
        return apply_response_headers(to_response(e), &cors_decision.headers);
    }

    let now = now_ms();
    let base = resource_base(&state, &workspace_id, &headers);
    // Auth sebelum menyentuh core (F3c): semua request, termasuk initialize.
    let principal =
        match auth::authenticate(&state.runtime, &workspace_id, &headers, now, &base).await {
            AuthResult::Allowed(p) => p,
            AuthResult::Denied(d) => {
                return apply_response_headers(auth_denied(d), &cors_decision.headers);
            }
        };
    // Header wajib masuk & header response + CORS per workspace (F3b/F5).
    let (require_headers, mut response_headers) =
        workspace_headers(&state.runtime, &principal.workspace_id);
    response_headers.extend(cors_decision.headers);
    if let Some(missing) = check_required_headers(&headers, &require_headers) {
        return apply_response_headers(
            to_response(mcp::HandleResult::error(
                400,
                None,
                -32600,
                &format!("header wajib tidak ada: {missing}"),
            )),
            &response_headers,
        );
    }

    let binding = format!(
        "{}:{}:{:?}",
        principal.workspace_id, principal.subject, principal.kind
    );

    let parsed = match mcp::parse(&body) {
        Ok(p) => p,
        Err(e) => return apply_response_headers(to_response(e), &response_headers),
    };

    // initialize: buat sesi terikat ke workspace+token.
    if parsed.method == "initialize" {
        if parsed.is_notification {
            return apply_response_headers(
                to_response(mcp::HandleResult::error(
                    400,
                    None,
                    -32600,
                    "initialize wajib punya id",
                )),
                &response_headers,
            );
        }
        let (name, ver, instr) = workspace_identity(&state.runtime, &principal.workspace_id);
        return apply_response_headers(
            to_response(mcp::initialize_with_identity(
                &state.sessions,
                &name,
                &ver,
                &instr,
                now,
                parsed.req_id.unwrap_or(serde_json::Value::Null),
                &binding,
            )),
            &response_headers,
        );
    }

    // notification (tanpa id) → 202 kosong.
    if parsed.is_notification {
        return apply_response_headers(
            to_response(mcp::HandleResult {
                status: 202,
                body: serde_json::json!({}),
                session_id: None,
            }),
            &response_headers,
        );
    }

    // Semua request lain wajib sesi valid (terikat token yang sama).
    if let Err(e) = mcp::check_session(&state.sessions, &headers, now, &binding) {
        return apply_response_headers(to_response(e), &response_headers);
    }

    let resp = match parsed.method.as_str() {
        "ping" => to_response(mcp::ping_result(parsed.req_id)),
        "tools/list" => {
            if let Err(d) = auth::check_scope(&principal, "tools:read") {
                return apply_response_headers(auth_denied(d), &response_headers);
            }
            let mut list_val = tools::tools_list_json_filtered(
                &state.runtime,
                &principal.workspace_id,
                &principal.scopes,
            );
            let upstream_tools = state.control.proxy.aggregated_tools_json(
                &state,
                &principal.workspace_id,
                &principal.scopes,
            );
            if let Some(arr) = list_val.get_mut("tools").and_then(|v| v.as_array_mut()) {
                arr.extend(upstream_tools);
            }
            to_response(mcp::HandleResult::ok(parsed.req_id.as_ref(), list_val))
        }
        "tools/call" => {
            // Scope + allowlist/denylist tool dicek SEBELUM queue / proxy.
            let called_name = tool_name(&body);
            let is_upstream = called_name.as_deref().is_some_and(|n| {
                state
                    .control
                    .proxy
                    .is_upstream_tool(&state, &principal.workspace_id, n)
            });
            if let Some(name) = called_name.as_deref() {
                let needed_scope = if is_upstream {
                    if state.control.proxy.is_upstream_tool_read_only(
                        &state,
                        &principal.workspace_id,
                        name,
                    ) {
                        "tools:read"
                    } else {
                        "tools:write"
                    }
                } else {
                    auth::required_scope(name)
                };
                if let Err(d) = auth::check_scope(&principal, needed_scope) {
                    return apply_response_headers(auth_denied(d), &response_headers);
                }
                if !state.runtime.is_tool_allowed(&principal.workspace_id, name) {
                    return apply_response_headers(
                        auth_denied(AuthDenied {
                            status: 403,
                            code: "tool_denied",
                            message: "tool tidak diizinkan oleh kebijakan workspace".into(),
                            challenge: None,
                        }),
                        &response_headers,
                    );
                }
            }
            let agent_id = headers
                .get("x-agent-id")
                .and_then(|v| v.to_str().ok())
                .unwrap_or(principal.subject.as_str())
                .to_string();
            match crate::mcp::extract_params(&body) {
                Ok(params) => {
                    if is_upstream && let Some(name) = called_name {
                        let args = params
                            .get("arguments")
                            .cloned()
                            .unwrap_or_else(|| serde_json::json!({}));
                        let idem = headers
                            .get("x-idempotency-key")
                            .and_then(|v| v.to_str().ok())
                            .map(|s| s.to_string())
                            .or_else(|| {
                                args.get("idempotency_key")
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string())
                            });
                        let st_bg = state.clone();
                        let ws_bg = principal.workspace_id.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            st_bg.control.proxy.call_upstream_tool(
                                &st_bg,
                                &ws_bg,
                                &name,
                                &args,
                                idem.as_deref(),
                                now,
                            )
                        })
                        .await;
                        match res {
                            Ok(Ok(val)) => {
                                to_response(mcp::HandleResult::ok(parsed.req_id.as_ref(), val))
                            }
                            Ok(Err(e)) => to_response(mcp::HandleResult::error(
                                200,
                                parsed.req_id.as_ref(),
                                -32000,
                                &format!("{}: {}", e.code, e.message),
                            )),
                            Err(_) => to_response(mcp::HandleResult::error(
                                200,
                                parsed.req_id.as_ref(),
                                -32603,
                                "upstream proxy worker gagal",
                            )),
                        }
                    } else {
                        let res = tools::call_agent_in_workspace(
                            &state.runtime,
                            &principal.workspace_id,
                            &agent_id,
                            &params,
                        )
                        .await;
                        to_response_with_notices(
                            parsed.req_id,
                            res,
                            &state.runtime,
                            &principal.workspace_id,
                            &agent_id,
                        )
                    }
                }
                Err(e) => to_response(e),
            }
        }
        other => to_response(mcp::HandleResult::error(
            200,
            parsed.req_id.as_ref(),
            -32601,
            &format!("method '{other}' tidak dikenal (tool registry: tools/list)"),
        )),
    };
    apply_response_headers(resp, &response_headers)
}

/// Nama tool pada `tools/call` (None bila params tidak valid).
fn tool_name(body: &[u8]) -> Option<String> {
    let root: serde_json::Value = serde_json::from_slice(body).ok()?;
    root.get("params")?
        .get("name")?
        .as_str()
        .map(str::to_string)
}

/// Basis URL listener untuk `resource_metadata`: prioritaskan `tunnel.public_url`
/// (https bila di balik tunnel), lalu header `Host`, lalu fallback config instance.
fn resource_base(state: &AppState, workspace_id: &str, headers: &HeaderMap) -> String {
    {
        let db = mcp_studio_core::lock(&state.runtime.db);
        if let Ok(Some(t)) = mcp_studio_storage::tunnels::get_config(db.conn(), workspace_id)
            && t.provider != "none"
            && let Some(pub_url) = t.public_url.as_deref()
            && !pub_url.trim().is_empty()
        {
            return pub_url.trim().trim_end_matches('/').to_string();
        }
    }
    if let Some(host) = headers.get("host").and_then(|v| v.to_str().ok())
        && !host.is_empty()
    {
        return format!("http://{host}");
    }
    format!(
        "http://{}:{}",
        state.control.instance.mcp_host, state.control.instance.mcp_port
    )
}

/// Respons 401/403 dengan `WWW-Authenticate` (bila ada) + envelope JSON-RPC.
fn auth_denied(d: AuthDenied) -> Response {
    let AuthDenied {
        status,
        code,
        message,
        challenge,
    } = d;
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": serde_json::Value::Null,
        "error": { "code": -32001, "message": message, "data": { "code": code } }
    });
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", "application/json");
    if let Some(ch) = challenge
        && let Ok(v) = axum::http::HeaderValue::from_str(&ch)
    {
        builder = builder.header("www-authenticate", v);
    }
    builder
        .body(Body::from(body.to_string()))
        .unwrap_or_else(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"internal error\"}}",
            )
                .into_response()
        })
}

async fn mcp_fallback(request: Request) -> Response {
    if request.uri().path() == "/mcp" {
        to_response(mcp::method_not_allowed())
    } else {
        not_found().await
    }
}

fn to_response(res: mcp::HandleResult) -> Response {
    let status = StatusCode::from_u16(res.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder().status(status);
    if let Some(sid) = &res.session_id {
        builder = builder.header(SESSION_HEADER, sid);
    }
    builder
        .header("content-type", "application/json")
        .body(Body::from(res.body.to_string()))
        .unwrap_or_else(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"internal error\"}}",
            )
                .into_response()
        })
}

fn workspace_identity(runtime: &ToolRuntime, workspace_id: &str) -> (String, String, String) {
    let db = mcp_studio_core::lock(&runtime.db);
    match mcp_studio_storage::workspaces::get(db.conn(), workspace_id) {
        Ok(Some(ws)) => (
            if ws.mcp_name.is_empty() {
                mcp::SERVER_NAME.to_string()
            } else {
                ws.mcp_name
            },
            if ws.mcp_version.is_empty() {
                VERSION.to_string()
            } else {
                ws.mcp_version
            },
            ws.mcp_instructions,
        ),
        _ => (
            mcp::SERVER_NAME.to_string(),
            VERSION.to_string(),
            String::new(),
        ),
    }
}

fn workspace_headers(
    runtime: &ToolRuntime,
    workspace_id: &str,
) -> (Vec<String>, Vec<(String, String)>) {
    let db = mcp_studio_core::lock(&runtime.db);
    let Ok(Some(ws)) = mcp_studio_storage::workspaces::get(db.conn(), workspace_id) else {
        return (Vec::new(), Vec::new());
    };
    let req: Vec<String> = serde_json::from_str(&ws.require_headers_json).unwrap_or_default();
    let resp: Vec<(String, String)> = serde_json::from_str::<
        std::collections::HashMap<String, String>,
    >(&ws.response_headers_json)
    .unwrap_or_default()
    .into_iter()
    .collect();
    (req, resp)
}

fn check_required_headers<'a>(headers: &HeaderMap, required: &'a [String]) -> Option<&'a str> {
    for name in required {
        let present = headers
            .get(name.as_str())
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| !v.trim().is_empty());
        if !present {
            return Some(name.as_str());
        }
    }
    None
}

fn apply_response_headers(mut resp: Response, extra: &[(String, String)]) -> Response {
    for (k, v) in extra {
        if let (Ok(name), Ok(val)) = (
            axum::http::header::HeaderName::from_bytes(k.as_bytes()),
            axum::http::header::HeaderValue::from_str(v),
        ) {
            resp.headers_mut().insert(name, val);
        }
    }
    resp
}

/// tools/call: hasil dibungkus envelope MCP + notice piggyback (D23).
fn to_response_with_notices(
    req_id: Option<serde_json::Value>,
    result: Result<serde_json::Value, mcp_studio_core::queue::ToolFailure>,
    runtime: &ToolRuntime,
    workspace_id: &str,
    agent_id: &str,
) -> Response {
    let notices = tools::pending_notices_for_workspace(runtime, workspace_id, agent_id);
    let (body, _is_error) = match result {
        Ok(v) => (
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id.clone().unwrap_or(serde_json::Value::Null),
                "result": {
                    "content": [{ "type": "text", "text": v.to_string() }],
                    "notices": notices,
                }
            }),
            false,
        ),
        Err(f) => (
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id.clone().unwrap_or(serde_json::Value::Null),
                "error": { "code": -32000, "message": f.message, "data": { "code": f.code, "notices": notices } }
            }),
            true,
        ),
    };
    to_response(mcp::HandleResult {
        status: 200,
        body,
        session_id: None,
    })
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use http_body_util::BodyExt;
    use rusqlite::params;
    use tower::ServiceExt;

    const HOST: &str = "127.0.0.1:9845";

    fn bearer_state(scopes: &[&str]) -> (SharedState, String) {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-http-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        let runtime = crate::tools::ToolRuntime::new(db, 60_000);
        let cfg = crate::config::Config::default();
        let state = build_state(
            &cfg,
            "/tmp/mcp-studio-http-test",
            runtime.clone(),
            None,
            Arc::new(crate::logging::Logger::new(crate::config::Level::Error)),
        );
        let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
        let token = {
            let conn = mcp_studio_core::lock(&runtime.db);
            conn.conn()
                .execute(
                    "UPDATE workspaces SET auth_mode = 'bearer' WHERE id = ?1",
                    params![auth::default_workspace()],
                )
                .unwrap();
            mcp_studio_storage::auth::create_token(
                conn.conn(),
                auth::default_workspace(),
                &scopes,
                None,
                1,
                &runtime.token_pepper,
            )
            .unwrap()
            .plaintext
        };
        (state, token)
    }

    fn request(
        method: Method,
        path: &str,
        token: Option<&str>,
        session: Option<&str>,
    ) -> Request<Body> {
        let body = if method == Method::POST {
            Body::from(
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
            )
        } else {
            Body::empty()
        };
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header("host", HOST)
            .header("content-type", "application/json");
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        if let Some(s) = session {
            b = b.header(mcp::SESSION_HEADER, s);
        }
        b.body(body).unwrap()
    }

    fn initialize_body() -> Body {
        Body::from(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        )
    }

    async fn json_body(res: Response) -> serde_json::Value {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    }

    #[tokio::test]
    async fn mcp_tanpa_token_401_dengan_www_authenticate() {
        let (state, _token) = bearer_state(&["tools:read"]);
        let app = mcp_router().with_state(state);
        let r = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json")
            .body(initialize_body())
            .unwrap();
        let res = app.oneshot(r).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let ch = res
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert!(ch.starts_with("Bearer realm="), "{ch}");
        let j = json_body(res).await;
        assert_eq!(j["error"]["code"], -32001);
    }

    #[tokio::test]
    async fn mcp_dengan_token_initialize_lalu_tools_list_terfilter() {
        let (state, token) = bearer_state(&["tools:read"]);
        let app = mcp_router().with_state(state);

        // initialize dengan token → 200 + sesi
        let res = app
            .clone()
            .oneshot(request(Method::POST, "/mcp", Some(&token), None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let sid = res
            .headers()
            .get(mcp::SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();

        // tools/list dengan sesi+token → 200, terfilter ke scope tickets:read?
        // Token hanya punya tools:read → tool tiket (butuh tickets:*) tersaring.
        let body = Body::from(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
        let r = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .header(mcp::SESSION_HEADER, &sid)
            .body(body)
            .unwrap();
        let res = app.oneshot(r).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let j = json_body(res).await;
        let tools = j["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(
            !names
                .iter()
                .any(|n| n.starts_with("ticket.") || *n == "job.start" || *n == "job.cancel"),
            "token tools:read tidak boleh melihat tool tiket atau job mutasi: {names:?}"
        );
        assert!(names.contains(&"job.status"));
        assert!(names.contains(&"job.wait"));
        assert!(names.contains(&"job.list"));
    }

    #[tokio::test]
    async fn mcp_token_scope_kurang_403() {
        // token tanpa scope tools:read → tools/list ditolak 403
        let (state, token) = bearer_state(&["tickets:read"]);
        let app = mcp_router().with_state(state);
        let res = app
            .clone()
            .oneshot(request(Method::POST, "/mcp", Some(&token), None))
            .await
            .unwrap();
        let sid = res
            .headers()
            .get(mcp::SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();

        let body = Body::from(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
        let r = Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .header(mcp::SESSION_HEADER, &sid)
            .body(body)
            .unwrap();
        let res = app.oneshot(r).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn mcp_sesi_terikat_token_lain_ditolak() {
        let (state, token) = bearer_state(&["tools:read"]);
        let app = mcp_router().with_state(state);
        let res = app
            .clone()
            .oneshot(request(Method::POST, "/mcp", Some(&token), None))
            .await
            .unwrap();
        let sid = res
            .headers()
            .get(mcp::SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();

        // sesi valid tapi tanpa token → 401 (auth dulu, sebelum sesi)
        let res = app
            .clone()
            .oneshot(request(Method::POST, "/mcp", None, Some(&sid)))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn mcp_require_headers_dan_response_headers_ditegakkan() {
        let (state, token) = bearer_state(&["tools:read"]);
        {
            let db = mcp_studio_core::lock(&state.runtime.db);
            mcp_studio_storage::workspaces::set_headers(
                db.conn(),
                auth::default_workspace(),
                Some(r#"{"X-Studio-Ws":"dev"}"#),
                Some(r#"["X-Client-Key"]"#),
                10,
            )
            .unwrap();
        }
        let app = mcp_router().with_state(state);

        // Tanpa header wajib → 400 + tetap membawa response header workspace
        let res = app
            .clone()
            .oneshot(request(Method::POST, "/mcp", Some(&token), None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            res.headers()
                .get("x-studio-ws")
                .and_then(|v| v.to_str().ok()),
            Some("dev")
        );

        // Dengan header wajib → 200 OK
        let mut req = request(Method::POST, "/mcp", Some(&token), None);
        req.headers_mut().insert(
            axum::http::header::HeaderName::from_static("x-client-key"),
            axum::http::header::HeaderValue::from_static("ok-1"),
        );
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get("x-studio-ws")
                .and_then(|v| v.to_str().ok()),
            Some("dev")
        );
    }
}
