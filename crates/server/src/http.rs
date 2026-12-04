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
use crate::config::Config;
use crate::mcp::{self, SESSION_HEADER};
use crate::tools::{self, ToolRuntime};
use mcp_studio_core::sessions::Sessions;

pub struct AppState {
    pub sessions: Sessions,
    pub max_body: usize,
    pub runtime: Arc<ToolRuntime>,
}

pub type SharedState = Arc<AppState>;

pub fn build_state(cfg: &Config, runtime: Arc<ToolRuntime>) -> SharedState {
    Arc::new(AppState {
        sessions: Sessions::new(30 * 60 * 1000), // idle 30 menit
        max_body: cfg.max_body_bytes,
        runtime,
    })
}

/// Control plane: GET /healthz (tanpa auth) + metrics, sisanya 404 JSON.
pub fn control_router() -> Router<SharedState> {
    Router::new()
        .route("/healthz", get(healthz))
        .fallback(not_found)
}

/// MCP listener: POST /mcp; GET /mcp → 405; sisanya 404 JSON.
pub fn mcp_router() -> Router<SharedState> {
    Router::new()
        .route("/mcp", post(mcp_post))
        .fallback(mcp_fallback)
}

async fn healthz(State(state): State<SharedState>) -> impl IntoResponse {
    let metrics = state.runtime.metrics.snapshot(state.runtime.queue_depth());
    Json(serde_json::json!({
        "status": "ok",
        "version": VERSION,
        "metrics": metrics,
    }))
}

async fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": { "code": "not_found", "message": "endpoint belum tersedia pada Fase 1" }
        })),
    )
        .into_response()
}

async fn mcp_post(
    State(state): State<SharedState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if body.len() > state.max_body {
        return to_response(mcp::HandleResult::error(
            413,
            None,
            -32600,
            "payload too large",
        ));
    }
    if let Err(e) = mcp::check_content_type(&headers) {
        return to_response(e);
    }

    let now = now_ms();
    let parsed = match mcp::parse(&body) {
        Ok(p) => p,
        Err(e) => return to_response(e),
    };

    // initialize: buat sesi (tidak butuh sesi sebelumnya).
    if parsed.method == "initialize" {
        if parsed.is_notification {
            return to_response(mcp::HandleResult::error(
                400,
                None,
                -32600,
                "initialize wajib punya id",
            ));
        }
        return to_response(mcp::initialize(
            &state.sessions,
            VERSION,
            now,
            parsed.req_id.unwrap_or(serde_json::Value::Null),
        ));
    }

    // notification (tanpa id) → 202 kosong.
    if parsed.is_notification {
        return to_response(mcp::HandleResult {
            status: 202,
            body: serde_json::json!({}),
            session_id: None,
        });
    }

    // Semua request lain wajib sesi valid.
    if let Err(e) = mcp::check_session(&state.sessions, &headers, now) {
        return to_response(e);
    }

    match parsed.method.as_str() {
        "ping" => to_response(mcp::ping_result(parsed.req_id)),
        "tools/list" => to_response(mcp::HandleResult::ok(
            parsed.req_id.as_ref(),
            tools::tools_list_json(),
        )),
        "tools/call" => {
            let agent_id = headers
                .get("x-agent-id")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("agent-1")
                .to_string();
            match crate::mcp::extract_params(&body) {
                Ok(params) => {
                    let res = tools::call_agent(&state.runtime, &agent_id, &params).await;
                    to_response_with_notices(parsed.req_id, res, &state.runtime, &agent_id)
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
    }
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

/// tools/call: hasil dibungkus envelope MCP + notice piggyback (D23).
fn to_response_with_notices(
    req_id: Option<serde_json::Value>,
    result: Result<serde_json::Value, mcp_studio_core::queue::ToolFailure>,
    runtime: &ToolRuntime,
    agent_id: &str,
) -> Response {
    let notices = tools::pending_notices_for(runtime, agent_id);
    let (body, is_error) = match result {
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
    let _ = is_error;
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
