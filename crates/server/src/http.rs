//! Router axum: control plane (healthz) + MCP listener (T-0.4/T-0.5).
//!
//! Control plane dan data plane tidak pernah satu port (keputusan terkunci).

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
use mcp_studio_core::sessions::Sessions;

pub struct AppState {
    pub sessions: Sessions,
    pub max_body: usize,
}

pub type SharedState = Arc<AppState>;

pub fn build_state(cfg: &Config) -> SharedState {
    Arc::new(AppState {
        sessions: Sessions::new(30 * 60 * 1000), // idle 30 menit (parity sesi dashboard)
        max_body: cfg.max_body_bytes,
    })
}

/// Control plane: GET /healthz (tanpa auth), sisanya 404 JSON.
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

async fn healthz(State(_state): State<SharedState>) -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "version": VERSION,
    }))
}

async fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": { "code": "not_found", "message": "endpoint belum tersedia pada Fase 0" }
        })),
    )
        .into_response()
}

async fn mcp_post(
    State(state): State<SharedState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    // Batas body (mcp-protocol.md): tolak eksplisit bila melebihi.
    if body.len() > state.max_body {
        return to_response(mcp::HandleResult::error(
            413,
            None,
            -32600,
            "payload too large",
        ));
    }

    let now_ms = now_ms();
    let res = mcp::handle(&state.sessions, VERSION, now_ms, &headers, &body);
    to_response(res)
}

async fn mcp_fallback(request: Request) -> Response {
    // GET/PUT/... pada /mcp → 405; path lain → 404.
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
    use http_body_util::BodyExt;
    use tower::ServiceExt; // oneshot

    fn app() -> Router {
        let cfg = Config::default();
        mcp_router().with_state(build_state(&cfg))
    }

    async fn send(method: &str, uri: &str, headers: &[(&str, &str)], body: &str) -> Response {
        let mut builder = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        app()
            .oneshot(builder.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap()
    }

    async fn body_string(res: Response) -> String {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[tokio::test]
    async fn initialize_membuat_header_sesi() {
        let res = send(
            "POST",
            "/mcp",
            &[("Content-Type", "application/json")],
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert!(res.headers().get("Mcp-Session-Id").is_some());
        let text = body_string(res).await;
        assert!(text.contains("\"protocolVersion\":\"2025-06-18\""));
    }

    #[tokio::test]
    async fn ping_tanpa_sesi_404() {
        let res = send(
            "POST",
            "/mcp",
            &[("Content-Type", "application/json")],
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        )
        .await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn notification_202() {
        let res = send(
            "POST",
            "/mcp",
            &[("Content-Type", "application/json")],
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        )
        .await;
        assert_eq!(res.status(), StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn get_mcp_405() {
        let res = send("GET", "/mcp", &[], "").await;
        assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn path_lain_404() {
        let res = send("GET", "/bukan", &[], "").await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn body_terlalu_besar_413() {
        let cfg = Config::default();
        let small = AppState {
            sessions: Sessions::new(60_000),
            max_body: 1024, // di bawah minimum config, khusus test
        };
        let r = mcp_router().with_state(Arc::new(small));
        let req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("Content-Type", "application/json")
            .body(Body::from("x".repeat(4096)))
            .unwrap();
        let res = r.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
        drop(cfg);
    }

    #[tokio::test]
    async fn healthz_ok() {
        let cfg = Config::default();
        let r = control_router().with_state(build_state(&cfg));
        let req = Request::builder()
            .method("GET")
            .uri("/healthz")
            .body(Body::empty())
            .unwrap();
        let res = r.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let text = body_string(res).await;
        assert!(text.contains("\"status\":\"ok\""));
        assert!(text.contains(VERSION));
    }
}
