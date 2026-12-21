//! Standalone Transparent MCP Proxy Gateway runtime (F25 / D43: T-25.2, T-25.3).
//!
//! - Multi-instance listener lifecycle supervisor (`ProxyHubSupervisor`), independent of workspaces
//! - Transparent HTTP Streamable & HTTP+SSE reverse proxy (preserves `serverInfo`, tool names,
//!   sessions, and streaming SSE events)
//! - SSRF guard aware of `allow_localhost_target` (always blocks `169.254.0.0/16`, `fe80::/10`,
//!   metadata hosts, and cross-origin credential redirects)
//! - AEAD-encrypted Forwarded Headers injection & `Test Target` probe
//! - Edge Auth (`passthrough` default + Multi-Auth `bearer`/`oauth` with `applies_to`,
//!   RFC 9728 metadata, and client `Authorization` stripping when Edge Auth is active)
//! - Per-proxy Cloudflare / External tunnel management with `confirm_target_handles_auth` guard
//!   and per-proxy CORS evaluation.

mod auth;
mod forward;
mod supervisor;
mod tools_merge;
mod trace;

#[cfg(test)]
mod tests;

#[cfg(test)]
use self::forward::forward_blocking;
use axum::Json;
use axum::Router;
#[cfg(test)]
use axum::body::Body;
use axum::extract::{Request, State};
#[cfg(test)]
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
#[cfg(test)]
use mcp_studio_core::proxy::SsrfPolicy;
#[cfg(test)]
use serde_json::Value;
use serde_json::json;
#[cfg(test)]
#[cfg(test)]
#[cfg(test)]
#[cfg(test)]
use std::sync::Mutex;
#[cfg(test)]
use std::time::Duration;
#[cfg(test)]
use tokio::net::TcpListener;
#[cfg(test)]
use tokio::sync::{mpsc, oneshot};

use self::forward::handle_proxy_request;
use crate::http::SharedState;
use crate::logging::field;
use mcp_studio_storage::proxy_hub::{self as repo};

pub use self::auth::proxy_protected_resource_metadata;
pub(crate) use self::auth::proxy_resource_base;
pub use self::forward::{resolve_forward_url, test_target};
pub use self::supervisor::{
    ProxyHubActionError, ProxyHubSupervisor, ProxyRestartOptions, ProxyStartOutcome,
    ProxyTunnelStartOutcome, ProxyTunnelVerifyOutcome, TargetTestOutcome,
};

#[cfg(test)]
use self::auth::evaluate_proxy_cors;
#[cfg(test)]
use self::tools_merge::spawn_sse_tools_list_merger;
#[cfg(test)]
use self::trace::now_ms;

const MAX_PROXY_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_TRACE_BODY_PREVIEW: usize = 32 * 1024;
const MAX_TRACE_JSON_PARSE_BYTES: usize = 128 * 1024;
const MAX_TRACE_RAW_DEFERRED_BYTES: usize = MAX_TRACE_JSON_PARSE_BYTES + 1;
const SSE_CHUNK_SIZE: usize = 4096;
const MAX_SSE_MERGE_FRAME_BYTES: usize = 2 * 1024 * 1024;
const AGENT_SUPPORT_TOOL_NAME: &str = "agent_support.create_issue";

/// Key prefix used when storing proxy request traces in `ControlState::request_traces`.
pub fn trace_key(proxy_id: &str) -> String {
    format!("proxy:{proxy_id}")
}

pub fn proxy_app(proxy_id: String, state: SharedState) -> Router {
    let pid_health = proxy_id.clone();
    let pid_healthz = proxy_id.clone();
    let pid_fallback = proxy_id;

    Router::new()
        .route(
            "/health",
            get(move |st: State<SharedState>| {
                let pid = pid_health.clone();
                async move { proxy_health(st, pid).await }
            }),
        )
        .route(
            "/healthz",
            get(move |st: State<SharedState>| {
                let pid = pid_healthz.clone();
                async move { proxy_health(st, pid).await }
            }),
        )
        .fallback(any(move |st: State<SharedState>, req: Request| {
            let pid = pid_fallback.clone();
            async move { handle_proxy_request(st, pid, req).await }
        }))
        .with_state(state)
}

async fn proxy_health(State(state): State<SharedState>, proxy_id: String) -> Response {
    let px = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::get_proxy(db.conn(), &proxy_id)
    };
    match px {
        Ok(Some(p)) => (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "proxy_id": p.id,
                "slug": p.slug,
            })),
        )
            .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": { "code": "not_found", "message": "proxy not found" } })),
        )
            .into_response(),
        Err(e) => {
            state.control.logger.error(
                "proxy health lookup failed",
                &[field("proxy_id", &proxy_id), field("error", &e.to_string())],
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": { "code": "internal_error", "message": "failed to load proxy state" }
                })),
            )
                .into_response()
        }
    }
}
