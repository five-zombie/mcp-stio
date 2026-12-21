//! Transparent HTTP Streamable & SSE reverse proxy forwarding and target probing.

use std::collections::BTreeMap;
use std::io::Read;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::Json;
use axum::body::Body;
use axum::extract::{Query, Request, State};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_core::Stream;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::auth::AuthDenied;
use crate::http::SharedState;
use crate::logging::field;
use crate::outbound;
use mcp_studio_core::proxy::{
    MAX_REDIRECTS, ParsedUrl, SsrfPolicy, is_forbidden_upstream_header, should_forward_credentials,
    validate_upstream_url,
};
use mcp_studio_storage::proxy_hub::{self as repo, ProxyInstance};

use super::auth::{
    EdgeAuthOutcome, authenticate_proxy_edge, evaluate_proxy_cors, proxy_auth_denied_response,
    proxy_protected_resource_metadata, proxy_resource_base,
};
use super::supervisor::{ProxyHubActionError, TargetTestOutcome};
use super::tools_merge::{
    build_coordinated_tool_call_response, is_global_agent_support_enabled,
    merge_tools_list_json_bytes, proxy_agent_support_tool_json, spawn_sse_tools_list_merger,
};
use super::trace::{ProxyTraceRecord, apply_cors_headers, now_ms, record_proxy_trace};
use super::{AGENT_SUPPORT_TOOL_NAME, MAX_PROXY_RESPONSE_BYTES, SSE_CHUNK_SIZE};

fn load_injected_headers(state: &SharedState, px: &ProxyInstance) -> Vec<(String, String)> {
    let mut merged: BTreeMap<String, String> =
        serde_json::from_str(&px.forwarded_headers_json).unwrap_or_default();
    let secrets = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::load_decrypted_secret_headers(db.conn(), &state.runtime.master_key.key, &px.id)
            .unwrap_or_default()
    };
    for (k, v) in secrets {
        merged.insert(k, v);
    }
    merged.into_iter().collect()
}

/// Build the effective upstream URL by preserving the incoming request path and query
/// transparently on top of `target_url` without rewriting paths.
pub fn resolve_forward_url(
    target_url: &str,
    incoming_path: &str,
    incoming_query: Option<&str>,
) -> Result<String, String> {
    let normalized = repo::normalize_target_url(target_url);
    let parsed = mcp_studio_core::proxy::parse_http_url(&normalized).map_err(|e| e.to_string())?;
    let base_origin = {
        let host = if parsed.host.contains(':') {
            format!("[{}]", parsed.host)
        } else {
            parsed.host.clone()
        };
        let default_port = if parsed.scheme == "https" { 443 } else { 80 };
        if parsed.port == default_port {
            format!("{}://{}", parsed.scheme, host)
        } else {
            format!("{}://{}:{}", parsed.scheme, host, parsed.port)
        }
    };

    let (raw_base_path, base_query) = match parsed.path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (parsed.path.as_str(), None),
    };
    let base_path = raw_base_path.trim_end_matches('/');
    let inc_path = if incoming_path.is_empty() {
        "/"
    } else {
        incoming_path
    };

    let mut out = if base_path.is_empty() {
        format!("{base_origin}{inc_path}")
    } else if inc_path == "/" {
        format!("{base_origin}{base_path}")
    } else if inc_path == base_path || inc_path.starts_with(&format!("{base_path}/")) {
        format!("{base_origin}{inc_path}")
    } else {
        format!("{base_origin}{base_path}{inc_path}")
    };

    let mut has_query = false;
    if let Some(bq) = base_query.filter(|s| !s.is_empty()) {
        out.push('?');
        out.push_str(bq);
        has_query = true;
    }
    if let Some(q) = incoming_query.filter(|s| !s.is_empty()) {
        out.push(if has_query { '&' } else { '?' });
        out.push_str(q);
    }
    Ok(out)
}

fn resolve_redirect_url(current: &ParsedUrl, location: &str) -> String {
    if location.starts_with('/') && !location.starts_with("//") {
        let host = if current.host.contains(':') {
            format!("[{}]", current.host)
        } else {
            current.host.clone()
        };
        format!("{}://{}:{}{}", current.scheme, host, current.port, location)
    } else {
        location.to_string()
    }
}

struct ChannelBodyStream {
    rx: mpsc::Receiver<Result<axum::body::Bytes, std::io::Error>>,
}

impl Stream for ChannelBodyStream {
    type Item = Result<axum::body::Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

pub(super) enum ForwardOutcome {
    Buffered {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    Streaming {
        status: u16,
        headers: Vec<(String, String)>,
        rx: mpsc::Receiver<Result<axum::body::Bytes, std::io::Error>>,
    },
}

#[derive(Debug)]
pub(super) struct ForwardError {
    status: StatusCode,
    pub(super) code: &'static str,
    message: String,
}

pub(super) fn forward_blocking(
    method: String,
    target_url: String,
    policy: SsrfPolicy,
    timeout: Duration,
    forward_headers: Vec<(String, String)>,
    body: Vec<u8>,
) -> Result<ForwardOutcome, ForwardError> {
    let mut current_url = target_url;
    let mut current_parsed =
        validate_upstream_url(&current_url, policy).map_err(|e| ForwardError {
            status: StatusCode::BAD_GATEWAY,
            code: "ssrf_blocked",
            message: e.to_string(),
        })?;
    let initial_parsed = current_parsed.clone();

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(timeout.min(Duration::from_secs(10)))
        .timeout_read(timeout)
        .timeout_write(timeout)
        .redirects(0)
        .build();

    let can_follow_redirect = matches!(method.as_str(), "GET" | "HEAD");

    for _hop in 0..=MAX_REDIRECTS {
        outbound::verify_resolved_ips(&current_parsed.host, current_parsed.port, policy).map_err(
            |e| ForwardError {
                status: StatusCode::BAD_GATEWAY,
                code: "ssrf_blocked",
                message: e.to_string(),
            },
        )?;

        let keep_creds = should_forward_credentials(&initial_parsed, &current_parsed);
        let mut req = agent.request(&method, &current_url);
        for (k, v) in &forward_headers {
            if is_forbidden_upstream_header(k) {
                continue;
            }
            if !keep_creds
                && (k.eq_ignore_ascii_case("authorization")
                    || k.eq_ignore_ascii_case("cookie")
                    || crate::logging::is_sensitive_key(k))
            {
                continue;
            }
            req = req.set(k, v);
        }

        let resp_res = if body.is_empty() {
            req.call()
        } else {
            req.send_bytes(&body)
        };

        let resp = match resp_res {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => {
                return Err(ForwardError {
                    status: StatusCode::BAD_GATEWAY,
                    code: "upstream_unreachable",
                    message: t
                        .message()
                        .map(str::to_string)
                        .unwrap_or_else(|| t.to_string()),
                });
            }
        };

        let status = resp.status();
        if (300..400).contains(&status)
            && can_follow_redirect
            && let Some(loc) = resp.header("location")
        {
            let next_url = resolve_redirect_url(&current_parsed, loc);
            let next_parsed =
                validate_upstream_url(&next_url, policy).map_err(|e| ForwardError {
                    status: StatusCode::BAD_GATEWAY,
                    code: "ssrf_blocked",
                    message: e.to_string(),
                })?;
            current_url = next_url;
            current_parsed = next_parsed;
            continue;
        }

        let mut resp_headers = Vec::new();
        for name in resp.headers_names() {
            if is_forbidden_upstream_header(&name) {
                continue;
            }
            for val in resp.all(&name) {
                resp_headers.push((name.clone(), val.to_string()));
            }
        }

        let is_sse = resp
            .header("content-type")
            .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
            .unwrap_or(false);

        if is_sse {
            let (tx, rx) = mpsc::channel(32);
            let mut reader = resp.into_reader();
            std::thread::spawn(move || {
                let mut buf = [0u8; SSE_CHUNK_SIZE];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let chunk = axum::body::Bytes::copy_from_slice(&buf[..n]);
                            if tx.blocking_send(Ok(chunk)).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            if tx.blocking_send(Err(e)).is_err() { /* SSE consumer dropped */ }
                            break;
                        }
                    }
                }
            });
            return Ok(ForwardOutcome::Streaming {
                status,
                headers: resp_headers,
                rx,
            });
        }

        let mut out = Vec::new();
        let mut reader = resp
            .into_reader()
            .take((MAX_PROXY_RESPONSE_BYTES + 1) as u64);
        reader.read_to_end(&mut out).map_err(|e| ForwardError {
            status: StatusCode::BAD_GATEWAY,
            code: "upstream_read_failed",
            message: e.to_string(),
        })?;
        if out.len() > MAX_PROXY_RESPONSE_BYTES {
            return Err(ForwardError {
                status: StatusCode::BAD_GATEWAY,
                code: "response_too_large",
                message: "upstream response exceeded maximum allowed size".to_string(),
            });
        }

        return Ok(ForwardOutcome::Buffered {
            status,
            headers: resp_headers,
            body: out,
        });
    }

    Err(ForwardError {
        status: StatusCode::BAD_GATEWAY,
        code: "too_many_redirects",
        message: "upstream exceeded redirect limit".to_string(),
    })
}

pub(super) async fn handle_proxy_request(
    State(state): State<SharedState>,
    proxy_id: String,
    req: Request,
) -> Response {
    let started = Instant::now();
    let ts_ms = now_ms();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(str::to_string);
    let req_headers = req.headers().clone();

    let px = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::get_proxy(db.conn(), &proxy_id)
    };
    let px = match px {
        Ok(Some(px)) => px,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": { "code": "not_found", "message": "proxy not found" } })),
            )
                .into_response();
        }
        Err(e) => {
            state.control.logger.error(
                "proxy lookup failed",
                &[field("proxy_id", &proxy_id), field("error", &e.to_string())],
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": { "code": "internal_error", "message": "failed to load proxy configuration" }
                })),
            )
                .into_response();
        }
    };

    // 1. CORS preflight (no auth required)
    if method == Method::OPTIONS {
        let decision = match evaluate_proxy_cors(&state, &px, &req_headers, true) {
            Ok(d) => d,
            Err(_) => {
                let resp = (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({
                        "error": { "code": "db_error", "message": "failed to evaluate proxy CORS policy" }
                    })),
                )
                    .into_response();
                return apply_cors_headers(resp, &[("Vary".into(), "Origin".into())]);
            }
        };
        let status = if decision.allowed {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::FORBIDDEN
        };
        let resp = Response::builder()
            .status(status)
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        return apply_cors_headers(resp, &decision.headers);
    }

    // 2. CORS check on browser requests with Origin header
    let cors_decision = match evaluate_proxy_cors(&state, &px, &req_headers, false) {
        Ok(d) => d,
        Err(_) => {
            let resp = (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": { "code": "db_error", "message": "failed to evaluate proxy CORS policy" }
                })),
            )
                .into_response();
            return apply_cors_headers(resp, &[("Vary".into(), "Origin".into())]);
        }
    };
    if req_headers.contains_key("origin") && !cors_decision.allowed {
        let resp = (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": { "code": "cors_denied", "message": "origin not allowed by proxy CORS policy" }
            })),
        )
            .into_response();
        return apply_cors_headers(resp, &cors_decision.headers);
    }

    // 2b. Built-in / RFC 9728 Edge OAuth endpoints (ONLY intercepted when Edge OAuth is enabled;
    //     otherwise forwarded transparently to upstream target).
    if crate::oauth_provider::proxy_oauth_enabled(&state, &proxy_id) {
        if method == Method::GET
            && (path == "/.well-known/oauth-protected-resource"
                || path.starts_with("/.well-known/oauth-protected-resource/"))
        {
            let suffix = path.strip_prefix("/.well-known/oauth-protected-resource");
            let base = proxy_resource_base(&state, &proxy_id);
            let resp = match proxy_protected_resource_metadata(&state, &proxy_id, &base, suffix) {
                Ok(Some(v)) => (StatusCode::OK, Json(v)).into_response(),
                Ok(None) => (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": { "code": "not_found", "message": "proxy OAuth is not configured" } })),
                )
                    .into_response(),
                Err(e) => {
                    state.control.logger.warn(
                        "failed to load proxy protected resource metadata",
                        &[
                            crate::logging::field("proxy_id", &proxy_id),
                            crate::logging::field("error", &e),
                        ],
                    );
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({ "error": { "code": "server_error", "message": "database error" } })),
                    )
                        .into_response()
                }
            };
            return apply_cors_headers(resp, &cors_decision.headers);
        }
        if crate::oauth_provider::proxy_builtin_oauth_enabled(&state, &proxy_id) {
            if method == Method::GET
                && (path == "/.well-known/oauth-authorization-server"
                    || path.starts_with("/.well-known/oauth-authorization-server/")
                    || path == "/.well-known/openid-configuration")
            {
                let resp = crate::oauth_provider::proxy_authorization_server_metadata(
                    State(state.clone()),
                    proxy_id,
                )
                .await;
                return apply_cors_headers(resp, &cors_decision.headers);
            }
            if method == Method::GET && path == "/.well-known/jwks.json" {
                let resp =
                    crate::oauth_provider::proxy_jwks_endpoint(State(state.clone()), proxy_id)
                        .await;
                return apply_cors_headers(resp, &cors_decision.headers);
            }
            if method == Method::POST && path == "/oauth/register" {
                let body = axum::body::to_bytes(req.into_body(), 64 * 1024)
                    .await
                    .unwrap_or_default();
                let resp = crate::oauth_provider::proxy_register_client(
                    State(state.clone()),
                    proxy_id,
                    body,
                )
                .await;
                return apply_cors_headers(resp, &cors_decision.headers);
            }
            if method == Method::GET && path == "/oauth/authorize" {
                let q: crate::oauth_provider::AuthorizeQuery =
                    Query::<crate::oauth_provider::AuthorizeQuery>::try_from_uri(req.uri())
                        .map(|q| q.0)
                        .unwrap_or_default();
                let resp = crate::oauth_provider::proxy_authorize_get(
                    State(state.clone()),
                    proxy_id,
                    Query(q),
                )
                .await;
                return apply_cors_headers(resp, &cors_decision.headers);
            }
            if method == Method::POST && path == "/oauth/token" {
                let body = axum::body::to_bytes(req.into_body(), 64 * 1024)
                    .await
                    .unwrap_or_default();
                let resp = crate::oauth_provider::proxy_token_endpoint(
                    State(state.clone()),
                    proxy_id,
                    req_headers,
                    body,
                )
                .await;
                return apply_cors_headers(resp, &cors_decision.headers);
            }
            if method == Method::POST && path == "/oauth/revoke" {
                let body = axum::body::to_bytes(req.into_body(), 64 * 1024)
                    .await
                    .unwrap_or_default();
                let resp = crate::oauth_provider::proxy_revoke_endpoint(
                    State(state.clone()),
                    proxy_id,
                    body,
                )
                .await;
                return apply_cors_headers(resp, &cors_decision.headers);
            }
        }
    }

    // 3. Edge Auth (passthrough default vs bearer / oauth)
    let auth_ctx = match authenticate_proxy_edge(&state, &proxy_id, &path, &req_headers, ts_ms)
        .await
    {
        Ok(o) => o,
        Err(d) => {
            let status = d.status;
            let resp = apply_cors_headers(proxy_auth_denied_response(d), &cors_decision.headers);
            record_proxy_trace(
                &state,
                &proxy_id,
                ts_ms,
                ProxyTraceRecord {
                    method: method.as_str(),
                    path: &path,
                    query: query.as_deref(),
                    rpc_method: None,
                    req_headers: &req_headers,
                    req_body: &[],
                    status,
                    resp_headers: &[],
                    resp_body: b"",
                    duration_ms: started.elapsed().as_millis() as u64,
                },
            );
            return resp;
        }
    };

    // 3b. Fail-closed guard: Coordinated MCP mode forbids public passthrough without Edge Auth.
    let is_coordinated = px.mcp_mode == repo::MCP_MODE_COORDINATED;
    if is_coordinated && auth_ctx.is_public && auth_ctx.outcome == EdgeAuthOutcome::Passthrough {
        let denied = AuthDenied::new(
            403,
            "coordinated_requires_edge_auth",
            "Coordinated MCP mode does not allow public passthrough; enable Edge Auth (bearer or oauth) without public passthrough",
        );
        let resp = apply_cors_headers(proxy_auth_denied_response(denied), &cors_decision.headers);
        record_proxy_trace(
            &state,
            &proxy_id,
            ts_ms,
            ProxyTraceRecord {
                method: method.as_str(),
                path: &path,
                query: query.as_deref(),
                rpc_method: None,
                req_headers: &req_headers,
                req_body: &[],
                status: 403,
                resp_headers: &[],
                resp_body: b"",
                duration_ms: started.elapsed().as_millis() as u64,
            },
        );
        return resp;
    }

    // 4. Read request body (bounded)
    let max_read = state.max_body.saturating_add(2);
    let body_bytes = match axum::body::to_bytes(req.into_body(), max_read).await {
        Ok(b) if b.len() <= state.max_body => b,
        _ => {
            let resp = (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({ "error": { "code": "payload_too_large", "message": "request body too large" } })),
            )
                .into_response();
            return apply_cors_headers(resp, &cors_decision.headers);
        }
    };

    // 4b. Coordinated MCP JSON-RPC inspection on POST requests (`AS-D.2`).
    let mut rpc_method_trace: Option<String> = None;
    let mut should_merge_tools_list = false;
    if is_coordinated
        && method == Method::POST
        && !body_bytes.is_empty()
        && let Ok(rpc_root) = serde_json::from_slice::<Value>(&body_bytes)
        && let Some(rpc_method) = rpc_root.get("method").and_then(Value::as_str)
    {
        rpc_method_trace = Some(rpc_method.to_string());
        if rpc_method == "tools/call"
            && rpc_root
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                == Some(AGENT_SUPPORT_TOOL_NAME)
        {
            if !auth_ctx.allows_agent_support() {
                let denied = AuthDenied::new(
                    403,
                    "insufficient_scope",
                    "required scope: gh:write or agent_support:write",
                );
                let resp =
                    apply_cors_headers(proxy_auth_denied_response(denied), &cors_decision.headers);
                record_proxy_trace(
                    &state,
                    &proxy_id,
                    ts_ms,
                    ProxyTraceRecord {
                        method: method.as_str(),
                        path: &path,
                        query: query.as_deref(),
                        rpc_method: rpc_method_trace.as_deref(),
                        req_headers: &req_headers,
                        req_body: &body_bytes,
                        status: 403,
                        resp_headers: &[],
                        resp_body: b"insufficient_scope",
                        duration_ms: started.elapsed().as_millis() as u64,
                    },
                );
                return resp;
            }
            let req_id = rpc_root.get("id").cloned();
            let args = rpc_root
                .get("params")
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let exec_res = state
                .runtime
                .handle_proxy_agent_support_create_issue_async(
                    &px.id,
                    &px.title,
                    &px.slug,
                    auth_ctx.audit_actor_type,
                    &auth_ctx.actor_id,
                    auth_ctx.auth_method,
                    &args,
                )
                .await;
            let (st, resp_bytes) = build_coordinated_tool_call_response(req_id, exec_res);
            let resp_headers = vec![("content-type".to_string(), "application/json".to_string())];
            record_proxy_trace(
                &state,
                &proxy_id,
                ts_ms,
                ProxyTraceRecord {
                    method: method.as_str(),
                    path: &path,
                    query: query.as_deref(),
                    rpc_method: rpc_method_trace.as_deref(),
                    req_headers: &req_headers,
                    req_body: &body_bytes,
                    status: st.as_u16(),
                    resp_headers: &resp_headers,
                    resp_body: &resp_bytes,
                    duration_ms: started.elapsed().as_millis() as u64,
                },
            );
            let resp = Response::builder()
                .status(st)
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(resp_bytes))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            return apply_cors_headers(resp, &cors_decision.headers);
        }
        if rpc_method == "tools/list"
            && auth_ctx.allows_agent_support()
            && is_global_agent_support_enabled(&state)
        {
            should_merge_tools_list = true;
        }
    }

    // 5. Resolve target URL & assemble forwarded headers
    let target_url = match resolve_forward_url(&px.target_url, &path, query.as_deref()) {
        Ok(u) => u,
        Err(e) => {
            let resp = (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": { "code": "invalid_target_url", "message": e } })),
            )
                .into_response();
            return apply_cors_headers(resp, &cors_decision.headers);
        }
    };

    let injected = load_injected_headers(&state, &px);
    let injected_lower: std::collections::HashSet<String> = injected
        .iter()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();

    let mut forward_headers: Vec<(String, String)> = Vec::new();
    for (k, v) in &req_headers {
        let name = k.as_str();
        let lower = name.to_ascii_lowercase();
        if is_forbidden_upstream_header(&lower) {
            continue;
        }
        // Strip client Authorization when Edge Auth validated the request.
        if lower == "authorization" && auth_ctx.outcome == EdgeAuthOutcome::EdgeAuthenticated {
            continue;
        }
        // Injected headers override incoming headers of the same name.
        if injected_lower.contains(&lower) {
            continue;
        }
        if let Ok(val) = v.to_str() {
            forward_headers.push((name.to_string(), val.to_string()));
        }
    }
    for (k, v) in injected {
        if !is_forbidden_upstream_header(&k) {
            forward_headers.push((k, v));
        }
    }

    let policy = SsrfPolicy {
        allow_private_dev: px.allow_localhost_target,
    };
    let timeout = Duration::from_millis(px.timeout_ms.max(1000) as u64);
    let req_body_vec = body_bytes.to_vec();
    let method_str = method.as_str().to_string();

    let fwd_res = tokio::task::spawn_blocking(move || {
        forward_blocking(
            method_str,
            target_url,
            policy,
            timeout,
            forward_headers,
            req_body_vec,
        )
    })
    .await;

    let elapsed_ms = started.elapsed().as_millis() as u64;
    match fwd_res {
        Ok(Ok(ForwardOutcome::Buffered {
            status,
            mut headers,
            mut body,
        })) => {
            if should_merge_tools_list
                && status == 200
                && let Some(merged) =
                    merge_tools_list_json_bytes(&body, &proxy_agent_support_tool_json())
            {
                body = merged;
                headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
            }
            record_proxy_trace(
                &state,
                &proxy_id,
                ts_ms,
                ProxyTraceRecord {
                    method: method.as_str(),
                    path: &path,
                    query: query.as_deref(),
                    rpc_method: rpc_method_trace.as_deref(),
                    req_headers: &req_headers,
                    req_body: &body_bytes,
                    status,
                    resp_headers: &headers,
                    resp_body: &body,
                    duration_ms: elapsed_ms,
                },
            );
            let st = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut builder = Response::builder().status(st);
            for (k, v) in headers {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                ) {
                    builder = builder.header(hn, hv);
                }
            }
            let resp = builder
                .body(Body::from(body))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            apply_cors_headers(resp, &cors_decision.headers)
        }
        Ok(Ok(ForwardOutcome::Streaming {
            status,
            headers,
            rx,
        })) => {
            let final_rx = if should_merge_tools_list && status == 200 {
                spawn_sse_tools_list_merger(rx, proxy_agent_support_tool_json())
            } else {
                rx
            };
            record_proxy_trace(
                &state,
                &proxy_id,
                ts_ms,
                ProxyTraceRecord {
                    method: method.as_str(),
                    path: &path,
                    query: query.as_deref(),
                    rpc_method: rpc_method_trace.as_deref(),
                    req_headers: &req_headers,
                    req_body: &body_bytes,
                    status,
                    resp_headers: &headers,
                    resp_body: b"[SSE stream]",
                    duration_ms: elapsed_ms,
                },
            );
            let st = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
            let mut builder = Response::builder().status(st);
            for (k, v) in headers {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                ) {
                    builder = builder.header(hn, hv);
                }
            }
            let stream = ChannelBodyStream { rx: final_rx };
            let resp = builder
                .body(Body::from_stream(stream))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            apply_cors_headers(resp, &cors_decision.headers)
        }
        Ok(Err(e)) => {
            record_proxy_trace(
                &state,
                &proxy_id,
                ts_ms,
                ProxyTraceRecord {
                    method: method.as_str(),
                    path: &path,
                    query: query.as_deref(),
                    rpc_method: rpc_method_trace.as_deref(),
                    req_headers: &req_headers,
                    req_body: &body_bytes,
                    status: e.status.as_u16(),
                    resp_headers: &[],
                    resp_body: e.message.as_bytes(),
                    duration_ms: elapsed_ms,
                },
            );
            let resp = (
                e.status,
                Json(json!({ "error": { "code": e.code, "message": e.message } })),
            )
                .into_response();
            apply_cors_headers(resp, &cors_decision.headers)
        }
        Err(_) => {
            let resp = (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": { "code": "internal_error", "message": "proxy worker task failed" } })),
            )
                .into_response();
            apply_cors_headers(resp, &cors_decision.headers)
        }
    }
}

/// Probe the configured upstream target. If `target_url` is only `host:port` and no
/// `test_path` override is supplied, `/mcp` is assumed first; if that fails, the caller
/// can supply the target's actual path (e.g. `/sse` or `/api/mcp`) and re-test.
pub async fn test_target(
    state: &SharedState,
    proxy_id: &str,
    test_path: Option<&str>,
) -> Result<TargetTestOutcome, ProxyHubActionError> {
    let px = {
        let db = mcp_studio_core::lock(&state.runtime.db);
        repo::get_proxy(db.conn(), proxy_id)
            .map_err(|e| ProxyHubActionError::new("db_error", e.to_string()))?
            .ok_or_else(|| ProxyHubActionError::new("not_found", "proxy instance not found"))?
    };
    let normalized_target = repo::normalize_target_url(&px.target_url);
    if normalized_target.is_empty() {
        return Err(ProxyHubActionError::new(
            "invalid_target_url",
            "target_url is empty",
        ));
    }

    let parsed = mcp_studio_core::proxy::parse_http_url(&normalized_target)
        .map_err(|e| ProxyHubActionError::new("invalid_target_url", e.to_string()))?;

    let custom_path = test_path.map(str::trim).filter(|s| !s.is_empty()).map(|s| {
        if s.starts_with('/') {
            s.to_string()
        } else {
            format!("/{s}")
        }
    });

    let (probed_url, tested_path) = if let Some(ref cp) = custom_path {
        let u = resolve_forward_url(&normalized_target, cp, None)
            .map_err(|e| ProxyHubActionError::new("invalid_target_url", e))?;
        (u, cp.clone())
    } else if parsed.path != "/" && !parsed.path.is_empty() && !parsed.path.starts_with('?') {
        (normalized_target.clone(), parsed.path.clone())
    } else {
        let u = resolve_forward_url(&normalized_target, "/mcp", None)
            .map_err(|e| ProxyHubActionError::new("invalid_target_url", e))?;
        (u, "/mcp".to_string())
    };

    let policy = SsrfPolicy {
        allow_private_dev: px.allow_localhost_target,
    };
    let injected = load_injected_headers(state, &px);
    let probe_url_bg = probed_url.clone();
    let tested_path_bg = tested_path.clone();
    let timeout = Duration::from_millis(px.timeout_ms.clamp(1000, 15_000) as u64);
    let started = Instant::now();

    let (reachable, status_code, detail) = tokio::task::spawn_blocking(move || {
        let init_payload = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": "mcp-studio-probe-1",
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "mcp-studio-proxy-probe", "version": crate::VERSION }
            }
        }))
        .unwrap_or_default();

        let mut hdrs = injected.clone();
        hdrs.push(("content-type".to_string(), "application/json".to_string()));
        hdrs.push((
            "accept".to_string(),
            "application/json, text/event-stream".to_string(),
        ));

        let post_res = forward_blocking(
            "POST".to_string(),
            probe_url_bg.clone(),
            policy,
            timeout,
            hdrs,
            init_payload,
        );
        match post_res {
            Ok(ForwardOutcome::Buffered { status, .. })
            | Ok(ForwardOutcome::Streaming { status, .. })
                if (200..300).contains(&status) =>
            {
                (
                    true,
                    Some(status),
                    format!("Reachable at {tested_path_bg} (HTTP {status})"),
                )
            }
            Ok(ForwardOutcome::Buffered {
                status: 400 | 404 | 405 | 415 | 422,
                ..
            }) => match forward_blocking(
                "GET".to_string(),
                probe_url_bg,
                policy,
                timeout,
                injected,
                Vec::new(),
            ) {
                Ok(ForwardOutcome::Buffered { status: gs, .. })
                | Ok(ForwardOutcome::Streaming { status: gs, .. }) => {
                    let ok = (200..400).contains(&gs);
                    let msg = if ok {
                        format!("Reachable at {tested_path_bg} (HTTP {gs})")
                    } else {
                        format!(
                            "Path {tested_path_bg} returned HTTP {gs} — type the correct path below"
                        )
                    };
                    (ok, Some(gs), msg)
                }
                Err(e) => (false, None, e.message),
            },
            Ok(ForwardOutcome::Buffered { status, .. })
            | Ok(ForwardOutcome::Streaming { status, .. }) => (
                false,
                Some(status),
                format!(
                    "Path {tested_path_bg} returned HTTP {status} — type the correct path below"
                ),
            ),
            Err(e) => (false, None, e.message),
        }
    })
    .await
    .map_err(|_| ProxyHubActionError::new("internal_error", "target probe task failed"))?;

    Ok(TargetTestOutcome {
        proxy_id: proxy_id.to_string(),
        target_url: normalized_target,
        probed_url,
        tested_path,
        reachable,
        status_code,
        latency_ms: started.elapsed().as_millis() as u64,
        detail,
    })
}

// ---------------------------------------------------------------- Helpers
