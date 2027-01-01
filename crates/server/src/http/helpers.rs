//! HTTP transport helpers: persisted session maintenance, JSON-RPC argument
//! extraction, batch authorization, response headers, notices, and profile resources.

use super::*;

/// Increment `persist_errors`, log a structured warning, and format an HTTP DB error (`T-SH.3`).
pub(super) fn record_http_db_error(
    state: &AppState,
    msg: &str,
    workspace_id: &str,
    err: impl std::fmt::Display,
) -> String {
    state
        .runtime
        .metrics
        .persist_errors
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    state.control.logger.warn(
        msg,
        &[
            crate::logging::field("workspace_id", workspace_id),
            crate::logging::field("error", &err.to_string()),
        ],
    );
    format!("{msg}: {err}")
}

/// Build a JSON-RPC `-32603` HTTP `500` response carrying `data.code = "db_error"` (`T-SH.3`).
pub(super) fn db_error_rpc_response(req_id: Option<&serde_json::Value>, message: &str) -> Response {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": req_id.cloned().unwrap_or(serde_json::Value::Null),
        "error": {
            "code": -32603,
            "message": message,
            "data": { "code": "db_error" },
        }
    });
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        [("content-type", "application/json")],
        body.to_string(),
    )
        .into_response()
}

/// Async read-pool-backed variant of [`is_active_persisted_session`] (`T-PERF.3.2`).
pub(super) async fn is_active_persisted_session_async(
    state: &SharedState,
    workspace_id: &str,
    session_id: &str,
    now: i64,
) -> Result<bool, String> {
    let st_bg = state.clone();
    let ws_bg = workspace_id.to_string();
    let sid_bg = session_id.to_string();
    let res = tokio::task::spawn_blocking(move || {
        st_bg.runtime.with_reader(|db| {
            mcp_studio_storage::mcp_sessions::get_session(db.conn(), &ws_bg, &sid_bg)
        })
    })
    .await
    .map_err(|e| {
        record_http_db_error(
            state,
            "persisted session lookup task failed",
            workspace_id,
            e.to_string(),
        )
    })?;
    res.map(|opt| opt.is_some_and(|rec| rec.expires_at > now))
        .map_err(|e| {
            record_http_db_error(state, "failed to load persisted session", workspace_id, e)
        })
}

pub(super) fn is_active_persisted_session(
    state: &AppState,
    workspace_id: &str,
    session_id: &str,
    now: i64,
) -> Result<bool, String> {
    let conn = crate::timing::lock_db_timed(&state.runtime.db);
    mcp_studio_storage::mcp_sessions::get_session(conn.conn(), workspace_id, session_id)
        .map(|opt| opt.is_some_and(|rec| rec.expires_at > now))
        .map_err(|e| {
            record_http_db_error(state, "failed to load persisted session", workspace_id, e)
        })
}

pub(super) fn peek_single_session_id(
    state: &AppState,
    principal: &auth::Principal,
    now: i64,
) -> Result<Option<String>, String> {
    let conn = crate::timing::lock_db_timed(&state.runtime.db);
    mcp_studio_storage::mcp_sessions::peek_active_single_session(
        conn.conn(),
        "workspace",
        &principal.workspace_id,
        &principal.subject,
        now,
    )
    .map(|opt| opt.map(|g| g.session_key))
    .map_err(|e| {
        record_http_db_error(
            state,
            "failed to peek active single session",
            &principal.workspace_id,
            e,
        )
    })
}

/// Resolve, 5h-refresh, or >24h-rollover an authorized OAuth `Single session` grant
/// for the current request, discarding virtual buffers for any expired tickets and
/// notifying the dashboard when a new session is issued (T-28.2 / D45).
pub(super) fn resolve_and_maintain_single_session(
    state: &AppState,
    principal: &auth::Principal,
    agent_id_override: Option<&str>,
    now: i64,
) -> Result<(String, bool), String> {
    let res = {
        let conn = crate::timing::lock_db_timed(&state.runtime.db);
        mcp_studio_storage::mcp_sessions::resolve_workspace_single_session(
            conn.conn(),
            &principal.workspace_id,
            &principal.subject,
            principal.client_id.as_deref().unwrap_or(""),
            agent_id_override,
            mcp::PROTOCOL_VERSION,
            now,
        )
        .map_err(|e| e.to_string())?
    };
    if !res.reopened_tickets.is_empty() {
        let mut ve = mcp_studio_core::lock(&state.runtime.virtual_editor);
        for (ws_id, tid) in res.reopened_tickets {
            if let Err(e) = ve.discard_buffer(&ws_id, &tid) {
                state.control.logger.warn(
                    "failed to discard virtual buffer on single-session expiry",
                    &[
                        crate::logging::field("workspace_id", &ws_id),
                        crate::logging::field("ticket_id", &tid),
                        crate::logging::field("error", &e),
                    ],
                );
            }
        }
    }
    if res.newly_issued {
        state.control.publish_event(
            "workspace.session_updated",
            serde_json::json!({ "workspace_id": principal.workspace_id }).to_string(),
        );
    }
    Ok((res.session_key, res.newly_issued))
}

/// Refresh a body-UUID session via lightweight upsert + bounded in-memory throttling (`T-PERF.1.1`, `T-PERF.1.3`).
///
/// Idle session expiry is handled periodically by the 5s background janitor loop rather than
/// on every HTTP request; read paths enforce `expires_at > now` fail-closed during that window.
pub(super) fn maintain_body_uuid_session(
    state: &AppState,
    workspace_id: &str,
    session_id: &str,
    agent_label: &str,
    now: i64,
    force_flush: bool,
) {
    let touch_params = crate::tools::sessions::SessionTouchParams {
        workspace_id,
        session_key: session_id,
        session_source: mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID,
        agent_id: Some(agent_label),
        protocol_version: mcp::PROTOCOL_VERSION,
        idle_ttl_ms: mcp_studio_storage::mcp_sessions::BODY_UUID_SESSION_IDLE_MS,
    };
    if !force_flush {
        let mut cache = mcp_studio_core::lock(&state.runtime.session_touch_cache);
        if cache.should_skip(&touch_params, now) {
            return;
        }
    }
    let write_res = {
        let conn = crate::timing::lock_db_timed(&state.runtime.db);
        mcp_studio_storage::mcp_sessions::touch_or_upsert_session_light(
            conn.conn(),
            touch_params.workspace_id,
            touch_params.session_key,
            touch_params.session_source,
            touch_params.agent_id,
            touch_params.protocol_version,
            touch_params.idle_ttl_ms,
            now,
        )
    };
    match write_res {
        Ok(()) => {
            let mut cache = mcp_studio_core::lock(&state.runtime.session_touch_cache);
            cache.record_flushed(&touch_params, now);
        }
        Err(e) => {
            state.control.logger.warn(
                "touch_or_upsert_session_light failed",
                &[crate::logging::field("error", &e.to_string())],
            );
        }
    }
}

pub(super) fn args_str(args: Option<&serde_json::Value>, key: &str) -> Option<String> {
    args?
        .get(key)?
        .as_str()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub(super) fn extract_args_path_and_branch(
    args: Option<&serde_json::Value>,
) -> (Option<String>, Option<String>) {
    let Some(obj) = args.and_then(|v| v.as_object()) else {
        return (None, None);
    };
    let path = ["path", "file_path", "file", "target_path"]
        .iter()
        .find_map(|k| {
            obj.get(*k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
    let branch = ["branch", "base_branch", "head_branch"]
        .iter()
        .find_map(|k| {
            obj.get(*k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
    (path, branch)
}

pub(super) enum BodySessionId {
    Missing,
    Null,
    Uuid(String),
    Invalid(String),
}

fn parse_session_id_value(val: &serde_json::Value) -> BodySessionId {
    if val.is_null() {
        return BodySessionId::Null;
    }
    let Some(s) = val.as_str() else {
        return BodySessionId::Invalid(
            "session_id must be a valid UUID string or null".to_string(),
        );
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return BodySessionId::Invalid(
            "session_id cannot be empty; pass null to claim a new session or a valid UUID"
                .to_string(),
        );
    }
    if !mcp_studio_storage::mcp_sessions::is_valid_uuid(trimmed) {
        return BodySessionId::Invalid(format!(
            "session_id '{trimmed}' is not a valid UUID (expected 8-4-4-4-12 hex)"
        ));
    }
    BodySessionId::Uuid(trimmed.to_ascii_lowercase())
}

/// Extract `session_id` (or legacy `session-id`) from a normalized `arguments` object.
pub(super) fn extract_args_session_id(args: Option<&serde_json::Value>) -> BodySessionId {
    let Some(val) = args.and_then(|a| a.get("session_id").or_else(|| a.get("session-id"))) else {
        return BodySessionId::Missing;
    };
    parse_session_id_value(val)
}

/// Extract `session_id` (or legacy `session-id`) from the JSON-RPC body (checks
/// `params.arguments`, `params`, and top-level). Accepts `null` or canonical UUID string.
pub(super) fn extract_body_session_id(body: &[u8]) -> BodySessionId {
    let Ok(root) = serde_json::from_slice::<serde_json::Value>(body) else {
        return BodySessionId::Missing;
    };
    let raw = root
        .get("params")
        .and_then(|p| p.get("arguments"))
        .and_then(|a| a.get("session_id").or_else(|| a.get("session-id")))
        .or_else(|| {
            root.get("params")
                .and_then(|p| p.get("session_id").or_else(|| p.get("session-id")))
        })
        .or_else(|| root.get("session_id").or_else(|| root.get("session-id")));
    let Some(val) = raw else {
        return BodySessionId::Missing;
    };
    parse_session_id_value(val)
}

/// OAuth issuer selection is a trust decision. Use the configured tunnel or
/// listener address, never a request's Host or forwarding headers.
pub(crate) fn resource_base(state: &AppState, workspace_id: &str) -> Result<String, String> {
    let port = state.control.supervisor.actual_port(workspace_id);
    match state.runtime.cached_tunnel_config(workspace_id) {
        Ok(t_opt) => {
            if let Some(t) = t_opt.as_ref()
                && t.provider != "none"
            {
                if let Some(pub_url) = t.public_url.as_deref()
                    && !pub_url.trim().is_empty()
                {
                    return Ok(pub_url.trim().trim_end_matches('/').to_string());
                }
                if let Some(hostname) = t.hostname.as_deref()
                    && !hostname.trim().is_empty()
                {
                    return Ok(format!("https://{}", hostname.trim().trim_end_matches('/')));
                }
            }
        }
        Err(e) => {
            state
                .runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            state.control.logger.warn(
                "failed to load tunnel config for oauth resource_base",
                &[
                    crate::logging::field("workspace_id", workspace_id),
                    crate::logging::field("error", &e),
                ],
            );
            return Err(format!("failed to load tunnel config: {e}"));
        }
    }
    match state.runtime.cached_workspace(workspace_id) {
        Ok(Some(ws)) => {
            let effective_port = port.or_else(|| {
                ws.preferred_port
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|&p| p != 0)
            });
            if let Some(p) = effective_port
                && let Ok(addr) = crate::config::bind_address(&ws.host, p)
            {
                return Ok(format!("http://{addr}"));
            }
            return Ok(format!("http://{}", crate::control::host_bracket(&ws.host)));
        }
        Ok(None) => {}
        Err(e) => {
            state
                .runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            state.control.logger.warn(
                "failed to load workspace for oauth resource_base",
                &[
                    crate::logging::field("workspace_id", workspace_id),
                    crate::logging::field("error", &e),
                ],
            );
            return Err(format!("failed to load workspace: {e}"));
        }
    }
    Ok(format!("http://{}", std::net::Ipv4Addr::LOCALHOST))
}

/// 429 Too Many Requests response with `Retry-After` + JSON-RPC error envelope (F18: T-18.2).
pub(super) fn quota_exceeded_response(v: mcp_studio_core::policy::QuotaViolation) -> Response {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": serde_json::Value::Null,
        "error": {
            "code": -32029,
            "message": v.message,
            "data": {
                "code": "quota_exceeded",
                "resource": v.resource,
                "limit": v.limit,
                "current": v.current,
                "retry_after_secs": v.retry_after_secs,
            }
        }
    });
    Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header("content-type", "application/json")
        .header("retry-after", v.retry_after_secs.to_string())
        .body(Body::from(body.to_string()))
        .unwrap_or_else(|_| {
            (
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32029,"message":"quota exceeded"}}"#,
            )
                .into_response()
        })
}

/// 401/403 response with `WWW-Authenticate` (when present) + JSON-RPC envelope.
pub(super) fn auth_denied(d: AuthDenied) -> Response {
    let AuthDenied {
        status,
        code,
        message,
        challenge,
    } = d;
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let rpc_code = if status == StatusCode::INTERNAL_SERVER_ERROR {
        -32603
    } else {
        -32001
    };
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": serde_json::Value::Null,
        "error": { "code": rpc_code, "message": message, "data": { "code": code } }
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

pub(super) async fn mcp_fallback(
    State(state): State<SharedState>,
    workspace_id: String,
    request: Request,
) -> Response {
    let method = request.method().as_str().to_string();
    let path = request.uri().path().to_string();
    let resp = if path == "/mcp" {
        to_response(mcp::method_not_allowed())
    } else {
        not_found().await
    };
    log_mcp_route(
        &state,
        &workspace_id,
        &method,
        &path,
        resp.status(),
        "fallback",
    );
    resp
}

pub(super) fn to_response(res: mcp::HandleResult) -> Response {
    let status = StatusCode::from_u16(res.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder().status(status);
    if let Some(sid) = &res.session_id {
        builder = builder.header(SESSION_HEADER, sid);
    }
    if status == StatusCode::ACCEPTED {
        return builder.body(Body::empty()).unwrap_or_else(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"internal error\"}}",
            )
                .into_response()
        });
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

/// Enforce per-session `lsp_exec` delegation when the workspace uses strict `lsp` mode,
/// failing closed with HTTP 500 / `db_error` if workspace or delegation lookups fail (`C1`).
pub(super) fn check_lsp_exec_gate(
    state: &AppState,
    workspace_id: &str,
    tool_name: &str,
    session_id: &str,
    now: i64,
) -> Result<(), AuthDenied> {
    let ws_sym_mode = match state.runtime.cached_workspace(workspace_id) {
        Ok(ws) => ws.map(|w| w.symbol_source.clone()),
        Err(e) => {
            state
                .runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            state.control.logger.warn(
                "failed to load workspace symbol_source for lsp_exec gate",
                &[
                    crate::logging::field("workspace_id", workspace_id),
                    crate::logging::field("tool", tool_name),
                    crate::logging::field("error", &e),
                ],
            );
            return Err(AuthDenied::new(
                500,
                "db_error",
                format!("failed to load workspace symbol_source: {e}"),
            ));
        }
    };
    if crate::tools::requires_lsp_exec_delegation(tool_name, ws_sym_mode.as_deref()) {
        let delegated = if session_id.trim().is_empty() {
            false
        } else {
            let conn = crate::timing::lock_db_timed(&state.runtime.db);
            match mcp_studio_storage::mcp_sessions::has_lsp_exec_delegate(
                conn.conn(),
                workspace_id,
                session_id.trim(),
                now,
            ) {
                Ok(v) => v,
                Err(e) => {
                    state
                        .runtime
                        .metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    state.control.logger.warn(
                        "failed to check lsp_exec delegation",
                        &[
                            crate::logging::field("workspace_id", workspace_id),
                            crate::logging::field("tool", tool_name),
                            crate::logging::field("error", &e.to_string()),
                        ],
                    );
                    return Err(AuthDenied::new(
                        500,
                        "db_error",
                        format!("failed to check lsp_exec delegation: {e}"),
                    ));
                }
            }
        };
        if !delegated {
            return Err(AuthDenied::new(
                403,
                "lsp_not_delegated",
                "session does not have lsp_exec delegation (required for LSP execution); grant it from the workspace Connected Sessions panel in the dashboard",
            ));
        }
    }
    Ok(())
}

pub(super) fn check_knowledge_write_gate(
    state: &AppState,
    workspace_id: &str,
    tool_name: &str,
    session_id: &str,
    now: i64,
) -> Result<(), AuthDenied> {
    let delegated = if session_id.trim().is_empty() {
        false
    } else {
        let conn = crate::timing::lock_db_timed(&state.runtime.db);
        match crate::tools::can_knowledge_write_conn(
            conn.conn(),
            workspace_id,
            Some(session_id),
            now,
        ) {
            Ok(v) => v,
            Err(tf) => {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to check knowledge.write delegation",
                    &[
                        crate::logging::field("workspace_id", workspace_id),
                        crate::logging::field("tool", tool_name),
                        crate::logging::field("error", &tf.message),
                    ],
                );
                return Err(AuthDenied::new(500, "db_error", tf.message));
            }
        }
    };
    if !delegated {
        return Err(AuthDenied::new(
            403,
            "knowledge_write_not_delegated",
            "session does not have knowledge.write delegation; grant it from the workspace Connected Sessions panel in the dashboard",
        ));
    }
    Ok(())
}

pub(super) fn check_ticket_create_gate(
    state: &AppState,
    workspace_id: &str,
    tool_name: &str,
    session_id: &str,
    now: i64,
) -> Result<(), AuthDenied> {
    let delegated = if session_id.trim().is_empty() {
        false
    } else {
        let conn = crate::timing::lock_db_timed(&state.runtime.db);
        match crate::tools::can_ticket_create_conn(conn.conn(), workspace_id, Some(session_id), now)
        {
            Ok(v) => v,
            Err(tf) => {
                state
                    .runtime
                    .metrics
                    .persist_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                state.control.logger.warn(
                    "failed to check ticket.create delegation",
                    &[
                        crate::logging::field("workspace_id", workspace_id),
                        crate::logging::field("tool", tool_name),
                        crate::logging::field("error", &tf.message),
                    ],
                );
                return Err(AuthDenied::new(500, "db_error", tf.message));
            }
        }
    };
    if !delegated {
        return Err(AuthDenied::new(
            403,
            "ticket_create_not_delegated",
            "session does not have ticket.create delegation (required for ticket.create/delete/freeze and plan.create/update/promote); grant it from the workspace Connected Sessions panel in the dashboard",
        ));
    }
    Ok(())
}

pub(super) fn check_batch_steps_auth(
    state: &AppState,
    principal: &auth::Principal,
    effective_agent_id: &str,
    effective_session_id: &str,
    now: i64,
    batch_args: Option<&serde_json::Value>,
) -> Result<(), AuthDenied> {
    let Some(steps) = batch_args
        .and_then(|a| a.get("steps"))
        .and_then(|s| s.as_array())
    else {
        return Ok(());
    };
    for step in steps {
        let Some(step_name) = step.get("name").and_then(|v| v.as_str()).map(str::trim) else {
            continue;
        };
        if step_name.is_empty() {
            continue;
        }
        let needed = auth::required_scope(step_name);
        auth::check_scope(principal, needed)?;
        if step_name == "asset.copy" {
            auth::check_scope(principal, "knowledges:read")?;
        }
        if !state
            .runtime
            .is_tool_allowed(&principal.workspace_id, step_name)
        {
            return Err(AuthDenied {
                status: 403,
                code: "tool_denied",
                message: format!(
                    "batch step tool '{step_name}' is not allowed by workspace policy"
                ),
                challenge: None,
            });
        }
        {
            let (arg_path, arg_branch) = extract_args_path_and_branch(step.get("arguments"));
            let effective_branch = match arg_branch {
                Some(b) => Some(b),
                None => state
                    .runtime
                    .workspace_git_branch(&principal.workspace_id)
                    .map_err(|tf| {
                        state.control.logger.warn(
                            "failed to resolve workspace git branch for batch policy check",
                            &[
                                crate::logging::field("workspace_id", &principal.workspace_id),
                                crate::logging::field("error", &tf.message),
                            ],
                        );
                        AuthDenied::new(500, "db_error", tf.message)
                    })?,
            };
            let pctx = mcp_studio_core::policy::PolicyContext {
                agent_id: Some(effective_agent_id),
                session_source: Some(mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID),
                tool: step_name,
                path: arg_path.as_deref(),
                branch: effective_branch.as_deref(),
                now_ms: now,
            };
            let decision = match state
                .runtime
                .evaluate_policy_dsl(&principal.workspace_id, &pctx)
            {
                Ok(d) => d,
                Err(tf) => {
                    state.control.logger.warn(
                        "failed to evaluate workspace policy DSL for batch step",
                        &[
                            crate::logging::field("workspace_id", &principal.workspace_id),
                            crate::logging::field("tool", step_name),
                            crate::logging::field("error", &tf.message),
                        ],
                    );
                    return Err(AuthDenied::new(500, "db_error", tf.message));
                }
            };
            if !decision.allowed {
                return Err(AuthDenied {
                    status: 403,
                    code: "policy_denied",
                    message: decision.reason,
                    challenge: None,
                });
            }
        }
        if matches!(
            step_name,
            "knowledge.write"
                | "memory.write"
                | "memory.rename"
                | "memory.delete"
                | "memory.onboarding"
        ) {
            check_knowledge_write_gate(
                state,
                &principal.workspace_id,
                step_name,
                effective_session_id,
                now,
            )?;
        }
        if crate::tools::requires_ticket_create_delegation(step_name) {
            check_ticket_create_gate(
                state,
                &principal.workspace_id,
                step_name,
                effective_session_id,
                now,
            )?;
        }
        check_lsp_exec_gate(
            state,
            &principal.workspace_id,
            step_name,
            effective_session_id,
            now,
        )?;
        if step_name == "job.start"
            && let Some(prog) = step
                .get("arguments")
                .and_then(|a| a.get("program"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            if mcp_studio_core::policy::is_forbidden_job_program(prog) {
                return Err(AuthDenied {
                    status: 403,
                    code: "policy_denied",
                    message: format!(
                        "program '{prog}' is blocked by the background job security policy"
                    ),
                    challenge: None,
                });
            }
            if principal.kind != auth::PrincipalKind::Open {
                auth::check_scope(principal, &format!("cmd:{prog}"))?;
            }
        }
    }
    Ok(())
}

pub(super) fn build_active_profile_resource(
    runtime: &ToolRuntime,
    workspace_id: &str,
) -> Result<serde_json::Value, String> {
    let (
        user_profile,
        proj_dir,
        knowledge_dir,
        changes_since_audit,
        deferral,
        profiling_skipped,
        user_profile_skipped,
    ) = {
        let db = crate::timing::lock_db_timed(&runtime.db);
        let u = mcp_studio_storage::profile::get_user_profile(db.conn()).map_err(|e| {
            runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            format!("failed to load user profile: {e}")
        })?;
        let ws = mcp_studio_storage::workspaces::get(db.conn(), workspace_id).map_err(|e| {
            runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            format!("failed to load workspace for profile resource: {e}")
        })?;
        let dir = ws
            .as_ref()
            .map(|w| w.project_dir.clone())
            .filter(|d| !d.trim().is_empty());
        let kdir = ws
            .as_ref()
            .map(|w| crate::knowledges::effective_knowledge_dir(&w.knowledge_dir))
            .unwrap_or_else(|| crate::knowledges::KNOWLEDGES_DIR.to_string());
        let c = mcp_studio_storage::profile::get_workspace_audit_changes(db.conn(), workspace_id)
            .unwrap_or(0);
        let d = mcp_studio_storage::profile::get_workspace_audit_deferral(db.conn(), workspace_id)
            .unwrap_or_default();
        let sk =
            mcp_studio_storage::profile::is_workspace_profiling_skipped(db.conn(), workspace_id)
                .unwrap_or(false);
        let usk = mcp_studio_storage::profile::is_user_profile_skipped(db.conn()).unwrap_or(false);
        (u, dir, kdir, c, d, sk, usk)
    };
    let project_mode = if proj_dir.as_deref().is_some_and(|d| {
        crate::knowledges::is_brownfield_project_in(std::path::Path::new(d), &knowledge_dir)
    }) {
        "brownfield"
    } else {
        "greenfield"
    };
    let project_profile = match proj_dir.as_deref() {
        Some(d) => {
            crate::knowledges::read_project_profile_in(std::path::Path::new(d), &knowledge_dir)
                .map_err(|e| {
                    runtime
                        .metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    format!("failed to read project profile: {e}")
                })?
        }
        None => None,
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
    let payload = serde_json::json!({
        "workspace_id": workspace_id,
        "knowledge_dir": knowledge_dir,
        "project_mode": project_mode,
        "profiling_skipped": profiling_skipped,
        "user_profile_skipped": user_profile_skipped,
        "user_profile": user_profile,
        "project_profile": project_profile,
        "compact_digest": compact_digest,
        "changes_since_audit": changes_since_audit,
        "audit_due": audit_due,
        "audit_deferred": audit_deferred,
        "audit_deferred_until_changes": deferral.deferred_until_changes,
        "audit_deferred_reason": deferral.reason,
    });
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
    Ok(serde_json::json!({
        "contents": [
            {
                "uri": "mcp-studio://profile/active",
                "mimeType": "application/json",
                "text": text,
            }
        ]
    }))
}

pub(super) fn workspace_identity(
    runtime: &ToolRuntime,
    workspace_id: &str,
) -> Result<(String, String, String, String), String> {
    let db = crate::timing::lock_db_timed(&runtime.db);
    let session_hint = "Session contract: every tool call requires `session_id` (string UUID or null). Pass `session_id: null` ONLY on your first tool call to claim a new session UUID; thereafter ALWAYS pass that exact returned `session_id` UUID on every subsequent tool call.";
    let default_kdir = crate::knowledges::KNOWLEDGES_DIR;
    match mcp_studio_storage::workspaces::get(db.conn(), workspace_id) {
        Ok(Some(ws)) => {
            let kdir = crate::knowledges::effective_knowledge_dir(&ws.knowledge_dir);
            let workflow_hint = format!(
                "Guided workflow & coding rules (D32/D35/D40):\n\
1. START HERE: Call `workflow.status` first (with `session_id: null` on your first call, then reuse the returned `session_id` UUID on every subsequent call). It returns your `session_role` (`lead_planner` vs `worker`), `current_stage`, `next_recommended_action` (whether to START or WAIT), `ticket_creation_rules`, and `coding_lifecycle`.\n\
2. ROLES, WAITING & WORKER BUG REQUESTS: Only sessions with `ticket.create` delegation enabled in Dashboard -> Connected Sessions (`session_role.role == \"lead_planner\"`) may call `ticket.create`, `ticket.delete`, `ticket.freeze`, `ticket.review_request`, `ticket.approve_request`, `ticket.reject_request`, `ticket.release_ownership`, `ticket.set_priority`, `plan.create`, `plan.update`, or `plan.promote`. Lead Planners must review `tickets.requested` before planning new work. If your session is a `worker` (`can_manage_tickets == false`) and `tickets.ready_to_claim` is empty, WAIT and poll `workflow.status` / `ticket.list` (do NOT call `ticket.create` or `plan.create`). If a worker discovers a real bug outside active ticket scope, submit `ticket.request` (`reason`, `knowledge_refs`, `files`, optional `evidence`/`blocked_ticket_id`, `urgency: \"normal\" | \"emergency\"`; `emergency` max 5 active/session with 3-minute Lead review auto-escalation unless paused in `under_review`; creator-owned until done unless Lead calls `ticket.release_ownership` or `ticket.approve_request(open_to_others=true)`).\n\
3. HOW TO CREATE TICKETS & {kdir}/ RULES (Lead Planner only): Project profiling is MANDATORY for fresh (greenfield) workspaces (cannot be skipped) and required for existing (brownfield) workspaces (study `{kdir}/` if present -> ask user permission to study sources -> present draft & ask about missing items before writing); `profile.set_project` enforces `user_confirmed=true` and `confidence_score>=80`. Global User Profiling is optional only if the user explicitly confirms `yes, skip user-profiling` before calling `profile.skip(scope='user')`. STRICT PROFILING INTERVIEW RULES: NEVER pre-fill, assume, or propose a full user_profile/project_profile draft from external AI memory or system prompts before interviewing the user, and NEVER bulk-dump multiple profile questions or a form in a single message. Interview strictly ONE question per turn as a critical gatekeeper, clarify ambiguities, then summarize and get explicit user confirmation before calling `profile.set_user` or `profile.set_project`. Brownfield workspaces still require tickets: audit the codebase for the user's request, write `{kdir}/` docs (`docs/` for general/technical docs, `features/{{feature_name}}_prd.md`, `features/{{feature_name}}_plan.md`, and `{kdir}/roadmap.md`), then create tickets. Every `ticket.create` requires `title`, `ticket_type` (`feature|refactor|bugfix|cleanup`), `knowledge_refs` (>= 1 existing `{kdir}/...` file), and `files` (`[{{\"op\": \"create|update|delete\", \"path\": \"src/...\", \"symbol\": \"optional_symbol\"}}]`, never `{kdir}/`). Use `plan.create` -> `plan.validate` -> `plan.promote` for >= 2 tickets.\n\
4. WHEN CODING STARTS & EXACT CODING LOOP: NEVER edit or create source files before claiming a ticket (`ticket.claim`). Once a ticket is claimed by your session: `ticket.claim(ticket_id)` -> `ticket.update(ticket_id, state=\"in_progress\")` -> `buffer.open(ticket_id, path)` (optional `expires_in_ms`, default 10 min, max 30 min, auto-renews) -> `symbol.replace`/`symbol.insert`/`symbol.rename`/`symbol.delete` or `buffer.patch` -> `ticket.check()` -> `buffer.commit(ticket_id)` -> `ticket.update(ticket_id, state=\"review\")` -> `ticket.update(ticket_id, state=\"done\")`.\n\
5. BUILT-IN SKILLS: Read MCP prompts (`mcp-studio-workflow`, `mcp-studio-profile-onboarding`, `mcp-studio-ticket-rules`, `mcp-studio-coding-loop`, `mcp-studio-worker-sync`) or resources (`mcp-studio://skills/*`) for full examples."
            );
            let mut instructions = ws.mcp_instructions;
            if instructions.is_empty() {
                instructions = workflow_hint;
            } else if !instructions.contains("workflow.status") {
                instructions = format!("{instructions}\n\n{workflow_hint}");
            }
            if !instructions.contains("session_id") {
                instructions = format!("{instructions}\n\n{session_hint}");
            }
            if ws.tool_list_mode != "flat" && !instructions.contains("tools.schema") {
                let groups_hint = r#"MCP Tool Groups (grouped mode active): `tools/list` exposes 12 domain group facades (`group.workflow`, `group.plans`, `group.tickets`, `group.files`, `group.editor`, `group.symbols`, `group.knowledge`, `group.assets`, `group.jobs`, `group.git`, `group.github`, `group.web`), plus `batch.exec`, `tools.schema`, and optional `group.upstream`. Invoke any tool via its group using `{"session_id": "<uuid|null>", "action": "<canonical_tool>", "arguments": {...}}` (e.g. `group.workflow` with `action="workflow.status"`, or `group.tickets` with `action="ticket.claim"`). Call `tools.schema` (`{"tool": "<canonical_tool>"}` or `{"group": "<domain>"}`) on demand for exact parameter schemas. Inside `batch.exec`, always use canonical tool names in `steps[].name` (never `group.*`)."#;
                instructions = format!("{instructions}\n\n{groups_hint}");
            }
            let user_profile =
                mcp_studio_storage::profile::get_user_profile(db.conn()).map_err(|e| {
                    runtime
                        .metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    format!("failed to load user profile for workspace identity: {e}")
                })?;
            let changes_since_audit =
                mcp_studio_storage::profile::get_workspace_audit_changes(db.conn(), workspace_id)
                    .unwrap_or(0);
            let deferral =
                mcp_studio_storage::profile::get_workspace_audit_deferral(db.conn(), workspace_id)
                    .unwrap_or_default();
            if kdir != default_kdir {
                instructions = format!(
                    "{instructions}\n\nWorkspace Knowledge Directory: `{kdir}/` (use `{kdir}/...` instead of `{default_kdir}/...` for `knowledge.*`, `project-profile.md`, and `knowledge_refs`)."
                );
            }
            let project_profile = if ws.project_dir.trim().is_empty() {
                None
            } else {
                crate::knowledges::read_project_profile_in(
                    std::path::Path::new(&ws.project_dir),
                    &kdir,
                )
                .map_err(|e| {
                    runtime
                        .metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    format!("failed to read project profile for workspace identity: {e}")
                })?
            };
            let ws_gates = if ws.project_dir.trim().is_empty() {
                mcp_studio_core::profile::WorkspaceGates::default()
            } else {
                crate::knowledges::read_workspace_gates_in(
                    std::path::Path::new(&ws.project_dir),
                    &kdir,
                )
                .map_err(|e| {
                    runtime
                        .metrics
                        .persist_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    format!("failed to read workspace gates for workspace identity: {e}")
                })?
                .or_else(|| {
                    project_profile
                        .as_ref()
                        .map(mcp_studio_core::profile::ProjectProfile::effective_gates)
                })
                .unwrap_or_default()
            };
            let gates_block =
                mcp_studio_core::profile::build_workspace_gates_instruction_block(&ws_gates);
            instructions = format!("{instructions}\n\n{gates_block}");
            let audit_due = mcp_studio_core::profile::is_audit_due(
                project_profile.as_ref(),
                changes_since_audit,
                deferral.deferred_until_changes,
            );
            let digest = mcp_studio_core::profile::build_compact_constitution_digest(
                user_profile.as_ref(),
                project_profile.as_ref(),
                audit_due,
            );
            if !digest.is_empty() {
                instructions =
                    format!("{instructions}\n\nActive Profile & Constitution (D41):\n{digest}");
            }
            let title = if ws.title.trim().is_empty() {
                mcp::SERVER_NAME.to_string()
            } else {
                ws.title.trim().to_string()
            };
            let resolved_name =
                mcp_studio_storage::workspaces::effective_mcp_name(&ws.mcp_name, &title, &ws.slug);
            let name = if resolved_name.is_empty() {
                mcp::SERVER_NAME.to_string()
            } else {
                resolved_name
            };
            Ok((
                name,
                title,
                if ws.mcp_version.is_empty() {
                    VERSION.to_string()
                } else {
                    ws.mcp_version
                },
                instructions,
            ))
        }
        Ok(None) => Ok((
            mcp::SERVER_NAME.to_string(),
            mcp::SERVER_NAME.to_string(),
            VERSION.to_string(),
            session_hint.to_string(),
        )),
        Err(e) => {
            runtime
                .metrics
                .persist_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err(format!("failed to load workspace identity: {e}"))
        }
    }
}

pub(super) type WorkspaceHeaderPolicy = (Vec<String>, Vec<(String, String)>);

pub(super) fn workspace_headers(
    runtime: &ToolRuntime,
    workspace_id: &str,
) -> Result<WorkspaceHeaderPolicy, (mcp::HandleResult, String)> {
    let req = match runtime.cached_require_headers(workspace_id) {
        Ok(Some(req)) => req,
        Ok(None) => {
            return Err((
                mcp::HandleResult::error(404, None, -32001, "workspace not found"),
                "workspace not found".to_string(),
            ));
        }
        Err(crate::tools::WorkspaceMetaError::Db(err)) => {
            return Err((
                mcp::HandleResult::error(
                    500,
                    None,
                    -32603,
                    "failed to load workspace header policy",
                ),
                format!("database error loading workspace header policy: {err}"),
            ));
        }
        Err(crate::tools::WorkspaceMetaError::InvalidJson { field, detail }) => {
            return Err((
                mcp::HandleResult::error(500, None, -32603, "invalid workspace header policy"),
                format!("invalid {field}: {detail}"),
            ));
        }
    };
    let resp = match runtime.cached_response_headers(workspace_id) {
        Ok(Some(resp)) => resp,
        Ok(None) => {
            return Err((
                mcp::HandleResult::error(404, None, -32001, "workspace not found"),
                "workspace not found".to_string(),
            ));
        }
        Err(crate::tools::WorkspaceMetaError::Db(err)) => {
            return Err((
                mcp::HandleResult::error(
                    500,
                    None,
                    -32603,
                    "failed to load workspace header policy",
                ),
                format!("database error loading workspace header policy: {err}"),
            ));
        }
        Err(crate::tools::WorkspaceMetaError::InvalidJson { field, detail }) => {
            return Err((
                mcp::HandleResult::error(500, None, -32603, "invalid workspace header policy"),
                format!("invalid {field}: {detail}"),
            ));
        }
    };
    Ok((req.as_ref().clone(), resp.as_ref().clone()))
}

pub(super) fn check_required_headers<'a>(
    headers: &HeaderMap,
    required: &'a [String],
) -> Option<&'a str> {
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

pub(super) fn apply_response_headers(mut resp: Response, extra: &[(String, String)]) -> Response {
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

/// tools/call: result wrapped in the MCP envelope + piggyback notices (D23).
pub(super) fn to_response_with_notices(
    req_id: Option<serde_json::Value>,
    result: Result<serde_json::Value, mcp_studio_core::queue::ToolFailure>,
    runtime: &ToolRuntime,
    workspace_id: &str,
    agent_id: &str,
    session_id: Option<&str>,
) -> Response {
    let notices = tools::pending_notices_for_workspace_with_session(
        runtime,
        workspace_id,
        agent_id,
        session_id,
    );
    let operator_notes =
        tools::pending_operator_notes_for_workspace(runtime, workspace_id, agent_id, session_id);
    let max_chars = runtime.max_tool_answer_chars();
    let (body, _is_error) = match result {
        Ok(mut v) => {
            let mut image_blocks: Vec<serde_json::Value> = Vec::new();
            let mut extra_session_block: Option<serde_json::Value> = None;
            if let Some(obj) = v.as_object_mut() {
                if let Some(serde_json::Value::Array(imgs)) = obj.remove("__mcp_image_blocks") {
                    for img in imgs {
                        if img.get("type").and_then(|t| t.as_str()) == Some("image")
                            && img.get("data").and_then(|d| d.as_str()).is_some()
                            && img.get("mimeType").and_then(|m| m.as_str()).is_some()
                        {
                            image_blocks.push(img);
                        }
                    }
                }
                if let Some(sid) = session_id {
                    obj.insert(
                        "session_id".to_string(),
                        serde_json::Value::String(sid.to_string()),
                    );
                }
            } else if let Some(sid) = session_id {
                extra_session_block = Some(serde_json::json!({
                    "type": "text",
                    "text": serde_json::json!({ "session_id": sid }).to_string(),
                }));
            }
            let raw_text = v.to_string();
            let (mut bounded_text, truncated) = tools::truncate_utf8_chars(&raw_text, max_chars);
            if truncated && let Some(sid) = session_id {
                let prefix = format!("[session_id={sid}]\n");
                let prefix_chars = prefix.chars().count();
                if max_chars > prefix_chars {
                    let (body_part, _) =
                        tools::truncate_utf8_chars(&raw_text, max_chars - prefix_chars);
                    bounded_text = format!("{prefix}{body_part}");
                }
                extra_session_block = Some(serde_json::json!({
                    "type": "text",
                    "text": serde_json::json!({ "session_id": sid }).to_string(),
                }));
            }
            let mut content = vec![serde_json::json!({ "type": "text", "text": bounded_text })];
            content.extend(image_blocks);
            if let Some(block) = extra_session_block {
                content.push(block);
            }
            (
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": req_id.clone().unwrap_or(serde_json::Value::Null),
                    "result": {
                        "session_id": session_id,
                        "content": content,
                        "truncated": truncated,
                        "notices": notices,
                        "_operator_notes": operator_notes,
                    }
                }),
                false,
            )
        }
        Err(f) => {
            let retry_after_ms = f.retry_after_ms;
            let is_memory_pressure = f.code == "memory_pressure";
            let is_session_guard = matches!(
                f.code.as_str(),
                "agent_loop_detected" | "session_tool_quota_exceeded"
            );
            let mut data = serde_json::json!({
                "code": f.code,
                "session_id": session_id,
                "notices": notices,
                "_operator_notes": operator_notes,
            });
            if let Some(obj) = data.as_object_mut() {
                if let Some(ms) = retry_after_ms {
                    obj.insert("retry_after_ms".to_string(), serde_json::json!(ms));
                }
                if let Some(serde_json::Value::Object(extra)) = f.data {
                    for (k, v) in extra {
                        if k != "newly_tripped" {
                            obj.insert(k, v);
                        }
                    }
                }
            }
            let rpc_code = if is_session_guard { -32029 } else { -32000 };
            let status = if is_memory_pressure {
                503
            } else if is_session_guard {
                429
            } else {
                200
            };
            let body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id.clone().unwrap_or(serde_json::Value::Null),
                "error": {
                    "code": rpc_code,
                    "message": f.message,
                    "data": data,
                }
            });
            let mut resp = to_response(mcp::HandleResult {
                status,
                body,
                session_id: None,
            });
            if (is_memory_pressure || is_session_guard)
                && let Some(ms) = retry_after_ms
                && let Ok(val) =
                    axum::http::HeaderValue::from_str(&ms.div_ceil(1000).max(1).to_string())
            {
                resp.headers_mut()
                    .insert(axum::http::header::RETRY_AFTER, val);
            }
            return resp;
        }
    };
    to_response(mcp::HandleResult {
        status: 200,
        body,
        session_id: None,
    })
}

pub(super) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
