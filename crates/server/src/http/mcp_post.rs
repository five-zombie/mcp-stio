//! Primary JSON-RPC `POST /mcp` handler: CORS, auth, session resolution,
//! policy/quota enforcement, tool/prompt/resource dispatch, and notice piggybacking.

use super::*;

pub(super) fn header_str_for_log<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    match headers.get(name) {
        None => "",
        Some(v) => match v.to_str() {
            Ok(s) => s,
            Err(_) => "<non-utf8>",
        },
    }
}

pub(super) async fn mcp_post_for(
    State(state): State<SharedState>,
    workspace_id: String,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let timer = crate::timing::current_mcp_timer();
    // Evaluate CORS for browser requests (when an Origin is present). Auth is still required afterwards.
    let cors_decision = {
        let _cors_span =
            crate::timing::span_if_active(&timer, crate::timing::McpPhaseTimer::add_cors_and_base);
        match evaluate_workspace_cors(&state, &workspace_id, &headers, false) {
            Ok(decision) => decision,
            Err(detail) => {
                log_mcp_route(
                    &state,
                    &workspace_id,
                    "POST",
                    "/mcp",
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("cors_policy_error: {detail}"),
                );
                return apply_response_headers(
                    db_error_rpc_response(None, "failed to evaluate workspace CORS policy"),
                    &[("Vary".into(), "Origin".into())],
                );
            }
        }
    };
    if headers.contains_key("origin") && !cors_decision.allowed {
        let origin = header_str_for_log(&headers, "origin");
        log_mcp_route(
            &state,
            &workspace_id,
            "POST",
            "/mcp",
            StatusCode::FORBIDDEN,
            &format!("cors_denied origin={origin}"),
        );
        return apply_response_headers(
            to_response(mcp::HandleResult::error(
                403,
                None,
                -32001,
                "origin not allowed by the workspace CORS policy",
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
        let ct = header_str_for_log(&headers, "content-type");
        log_mcp_route(
            &state,
            &workspace_id,
            "POST",
            "/mcp",
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            &format!("bad_content_type={ct}"),
        );
        return apply_response_headers(to_response(e), &cors_decision.headers);
    }

    let now = now_ms();
    let base = {
        let _cors_span =
            crate::timing::span_if_active(&timer, crate::timing::McpPhaseTimer::add_cors_and_base);
        match resource_base(&state, &workspace_id) {
            Ok(b) => b,
            Err(detail) => {
                log_mcp_route(
                    &state,
                    &workspace_id,
                    "POST",
                    "/mcp",
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("resource_base_error: {detail}"),
                );
                return apply_response_headers(
                    to_response(mcp::HandleResult::error(
                        500,
                        None,
                        -32603,
                        "internal server error",
                    )),
                    &cors_decision.headers,
                );
            }
        }
    };
    // Optional Cloudflare Access JWT edge validation (F17: T-17.3) — additional layer, never replaces workspace auth.
    let principal = {
        let _auth_span =
            crate::timing::span_if_active(&timer, crate::timing::McpPhaseTimer::add_auth);
        if let Err(d) =
            auth::verify_cf_access_header_with_state(&state, &workspace_id, &headers, now).await
        {
            let st = StatusCode::from_u16(d.status).unwrap_or(StatusCode::UNAUTHORIZED);
            log_mcp_route(
                &state,
                &workspace_id,
                "POST",
                "/mcp",
                st,
                &format!("cf_access_denied code={} msg={}", d.code, d.message),
            );
            return apply_response_headers(auth_denied(d), &cors_decision.headers);
        }
        // Auth before touching the core (F3c): all requests, including initialize.
        match auth::authenticate_with_state(&state, &workspace_id, &headers, now, &base).await {
            AuthResult::Allowed(p) => p,
            AuthResult::Denied(d) => {
                let has_auth = headers.contains_key("authorization");
                let st = StatusCode::from_u16(d.status).unwrap_or(StatusCode::UNAUTHORIZED);
                log_mcp_route(
                    &state,
                    &workspace_id,
                    "POST",
                    "/mcp",
                    st,
                    &format!(
                        "auth_denied code={} has_auth={} msg={}",
                        d.code, has_auth, d.message
                    ),
                );
                return apply_response_headers(auth_denied(d), &cors_decision.headers);
            }
        }
    };
    // Required inbound headers & response headers + per-workspace CORS (F3b/F5).
    let (require_headers, mut response_headers) = {
        let _cors_span =
            crate::timing::span_if_active(&timer, crate::timing::McpPhaseTimer::add_cors_and_base);
        match workspace_headers(&state.runtime, &principal.workspace_id) {
            Ok(pair) => pair,
            Err((err_res, detail)) => {
                let st = StatusCode::from_u16(err_res.status)
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                log_mcp_route(
                    &state,
                    &workspace_id,
                    "POST",
                    "/mcp",
                    st,
                    &format!("workspace_headers_error: {detail}"),
                );
                return apply_response_headers(to_response(err_res), &cors_decision.headers);
            }
        }
    };
    response_headers.extend(cors_decision.headers);
    if let Some(missing) = check_required_headers(&headers, &require_headers) {
        return apply_response_headers(
            to_response(mcp::HandleResult::error(
                400,
                None,
                -32600,
                &format!("required header missing: {missing}"),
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

    let req_agent_id_header = headers
        .get("x-agent-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let body_session = extract_body_session_id(&body);

    // initialize: create an ephemeral transport session (`Mcp-Session-Id`) without persisting
    // per-handshake rows in SQLite `mcp_sessions` (stateless clients like Gemini Web re-initialize
    // before every tool call; persistent sessions are claimed via `session_id: string | null`).
    if parsed.method == "initialize" {
        if let Some(ref t) = timer {
            t.set_rpc_label("initialize");
        }
        if parsed.is_notification {
            return apply_response_headers(
                to_response(mcp::HandleResult::error(
                    400,
                    None,
                    -32600,
                    "initialize must have an id",
                )),
                &response_headers,
            );
        }
        if let BodySessionId::Invalid(ref msg) = body_session {
            return apply_response_headers(
                to_response(mcp::HandleResult::error(
                    400,
                    parsed.req_id.as_ref(),
                    -32602,
                    msg,
                )),
                &response_headers,
            );
        }
        let requested_protocol = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| {
                v.get("params")
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(|pv| pv.as_str())
                    .map(str::to_string)
            });
        let negotiated = mcp::negotiate_protocol_version(requested_protocol.as_deref());
        let (name, title, ver, instr) =
            match workspace_identity(&state.runtime, &principal.workspace_id) {
                Ok(id_tuple) => id_tuple,
                Err(detail) => {
                    log_mcp_route(
                        &state,
                        &workspace_id,
                        "POST",
                        "/mcp",
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("workspace_identity_error: {detail}"),
                    );
                    return apply_response_headers(
                        db_error_rpc_response(
                            parsed.req_id.as_ref(),
                            "failed to load workspace identity",
                        ),
                        &response_headers,
                    );
                }
            };
        let pinned_single_sid = {
            let _session_span =
                crate::timing::span_if_active(&timer, crate::timing::McpPhaseTimer::add_session);
            if principal.single_session {
                match resolve_and_maintain_single_session(
                    &state,
                    &principal,
                    req_agent_id_header.as_deref(),
                    now,
                ) {
                    Ok((sid, _)) => Some(sid),
                    Err(msg) => {
                        return apply_response_headers(
                            to_response(mcp::HandleResult::error(
                                500,
                                parsed.req_id.as_ref(),
                                -32603,
                                &format!("failed to resolve single session: {msg}"),
                            )),
                            &response_headers,
                        );
                    }
                }
            } else {
                if let BodySessionId::Uuid(ref uuid) = body_session {
                    match is_active_persisted_session_async(
                        &state,
                        &principal.workspace_id,
                        uuid,
                        now,
                    )
                    .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            return apply_response_headers(
                                to_response(mcp::HandleResult::error(
                                    400,
                                    parsed.req_id.as_ref(),
                                    -32602,
                                    &format!(
                                        "unknown or expired session_id '{uuid}'; pass session_id: null on your first tools/call to claim a server-issued session"
                                    ),
                                )),
                                &response_headers,
                            );
                        }
                        Err(detail) => {
                            log_mcp_route(
                                &state,
                                &workspace_id,
                                "POST",
                                "/mcp",
                                StatusCode::INTERNAL_SERVER_ERROR,
                                &format!("session_lookup_error: {detail}"),
                            );
                            return apply_response_headers(
                                db_error_rpc_response(
                                    parsed.req_id.as_ref(),
                                    "failed to verify persisted session",
                                ),
                                &response_headers,
                            );
                        }
                    }
                    let agent_label = req_agent_id_header
                        .clone()
                        .unwrap_or_else(|| format!("session:{uuid}"));
                    maintain_body_uuid_session(
                        &state,
                        &principal.workspace_id,
                        uuid,
                        &agent_label,
                        now,
                        false,
                    );
                }
                None
            }
        };
        let init_res = mcp::initialize_with_identity(
            &state.sessions,
            &name,
            Some(&title),
            &ver,
            &instr,
            requested_protocol.as_deref(),
            now,
            parsed.req_id.unwrap_or(serde_json::Value::Null),
            &binding,
        );
        if let (Some(hsid), Some(psid)) = (init_res.session_id.as_deref(), pinned_single_sid) {
            let _session_span =
                crate::timing::span_if_active(&timer, crate::timing::McpPhaseTimer::add_session);
            state
                .sessions
                .bind_persistent_id(hsid, &binding, now, psid, true);
        }
        log_mcp_route(
            &state,
            &workspace_id,
            "POST",
            "/mcp",
            StatusCode::OK,
            &format!(
                "rpc=initialize req_proto={} negotiated={}",
                requested_protocol.as_deref().unwrap_or(""),
                negotiated
            ),
        );
        return apply_response_headers(to_response(init_res), &response_headers);
    }

    // notification (no id) → empty 202.
    if parsed.is_notification {
        if let Some(ref t) = timer {
            t.set_rpc_label(format!("notification:{}", parsed.method));
        }
        log_mcp_route(
            &state,
            &workspace_id,
            "POST",
            "/mcp",
            StatusCode::ACCEPTED,
            &format!("notification={}", parsed.method),
        );
        return apply_response_headers(
            to_response(mcp::HandleResult {
                status: 202,
                body: serde_json::json!({}),
                session_id: None,
            }),
            &response_headers,
        );
    }

    if parsed.method != "tools/call" {
        let _session_span =
            crate::timing::span_if_active(&timer, crate::timing::McpPhaseTimer::add_session);
        if let BodySessionId::Invalid(ref msg) = body_session {
            return apply_response_headers(
                to_response(mcp::HandleResult::error(
                    400,
                    parsed.req_id.as_ref(),
                    -32602,
                    msg,
                )),
                &response_headers,
            );
        }
        if principal.single_session {
            if let Err(msg) = resolve_and_maintain_single_session(
                &state,
                &principal,
                req_agent_id_header.as_deref(),
                now,
            ) {
                return apply_response_headers(
                    to_response(mcp::HandleResult::error(
                        500,
                        parsed.req_id.as_ref(),
                        -32603,
                        &format!("failed to resolve single session: {msg}"),
                    )),
                    &response_headers,
                );
            }
        } else {
            match body_session {
                BodySessionId::Invalid(_) => {}
                BodySessionId::Uuid(ref uuid) => {
                    match is_active_persisted_session_async(
                        &state,
                        &principal.workspace_id,
                        uuid,
                        now,
                    )
                    .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            return apply_response_headers(
                                to_response(mcp::HandleResult::error(
                                    400,
                                    parsed.req_id.as_ref(),
                                    -32602,
                                    &format!(
                                        "unknown or expired session_id '{uuid}'; pass session_id: null on your first tools/call to claim a server-issued session"
                                    ),
                                )),
                                &response_headers,
                            );
                        }
                        Err(detail) => {
                            log_mcp_route(
                                &state,
                                &workspace_id,
                                "POST",
                                "/mcp",
                                StatusCode::INTERNAL_SERVER_ERROR,
                                &format!("session_lookup_error: {detail}"),
                            );
                            return apply_response_headers(
                                db_error_rpc_response(
                                    parsed.req_id.as_ref(),
                                    "failed to verify persisted session",
                                ),
                                &response_headers,
                            );
                        }
                    }
                    let agent_label = req_agent_id_header
                        .clone()
                        .unwrap_or_else(|| format!("session:{uuid}"));
                    maintain_body_uuid_session(
                        &state,
                        &principal.workspace_id,
                        uuid,
                        &agent_label,
                        now,
                        false,
                    );
                }
                BodySessionId::Missing | BodySessionId::Null => {
                    if let Err(e) = mcp::check_session(&state.sessions, &headers, now, &binding) {
                        return apply_response_headers(to_response(e), &response_headers);
                    }
                }
            }
        }
    }

    if let Some(ref t) = timer {
        t.set_rpc_label(parsed.method.as_str());
    }
    let mut route_detail = format!("rpc={}", parsed.method);
    let resp = match parsed.method.as_str() {
        "ping" => to_response(mcp::ping_result(parsed.req_id)),
        "tools/list" => {
            if let Err(d) = auth::check_scope(&principal, "tools:read") {
                return apply_response_headers(auth_denied(d), &response_headers);
            }
            let tool_list_mode = match state.runtime.cached_workspace(&principal.workspace_id) {
                Ok(Some(w)) => w.tool_list_mode.clone(),
                Ok(None) => mcp_studio_storage::workspaces::DEFAULT_TOOL_LIST_MODE.to_string(),
                Err(e) => {
                    return apply_response_headers(
                        to_response(mcp::HandleResult::error(
                            500,
                            parsed.req_id.as_ref(),
                            -32603,
                            &format!("failed to load workspace tool_list_mode: {e}"),
                        )),
                        &response_headers,
                    );
                }
            };
            let upstream_tools = state
                .control
                .proxy
                .aggregated_tools_json_async(&state, &principal.workspace_id, &principal.scopes)
                .await;
            let list_val = if tool_list_mode == "flat" {
                let mut v = tools::tools_list_json_filtered(
                    &state.runtime,
                    &principal.workspace_id,
                    &principal.scopes,
                );
                if let Some(arr) = v.get_mut("tools").and_then(|v| v.as_array_mut()) {
                    arr.extend(upstream_tools);
                }
                v
            } else {
                tools::groups::tools_list_json_grouped(
                    &state.runtime,
                    &principal.workspace_id,
                    &principal.scopes,
                    &upstream_tools,
                )
            };
            to_response(mcp::HandleResult::ok(parsed.req_id.as_ref(), list_val))
        }
        "prompts/list" => {
            if let Err(d) = auth::check_scope(&principal, "tools:read") {
                return apply_response_headers(auth_denied(d), &response_headers);
            }
            to_response(mcp::HandleResult::ok(
                parsed.req_id.as_ref(),
                crate::mcp_guides::prompts_list_json(),
            ))
        }
        "prompts/get" => {
            if let Err(d) = auth::check_scope(&principal, "tools:read") {
                return apply_response_headers(auth_denied(d), &response_headers);
            }
            let params = crate::mcp::extract_params(&body).unwrap_or(serde_json::Value::Null);
            let Some(prompt_name) = params
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return apply_response_headers(
                    to_response(mcp::HandleResult::error(
                        400,
                        parsed.req_id.as_ref(),
                        -32602,
                        "prompts/get requires 'name'",
                    )),
                    &response_headers,
                );
            };
            match crate::mcp_guides::prompt_get_json(prompt_name, params.get("arguments")) {
                Ok(res) => to_response(mcp::HandleResult::ok(parsed.req_id.as_ref(), res)),
                Err(msg) => to_response(mcp::HandleResult::error(
                    400,
                    parsed.req_id.as_ref(),
                    -32602,
                    &msg,
                )),
            }
        }
        "resources/list" => {
            if let Err(d) = auth::check_scope(&principal, "tools:read") {
                return apply_response_headers(auth_denied(d), &response_headers);
            }
            to_response(mcp::HandleResult::ok(
                parsed.req_id.as_ref(),
                crate::mcp_guides::resources_list_json(),
            ))
        }
        "resources/read" => {
            if let Err(d) = auth::check_scope(&principal, "tools:read") {
                return apply_response_headers(auth_denied(d), &response_headers);
            }
            let params = crate::mcp::extract_params(&body).unwrap_or(serde_json::Value::Null);
            let Some(uri) = params
                .get("uri")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return apply_response_headers(
                    to_response(mcp::HandleResult::error(
                        400,
                        parsed.req_id.as_ref(),
                        -32602,
                        "resources/read requires 'uri'",
                    )),
                    &response_headers,
                );
            };
            if uri == "mcp-studio://profile/active" {
                let res = match build_active_profile_resource(&state.runtime, &workspace_id) {
                    Ok(v) => v,
                    Err(detail) => {
                        log_mcp_route(
                            &state,
                            &workspace_id,
                            "POST",
                            "/mcp",
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &format!("profile_resource_error: {detail}"),
                        );
                        return apply_response_headers(
                            db_error_rpc_response(
                                parsed.req_id.as_ref(),
                                "failed to load active profile resource",
                            ),
                            &response_headers,
                        );
                    }
                };
                return apply_response_headers(
                    to_response(mcp::HandleResult::ok(parsed.req_id.as_ref(), res)),
                    &response_headers,
                );
            }
            match crate::mcp_guides::resource_read_json(uri) {
                Ok(res) => to_response(mcp::HandleResult::ok(parsed.req_id.as_ref(), res)),
                Err(msg) => to_response(mcp::HandleResult::error(
                    400,
                    parsed.req_id.as_ref(),
                    -32602,
                    &msg,
                )),
            }
        }
        "tools/call" => {
            // G-3 (features/mcp-tool-groups.md §5.2): parse params and unwrap `group.<domain>`
            // (or `group.upstream`) facades BEFORE session, scope, Policy DSL, quota, delegation,
            // and `job.start` binary checks so every gate enforces parity on the canonical target.
            let raw_params = match crate::mcp::extract_params(&body) {
                Ok(p) => p,
                Err(e) => return apply_response_headers(to_response(e), &response_headers),
            };
            let raw_name = raw_params
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let (effective_params, called_name, invoked_via) = match raw_name.as_deref() {
                Some(n) if n.starts_with(tools::groups::GROUP_PREFIX) => {
                    let outer_args = raw_params
                        .get("arguments")
                        .unwrap_or(&serde_json::Value::Null);
                    let prechecked_upstream = if n == tools::groups::UPSTREAM_GROUP {
                        let candidate = outer_args
                            .get("action")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| {
                                !s.is_empty()
                                    && !s.starts_with(tools::groups::GROUP_PREFIX)
                                    && *s != "batch.exec"
                            });
                        match candidate {
                            Some(action) => {
                                match state.control.proxy.is_upstream_tool(
                                    &state,
                                    &principal.workspace_id,
                                    action,
                                ) {
                                    Ok(v) => v,
                                    Err(pe) => {
                                        log_mcp_route(
                                            &state,
                                            &workspace_id,
                                            "POST",
                                            "/mcp",
                                            StatusCode::INTERNAL_SERVER_ERROR,
                                            &format!("upstream_lookup_error: {}", pe.message),
                                        );
                                        return apply_response_headers(
                                            db_error_rpc_response(
                                                parsed.req_id.as_ref(),
                                                "failed to check upstream tool registry",
                                            ),
                                            &response_headers,
                                        );
                                    }
                                }
                            }
                            None => false,
                        }
                    } else {
                        false
                    };
                    let resolved =
                        match tools::groups::resolve_group_invocation(n, outer_args, |_| {
                            prechecked_upstream
                        }) {
                            Ok(inv) => inv,
                            Err(msg) => {
                                return apply_response_headers(
                                    to_response(mcp::HandleResult::error(
                                        400,
                                        parsed.req_id.as_ref(),
                                        -32602,
                                        &msg,
                                    )),
                                    &response_headers,
                                );
                            }
                        };
                    let canonical = resolved.canonical;
                    let group = resolved.group;
                    let normalized = serde_json::json!({
                        "name": canonical,
                        "arguments": resolved.arguments,
                    });
                    (normalized, Some(canonical), Some(group))
                }
                _ => (raw_params, raw_name, None),
            };
            if let (Some(grp), Some(cname)) = (invoked_via.as_deref(), called_name.as_deref()) {
                route_detail = format!("rpc=tools/call tool={cname} invoked_via={grp}");
            }
            if let Some(ref t) = timer {
                match called_name.as_deref() {
                    Some(cname) => t.set_rpc_label(format!("tools/call:{cname}")),
                    None => t.set_rpc_label("tools/call"),
                }
            }
            let effective_body_session = if invoked_via.is_some() {
                match extract_args_session_id(effective_params.get("arguments")) {
                    BodySessionId::Missing => body_session,
                    other => other,
                }
            } else {
                body_session
            };

            // AUD-22: `session_id` in request body takes strict precedence (ignoring `Mcp-Session-Id`
            // header when present). When `session_id` is `null`, reuse any persistent session already
            // bound to the transport `Mcp-Session-Id` header before minting a new UUID so parallel
            // turn-1 calls do not create duplicate sessions. Reject unknown/expired client-invented
            // UUIDs, and defer DB upsert until after auth/scope/policy/quota/delegation checks pass.
            let req_hdr_sid = headers
                .get(mcp::SESSION_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let (resolved_existing_sid, replace_stale_header_binding) = {
                let _session_span = crate::timing::span_if_active(
                    &timer,
                    crate::timing::McpPhaseTimer::add_session,
                );
                if principal.single_session {
                    if let BodySessionId::Invalid(msg) = effective_body_session {
                        return apply_response_headers(
                            to_response(mcp::HandleResult::error(
                                400,
                                parsed.req_id.as_ref(),
                                -32602,
                                &msg,
                            )),
                            &response_headers,
                        );
                    }
                    // Read-only peek so delegation gates see the pinned session without mutating DB on denied calls.
                    let peeked = match peek_single_session_id(&state, &principal, now) {
                        Ok(sid) => sid,
                        Err(detail) => {
                            log_mcp_route(
                                &state,
                                &workspace_id,
                                "POST",
                                "/mcp",
                                StatusCode::INTERNAL_SERVER_ERROR,
                                &format!("single_session_peek_error: {detail}"),
                            );
                            return apply_response_headers(
                                db_error_rpc_response(
                                    parsed.req_id.as_ref(),
                                    "failed to verify active single session",
                                ),
                                &response_headers,
                            );
                        }
                    };
                    (peeked, false)
                } else {
                    match effective_body_session {
                        BodySessionId::Missing => {
                            return apply_response_headers(
                                to_response(mcp::HandleResult::error(
                                    400,
                                    parsed.req_id.as_ref(),
                                    -32602,
                                    "missing required 'session_id': pass your existing session UUID string, or pass null on your first call to claim a new session",
                                )),
                                &response_headers,
                            );
                        }
                        BodySessionId::Invalid(msg) => {
                            return apply_response_headers(
                                to_response(mcp::HandleResult::error(
                                    400,
                                    parsed.req_id.as_ref(),
                                    -32602,
                                    &msg,
                                )),
                                &response_headers,
                            );
                        }
                        BodySessionId::Null => {
                            if let Some(ref hsid) = req_hdr_sid
                                && let Some(bound_uuid) =
                                    state.sessions.peek_persistent_id(hsid, &binding, now)
                            {
                                match is_active_persisted_session(
                                    &state,
                                    &principal.workspace_id,
                                    &bound_uuid,
                                    now,
                                ) {
                                    Ok(true) => (Some(bound_uuid), false),
                                    Ok(false) => (None, true),
                                    Err(detail) => {
                                        log_mcp_route(
                                            &state,
                                            &workspace_id,
                                            "POST",
                                            "/mcp",
                                            StatusCode::INTERNAL_SERVER_ERROR,
                                            &format!("session_lookup_error: {detail}"),
                                        );
                                        return apply_response_headers(
                                            db_error_rpc_response(
                                                parsed.req_id.as_ref(),
                                                "failed to verify persisted session",
                                            ),
                                            &response_headers,
                                        );
                                    }
                                }
                            } else {
                                (None, false)
                            }
                        }
                        BodySessionId::Uuid(uuid) => {
                            match is_active_persisted_session(
                                &state,
                                &principal.workspace_id,
                                &uuid,
                                now,
                            ) {
                                Ok(true) => {}
                                Ok(false) => {
                                    return apply_response_headers(
                                        to_response(mcp::HandleResult::error(
                                            400,
                                            parsed.req_id.as_ref(),
                                            -32602,
                                            &format!(
                                                "unknown or expired session_id '{uuid}'; pass session_id: null on your first tools/call to claim a server-issued session"
                                            ),
                                        )),
                                        &response_headers,
                                    );
                                }
                                Err(detail) => {
                                    log_mcp_route(
                                        &state,
                                        &workspace_id,
                                        "POST",
                                        "/mcp",
                                        StatusCode::INTERNAL_SERVER_ERROR,
                                        &format!("session_lookup_error: {detail}"),
                                    );
                                    return apply_response_headers(
                                        db_error_rpc_response(
                                            parsed.req_id.as_ref(),
                                            "failed to verify persisted session",
                                        ),
                                        &response_headers,
                                    );
                                }
                            }
                            (Some(uuid), false)
                        }
                    }
                }
            };
            let pre_auth_session_id = resolved_existing_sid.as_deref().unwrap_or("");
            let effective_agent_id = req_agent_id_header.clone().unwrap_or_else(|| {
                if pre_auth_session_id.is_empty() {
                    "session:pending".to_string()
                } else {
                    format!("session:{pre_auth_session_id}")
                }
            });

            // Reject `group.*` steps inside `batch.exec` with JSON-RPC `-32602` before scope checks.
            let effective_args = effective_params.get("arguments");
            if called_name.as_deref() == Some("batch.exec")
                && let Some(bad_group) = tools::groups::first_group_batch_step(effective_args)
            {
                return apply_response_headers(
                    to_response(mcp::HandleResult::error(
                        400,
                        parsed.req_id.as_ref(),
                        -32602,
                        &format!(
                            "batch.exec step '{bad_group}' cannot invoke a group.* facade; use canonical tool names"
                        ),
                    )),
                    &response_headers,
                );
            }

            // Scope + tool allowlist/denylist are checked BEFORE queue / proxy.
            let is_upstream =
                match called_name.as_deref() {
                    Some(n) => match state.control.proxy.is_upstream_tool(
                        &state,
                        &principal.workspace_id,
                        n,
                    ) {
                        Ok(v) => v,
                        Err(pe) => {
                            log_mcp_route(
                                &state,
                                &workspace_id,
                                "POST",
                                "/mcp",
                                StatusCode::INTERNAL_SERVER_ERROR,
                                &format!("upstream_lookup_error: {}", pe.message),
                            );
                            return apply_response_headers(
                                db_error_rpc_response(
                                    parsed.req_id.as_ref(),
                                    "failed to check upstream tool registry",
                                ),
                                &response_headers,
                            );
                        }
                    },
                    None => false,
                };
            if let Some(name) = called_name.as_deref() {
                let mut _tc_auth_span =
                    crate::timing::span_if_active(&timer, crate::timing::McpPhaseTimer::add_auth);
                let needed_scope = if is_upstream {
                    match state.control.proxy.is_upstream_tool_read_only(
                        &state,
                        &principal.workspace_id,
                        name,
                    ) {
                        Ok(true) => "tools:read",
                        Ok(false) => "proxy:write",
                        Err(pe) => {
                            log_mcp_route(
                                &state,
                                &workspace_id,
                                "POST",
                                "/mcp",
                                StatusCode::INTERNAL_SERVER_ERROR,
                                &format!("upstream_readonly_error: {}", pe.message),
                            );
                            return apply_response_headers(
                                db_error_rpc_response(
                                    parsed.req_id.as_ref(),
                                    "failed to check upstream tool metadata",
                                ),
                                &response_headers,
                            );
                        }
                    }
                } else {
                    auth::required_scope(name)
                };
                if let Err(d) = auth::check_scope(&principal, needed_scope) {
                    return apply_response_headers(auth_denied(d), &response_headers);
                }
                if !is_upstream
                    && name == "asset.copy"
                    && let Err(d) = auth::check_scope(&principal, "knowledges:read")
                {
                    return apply_response_headers(auth_denied(d), &response_headers);
                }
                if !state.runtime.is_tool_allowed(&principal.workspace_id, name) {
                    return apply_response_headers(
                        auth_denied(AuthDenied {
                            status: 403,
                            code: "tool_denied",
                            message: "tool not allowed by the workspace policy".into(),
                            challenge: None,
                        }),
                        &response_headers,
                    );
                }
                // Phase 17 (T-17.2): evaluate deterministic workspace Policy DSL before admission to queue.
                {
                    let (arg_path, arg_branch) = extract_args_path_and_branch(effective_args);
                    let effective_branch = match arg_branch {
                        Some(b) => Some(b),
                        None => match state.runtime.workspace_git_branch(&principal.workspace_id) {
                            Ok(b) => b,
                            Err(tf) => {
                                log_mcp_route(
                                    &state,
                                    &workspace_id,
                                    "POST",
                                    "/mcp",
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    &format!("workspace_branch_error: {}", tf.message),
                                );
                                return apply_response_headers(
                                    db_error_rpc_response(
                                        parsed.req_id.as_ref(),
                                        "failed to resolve workspace git branch",
                                    ),
                                    &response_headers,
                                );
                            }
                        },
                    };
                    let pctx = mcp_studio_core::policy::PolicyContext {
                        agent_id: Some(&effective_agent_id),
                        session_source: Some(mcp_studio_storage::mcp_sessions::SOURCE_BODY_UUID),
                        tool: name,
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
                            log_mcp_route(
                                &state,
                                &workspace_id,
                                "POST",
                                "/mcp",
                                StatusCode::INTERNAL_SERVER_ERROR,
                                &format!("policy_dsl_error: {}", tf.message),
                            );
                            return apply_response_headers(
                                auth_denied(AuthDenied::new(500, "db_error", tf.message)),
                                &response_headers,
                            );
                        }
                    };
                    if !decision.allowed {
                        return apply_response_headers(
                            auth_denied(AuthDenied {
                                status: 403,
                                code: "policy_denied",
                                message: decision.reason,
                                challenge: None,
                            }),
                            &response_headers,
                        );
                    }
                }
                drop(_tc_auth_span);
                // Phase 18 (T-18.2): enforce per-workspace resource & rate-budget quotas before queue admission.
                let quota_res = {
                    let _quota_span = crate::timing::span_if_active(
                        &timer,
                        crate::timing::McpPhaseTimer::add_quota,
                    );
                    state
                        .runtime
                        .check_workspace_quota(&principal.workspace_id, now)
                };
                if let Err(err) = quota_res {
                    let v = match err {
                        tools::QuotaCheckError::Exceeded(v) => v,
                        tools::QuotaCheckError::Db(tf) => {
                            log_mcp_route(
                                &state,
                                &workspace_id,
                                "POST",
                                "/mcp",
                                StatusCode::INTERNAL_SERVER_ERROR,
                                &format!("quota_check_error: {}", tf.message),
                            );
                            return apply_response_headers(
                                auth_denied(AuthDenied::new(500, "db_error", tf.message)),
                                &response_headers,
                            );
                        }
                    };
                    let quota_payload = serde_json::json!({
                        "event": "quota.exceeded",
                        "workspace_id": principal.workspace_id,
                        "resource": v.resource,
                        "limit": v.limit,
                        "current": v.current,
                        "retry_after_secs": v.retry_after_secs,
                    })
                    .to_string();
                    state
                        .control
                        .publish_event("quota.exceeded", quota_payload.clone());
                    crate::observability::dispatch_webhooks_for_event(
                        &state,
                        Some(&principal.workspace_id),
                        "quota.exceeded",
                        quota_payload,
                    );
                    return apply_response_headers(quota_exceeded_response(v), &response_headers);
                }
                _tc_auth_span =
                    crate::timing::span_if_active(&timer, crate::timing::McpPhaseTimer::add_auth);
                // Per-session delegation gate for `knowledge.write` & mutating `memory.*` tools (token scope alone is not enough).
                if matches!(
                    name,
                    "knowledge.write"
                        | "memory.write"
                        | "memory.rename"
                        | "memory.delete"
                        | "memory.onboarding"
                ) && let Err(d) = check_knowledge_write_gate(
                    &state,
                    &principal.workspace_id,
                    name,
                    pre_auth_session_id,
                    now,
                ) {
                    return apply_response_headers(auth_denied(d), &response_headers);
                }
                // Per-session delegation gate for ticket creation/deletion/freeze & plan promotion.
                if crate::tools::requires_ticket_create_delegation(name)
                    && let Err(d) = check_ticket_create_gate(
                        &state,
                        &principal.workspace_id,
                        name,
                        pre_auth_session_id,
                        now,
                    )
                {
                    return apply_response_headers(auth_denied(d), &response_headers);
                }
                // Per-session delegation gate for LSP execution when workspace uses strict `lsp` mode.
                if let Err(d) = check_lsp_exec_gate(
                    &state,
                    &principal.workspace_id,
                    name,
                    pre_auth_session_id,
                    now,
                ) {
                    return apply_response_headers(auth_denied(d), &response_headers);
                }
                // Phase 10 (T-10.3): enforce per-step scope, Policy DSL, knowledge.write delegation & job binary policy on `batch.exec`.
                if name == "batch.exec"
                    && let Err(d) = check_batch_steps_auth(
                        &state,
                        &principal,
                        &effective_agent_id,
                        pre_auth_session_id,
                        now,
                        effective_args,
                    )
                {
                    return apply_response_headers(auth_denied(d), &response_headers);
                }
                // Phase 9 (D28 / T-9.6): enforce forbidden binary blocklist & dynamic `cmd:{program}` scope on job.start.
                if name == "job.start"
                    && let Some(prog) = args_str(effective_args, "program")
                {
                    if mcp_studio_core::policy::is_forbidden_job_program(&prog) {
                        return apply_response_headers(
                            auth_denied(AuthDenied {
                                status: 403,
                                code: "policy_denied",
                                message: format!(
                                    "program '{prog}' is blocked by the background job security policy"
                                ),
                                challenge: None,
                            }),
                            &response_headers,
                        );
                    }
                    if principal.kind != auth::PrincipalKind::Open {
                        let cmd_scope = format!("cmd:{prog}");
                        if let Err(d) = auth::check_scope(&principal, &cmd_scope) {
                            return apply_response_headers(auth_denied(d), &response_headers);
                        }
                    }
                }
            }
            let (effective_session_id, agent_id) = {
                let _session_span = crate::timing::span_if_active(
                    &timer,
                    crate::timing::McpPhaseTimer::add_session,
                );
                if principal.single_session {
                    let (sid, _) = match resolve_and_maintain_single_session(
                        &state,
                        &principal,
                        req_agent_id_header.as_deref(),
                        now,
                    ) {
                        Ok(v) => v,
                        Err(msg) => {
                            return apply_response_headers(
                                to_response(mcp::HandleResult::error(
                                    500,
                                    parsed.req_id.as_ref(),
                                    -32603,
                                    &format!("failed to resolve single session: {msg}"),
                                )),
                                &response_headers,
                            );
                        }
                    };
                    if let Some(ref hsid) = req_hdr_sid {
                        state
                            .sessions
                            .bind_persistent_id(hsid, &binding, now, sid.clone(), true);
                    }
                    let aid = req_agent_id_header
                        .clone()
                        .unwrap_or_else(|| format!("session:{sid}"));
                    (sid, aid)
                } else {
                    let force_flush = resolved_existing_sid.is_none();
                    let (sid, newly_claimed) = match resolved_existing_sid {
                        Some(sid) => (sid, false),
                        None => {
                            let candidate = mcp_studio_storage::mcp_sessions::new_uuid();
                            if let Some(ref hsid) = req_hdr_sid
                                && let Some((bound, newly_bound)) =
                                    state.sessions.bind_persistent_id(
                                        hsid,
                                        &binding,
                                        now,
                                        candidate.clone(),
                                        replace_stale_header_binding,
                                    )
                            {
                                (bound, newly_bound)
                            } else {
                                (candidate, true)
                            }
                        }
                    };
                    let aid = req_agent_id_header
                        .clone()
                        .unwrap_or_else(|| format!("session:{sid}"));
                    maintain_body_uuid_session(
                        &state,
                        &principal.workspace_id,
                        &sid,
                        &aid,
                        now,
                        force_flush,
                    );
                    if newly_claimed {
                        state.control.publish_event(
                            "workspace.session_updated",
                            serde_json::json!({ "workspace_id": principal.workspace_id })
                                .to_string(),
                        );
                    }
                    (sid, aid)
                }
            };
            let call_started = std::time::Instant::now();
            let before_saved = {
                let m = state.runtime.metrics_for(&principal.workspace_id);
                m.total_target_file_bytes
                    .saturating_sub(m.total_patch_bytes)
            };
            {
                let params = effective_params;
                if is_upstream && let Some(name) = called_name {
                    let mut args = params
                        .get("arguments")
                        .cloned()
                        .unwrap_or_else(|| serde_json::json!({}));
                    if let Some(obj) = args.as_object_mut() {
                        obj.remove("session_id");
                        obj.remove("session-id");
                    }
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
                    let res = {
                        let _exec_span = crate::timing::span_if_active(
                            &timer,
                            crate::timing::McpPhaseTimer::add_exec,
                        );
                        let blocking_timer = crate::timing::current_mcp_timer();
                        tokio::task::spawn_blocking(move || {
                            if let Some(t) = blocking_timer {
                                crate::timing::scope_blocking_mcp_timer(t, || {
                                    st_bg.control.proxy.call_upstream_tool(
                                        &st_bg,
                                        &ws_bg,
                                        &name,
                                        &args,
                                        idem.as_deref(),
                                        now,
                                    )
                                })
                            } else {
                                st_bg.control.proxy.call_upstream_tool(
                                    &st_bg,
                                    &ws_bg,
                                    &name,
                                    &args,
                                    idem.as_deref(),
                                    now,
                                )
                            }
                        })
                        .await
                    };
                    let dur_ms = call_started.elapsed().as_millis() as u64;
                    match res {
                        Ok(Ok(mut val)) => {
                            if let Some(obj) = val.as_object_mut() {
                                obj.insert(
                                    "session_id".to_string(),
                                    serde_json::Value::String(effective_session_id.clone()),
                                );
                            }
                            let out_bytes = val.to_string().len();
                            {
                                let _analytics_span = crate::timing::span_if_active(
                                    &timer,
                                    crate::timing::McpPhaseTimer::add_analytics,
                                );
                                state.runtime.record_tool_usage_analytics(
                                    &principal.workspace_id,
                                    &agent_id,
                                    &effective_session_id,
                                    body.len(),
                                    out_bytes,
                                    0,
                                    dur_ms,
                                    now_ms(),
                                );
                            }
                            to_response(mcp::HandleResult::ok(parsed.req_id.as_ref(), val))
                        }
                        Ok(Err(e)) => {
                            let msg = format!("{}: {}", e.code, e.message);
                            {
                                let _analytics_span = crate::timing::span_if_active(
                                    &timer,
                                    crate::timing::McpPhaseTimer::add_analytics,
                                );
                                state.runtime.record_tool_usage_analytics(
                                    &principal.workspace_id,
                                    &agent_id,
                                    &effective_session_id,
                                    body.len(),
                                    msg.len(),
                                    0,
                                    dur_ms,
                                    now_ms(),
                                );
                            }
                            to_response(mcp::HandleResult {
                                status: 200,
                                body: serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": parsed.req_id.clone().unwrap_or(serde_json::Value::Null),
                                    "error": {
                                        "code": -32000,
                                        "message": msg,
                                        "data": {
                                            "code": e.code,
                                            "session_id": effective_session_id,
                                        }
                                    }
                                }),
                                session_id: None,
                            })
                        }
                        Err(_) => to_response(mcp::HandleResult {
                            status: 200,
                            body: serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": parsed.req_id.clone().unwrap_or(serde_json::Value::Null),
                                "error": {
                                    "code": -32603,
                                    "message": "upstream proxy worker failed",
                                    "data": {
                                        "code": "upstream_worker_failed",
                                        "session_id": effective_session_id,
                                    }
                                }
                            }),
                            session_id: None,
                        }),
                    }
                } else if called_name.as_deref() == Some(tools::groups::TOOLS_SCHEMA_TOOL) {
                    let args = params
                        .get("arguments")
                        .cloned()
                        .unwrap_or_else(|| serde_json::json!({}));
                    let res = {
                        let _exec_span = crate::timing::span_if_active(
                            &timer,
                            crate::timing::McpPhaseTimer::add_exec,
                        );
                        let upstream_tools = state.control.proxy.aggregated_tools_json(
                            &state,
                            &principal.workspace_id,
                            &principal.scopes,
                        );
                        tools::groups::tools_schema_json(
                            &state.runtime,
                            &principal.workspace_id,
                            &principal.scopes,
                            &args,
                            &upstream_tools,
                        )
                    };
                    let dur_ms = call_started.elapsed().as_millis() as u64;
                    let out_bytes = match &res {
                        Ok(v) => v.to_string().len(),
                        Err(e) => e.message.len(),
                    };
                    {
                        let _analytics_span = crate::timing::span_if_active(
                            &timer,
                            crate::timing::McpPhaseTimer::add_analytics,
                        );
                        state.runtime.record_tool_usage_analytics(
                            &principal.workspace_id,
                            &agent_id,
                            &effective_session_id,
                            body.len(),
                            out_bytes,
                            0,
                            dur_ms,
                            now_ms(),
                        );
                    }
                    match res {
                        Err(e) if e.code == "tool_denied" => auth_denied(AuthDenied {
                            status: 403,
                            code: "tool_denied",
                            message: e.message,
                            challenge: None,
                        }),
                        other => to_response_with_notices(
                            parsed.req_id,
                            other,
                            &state.runtime,
                            &principal.workspace_id,
                            &agent_id,
                            Some(&effective_session_id),
                        ),
                    }
                } else {
                    let res = tools::call_agent_in_workspace_with_session(
                        &state.runtime,
                        &principal.workspace_id,
                        &agent_id,
                        Some(&effective_session_id),
                        &params,
                    )
                    .await;
                    if let Err(ref f) = res
                        && f.code == "agent_loop_detected"
                        && f.data
                            .as_ref()
                            .and_then(|d| d.get("newly_tripped"))
                            .and_then(|v| v.as_bool())
                            == Some(true)
                    {
                        let trip_payload = serde_json::json!({
                            "event": "session.circuit_tripped",
                            "workspace_id": principal.workspace_id,
                            "session_id": effective_session_id,
                            "agent_id": agent_id,
                            "code": f.code,
                            "reason": f.data.as_ref().and_then(|d| d.get("reason")),
                            "tool": f.data.as_ref().and_then(|d| d.get("tool")),
                            "cooldown_remaining_ms": f.data.as_ref().and_then(|d| d.get("cooldown_remaining_ms")),
                            "replan_hint": f.data.as_ref().and_then(|d| d.get("replan_hint")),
                        })
                        .to_string();
                        state
                            .control
                            .publish_event("session.circuit_tripped", trip_payload.clone());
                        state.control.publish_event(
                            "workspace.session_updated",
                            serde_json::json!({ "workspace_id": principal.workspace_id })
                                .to_string(),
                        );
                        crate::observability::dispatch_webhooks_for_event(
                            &state,
                            Some(&principal.workspace_id),
                            "session.circuit_tripped",
                            trip_payload,
                        );
                    }
                    if let Err(ref f) = res
                        && f.code == "capability_rejected"
                        && called_name.as_deref() == Some("ticket.claim")
                    {
                        let ticket_id_val =
                            params.get("arguments").and_then(|a| a.get("ticket_id"));
                        let event_id = crate::disputes_api::governance_event_id_for(
                            &state,
                            &principal.workspace_id,
                            "claim.rejected",
                            ticket_id_val.and_then(|v| v.as_str()),
                        );
                        let mut rej_json = serde_json::json!({
                            "event": "claim.rejected",
                            "workspace_id": principal.workspace_id,
                            "session_id": effective_session_id,
                            "agent_id": agent_id,
                            "ticket_id": ticket_id_val,
                            "code": f.code,
                            "rejections": f.data.as_ref().and_then(|d| d.get("rejections")),
                            "window_behavior": f.data.as_ref().and_then(|d| d.get("window_behavior")),
                        });
                        if let Some(ref eid) = event_id
                            && let Some(obj) = rej_json.as_object_mut()
                        {
                            obj.insert("event_id".to_string(), serde_json::json!(eid));
                        }
                        state
                            .control
                            .publish_event("claim.rejected", rej_json.to_string());
                    }
                    if let Ok(ref val) = res
                        && let Some(name) = called_name.as_deref()
                    {
                        match name {
                            "dispute.open" => {
                                let event_id = crate::disputes_api::governance_event_id_for(
                                    &state,
                                    &principal.workspace_id,
                                    "dispute.opened",
                                    val.get("dispute_id").and_then(|v| v.as_str()),
                                );
                                let mut ev_json = serde_json::json!({
                                    "event": "dispute.opened",
                                    "workspace_id": principal.workspace_id,
                                    "dispute_id": val.get("dispute_id"),
                                    "ticket_id": val.get("ticket_id"),
                                    "state": val.get("state"),
                                    "tool": name,
                                });
                                if let Some(ref eid) = event_id
                                    && let Some(obj) = ev_json.as_object_mut()
                                {
                                    obj.insert("event_id".to_string(), serde_json::json!(eid));
                                }
                                let ev_payload = ev_json.to_string();
                                state
                                    .control
                                    .publish_event("dispute.opened", ev_payload.clone());
                                state
                                    .control
                                    .publish_event("ticket.updated", ev_payload.clone());
                                crate::observability::dispatch_webhooks_for_event(
                                    &state,
                                    Some(&principal.workspace_id),
                                    "dispute.opened",
                                    ev_payload,
                                );
                            }
                            "dispute.vote" => {
                                let st = val.get("state").and_then(|v| v.as_str()).unwrap_or("");
                                let voted_payload = serde_json::json!({
                                    "event": "dispute.voted",
                                    "workspace_id": principal.workspace_id,
                                    "dispute_id": val.get("dispute_id"),
                                    "ticket_id": val.get("ticket_id"),
                                    "state": st,
                                    "tally": val.get("tally"),
                                    "tool": name,
                                })
                                .to_string();
                                state.control.publish_event("dispute.voted", voted_payload);
                                if st == "resolved" || st == "escalated" {
                                    let ev_name = if st == "escalated" {
                                        "dispute.escalated"
                                    } else {
                                        "dispute.resolved"
                                    };
                                    let event_id = crate::disputes_api::governance_event_id_for(
                                        &state,
                                        &principal.workspace_id,
                                        ev_name,
                                        val.get("dispute_id").and_then(|v| v.as_str()),
                                    );
                                    let mut out_json = serde_json::json!({
                                        "event": ev_name,
                                        "workspace_id": principal.workspace_id,
                                        "dispute_id": val.get("dispute_id"),
                                        "ticket_id": val.get("ticket_id"),
                                        "state": st,
                                        "resolution": val.get("resolution"),
                                        "final": val.get("final"),
                                        "tally": val.get("tally"),
                                        "tool": name,
                                    });
                                    if let Some(ref eid) = event_id
                                        && let Some(obj) = out_json.as_object_mut()
                                    {
                                        obj.insert("event_id".to_string(), serde_json::json!(eid));
                                    }
                                    let out_payload = out_json.to_string();
                                    state.control.publish_event(ev_name, out_payload.clone());
                                    state
                                        .control
                                        .publish_event("ticket.updated", out_payload.clone());
                                    crate::observability::dispatch_webhooks_for_event(
                                        &state,
                                        Some(&principal.workspace_id),
                                        ev_name,
                                        out_payload,
                                    );
                                }
                            }
                            "dispute.resolve" | "dispute.disagree_and_commit" => {
                                let st = val.get("state").and_then(|v| v.as_str()).unwrap_or("");
                                let ev_name = if st == "escalated" {
                                    "dispute.escalated"
                                } else {
                                    "dispute.resolved"
                                };
                                let event_id = crate::disputes_api::governance_event_id_for(
                                    &state,
                                    &principal.workspace_id,
                                    ev_name,
                                    val.get("dispute_id").and_then(|v| v.as_str()),
                                );
                                let mut ev_json = serde_json::json!({
                                    "event": ev_name,
                                    "workspace_id": principal.workspace_id,
                                    "dispute_id": val.get("dispute_id"),
                                    "ticket_id": val.get("ticket_id"),
                                    "state": st,
                                    "resolution": val.get("resolution"),
                                    "final": val.get("final"),
                                    "tally": val.get("tally"),
                                    "tool": name,
                                });
                                if let Some(ref eid) = event_id
                                    && let Some(obj) = ev_json.as_object_mut()
                                {
                                    obj.insert("event_id".to_string(), serde_json::json!(eid));
                                }
                                let ev_payload = ev_json.to_string();
                                state.control.publish_event(ev_name, ev_payload.clone());
                                state
                                    .control
                                    .publish_event("ticket.updated", ev_payload.clone());
                                crate::observability::dispatch_webhooks_for_event(
                                    &state,
                                    Some(&principal.workspace_id),
                                    ev_name,
                                    ev_payload,
                                );
                            }
                            "ticket.request" => {
                                let ev_payload = serde_json::json!({
                                    "workspace_id": principal.workspace_id,
                                    "ticket_id": val.get("ticket_id"),
                                    "state": val.get("state"),
                                    "urgency": val.get("urgency"),
                                    "created_by_session_id": val.get("created_by_session_id"),
                                })
                                .to_string();
                                state
                                    .control
                                    .publish_event("ticket.requested", ev_payload.clone());
                                state.control.publish_event("ticket.updated", ev_payload);
                            }
                            "ticket.review_request"
                            | "ticket.approve_request"
                            | "ticket.reject_request"
                            | "ticket.release_ownership"
                            | "ticket.extend_claim"
                            | "ticket.set_priority"
                            | "ticket.create"
                            | "ticket.claim"
                            | "ticket.release"
                            | "ticket.update"
                            | "ticket.delete" => {
                                state.control.publish_event(
                                    "ticket.updated",
                                    serde_json::json!({
                                        "workspace_id": principal.workspace_id,
                                        "ticket_id": val.get("ticket_id"),
                                        "state": val.get("state"),
                                        "tool": name,
                                    })
                                    .to_string(),
                                );
                            }
                            _ => {}
                        }
                    }
                    let dur_ms = call_started.elapsed().as_millis() as u64;
                    let out_bytes = match &res {
                        Ok(v) => v.to_string().len(),
                        Err(e) => e.message.len(),
                    };
                    let after_saved = {
                        let m = state.runtime.metrics_for(&principal.workspace_id);
                        m.total_target_file_bytes
                            .saturating_sub(m.total_patch_bytes)
                    };
                    let delta_saved = after_saved.saturating_sub(before_saved);
                    {
                        let _analytics_span = crate::timing::span_if_active(
                            &timer,
                            crate::timing::McpPhaseTimer::add_analytics,
                        );
                        state.runtime.record_tool_usage_analytics(
                            &principal.workspace_id,
                            &agent_id,
                            &effective_session_id,
                            body.len(),
                            out_bytes,
                            delta_saved,
                            dur_ms,
                            now_ms(),
                        );
                    }
                    to_response_with_notices(
                        parsed.req_id,
                        res,
                        &state.runtime,
                        &principal.workspace_id,
                        &agent_id,
                        Some(&effective_session_id),
                    )
                }
            }
        }
        other => to_response(mcp::HandleResult::error(
            200,
            parsed.req_id.as_ref(),
            -32601,
            &format!("unknown method '{other}' (tool registry: tools/list)"),
        )),
    };
    log_mcp_route(
        &state,
        &workspace_id,
        "POST",
        "/mcp",
        resp.status(),
        &route_detail,
    );
    apply_response_headers(resp, &response_headers)
}
