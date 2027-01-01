//! HTTP request/response trace capture middleware and sensitive header/query redaction.

use super::*;

const MAX_TRACE_BODY_PREVIEW: usize = 32 * 1024;
const MAX_TRACE_JSON_PARSE_BYTES: usize = 128 * 1024;
const MAX_TRACE_RAW_DEFERRED_BYTES: usize = MAX_TRACE_JSON_PARSE_BYTES + 1;
const MAX_TRACE_RESPONSE_CAPTURE: usize = 2 * 1024 * 1024;

fn mask_sensitive_header_value(name: &str, raw_val: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower == "authorization" || lower == "proxy-authorization" {
        if let Some((scheme, _)) = raw_val.trim().split_once(' ') {
            return format!("{scheme} [REDACTED]");
        }
        return "[REDACTED]".to_string();
    }
    if lower == "cookie" || lower == "set-cookie" || crate::logging::is_sensitive_key(&lower) {
        return "[REDACTED]".to_string();
    }
    raw_val.to_string()
}

fn capture_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            let name = k.as_str().to_string();
            let raw = v.to_str().unwrap_or("<non-utf8>");
            let safe = mask_sensitive_header_value(&name, raw);
            (name, safe)
        })
        .collect()
}

fn redact_query_string(raw: &str) -> String {
    raw.split('&')
        .map(|pair| {
            if let Some((k, v)) = pair.split_once('=') {
                if crate::logging::is_sensitive_key(k) || k.eq_ignore_ascii_case("code") {
                    format!("{k}=[REDACTED]")
                } else {
                    format!("{k}={v}")
                }
            } else {
                pair.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> (&str, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}

fn skip_json_string(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'"' {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn skip_json_value(bytes: &[u8], start: usize) -> usize {
    if start >= bytes.len() {
        return start;
    }
    match bytes[start] {
        b'"' => skip_json_string(bytes, start),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut i = start;
            while i < bytes.len() {
                match bytes[i] {
                    b'"' => {
                        i = skip_json_string(bytes, i);
                        continue;
                    }
                    b'{' | b'[' => {
                        depth += 1;
                    }
                    b'}' | b']' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return i + 1;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            bytes.len()
        }
        _ => {
            let mut i = start;
            while i < bytes.len()
                && !matches!(bytes[i], b',' | b'}' | b']')
                && !bytes[i].is_ascii_whitespace()
            {
                i += 1;
            }
            i
        }
    }
}

/// Redact sensitive `"key": <value>` JSON entries (strings, arrays, objects, numbers,
/// booleans, and null — including truncated values at the preview boundary) without
/// allocating a full `serde_json::Value` DOM for multi-hundred-KiB payloads.
pub(crate) fn redact_large_json_preview(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'"' {
            let next = input[i..]
                .find('"')
                .map(|off| i + off)
                .unwrap_or(bytes.len());
            out.push_str(&input[i..next]);
            i = next;
            continue;
        }
        let key_start = i + 1;
        let mut j = key_start;
        while j < bytes.len() {
            if bytes[j] == b'\\' {
                j = (j + 2).min(bytes.len());
                continue;
            }
            if bytes[j] == b'"' {
                break;
            }
            j += 1;
        }
        if j >= bytes.len() {
            out.push_str(&input[i..]);
            break;
        }
        let key = &input[key_start..j];
        let after_key = j + 1;
        let mut k = after_key;
        while k < bytes.len() && bytes[k].is_ascii_whitespace() {
            k += 1;
        }
        if k < bytes.len() && bytes[k] == b':' && crate::logging::is_sensitive_key(key) {
            k += 1;
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            let v_end = skip_json_value(bytes, k);
            if v_end > k {
                out.push_str(&input[i..k]);
                out.push_str("\"[REDACTED]\"");
                i = v_end;
                continue;
            }
        }
        out.push_str(&input[i..after_key]);
        i = after_key;
    }
    out
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// Parse a closed JSON string literal starting at `start` without constructing a DOM.
/// Returns `None` if the literal is malformed or truncated before the closing quote.
fn parse_json_string_literal(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    if start >= bytes.len() || bytes[start] != b'"' {
        return None;
    }
    let mut i = start + 1;
    let mut has_escape = false;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                has_escape = true;
                if i + 1 >= bytes.len() {
                    return None;
                }
                i += 2;
            }
            b'"' => {
                let decoded = if has_escape {
                    serde_json::from_slice::<String>(&bytes[start..=i]).ok()?
                } else {
                    std::str::from_utf8(&bytes[start + 1..i]).ok()?.to_string()
                };
                return Some((decoded, i + 1));
            }
            _ => {
                i += 1;
            }
        }
    }
    None
}

fn json_key_matches(bytes: &[u8], key_start: usize, key_end: usize, expected: &[u8]) -> bool {
    let raw = &bytes[key_start..key_end];
    if !raw.contains(&b'\\') {
        return raw == expected;
    }
    serde_json::from_slice::<String>(&bytes[key_start - 1..=key_end])
        .is_ok_and(|decoded| decoded.as_bytes() == expected)
}

fn scan_params_tool_name(
    bytes: &[u8],
    start: usize,
    stop_on_name: bool,
) -> (Option<String>, usize) {
    if start >= bytes.len() || bytes[start] != b'{' {
        return (None, skip_json_value(bytes, start));
    }
    let mut tool_name: Option<String> = None;
    let mut i = skip_ws(bytes, start + 1);
    while i < bytes.len() {
        if bytes[i] == b'}' {
            return (tool_name, i + 1);
        }
        if bytes[i] != b'"' {
            return (tool_name, skip_json_value(bytes, start));
        }
        let key_start = i + 1;
        let after_key = skip_json_string(bytes, i);
        if after_key <= key_start || bytes[after_key - 1] != b'"' {
            return (tool_name, bytes.len());
        }
        let key_end = after_key - 1;
        let mut val_i = skip_ws(bytes, after_key);
        if val_i >= bytes.len() || bytes[val_i] != b':' {
            return (tool_name, bytes.len());
        }
        val_i = skip_ws(bytes, val_i + 1);
        let next_i = if tool_name.is_none() && json_key_matches(bytes, key_start, key_end, b"name")
        {
            if let Some((tool, after_val)) = parse_json_string_literal(bytes, val_i) {
                if stop_on_name {
                    return (Some(tool), after_val);
                }
                tool_name = Some(tool);
                after_val
            } else {
                skip_json_value(bytes, val_i)
            }
        } else {
            skip_json_value(bytes, val_i)
        };
        if next_i <= i {
            return (tool_name, bytes.len());
        }
        i = skip_ws(bytes, next_i);
        if i < bytes.len() && bytes[i] == b',' {
            i = skip_ws(bytes, i + 1);
        } else if i < bytes.len() && bytes[i] == b'}' {
            return (tool_name, i + 1);
        } else {
            return (tool_name, bytes.len());
        }
    }
    (tool_name, bytes.len())
}

/// Lightweight DOM-free scan for top-level `"method"` and `"params"."name"` in large or
/// truncated JSON-RPC payloads (`> MAX_TRACE_JSON_PARSE_BYTES`, `T-PERF.2.1`).
pub(super) fn extract_rpc_method_scan(bytes: &[u8]) -> Option<String> {
    let mut i = skip_ws(bytes, 0);
    if i >= bytes.len() || bytes[i] != b'{' {
        return None;
    }
    i = skip_ws(bytes, i + 1);
    let mut method: Option<String> = None;
    let mut tool_name: Option<String> = None;
    while i < bytes.len() {
        if bytes[i] == b'}' {
            break;
        }
        if bytes[i] != b'"' {
            break;
        }
        let key_start = i + 1;
        let after_key = skip_json_string(bytes, i);
        if after_key <= key_start || bytes[after_key - 1] != b'"' {
            break;
        }
        let key_end = after_key - 1;
        let mut val_i = skip_ws(bytes, after_key);
        if val_i >= bytes.len() || bytes[val_i] != b':' {
            break;
        }
        val_i = skip_ws(bytes, val_i + 1);
        let next_i = if method.is_none() && json_key_matches(bytes, key_start, key_end, b"method") {
            match parse_json_string_literal(bytes, val_i) {
                Some((m, after_val)) => {
                    method = Some(m);
                    after_val
                }
                None => return None,
            }
        } else if tool_name.is_none() && json_key_matches(bytes, key_start, key_end, b"params") {
            let (found_name, after_val) = scan_params_tool_name(bytes, val_i, method.is_some());
            if found_name.is_some() {
                tool_name = found_name;
            }
            after_val
        } else {
            skip_json_value(bytes, val_i)
        };
        if let Some(ref m) = method
            && (m != "tools/call" || tool_name.is_some())
        {
            break;
        }
        if next_i <= i {
            break;
        }
        i = skip_ws(bytes, next_i);
        if i < bytes.len() && bytes[i] == b',' {
            i = skip_ws(bytes, i + 1);
        } else {
            break;
        }
    }
    let m = method?;
    if m == "tools/call"
        && let Some(tool) = tool_name
    {
        return Some(format!("{m}:{tool}"));
    }
    Some(m)
}

fn extract_rpc_method_from_value(root: &serde_json::Value) -> Option<String> {
    let method = root.get("method")?.as_str()?;
    if method == "tools/call"
        && let Some(tool) = root
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
    {
        return Some(format!("{method}:{tool}"));
    }
    Some(method.to_string())
}

fn format_body_preview(bytes: &[u8], content_type: Option<&str>) -> (String, bool) {
    if bytes.is_empty() {
        return (String::new(), false);
    }
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    if ct.starts_with("application/x-www-form-urlencoded") {
        let slice = &bytes[..bytes.len().min(MAX_TRACE_RAW_DEFERRED_BYTES)];
        let raw = String::from_utf8_lossy(slice);
        let redacted = redact_query_string(&raw);
        let (head, cut) = truncate_utf8_bytes(&redacted, MAX_TRACE_BODY_PREVIEW);
        return (
            head.to_string(),
            cut || bytes.len() > MAX_TRACE_RAW_DEFERRED_BYTES,
        );
    }
    if bytes.len() > MAX_TRACE_JSON_PARSE_BYTES {
        let prefix =
            String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_TRACE_BODY_PREVIEW + 64)]);
        let (head, _) = truncate_utf8_bytes(&prefix, MAX_TRACE_BODY_PREVIEW);
        return (redact_large_json_preview(head), true);
    }
    let rendered = if let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(bytes) {
        crate::observability::redact_json_value(&mut v);
        serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string())
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };
    let (head, cut) = truncate_utf8_bytes(&rendered, MAX_TRACE_BODY_PREVIEW);
    (head.to_string(), cut)
}

/// Extract the MCP JSON-RPC method label and redacted preview in a single JSON pass for
/// payloads `<= MAX_TRACE_JSON_PARSE_BYTES`, or via a DOM-free scan for larger payloads (`T-PERF.2.1`).
pub(super) fn format_request_body_and_rpc(
    path: &str,
    bytes: &[u8],
    content_type: Option<&str>,
) -> (Option<String>, String, bool) {
    if bytes.is_empty() {
        return (None, String::new(), false);
    }
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    if ct.starts_with("application/x-www-form-urlencoded") {
        let (preview, cut) = format_body_preview(bytes, content_type);
        return (None, preview, cut);
    }
    if bytes.len() > MAX_TRACE_JSON_PARSE_BYTES {
        let rpc = if path == "/mcp" {
            extract_rpc_method_scan(bytes)
        } else {
            None
        };
        let prefix =
            String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_TRACE_BODY_PREVIEW + 64)]);
        let (head, _) = truncate_utf8_bytes(&prefix, MAX_TRACE_BODY_PREVIEW);
        return (rpc, redact_large_json_preview(head), true);
    }
    let (rpc, rendered) = if let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(bytes) {
        let rpc = if path == "/mcp" {
            extract_rpc_method_from_value(&v)
        } else {
            None
        };
        crate::observability::redact_json_value(&mut v);
        let text = serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string());
        (rpc, text)
    } else {
        (None, String::from_utf8_lossy(bytes).into_owned())
    };
    let (head, cut) = truncate_utf8_bytes(&rendered, MAX_TRACE_BODY_PREVIEW);
    (rpc, head.to_string(), cut)
}

pub(super) async fn trace_mcp_http(
    State((state, workspace_id)): State<(SharedState, String)>,
    req: Request,
    next: axum::middleware::Next,
) -> Response {
    let started = std::time::Instant::now();
    let ts_ms = now_ms();
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let timer = (method == "POST" && path == "/mcp").then(crate::timing::McpPhaseTimer::new);
    let query = req.uri().query().map(redact_query_string);

    let (
        request_headers,
        req_ct,
        parts,
        req_bytes,
        read_overflow,
        request_body_bytes,
        req_raw_capture,
    ) = {
        let _trace_span =
            crate::timing::span_if_active(&timer, crate::timing::McpPhaseTimer::add_trace);
        let request_headers = capture_headers(req.headers());
        let req_ct = req
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        let (parts, body) = req.into_parts();
        let max_read = state.max_body.saturating_add(2);
        let (req_bytes, read_overflow) = match axum::body::to_bytes(body, max_read).await {
            Ok(b) => (b, false),
            Err(_) => (axum::body::Bytes::new(), true),
        };

        let request_body_bytes = req_bytes.len();
        let req_raw_capture = if read_overflow {
            Vec::new()
        } else {
            req_bytes[..req_bytes.len().min(MAX_TRACE_RAW_DEFERRED_BYTES)].to_vec()
        };
        (
            request_headers,
            req_ct,
            parts,
            req_bytes,
            read_overflow,
            request_body_bytes,
            req_raw_capture,
        )
    };

    let resp = if read_overflow {
        if let Some(ref t) = timer {
            t.set_rpc_label("payload_too_large");
        }
        to_response(mcp::HandleResult::error(
            413,
            None,
            -32600,
            "payload too large",
        ))
    } else {
        let rebuilt = Request::from_parts(parts, Body::from(req_bytes));
        if let Some(ref t) = timer {
            crate::timing::scope_mcp_timer(Arc::clone(t), || next.run(rebuilt)).await
        } else {
            next.run(rebuilt).await
        }
    };

    let duration_ms = started.elapsed().as_millis() as u64;
    let status = resp.status().as_u16();
    let (resp_parts, resp_bytes) = {
        let _trace_span =
            crate::timing::span_if_active(&timer, crate::timing::McpPhaseTimer::add_trace);
        let response_headers = capture_headers(resp.headers());
        let resp_ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        let (resp_parts, resp_body) = resp.into_parts();
        let resp_bytes = axum::body::to_bytes(resp_body, MAX_TRACE_RESPONSE_CAPTURE)
            .await
            .unwrap_or_default();
        let response_body_bytes = resp_bytes.len();
        let resp_raw_capture =
            resp_bytes[..resp_bytes.len().min(MAX_TRACE_RAW_DEFERRED_BYTES)].to_vec();

        let has_live_subs = state.control.has_live_subscribers();
        let approx_bytes = if has_live_subs {
            let hdr_bytes: usize = request_headers
                .iter()
                .chain(response_headers.iter())
                .map(|(k, v)| k.len().saturating_add(v.len()))
                .sum();
            req_raw_capture
                .len()
                .saturating_add(resp_raw_capture.len())
                .saturating_add(hdr_bytes)
                .saturating_add(512)
        } else {
            0
        };
        let trace_id = state.control.request_traces.next_id();
        let ws_for_build = workspace_id.clone();
        let build_entry = move || {
            let (rpc_method, request_body, req_truncated) = if read_overflow {
                (
                    None,
                    "[request body exceeded max_body limit]".to_string(),
                    true,
                )
            } else {
                let (rpc, body_str, cut) =
                    format_request_body_and_rpc(&path, &req_raw_capture, req_ct.as_deref());
                (
                    rpc,
                    body_str,
                    cut || request_body_bytes > req_raw_capture.len(),
                )
            };
            let (resp_body_str, resp_cut) =
                format_body_preview(&resp_raw_capture, resp_ct.as_deref());
            let resp_truncated = resp_cut || response_body_bytes > resp_raw_capture.len();
            crate::logging::HttpTraceEntry {
                id: trace_id,
                ts: crate::logging::iso_timestamp(ts_ms),
                ts_ms,
                workspace_id: ws_for_build,
                method,
                path,
                query,
                rpc_method,
                status,
                duration_ms,
                request_headers,
                request_body,
                request_body_bytes,
                request_body_truncated: req_truncated,
                response_headers,
                response_body: resp_body_str,
                response_body_bytes,
                response_body_truncated: resp_truncated,
            }
        };

        if has_live_subs {
            let weak_state = Arc::downgrade(&state);
            let ws_for_sse = workspace_id.clone();
            state.control.request_traces.enqueue_async(
                workspace_id.clone(),
                approx_bytes,
                build_entry,
                move |entry| {
                    if let Some(st) = weak_state.upgrade()
                        && st.control.has_live_subscribers()
                    {
                        let sse_payload = serde_json::json!({
                            "workspace_id": &ws_for_sse,
                            "trace": entry,
                        });
                        st.control
                            .publish_event("workspace.trace", sse_payload.to_string());
                    }
                },
            );
        } else {
            state
                .control
                .request_traces
                .record_deferred(workspace_id.clone(), build_entry);
        }

        (resp_parts, resp_bytes)
    };

    if let Some(ref t) = timer {
        let total_us = crate::timing::duration_to_us(started.elapsed());
        let is_slow = total_us >= crate::timing::SLOW_MCP_REQUEST_THRESHOLD_US;
        if is_slow || state.control.logger.is_enabled(crate::config::Level::Debug) {
            let level = if is_slow {
                crate::config::Level::Info
            } else {
                crate::config::Level::Debug
            };
            let fields = t.snapshot_fields(&workspace_id, status, total_us);
            state
                .control
                .logger
                .log(level, "mcp request phase timing", &fields);
        }
    }

    Response::from_parts(resp_parts, Body::from(resp_bytes))
}
