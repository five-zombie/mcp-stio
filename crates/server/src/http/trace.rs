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

fn extract_rpc_method(path: &str, body: &[u8]) -> Option<String> {
    if path != "/mcp" || body.is_empty() {
        return None;
    }
    let root: serde_json::Value = serde_json::from_slice(body).ok()?;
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

        let trace_id = state.control.request_traces.next_id();
        let ws_for_build = workspace_id.clone();
        let build_entry = move || {
            let rpc_method = extract_rpc_method(&path, &req_raw_capture);
            let (request_body, req_truncated) = if read_overflow {
                ("[request body exceeded max_body limit]".to_string(), true)
            } else {
                let (body_str, cut) = format_body_preview(&req_raw_capture, req_ct.as_deref());
                (body_str, cut || request_body_bytes > req_raw_capture.len())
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

        if state.control.has_live_subscribers() {
            let entry = build_entry();
            let sse_payload = serde_json::json!({
                "workspace_id": &workspace_id,
                "trace": &entry,
            });
            state.control.request_traces.record(entry);
            state
                .control
                .publish_event("workspace.trace", sse_payload.to_string());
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
