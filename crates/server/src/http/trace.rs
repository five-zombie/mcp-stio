//! HTTP request/response trace capture middleware and sensitive header/query redaction.

use super::*;

const MAX_TRACE_BODY_PREVIEW: usize = 32 * 1024;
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

fn format_body_preview(bytes: &[u8], content_type: Option<&str>) -> (String, bool) {
    if bytes.is_empty() {
        return (String::new(), false);
    }
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    let rendered = if ct.starts_with("application/x-www-form-urlencoded") {
        let raw = String::from_utf8_lossy(bytes);
        redact_query_string(&raw)
    } else if let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(bytes) {
        crate::observability::redact_json_value(&mut v);
        serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string())
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };

    if rendered.len() > MAX_TRACE_BODY_PREVIEW {
        let mut end = MAX_TRACE_BODY_PREVIEW;
        while end > 0 && !rendered.is_char_boundary(end) {
            end -= 1;
        }
        (rendered[..end].to_string(), true)
    } else {
        (rendered, false)
    }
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
    let query = req.uri().query().map(redact_query_string);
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

    let rpc_method = extract_rpc_method(&path, &req_bytes);
    let (request_body, req_truncated) = if read_overflow {
        ("[request body exceeded max_body limit]".to_string(), true)
    } else {
        format_body_preview(&req_bytes, req_ct.as_deref())
    };
    let request_body_bytes = req_bytes.len();

    let resp = if read_overflow {
        to_response(mcp::HandleResult::error(
            413,
            None,
            -32600,
            "payload too large",
        ))
    } else {
        let rebuilt = Request::from_parts(parts, Body::from(req_bytes));
        next.run(rebuilt).await
    };

    let duration_ms = started.elapsed().as_millis() as u64;
    let status = resp.status().as_u16();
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
    let (response_body, resp_truncated) = format_body_preview(&resp_bytes, resp_ct.as_deref());

    let entry = crate::logging::HttpTraceEntry {
        id: state.control.request_traces.next_id(),
        ts: crate::logging::iso_timestamp(ts_ms),
        ts_ms,
        workspace_id: workspace_id.clone(),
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
        response_body,
        response_body_bytes,
        response_body_truncated: resp_truncated,
    };
    let sse_payload = serde_json::json!({
        "workspace_id": workspace_id,
        "trace": &entry,
    });
    state.control.request_traces.record(entry);
    state
        .control
        .publish_event("workspace.trace", sse_payload.to_string());

    Response::from_parts(resp_parts, Body::from(resp_bytes))
}
