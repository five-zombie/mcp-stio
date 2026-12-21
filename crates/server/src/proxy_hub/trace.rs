//! Proxy request tracing, body previewing, and header masking helpers.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;
use axum::http::header::{HeaderName, HeaderValue};
use axum::response::Response;
use serde_json::Value;

use crate::http::SharedState;
use crate::logging::HttpTraceEntry;

use super::{
    MAX_TRACE_BODY_PREVIEW, MAX_TRACE_JSON_PARSE_BYTES, MAX_TRACE_RAW_DEFERRED_BYTES, trace_key,
};

pub(super) fn apply_cors_headers(mut resp: Response, extra: &[(String, String)]) -> Response {
    for (k, v) in extra {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            resp.headers_mut().insert(hn, hv);
        }
    }
    resp
}

pub(super) fn mask_header_value(name: &str, raw: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower == "authorization" || lower == "proxy-authorization" {
        if let Some((scheme, _)) = raw.trim().split_once(' ') {
            return format!("{scheme} [REDACTED]");
        }
        return "[REDACTED]".to_string();
    }
    if lower == "cookie" || lower == "set-cookie" || crate::logging::is_sensitive_key(&lower) {
        return "[REDACTED]".to_string();
    }
    raw.to_string()
}

pub(super) fn preview_body(bytes: &[u8]) -> (String, bool) {
    if bytes.is_empty() {
        return (String::new(), false);
    }
    if bytes.len() > MAX_TRACE_JSON_PARSE_BYTES {
        let prefix =
            String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_TRACE_BODY_PREVIEW + 64)]);
        let mut end = prefix.len().min(MAX_TRACE_BODY_PREVIEW);
        while end > 0 && !prefix.is_char_boundary(end) {
            end -= 1;
        }
        return (crate::http::redact_large_json_preview(&prefix[..end]), true);
    }
    let rendered = if let Ok(mut v) = serde_json::from_slice::<Value>(bytes) {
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

pub(super) struct ProxyTraceRecord<'a> {
    pub(super) method: &'a str,
    pub(super) path: &'a str,
    pub(super) query: Option<&'a str>,
    pub(super) rpc_method: Option<&'a str>,
    pub(super) req_headers: &'a HeaderMap,
    pub(super) req_body: &'a [u8],
    pub(super) status: u16,
    pub(super) resp_headers: &'a [(String, String)],
    pub(super) resp_body: &'a [u8],
    pub(super) duration_ms: u64,
}

pub(super) fn record_proxy_trace(
    state: &SharedState,
    proxy_id: &str,
    ts_ms: i64,
    rec: ProxyTraceRecord<'_>,
) {
    let ProxyTraceRecord {
        method,
        path,
        query,
        rpc_method,
        req_headers,
        req_body,
        status,
        resp_headers,
        resp_body,
        duration_ms,
    } = rec;
    let masked_req: Vec<(String, String)> = req_headers
        .iter()
        .map(|(k, v)| {
            let name = k.as_str().to_string();
            let val = mask_header_value(&name, v.to_str().unwrap_or("<non-utf8>"));
            (name, val)
        })
        .collect();
    let masked_resp: Vec<(String, String)> = resp_headers
        .iter()
        .map(|(k, v)| (k.clone(), mask_header_value(k, v)))
        .collect();
    let id = state.control.request_traces.next_id();
    let key = trace_key(proxy_id);
    let key_for_build = key.clone();
    let method_owned = method.to_string();
    let path_owned = path.to_string();
    let query_owned = query.map(str::to_string);
    let rpc_method_owned = rpc_method.map(str::to_string);
    let req_body_bytes = req_body.len();
    let resp_body_bytes = resp_body.len();
    let req_raw = req_body[..req_body.len().min(MAX_TRACE_RAW_DEFERRED_BYTES)].to_vec();
    let resp_raw = resp_body[..resp_body.len().min(MAX_TRACE_RAW_DEFERRED_BYTES)].to_vec();

    state.control.request_traces.record_deferred(key, move || {
        let (request_body, req_cut) = preview_body(&req_raw);
        let (response_body, resp_cut) = preview_body(&resp_raw);
        HttpTraceEntry {
            id,
            ts: ts_ms.to_string(),
            ts_ms,
            workspace_id: key_for_build,
            method: method_owned,
            path: path_owned,
            query: query_owned,
            rpc_method: rpc_method_owned,
            status,
            duration_ms,
            request_headers: masked_req,
            request_body,
            request_body_bytes: req_body_bytes,
            request_body_truncated: req_cut || req_body_bytes > req_raw.len(),
            response_headers: masked_resp,
            response_body,
            response_body_bytes: resp_body_bytes,
            response_body_truncated: resp_cut || resp_body_bytes > resp_raw.len(),
        }
    });
}

pub(super) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
