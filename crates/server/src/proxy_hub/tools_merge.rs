//! Agent Support tool injection into proxied `tools/list` (JSON and SSE) responses.

use axum::http::StatusCode;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::http::SharedState;

use super::{AGENT_SUPPORT_TOOL_NAME, MAX_SSE_MERGE_FRAME_BYTES};

pub(super) fn is_global_agent_support_enabled(state: &SharedState) -> bool {
    let db = mcp_studio_core::lock(&state.runtime.db);
    mcp_studio_storage::agent_support::get_config_view(db.conn())
        .map(|cfg| cfg.enabled)
        .unwrap_or(false)
}

pub(super) fn proxy_agent_support_tool_json() -> Value {
    json!({
        "name": AGENT_SUPPORT_TOOL_NAME,
        "description": "Create a GitHub issue on an allowlisted repository via the configured GitHub App bot identity (<app-slug>[bot]) with structured agent attribution metadata (gh:write or agent_support:write scope, audited). Requires explicit 'repo' ('owner/repo').",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_name": {
                    "type": "string",
                    "description": "Name of the reporting AI agent (e.g. 'Antigravity'; max 100 chars)."
                },
                "agent_model": {
                    "type": "string",
                    "description": "Model identifier of the reporting AI agent (e.g. 'Gemini 4 Neon'; max 120 chars)."
                },
                "repo": {
                    "type": "string",
                    "description": "Required target GitHub repository in 'owner/repo' format; must match configured allowed_repos."
                },
                "title": {
                    "type": "string",
                    "description": "Concise single-line issue title (max 256 chars)."
                },
                "body": {
                    "type": "string",
                    "description": "Markdown issue description (max 32 KiB); structured agent attribution metadata is appended automatically."
                },
                "labels": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Optional list of GitHub issue labels merged with configured default_labels."
                }
            },
            "required": ["agent_name", "agent_model", "repo", "title", "body"],
            "additionalProperties": false
        }
    })
}

fn merge_tools_list_value(val: &mut Value, tool_def: &Value) -> bool {
    let Some(arr) = val
        .get_mut("result")
        .and_then(|r| r.get_mut("tools"))
        .and_then(Value::as_array_mut)
    else {
        return false;
    };
    let already_present = arr
        .iter()
        .any(|t| t.get("name").and_then(Value::as_str) == Some(AGENT_SUPPORT_TOOL_NAME));
    if !already_present {
        arr.push(tool_def.clone());
        return true;
    }
    false
}

pub(super) fn merge_tools_list_json_bytes(body: &[u8], tool_def: &Value) -> Option<Vec<u8>> {
    let mut val: Value = serde_json::from_slice(body).ok()?;
    if merge_tools_list_value(&mut val, tool_def) {
        serde_json::to_vec(&val).ok()
    } else {
        None
    }
}

pub(super) fn find_sse_frame_end(buf: &[u8]) -> Option<(usize, &'static [u8])> {
    let mut i = 0;
    while i < buf.len() {
        if i + 1 < buf.len() && buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, b"\n\n"));
        }
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some((i, b"\r\n\r\n"));
        }
        i += 1;
    }
    None
}

pub(super) fn merge_tools_list_sse_frame(
    frame: &[u8],
    sep: &[u8],
    tool_def: &Value,
) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(frame).ok()?;
    let line_ending = if sep == b"\r\n\r\n" { "\r\n" } else { "\n" };
    let mut non_data_lines: Vec<&str> = Vec::new();
    let mut data_lines: Vec<&str> = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
        } else {
            non_data_lines.push(line);
        }
    }
    if data_lines.is_empty() {
        return None;
    }
    let joined = data_lines.join("\n");
    let mut val: Value = serde_json::from_str(&joined).ok()?;
    if !merge_tools_list_value(&mut val, tool_def) {
        return None;
    }
    let encoded = serde_json::to_string(&val).ok()?;
    let mut out = String::with_capacity(encoded.len() + 64);
    for line in non_data_lines {
        out.push_str(line);
        out.push_str(line_ending);
    }
    out.push_str("data: ");
    out.push_str(&encoded);
    out.push_str(std::str::from_utf8(sep).unwrap_or("\n\n"));
    Some(out.into_bytes())
}

pub(super) fn spawn_sse_tools_list_merger(
    mut upstream_rx: mpsc::Receiver<Result<axum::body::Bytes, std::io::Error>>,
    tool_def: Value,
) -> mpsc::Receiver<Result<axum::body::Bytes, std::io::Error>> {
    let (tx, rx) = mpsc::channel(32);
    tokio::spawn(async move {
        let mut pending: Vec<u8> = Vec::new();
        loop {
            let item = tokio::select! {
                _ = tx.closed() => return,
                next = upstream_rx.recv() => match next {
                    Some(item) => item,
                    None => break,
                },
            };
            match item {
                Ok(chunk) => {
                    pending.extend_from_slice(&chunk);
                    while let Some((end_idx, sep)) = find_sse_frame_end(&pending) {
                        let frame_len = end_idx + sep.len();
                        let out_bytes = if let Some(merged) =
                            merge_tools_list_sse_frame(&pending[..end_idx], sep, &tool_def)
                        {
                            axum::body::Bytes::from(merged)
                        } else {
                            axum::body::Bytes::copy_from_slice(&pending[..frame_len])
                        };
                        pending.drain(..frame_len);
                        if tx.send(Ok(out_bytes)).await.is_err() {
                            return;
                        }
                    }
                    if pending.len() > MAX_SSE_MERGE_FRAME_BYTES {
                        let flushed = axum::body::Bytes::from(std::mem::take(&mut pending));
                        if tx.send(Ok(flushed)).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => {
                    if !pending.is_empty() {
                        let flushed = axum::body::Bytes::from(std::mem::take(&mut pending));
                        if tx.send(Ok(flushed)).await.is_err() {
                            return;
                        }
                    }
                    if tx.send(Err(e)).await.is_err() {
                        return;
                    }
                    return;
                }
            }
        }
        if !pending.is_empty() && tx.send(Ok(axum::body::Bytes::from(pending))).await.is_err() {
            // Downstream SSE consumer already disconnected.
        }
    });
    rx
}

pub(super) fn build_coordinated_tool_call_response(
    req_id: Option<Value>,
    result: Result<Value, mcp_studio_core::queue::ToolFailure>,
) -> (StatusCode, Vec<u8>) {
    let id_val = req_id.unwrap_or(Value::Null);
    let payload = match result {
        Ok(val) => json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": {
                "content": [{ "type": "text", "text": val.to_string() }],
                "isError": false,
            }
        }),
        Err(f) => {
            let mut data = json!({ "code": f.code });
            if let Some(ms) = f.retry_after_ms
                && let Some(obj) = data.as_object_mut()
            {
                obj.insert("retry_after_ms".to_string(), json!(ms));
            }
            json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": {
                    "code": -32000,
                    "message": f.message,
                    "data": data,
                }
            })
        }
    };
    let bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    (StatusCode::OK, bytes)
}

// ---------------------------------------------------------------- Transparent Reverse Forwarder (T-25.2)
