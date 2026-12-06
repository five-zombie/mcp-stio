//! MCP handshake + session lifecycle (T-0.4/T-1.8) per docs/mcp-protocol.md:
//! - HTTP streamable JSON; `initialize` creates a session, `Mcp-Session-Id` header.
//! - Target protocol version: 2025-06-18.
//! - Requests without a valid session are rejected (404); tools/list + tools/call enter
//!   the queue (T-1.2–T-1.4); other methods are not implemented yet → -32601.
//! - All failures return a JSON-RPC error, never silently.

use axum::http::HeaderMap;
use mcp_studio_core::sessions::Sessions;
use serde_json::Value;

pub const PROTOCOL_VERSION: &str = "2025-06-18";
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
pub const SERVER_NAME: &str = "mcp-studio";

/// Negotiate MCP protocol version: echo the client's requested version if supported,
/// otherwise advertise `PROTOCOL_VERSION`.
pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    if let Some(req) = requested.map(str::trim)
        && let Some(&matched) = SUPPORTED_PROTOCOL_VERSIONS.iter().find(|&&v| v == req)
    {
        return matched;
    }
    PROTOCOL_VERSION
}

pub const SESSION_HEADER: &str = "Mcp-Session-Id";

/// Result of processing a single MCP request — converted to an axum Response.
#[derive(Debug)]
pub struct HandleResult {
    pub status: u16,
    pub body: Value,
    pub session_id: Option<String>,
}

impl HandleResult {
    pub fn error(status: u16, req_id: Option<&Value>, code: i64, message: &str) -> HandleResult {
        HandleResult {
            status,
            body: serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id.cloned().unwrap_or(Value::Null),
                "error": { "code": code, "message": message }
            }),
            session_id: None,
        }
    }

    pub fn ok(req_id: Option<&Value>, result: Value) -> HandleResult {
        HandleResult {
            status: 200,
            body: serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id.cloned().unwrap_or(Value::Null),
                "result": result
            }),
            session_id: None,
        }
    }
}

/// Parsed JSON-RPC request: method + id + notification flag.
#[derive(Debug)]
pub struct Parsed {
    pub method: String,
    pub is_notification: bool,
    pub req_id: Option<Value>,
}

/// Parse body → Parsed; on failure → a ready-to-send error HandleResult.
pub fn parse(body: &[u8]) -> Result<Parsed, HandleResult> {
    let root: Value = serde_json::from_slice(body)
        .map_err(|_| HandleResult::error(400, None, -32700, "parse error"))?;
    let obj = root
        .as_object()
        .ok_or_else(|| HandleResult::error(400, None, -32600, "invalid request: not an object"))?;
    let method = obj
        .get("method")
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| {
            HandleResult::error(400, None, -32600, "invalid request: missing method field")
        })?;
    Ok(Parsed {
        method,
        is_notification: obj.get("id").is_none(),
        req_id: obj.get("id").cloned(),
    })
}

/// Content-Type must be JSON.
pub fn check_content_type(headers: &HeaderMap) -> Result<(), HandleResult> {
    if let Some(ct) = headers.get("content-type").and_then(|v| v.to_str().ok())
        && !ct
            .trim()
            .to_ascii_lowercase()
            .starts_with("application/json")
    {
        return Err(HandleResult::error(
            415,
            None,
            -32600,
            "content-type must be application/json",
        ));
    }
    Ok(())
}

/// initialize with per-workspace MCP identity (T-4.5).
#[allow(clippy::too_many_arguments)]
pub fn initialize_with_identity(
    sessions: &Sessions,
    server_name: &str,
    server_title: Option<&str>,
    server_version: &str,
    instructions: &str,
    requested_protocol: Option<&str>,
    now_ms: i64,
    req_id: Value,
    binding: &str,
) -> HandleResult {
    let session = sessions.create_bound(now_ms, binding);
    let negotiated = negotiate_protocol_version(requested_protocol);
    let mut server_info = serde_json::json!({
        "name": server_name,
        "version": server_version
    });
    if let Some(title) = server_title.map(str::trim).filter(|s| !s.is_empty())
        && let Some(obj) = server_info.as_object_mut()
    {
        obj.insert("title".to_string(), Value::String(title.to_string()));
    }
    let mut result = serde_json::json!({
        "protocolVersion": negotiated,
        "capabilities": {
            "tools": {},
            "prompts": {},
            "resources": {}
        },
        "serverInfo": server_info
    });
    if !instructions.trim().is_empty()
        && let Some(obj) = result.as_object_mut()
    {
        obj.insert(
            "instructions".to_string(),
            Value::String(instructions.trim().to_string()),
        );
    }
    HandleResult {
        status: 200,
        body: serde_json::json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": result,
        }),
        session_id: Some(session),
    }
}

/// initialize: creates a session; returns a HandleResult with the session_id.
#[cfg(test)]
pub fn initialize(
    sessions: &Sessions,
    server_version: &str,
    now_ms: i64,
    req_id: Value,
    binding: &str,
) -> HandleResult {
    initialize_with_identity(
        sessions,
        SERVER_NAME,
        None,
        server_version,
        "",
        None,
        now_ms,
        req_id,
        binding,
    )
}

/// Validate a non-initialize session; on failure → HandleResult 404.
pub fn check_session(
    sessions: &Sessions,
    headers: &HeaderMap,
    now_ms: i64,
    binding: &str,
) -> Result<(), HandleResult> {
    let Some(sid) = headers
        .get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
    else {
        return Err(HandleResult::error(
            404,
            None,
            -32001,
            "session not found: send initialize first",
        ));
    };
    if !sessions.touch_bound(&sid, binding, now_ms) {
        return Err(HandleResult::error(
            404,
            None,
            -32001,
            "session is invalid, expired, or belongs to another token",
        ));
    }
    Ok(())
}

pub fn ping_result(req_id: Option<Value>) -> HandleResult {
    HandleResult::ok(req_id.as_ref(), serde_json::json!({}))
}

pub fn method_not_allowed() -> HandleResult {
    HandleResult::error(405, None, -32600, "method must be POST (streamable HTTP)")
}

/// Extract `params` from the JSON-RPC body (used by tools/call).
pub fn extract_params(body: &[u8]) -> Result<Value, HandleResult> {
    let root: Value = serde_json::from_slice(body)
        .map_err(|_| HandleResult::error(400, None, -32700, "parse error"))?;
    Ok(root.get("params").cloned().unwrap_or(Value::Null))
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderName;

    fn headers_with(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }

    #[test]
    fn initialize_creates_session() {
        let sessions = Sessions::new(30_000);
        let parsed = parse(
            br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        )
        .unwrap();
        let res = initialize(
            &sessions,
            "0.1.0",
            1_796_371_200_000,
            parsed.req_id.unwrap(),
            "ws:token",
        );
        assert_eq!(res.status, 200);
        let sid = res.session_id.as_ref().unwrap();
        assert_eq!(sid.len(), 32);
        assert!(
            res.body
                .to_string()
                .contains("\"protocolVersion\":\"2025-06-18\"")
        );
        assert_eq!(sessions.count(), 1);
    }

    #[test]
    fn request_without_session_rejected_404() {
        let sessions = Sessions::new(30_000);
        let h = headers_with(&[]);
        assert!(check_session(&sessions, &h, 0, "ws:token").is_err());
    }

    #[test]
    fn session_expired_rejected() {
        let sessions = Sessions::new(100);
        let sid = sessions.create_bound(1000, "ws:token");
        let h = headers_with(&[("Mcp-Session-Id", &sid)]);
        assert!(check_session(&sessions, &h, 2000, "ws:token").is_err());
    }

    #[test]
    fn corrupt_json_32700() {
        let err = parse(b"{not-json").unwrap_err();
        assert_eq!(err.status, 400);
        assert!(err.body.to_string().contains("-32700"));
    }

    #[test]
    fn initialize_declares_tools_capability_and_negotiates_protocol() {
        let sessions = Sessions::new(30_000);
        let res = initialize_with_identity(
            &sessions,
            "My Workspace Name",
            Some("My Workspace Name"),
            "1.0.0",
            "",
            Some("2025-03-26"),
            1000,
            serde_json::json!(1),
            "ws:tok",
        );
        assert_eq!(res.body["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(
            res.body["result"]["serverInfo"]["name"],
            "My Workspace Name"
        );
        assert_eq!(
            res.body["result"]["serverInfo"]["title"],
            "My Workspace Name"
        );
        assert!(res.body["result"]["capabilities"]["tools"].is_object());

        let fallback = initialize_with_identity(
            &sessions,
            "srv",
            None,
            "1.0.0",
            "",
            Some("1999-01-01"),
            1000,
            serde_json::json!(2),
            "ws:tok",
        );
        assert_eq!(fallback.body["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert!(fallback.body["result"]["serverInfo"].get("title").is_none());
    }
}
