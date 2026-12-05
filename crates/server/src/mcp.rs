//! MCP handshake + session lifecycle (T-0.4/T-1.8) sesuai docs/mcp-protocol.md:
//! - HTTP streamable JSON; `initialize` membuat sesi, `Mcp-Session-Id` header.
//! - Versi protokol target: 2025-06-18.
//! - Request tanpa sesi valid ditolak (404); tools/list + tools/call masuk
//!   queue (T-1.2–T-1.4); method lain belum ada → -32601.
//! - Semua kegagalan mengembalikan JSON-RPC error, tidak pernah diam-diam.

use axum::http::HeaderMap;
use mcp_studio_core::sessions::Sessions;
use serde_json::Value;

pub const PROTOCOL_VERSION: &str = "2025-06-18";
pub const SERVER_NAME: &str = "mcp-studio";

pub const SESSION_HEADER: &str = "Mcp-Session-Id";

/// Hasil pemrosesan satu request MCP — dikonversi ke Response axum.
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

/// Parse body → Parsed; gagal → HandleResult error siap kirim.
pub fn parse(body: &[u8]) -> Result<Parsed, HandleResult> {
    let root: Value = serde_json::from_slice(body)
        .map_err(|_| HandleResult::error(400, None, -32700, "parse error"))?;
    let obj = root
        .as_object()
        .ok_or_else(|| HandleResult::error(400, None, -32600, "invalid request: bukan object"))?;
    let method = obj
        .get("method")
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| {
            HandleResult::error(400, None, -32600, "invalid request: field method hilang")
        })?;
    Ok(Parsed {
        method,
        is_notification: obj.get("id").is_none(),
        req_id: obj.get("id").cloned(),
    })
}

/// Content-Type wajib JSON.
pub fn check_content_type(headers: &HeaderMap) -> Result<(), HandleResult> {
    if let Some(ct) = headers.get("content-type").and_then(|v| v.to_str().ok())
        && !ct.starts_with("application/json")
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

/// initialize dengan identitas MCP per workspace (T-4.5).
pub fn initialize_with_identity(
    sessions: &Sessions,
    server_name: &str,
    server_version: &str,
    instructions: &str,
    now_ms: i64,
    req_id: Value,
    binding: &str,
) -> HandleResult {
    let session = sessions.create_bound(now_ms, binding);
    let mut result = serde_json::json!({
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": {},
        "serverInfo": { "name": server_name, "version": server_version }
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

/// initialize: membuat sesi; mengembalikan HandleResult dengan session_id.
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
        server_version,
        "",
        now_ms,
        req_id,
        binding,
    )
}

/// Validasi sesi non-initialize; gagal → HandleResult 404.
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
            "sesi tidak ditemukan: kirim initialize dulu",
        ));
    };
    if !sessions.touch_bound(&sid, binding, now_ms) {
        return Err(HandleResult::error(
            404,
            None,
            -32001,
            "sesi tidak valid, kedaluwarsa, atau milik token lain",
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

/// Ekstrak `params` dari body JSON-RPC (dipakai tools/call).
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
    fn initialize_membuat_sesi() {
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
    fn request_tanpa_sesi_ditolak_404() {
        let sessions = Sessions::new(30_000);
        let h = headers_with(&[]);
        assert!(check_session(&sessions, &h, 0, "ws:token").is_err());
    }

    #[test]
    fn sesi_kedaluwarsa_ditolak() {
        let sessions = Sessions::new(100);
        let sid = sessions.create_bound(1000, "ws:token");
        let h = headers_with(&[("Mcp-Session-Id", &sid)]);
        assert!(check_session(&sessions, &h, 2000, "ws:token").is_err());
    }

    #[test]
    fn json_rusak_32700() {
        let err = parse(b"{bukan-json").unwrap_err();
        assert_eq!(err.status, 400);
        assert!(err.body.to_string().contains("-32700"));
    }
}
