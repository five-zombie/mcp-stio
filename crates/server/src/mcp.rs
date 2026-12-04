//! MCP handshake + session lifecycle (T-0.4) sesuai docs/mcp-protocol.md:
//! - HTTP streamable JSON; `initialize` membuat sesi, `Mcp-Session-Id` header.
//! - Versi protokol target: 2025-06-18.
//! - Request tanpa sesi valid ditolak (404); method lain belum ada → -32601.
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
}

/// Entry point: proses satu request POST /mcp.
pub fn handle(
    sessions: &Sessions,
    server_version: &str,
    now_ms: i64,
    headers: &HeaderMap,
    body: &[u8],
) -> HandleResult {
    // Content-Type wajib JSON untuk request dengan body.
    if let Some(ct) = headers.get("content-type").and_then(|v| v.to_str().ok())
        && !ct.starts_with("application/json")
    {
        return HandleResult::error(415, None, -32600, "content-type must be application/json");
    }

    let root: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return HandleResult::error(400, None, -32700, "parse error"),
    };
    let obj = match root.as_object() {
        Some(o) => o,
        None => {
            return HandleResult::error(400, None, -32600, "invalid request: bukan object");
        }
    };

    let method = match obj.get("method").and_then(|v| v.as_str()) {
        Some(m) => m.to_string(),
        None => {
            return HandleResult::error(400, None, -32600, "invalid request: field method hilang");
        }
    };

    let is_notification = obj.get("id").is_none();
    let req_id = obj.get("id").cloned();

    // initialize: membuat sesi; tidak butuh header sesi.
    if method == "initialize" {
        if is_notification {
            return HandleResult::error(400, None, -32600, "initialize wajib punya id");
        }
        // params.protocolVersion dicatat (negosiasi sederhana: jawab versi server).
        let session = sessions.create(now_ms);
        return HandleResult {
            status: 200,
            body: serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id.unwrap_or(Value::Null),
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "serverInfo": { "name": SERVER_NAME, "version": server_version }
                }
            }),
            session_id: Some(session),
        };
    }

    // notification tanpa sesi → 202 kosong (result JSON minimal agar type-safe).
    if is_notification {
        return HandleResult {
            status: 202,
            body: serde_json::json!({}),
            session_id: None,
        };
    }

    // Request non-initialize wajib bawa sesi valid.
    let Some(session_header) = headers
        .get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
    else {
        return HandleResult::error(
            404,
            req_id.as_ref(),
            -32001,
            "sesi tidak ditemukan: kirim initialize dulu",
        );
    };
    if !sessions.touch(&session_header, now_ms) {
        return HandleResult::error(
            404,
            req_id.as_ref(),
            -32001,
            "sesi tidak valid atau kedaluwarsa",
        );
    }

    // Fase 0: hanya ping yang dijawab; method lain method-not-found (tool mulai F1).
    if method == "ping" {
        return HandleResult {
            status: 200,
            body: serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id.unwrap_or(Value::Null),
                "result": {}
            }),
            session_id: None,
        };
    }

    HandleResult::error(
        200,
        req_id.as_ref(),
        -32601,
        "method not found (tool registry mulai Fase 1)",
    )
}

/// Method harus POST dan path /mcp — dipanggil handler axum; GET → 405.
pub fn method_not_allowed() -> HandleResult {
    HandleResult::error(405, None, -32600, "method must be POST (streamable HTTP)")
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
        let h = headers_with(&[("Content-Type", "application/json")]);
        let res = handle(
            &sessions,
            "0.1.0",
            1_796_371_200_000,
            &h,
            br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        );
        assert_eq!(res.status, 200);
        let sid = res.session_id.as_ref().unwrap();
        assert_eq!(sid.len(), 32);
        assert!(
            res.body
                .to_string()
                .contains("\"protocolVersion\":\"2025-06-18\"")
        );
        assert!(res.body.to_string().contains("\"id\":1"));
        assert!(res.body.to_string().contains("\"name\":\"mcp-studio\""));
        assert_eq!(sessions.count(), 1);
    }

    #[test]
    fn request_tanpa_sesi_ditolak_404() {
        let sessions = Sessions::new(30_000);
        let h = headers_with(&[]);
        let res = handle(
            &sessions,
            "0.1.0",
            0,
            &h,
            br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        );
        assert_eq!(res.status, 404);
        assert!(res.body.to_string().contains("-32001"));
    }

    #[test]
    fn ping_dengan_sesi_valid_dijawab() {
        let sessions = Sessions::new(30_000);
        let sid = sessions.create(1000);
        let h = headers_with(&[("Mcp-Session-Id", &sid)]);
        let res = handle(
            &sessions,
            "0.1.0",
            2000,
            &h,
            br#"{"jsonrpc":"2.0","id":"abc","method":"ping"}"#,
        );
        assert_eq!(res.status, 200);
        // Urutan key JSON tidak semantik — bandingkan Value, bukan string mentah.
        let expected: Value = serde_json::json!({
            "jsonrpc": "2.0", "id": "abc", "result": {}
        });
        assert_eq!(res.body, expected);
    }

    #[test]
    fn sesi_kedaluwarsa_ditolak() {
        let sessions = Sessions::new(100);
        let sid = sessions.create(1000);
        let h = headers_with(&[("Mcp-Session-Id", &sid)]);
        let res = handle(
            &sessions,
            "0.1.0",
            2000,
            &h,
            br#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#,
        );
        assert_eq!(res.status, 404);
    }

    #[test]
    fn notification_initialized_202() {
        let sessions = Sessions::new(30_000);
        let h = headers_with(&[]);
        let res = handle(
            &sessions,
            "0.1.0",
            0,
            &h,
            br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        );
        assert_eq!(res.status, 202);
    }

    #[test]
    fn method_tidak_dikenal_32601_status_200() {
        let sessions = Sessions::new(30_000);
        let sid = sessions.create(0);
        let h = headers_with(&[("Mcp-Session-Id", &sid)]);
        let res = handle(
            &sessions,
            "0.1.0",
            1,
            &h,
            br#"{"jsonrpc":"2.0","id":9,"method":"tools/list"}"#,
        );
        assert_eq!(res.status, 200);
        assert!(res.body.to_string().contains("-32601"));
    }

    #[test]
    fn json_rusak_32700() {
        let sessions = Sessions::new(30_000);
        let h = headers_with(&[]);
        let res = handle(&sessions, "0.1.0", 0, &h, b"{bukan-json");
        assert_eq!(res.status, 400);
        assert!(res.body.to_string().contains("-32700"));
    }

    #[test]
    fn content_type_salah_415() {
        let sessions = Sessions::new(30_000);
        let h = headers_with(&[("Content-Type", "text/plain")]);
        let res = handle(&sessions, "0.1.0", 0, &h, b"{}");
        assert_eq!(res.status, 415);
    }
}
