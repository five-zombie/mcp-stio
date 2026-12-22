use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::source::SymbolSource;
use crate::symbol::{AstLanguage, Position, SymbolKind, TextSpan};

use super::discovery::{
    is_candidate_allowed_for_project, is_godot_editor_binary, parse_env_lsp_binary,
    parse_env_tcp_endpoints, parse_tcp_endpoint, resolve_executable, starts_with_tcp_scheme,
};
use super::parse::{
    apply_text_edits, byte_offset_to_line_col_utf16, infer_symbol_visibility,
    line_col_to_byte_offset, map_lsp_symbol_kind, parse_cross_file_references,
    parse_definition_range, parse_diagnostic_report, parse_formatting_edits, parse_hover_response,
    parse_prepare_rename_response, parse_server_capabilities, parse_workspace_edit,
    parse_workspace_symbols, validate_rename_new_name,
};
use super::transport::{
    LspClientSession, MAX_LSP_STDERR_BYTES, append_stderr_tail, decode_stderr_tail, read_lsp_frame,
};
use super::uri::{
    MAX_CROSS_FILE_SOURCE_BYTES, file_uri_to_rel_path, file_uris_equal, path_to_file_uri,
};
use super::*;

#[test]
fn line_col_to_byte_offset_handles_ascii_and_utf8() {
    let src = "fn a() {}
// 🚀 rocket
pub fn b() {}
";
    assert_eq!(line_col_to_byte_offset(src, 0, 3), 3);
    assert_eq!(line_col_to_byte_offset(src, 2, 0), 25);
    assert_eq!(&src[25..33], "pub fn b");
}

fn pool_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write_mock_lsp_script(script_path: &Path, log_path: &Path) {
    let log_literal = serde_json::to_string(&log_path.to_string_lossy().into_owned()).unwrap();
    let body = format!(
        r#"#!/usr/bin/env python3
import sys, json

LOG_PATH = {log_literal}

def log_event(name):
    with open(LOG_PATH, "a", encoding="utf-8") as lf:
        lf.write(name + "\n")

def read_msg():
    headers = {{}}
    while True:
        line = sys.stdin.readline()
        if not line:
            return None
        line = line.strip()
        if not line:
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    length = int(headers.get("content-length", "0"))
    if length <= 0:
        return None
    body = sys.stdin.read(length)
    return json.loads(body)

def send_msg(obj):
    raw = json.dumps(obj).encode("utf-8")
    sys.stdout.write(f"Content-Length: {{len(raw)}}\r\n\r\n")
    sys.stdout.flush()
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.flush()

while True:
    msg = read_msg()
    if msg is None:
        break
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        send_msg({{"jsonrpc": "2.0", "id": req_id, "result": {{"capabilities": {{"documentSymbolProvider": True}}}}}})
    elif method == "textDocument/documentSymbol":
        send_msg({{"jsonrpc": "2.0", "id": req_id, "result": []}})
    elif method == "shutdown":
        log_event("shutdown")
        send_msg({{"jsonrpc": "2.0", "id": req_id, "result": None}})
    elif method == "exit":
        log_event("exit")
        break
"#
    );
    fs::write(script_path, body).unwrap();
}

#[test]
fn lsp_sidecar_communicates_over_stdio_jsonrpc_framing() {
    let _guard = pool_test_lock();
    let dir = std::env::temp_dir().join(format!("mcp_studio_lsp_mock_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let mock_script = dir.join("mock_lsp.py");
    fs::write(
        &mock_script,
        r#"#!/usr/bin/env python3
import sys, json

def read_msg():
    headers = {}
    while True:
        line = sys.stdin.readline()
        if not line:
            return None
        line = line.strip()
        if not line:
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    length = int(headers.get("content-length", "0"))
    if length <= 0:
        return None
    body = sys.stdin.read(length)
    return json.loads(body)

def send_msg(obj):
    raw = json.dumps(obj).encode("utf-8")
    sys.stdout.write(f"Content-Length: {len(raw)}\r\n\r\n")
    sys.stdout.flush()
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.flush()

doc_uri = ""
while True:
    msg = read_msg()
    if msg is None:
        break
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        send_msg({"jsonrpc": "2.0", "id": req_id, "result": {"capabilities": {"documentSymbolProvider": True, "referencesProvider": True}}})
    elif method == "textDocument/didOpen":
        doc_uri = msg["params"]["textDocument"]["uri"]
        send_msg({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": doc_uri,
                "diagnostics": [{
                    "range": {"start": {"line": 0, "character": 0}, "end": {"line": 0, "character": 5}},
                    "severity": 2,
                    "code": "W001",
                    "message": "sample warning"
                }]
            }
        })
    elif method == "textDocument/documentSymbol":
        send_msg({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": [
                {
                    "name": "Service",
                    "kind": 5,
                    "range": {"start": {"line": 0, "character": 0}, "end": {"line": 3, "character": 1}},
                    "selectionRange": {"start": {"line": 0, "character": 13}, "end": {"line": 0, "character": 20}},
                    "children": [
                        {
                            "name": "run",
                            "kind": 6,
                            "range": {"start": {"line": 1, "character": 2}, "end": {"line": 2, "character": 3}},
                            "selectionRange": {"start": {"line": 1, "character": 2}, "end": {"line": 1, "character": 5}}
                        }
                    ]
                }
            ]
        })
    elif method == "textDocument/references":
        send_msg({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": [
                {"uri": doc_uri, "range": {"start": {"line": 4, "character": 10}, "end": {"line": 4, "character": 13}}}
            ]
        })
    elif method == "shutdown":
        send_msg({"jsonrpc": "2.0", "id": req_id, "result": None})
    elif method == "exit":
        break
"#,
    )
    .unwrap();

    let src = "export class Service {
  run() {
  }
}
const x = run();
";
    let lsp = LspSidecarSource::new(&dir)
        .with_file_path("src/service.ts")
        .with_binary("python3")
        .with_args([mock_script.to_string_lossy().to_string()]);

    let (syms, diags) = lsp.document_symbols_with_diagnostics(src).unwrap();
    assert_eq!(syms.len(), 2);
    assert_eq!(syms[0].name, "Service");
    assert_eq!(syms[0].kind, SymbolKind::Struct);
    assert!(syms[0].is_public);
    assert_eq!(syms[1].name, "Service::run");
    assert_eq!(syms[1].kind, SymbolKind::Function);
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].code.as_deref(), Some("W001"));

    let refs = lsp.find_references(src, "Service::run").unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].range.start.row, 4);

    reap_lsp_sessions(Duration::ZERO, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn drain_evicted_entries_enforces_idle_ttl_and_lru_cap() {
    let _guard = pool_test_lock();
    reap_lsp_sessions(Duration::ZERO, 0);

    let dir = std::env::temp_dir().join(format!(
        "mcp_studio_lsp_drain_{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let mock_script = dir.join("mock_lsp.py");
    let log_path = dir.join("events.log");
    write_mock_lsp_script(&mock_script, &log_path);

    let script_arg = mock_script.to_string_lossy().into_owned();
    let spawn_entry = |name: &str, age: Duration| {
        let proj = dir.join(name);
        fs::create_dir_all(&proj).unwrap();
        let key = LspPoolKey {
            project_dir: proj.clone(),
            lang: AstLanguage::Rust,
            transport: LspPoolTransport::Stdio {
                bin: PathBuf::from("python3"),
                args: vec![script_arg.clone()],
            },
        };
        let session = LspClientSession::spawn_stdio(
            Path::new("python3"),
            std::slice::from_ref(&script_arg),
            &proj,
            Duration::from_secs(2),
        )
        .unwrap();
        (
            key,
            PooledLspEntry {
                session,
                last_used: Instant::now() - age,
                doc_versions: HashMap::new(),
                doc_hashes: HashMap::new(),
            },
        )
    };

    let mut pool = HashMap::new();
    let (k_expired, e_expired) = spawn_entry("expired", Duration::from_secs(120));
    let (k_old, e_old) = spawn_entry("old", Duration::from_secs(20));
    let (k_mid, e_mid) = spawn_entry("mid", Duration::from_secs(10));
    let (k_new, e_new) = spawn_entry("new", Duration::from_secs(1));
    pool.insert(k_expired, e_expired);
    pool.insert(k_old.clone(), e_old);
    pool.insert(k_mid.clone(), e_mid);
    pool.insert(k_new.clone(), e_new);

    // Idle TTL (60s) evicts `expired`; LRU cap (2) then evicts `old`, keeping `mid` and `new`.
    let evicted = drain_evicted_entries(&mut pool, Duration::from_secs(60), 2);
    assert_eq!(evicted.len(), 2);
    assert_eq!(pool.len(), 2);
    assert!(!pool.contains_key(&k_old));
    assert!(pool.contains_key(&k_mid));
    assert!(pool.contains_key(&k_new));

    shutdown_evicted_sessions(evicted);
    let remaining: Vec<PooledLspEntry> = pool.into_values().collect();
    shutdown_evicted_sessions(remaining);

    let events = fs::read_to_string(&log_path).unwrap_or_default();
    assert_eq!(events.lines().filter(|l| *l == "shutdown").count(), 4);
    assert_eq!(events.lines().filter(|l| *l == "exit").count(), 4);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reap_lsp_sessions_and_warm_session_cap_shutdown_gracefully() {
    let _guard = pool_test_lock();
    reap_lsp_sessions(Duration::ZERO, 0);
    assert_eq!(lsp_session_count(), 0);

    let dir = std::env::temp_dir().join(format!(
        "mcp_studio_lsp_reap_{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let mock_script = dir.join("mock_lsp.py");
    let log_path = dir.join("events.log");
    write_mock_lsp_script(&mock_script, &log_path);

    let total = MAX_POOLED_LSP_SESSIONS + 1;
    for i in 0..total {
        let proj = dir.join(format!("p{i}"));
        fs::create_dir_all(&proj).unwrap();
        let lsp = LspSidecarSource::new(&proj)
            .with_file_path("src/lib.rs")
            .with_binary("python3")
            .with_args([mock_script.to_string_lossy().to_string()]);
        assert!(lsp.list_symbols("fn a() {}").unwrap().is_empty());
    }

    // Pool cap enforced; the 1 overflow session received graceful shutdown/exit.
    assert_eq!(lsp_session_count(), MAX_POOLED_LSP_SESSIONS);
    let mid_events = fs::read_to_string(&log_path).unwrap_or_default();
    assert_eq!(mid_events.lines().filter(|l| *l == "shutdown").count(), 1);
    assert_eq!(mid_events.lines().filter(|l| *l == "exit").count(), 1);

    // Trim down to 1 session.
    assert_eq!(
        reap_lsp_sessions(Duration::from_secs(DEFAULT_LSP_IDLE_TTL_SECS), 1),
        MAX_POOLED_LSP_SESSIONS - 1
    );
    assert_eq!(lsp_session_count(), 1);

    // Reap the final session with zero TTL/cap.
    assert_eq!(reap_lsp_sessions(Duration::ZERO, 0), 1);
    assert_eq!(lsp_session_count(), 0);

    let all_events = fs::read_to_string(&log_path).unwrap_or_default();
    assert_eq!(
        all_events.lines().filter(|l| *l == "shutdown").count(),
        total
    );
    assert_eq!(all_events.lines().filter(|l| *l == "exit").count(), total);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn t_sh_7_diagnostics_isolated_per_uri_and_did_close_on_evict() {
    let _guard = pool_test_lock();
    reap_lsp_sessions(Duration::ZERO, 0);

    let dir = std::env::temp_dir().join(format!(
        "mcp_studio_lsp_tsh7_iso_{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(dir.join("src")).unwrap();
    let file_a = dir.join("src/a.rs");
    let file_b = dir.join("src/b.rs");
    fs::write(&file_a, "fn a() {}\n").unwrap();
    fs::write(&file_b, "fn b() {}\n").unwrap();
    let uri_a = path_to_file_uri(&file_a);
    let uri_b = path_to_file_uri(&file_b);

    let mock_script = dir.join("mock_iso.py");
    let log_path = dir.join("events.log");
    let log_lit = serde_json::to_string(&log_path.to_string_lossy().into_owned()).unwrap();
    let uri_a_lit = serde_json::to_string(&uri_a).unwrap();
    let script = format!(
        r#"#!/usr/bin/env python3
import sys, json

LOG_PATH = {log_lit}
FOREIGN_URI = {uri_a_lit}

def log_event(line):
    with open(LOG_PATH, "a", encoding="utf-8") as lf:
        lf.write(line + "\n")

def read_msg():
    headers = {{}}
    while True:
        line = sys.stdin.readline()
        if not line:
            return None
        line = line.strip()
        if not line:
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    length = int(headers.get("content-length", "0"))
    if length <= 0:
        return None
    return json.loads(sys.stdin.read(length))

def send_msg(obj):
    raw = json.dumps(obj).encode("utf-8")
    sys.stdout.buffer.write(f"Content-Length: {{len(raw)}}\r\n\r\n".encode("ascii") + raw)
    sys.stdout.buffer.flush()

def publish_diag(uri, msg, sev=1):
    send_msg({{
        "jsonrpc": "2.0",
        "method": "textDocument/publishDiagnostics",
        "params": {{
            "uri": uri,
            "diagnostics": [{{
                "range": {{"start": {{"line": 0, "character": 0}}, "end": {{"line": 0, "character": 1}}}},
                "severity": sev,
                "message": msg,
            }}]
        }}
    }})

while True:
    msg = read_msg()
    if msg is None:
        break
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        send_msg({{
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {{
                "capabilities": {{
                    "textDocumentSync": {{"openClose": True, "change": 2}},
                    "documentSymbolProvider": True,
                    "definitionProvider": True,
                    "referencesProvider": True,
                    "hoverProvider": False,
                    "renameProvider": {{"prepareProvider": True}}
                }}
            }}
        }})
    elif method == "textDocument/didOpen":
        uri = msg["params"]["textDocument"]["uri"]
        log_event(f"didOpen:{{uri}}")
        if uri != FOREIGN_URI:
            publish_diag(FOREIGN_URI, "foreign leak", sev=1)
        publish_diag(uri, f"diag:{{uri}}", sev=2)
    elif method == "textDocument/didChange":
        uri = msg["params"]["textDocument"]["uri"]
        log_event(f"didChange:{{uri}}")
        publish_diag(FOREIGN_URI, "foreign leak on change", sev=1)
        publish_diag(uri, f"diag-change:{{uri}}", sev=2)
    elif method == "textDocument/documentSymbol":
        send_msg({{"jsonrpc": "2.0", "id": req_id, "result": []}})
    elif method == "textDocument/didClose":
        uri = msg["params"]["textDocument"]["uri"]
        log_event(f"didClose:{{uri}}")
    elif method == "shutdown":
        log_event("shutdown")
        send_msg({{"jsonrpc": "2.0", "id": req_id, "result": None}})
    elif method == "exit":
        log_event("exit")
        break
"#
    );
    fs::write(&mock_script, script).unwrap();

    let lsp_a = LspSidecarSource::new(&dir)
        .with_file_path("src/a.rs")
        .with_binary("python3")
        .with_args([mock_script.to_string_lossy().to_string()]);
    let lsp_b = LspSidecarSource::new(&dir)
        .with_file_path("src/b.rs")
        .with_binary("python3")
        .with_args([mock_script.to_string_lossy().to_string()]);

    let (_, diags_a) = lsp_a
        .document_symbols_with_diagnostics("fn a() {}\n")
        .unwrap();
    assert_eq!(diags_a.len(), 1);
    assert_eq!(diags_a[0].message, format!("diag:{uri_a}"));

    // Querying b.rs must ignore foreign diagnostics published for a.rs.
    let (_, diags_b) = lsp_b
        .document_symbols_with_diagnostics("fn b() {}\n")
        .unwrap();
    assert_eq!(diags_b.len(), 1);
    assert_eq!(diags_b[0].message, format!("diag:{uri_b}"));

    // Overlay drain on b.rs after didChange must also ignore foreign a.rs leak.
    let overlay_b = lsp_b
        .check_overlay_diagnostics("fn b() { let _ = 1; }\n", Duration::from_millis(500))
        .unwrap();
    assert_eq!(overlay_b.len(), 1);
    assert_eq!(overlay_b[0].message, format!("diag-change:{uri_b}"));

    assert_eq!(reap_lsp_sessions(Duration::ZERO, 0), 1);
    let events: Vec<String> = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert!(events.contains(&format!("didOpen:{uri_a}")), "{events:?}");
    assert!(events.contains(&format!("didOpen:{uri_b}")), "{events:?}");
    assert!(events.contains(&format!("didChange:{uri_b}")), "{events:?}");
    assert!(events.contains(&format!("didClose:{uri_a}")), "{events:?}");
    assert!(events.contains(&format!("didClose:{uri_b}")), "{events:?}");
    let close_pos = events
        .iter()
        .position(|e| e.starts_with("didClose:"))
        .unwrap();
    let shut_pos = events.iter().position(|e| e == "shutdown").unwrap();
    assert!(
        close_pos < shut_pos,
        "didClose must precede shutdown: {events:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn t_sh_7_server_initiated_requests_and_capabilities_parsing() {
    // Unit checks on capability parsing across integer, object, and omitted forms.
    let caps_default = parse_server_capabilities(&json!({ "capabilities": {} }));
    assert_eq!(caps_default.text_document_sync, LspTextDocumentSync::Full);
    assert!(caps_default.open_close);
    assert!(!caps_default.definition_provider);

    let caps_none = parse_server_capabilities(&json!({
        "capabilities": { "textDocumentSync": 0 }
    }));
    assert_eq!(caps_none.text_document_sync, LspTextDocumentSync::None);
    assert!(!caps_none.open_close);

    let caps_obj = parse_server_capabilities(&json!({
        "capabilities": {
            "textDocumentSync": { "openClose": true, "change": 2 },
            "documentSymbolProvider": { "label": "rust" },
            "definitionProvider": true,
            "referencesProvider": { "workDoneProgress": true },
            "hoverProvider": false,
            "renameProvider": { "prepareProvider": true }
        }
    }));
    assert_eq!(
        caps_obj.text_document_sync,
        LspTextDocumentSync::Incremental
    );
    assert!(caps_obj.open_close);
    assert!(caps_obj.document_symbol_provider);
    assert!(caps_obj.definition_provider);
    assert!(caps_obj.references_provider);
    assert!(!caps_obj.hover_provider);
    assert!(caps_obj.rename_provider);
    assert!(caps_obj.prepare_rename_provider);
    assert!(!caps_obj.workspace_symbol_provider);
    assert!(!caps_obj.document_formatting_provider);
    assert!(!caps_obj.document_range_formatting_provider);

    let caps_no_oc = parse_server_capabilities(&json!({
        "capabilities": {
            "textDocumentSync": { "openClose": false, "change": 0 }
        }
    }));
    assert_eq!(caps_no_oc.text_document_sync, LspTextDocumentSync::None);
    assert!(!caps_no_oc.open_close);

    let _guard = pool_test_lock();
    reap_lsp_sessions(Duration::ZERO, 0);

    let dir = std::env::temp_dir().join(format!(
        "mcp_studio_lsp_tsh7_srvreq_{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(dir.join("src")).unwrap();
    let mock_script = dir.join("mock_srvreq.py");
    let log_path = dir.join("events.log");
    let log_lit = serde_json::to_string(&log_path.to_string_lossy().into_owned()).unwrap();
    let script = format!(
        r#"#!/usr/bin/env python3
import sys, json

LOG_PATH = {log_lit}

def log_event(obj):
    with open(LOG_PATH, "a", encoding="utf-8") as lf:
        lf.write(json.dumps(obj) + "\n")

def read_msg():
    headers = {{}}
    while True:
        line = sys.stdin.readline()
        if not line:
            return None
        line = line.strip()
        if not line:
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    length = int(headers.get("content-length", "0"))
    if length <= 0:
        return None
    return json.loads(sys.stdin.read(length))

def send_msg(obj):
    raw = json.dumps(obj).encode("utf-8")
    sys.stdout.buffer.write(f"Content-Length: {{len(raw)}}\r\n\r\n".encode("ascii") + raw)
    sys.stdout.buffer.flush()

doc_uri = ""
while True:
    msg = read_msg()
    if msg is None:
        break
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        # Intentionally collide server request id=1 with client's initialize id=1.
        send_msg({{"jsonrpc": "2.0", "id": 1, "method": "workspace/configuration", "params": {{"items": [{{"section": "rust-analyzer"}}]}}}})
        r1 = read_msg()
        log_event({{"kind": "cfg1", "msg": r1}})
        send_msg({{"jsonrpc": "2.0", "id": 2, "method": "workspace/configuration", "params": {{"items": [{{"section": "a"}}, {{"section": "b"}}]}}}})
        r2 = read_msg()
        log_event({{"kind": "cfg2", "msg": r2}})
        send_msg({{"jsonrpc": "2.0", "id": 3, "method": "window/workDoneProgress/create", "params": {{"token": "t"}}}})
        r3 = read_msg()
        log_event({{"kind": "progress", "msg": r3}})
        send_msg({{"jsonrpc": "2.0", "id": 4, "method": "client/registerCapability", "params": {{"registrations": []}}}})
        r4 = read_msg()
        log_event({{"kind": "reg", "msg": r4}})
        send_msg({{"jsonrpc": "2.0", "id": 5, "method": "window/showMessageRequest", "params": {{"type": 3, "message": "hi"}}}})
        r5 = read_msg()
        log_event({{"kind": "unsupported", "msg": r5}})
        send_msg({{
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {{
                "capabilities": {{
                    "textDocumentSync": {{"openClose": True, "change": 1}},
                    "documentSymbolProvider": True
                }}
            }}
        }})
    elif method == "textDocument/didOpen":
        doc_uri = msg["params"]["textDocument"]["uri"]
    elif method == "textDocument/didChange":
        # Exercise server-initiated request handling inside drain_diagnostics_until.
        send_msg({{"jsonrpc": "2.0", "id": 99, "method": "workspace/configuration", "params": {{"items": []}}}})
        r99 = read_msg()
        log_event({{"kind": "drain_cfg", "msg": r99}})
        send_msg({{
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {{
                "uri": doc_uri,
                "diagnostics": [{{
                    "range": {{"start": {{"line": 0, "character": 0}}, "end": {{"line": 0, "character": 1}}}},
                    "severity": 3,
                    "message": "after-cfg"
                }}]
            }}
        }})
    elif method == "textDocument/documentSymbol":
        send_msg({{"jsonrpc": "2.0", "id": req_id, "result": []}})
    elif method == "shutdown":
        send_msg({{"jsonrpc": "2.0", "id": req_id, "result": None}})
    elif method == "exit":
        break
"#
    );
    fs::write(&mock_script, script).unwrap();

    let lsp = LspSidecarSource::new(&dir)
        .with_file_path("src/lib.rs")
        .with_binary("python3")
        .with_args([mock_script.to_string_lossy().to_string()]);
    assert!(lsp.list_symbols("fn a() {}").unwrap().is_empty());
    let diags = lsp
        .check_overlay_diagnostics("fn a() {}\n", Duration::from_millis(500))
        .unwrap();
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].message, "after-cfg");
    reap_lsp_sessions(Duration::ZERO, 0);

    let entries: Vec<Value> = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let find = |k: &str| entries.iter().find(|e| e["kind"] == k).unwrap()["msg"].clone();
    assert_eq!(find("cfg1")["id"], 1);
    assert_eq!(find("cfg1")["result"], json!([null]));
    assert_eq!(find("cfg2")["id"], 2);
    assert_eq!(find("cfg2")["result"], json!([null, null]));
    assert_eq!(find("progress")["id"], 3);
    assert_eq!(find("progress")["result"], Value::Null);
    assert_eq!(find("reg")["id"], 4);
    assert_eq!(find("reg")["result"], Value::Null);
    assert_eq!(find("unsupported")["id"], 5);
    assert_eq!(find("unsupported")["error"]["code"], -32601);
    assert_eq!(find("drain_cfg")["id"], 99);
    assert_eq!(find("drain_cfg")["result"], json!([null]));

    // Verify `textDocumentSync: 0` skips didOpen/didChange/didClose notifications.
    let no_sync_script = dir.join("mock_nosync.py");
    let no_sync_log = dir.join("nosync.log");
    let ns_log_lit = serde_json::to_string(&no_sync_log.to_string_lossy().into_owned()).unwrap();
    fs::write(
        &no_sync_script,
        format!(
            r#"#!/usr/bin/env python3
import sys, json
LOG_PATH = {ns_log_lit}
def log_event(m):
    with open(LOG_PATH, "a", encoding="utf-8") as lf:
        lf.write(m + "\n")
def read_msg():
    headers = {{}}
    while True:
        line = sys.stdin.readline()
        if not line: return None
        line = line.strip()
        if not line: break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    length = int(headers.get("content-length", "0"))
    return json.loads(sys.stdin.read(length)) if length > 0 else None
def send_msg(obj):
    raw = json.dumps(obj).encode("utf-8")
    sys.stdout.buffer.write(f"Content-Length: {{len(raw)}}\r\n\r\n".encode("ascii") + raw)
    sys.stdout.buffer.flush()
while True:
    msg = read_msg()
    if msg is None: break
    method, req_id = msg.get("method"), msg.get("id")
    log_event(str(method))
    if method == "initialize":
        send_msg({{"jsonrpc": "2.0", "id": req_id, "result": {{"capabilities": {{"textDocumentSync": 0, "documentSymbolProvider": True}}}}}})
    elif method == "textDocument/documentSymbol":
        send_msg({{"jsonrpc": "2.0", "id": req_id, "result": []}})
    elif method == "shutdown":
        send_msg({{"jsonrpc": "2.0", "id": req_id, "result": None}})
    elif method == "exit":
        break
"#
        ),
    )
    .unwrap();
    let lsp_ns = LspSidecarSource::new(&dir)
        .with_file_path("src/ns.rs")
        .with_binary("python3")
        .with_args([no_sync_script.to_string_lossy().to_string()]);
    assert!(lsp_ns.list_symbols("fn x() {}").unwrap().is_empty());
    assert!(
        lsp_ns
            .list_symbols("fn x() { let a = 1; }")
            .unwrap()
            .is_empty()
    );
    reap_lsp_sessions(Duration::ZERO, 0);
    let ns_events = fs::read_to_string(&no_sync_log).unwrap();
    assert!(!ns_events.contains("textDocument/didOpen"), "{ns_events}");
    assert!(!ns_events.contains("textDocument/didChange"), "{ns_events}");
    assert!(!ns_events.contains("textDocument/didClose"), "{ns_events}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn t_sh_7_stderr_ring_tail_bounded_and_surfaced_on_crash_and_timeout() {
    // Unit check on ring buffer cap and UTF-8 leading continuation trim.
    let mut buf = VecDeque::new();
    append_stderr_tail(&mut buf, b"EARLY", MAX_LSP_STDERR_BYTES);
    append_stderr_tail(&mut buf, "🚀".as_bytes(), MAX_LSP_STDERR_BYTES);
    append_stderr_tail(
        &mut buf,
        &vec![b'x'; MAX_LSP_STDERR_BYTES + 10],
        MAX_LSP_STDERR_BYTES,
    );
    assert_eq!(buf.len(), MAX_LSP_STDERR_BYTES);
    assert!(!decode_stderr_tail(&buf).contains("EARLY"));

    let mut split_buf = VecDeque::new();
    append_stderr_tail(&mut split_buf, "a🚀tail".as_bytes(), 7);
    assert_eq!(decode_stderr_tail(&split_buf), "tail");

    let _guard = pool_test_lock();
    reap_lsp_sessions(Duration::ZERO, 0);

    let dir = std::env::temp_dir().join(format!(
        "mcp_studio_lsp_tsh7_stderr_{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();

    let crash_script = dir.join("mock_crash.py");
    fs::write(
        &crash_script,
        r#"#!/usr/bin/env python3
import sys
sys.stderr.write("EARLY_MARKER " + ("A" * 8192) + " CRASH_TAIL_MARKER\n")
sys.stderr.flush()
sys.exit(1)
"#,
    )
    .unwrap();
    let crash_lsp = LspSidecarSource::new(&dir)
        .with_file_path("src/lib.rs")
        .with_binary("python3")
        .with_args([crash_script.to_string_lossy().to_string()])
        .with_timeout(Duration::from_secs(2));
    let crash_err = crash_lsp.list_symbols("fn a() {}").unwrap_err();
    let crash_msg = crash_err.to_string();
    assert!(crash_msg.contains("CRASH_TAIL_MARKER"), "{crash_msg}");
    assert!(!crash_msg.contains("EARLY_MARKER"), "{crash_msg}");
    assert!(
        crash_msg.len() <= MAX_LSP_STDERR_BYTES + 256,
        "len={}",
        crash_msg.len()
    );

    let timeout_script = dir.join("mock_timeout.py");
    fs::write(
        &timeout_script,
        r#"#!/usr/bin/env python3
import sys, time
sys.stderr.write("TIMEOUT_STDERR_MARKER\n")
sys.stderr.flush()
time.sleep(5)
"#,
    )
    .unwrap();
    let timeout_lsp = LspSidecarSource::new(&dir)
        .with_file_path("src/lib.rs")
        .with_binary("python3")
        .with_args([timeout_script.to_string_lossy().to_string()])
        .with_timeout(Duration::from_millis(200));
    let timeout_err = timeout_lsp.list_symbols("fn a() {}").unwrap_err();
    let timeout_msg = timeout_err.to_string();
    assert!(timeout_msg.contains("timed out"), "{timeout_msg}");
    assert!(
        timeout_msg.contains("TIMEOUT_STDERR_MARKER"),
        "{timeout_msg}"
    );

    reap_lsp_sessions(Duration::ZERO, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn t_sh_8_definition_selection_range_visibility_and_symbol_kind() {
    // 1. Visibility rules across Go, Rust, TypeScript, and Python.
    assert!(infer_symbol_visibility(
        "Exported",
        "func Exported() {}",
        AstLanguage::Go
    ));
    assert!(!infer_symbol_visibility(
        "unexported",
        "func unexported() {}",
        AstLanguage::Go
    ));
    assert!(infer_symbol_visibility(
        "Svc::Run",
        "func (s *Svc) Run() {}",
        AstLanguage::Go
    ));
    assert!(!infer_symbol_visibility(
        "Svc::run",
        "func (s *Svc) run() {}",
        AstLanguage::Go
    ));

    assert!(infer_symbol_visibility(
        "run",
        "pub fn run() {}",
        AstLanguage::Rust
    ));
    assert!(infer_symbol_visibility(
        "inner",
        "pub(crate) fn inner() {}",
        AstLanguage::Rust
    ));
    assert!(!infer_symbol_visibility(
        "helper",
        "fn helper() {}",
        AstLanguage::Rust
    ));

    assert!(infer_symbol_visibility(
        "Service",
        "export class Service {}",
        AstLanguage::TypeScript
    ));
    assert!(!infer_symbol_visibility(
        "secret",
        "private secret() {}",
        AstLanguage::TypeScript
    ));
    assert!(!infer_symbol_visibility(
        "guard",
        "protected guard() {}",
        AstLanguage::TypeScript
    ));
    assert!(infer_symbol_visibility(
        "open",
        "open() {}",
        AstLanguage::TypeScript
    ));

    assert!(infer_symbol_visibility(
        "public_fn",
        "def public_fn(): pass",
        AstLanguage::Python
    ));
    assert!(!infer_symbol_visibility(
        "_priv",
        "def _priv(): pass",
        AstLanguage::Python
    ));

    // 2. SymbolKind mapping stays aligned with the 5-kind ticket_contracts contract.
    assert_eq!(map_lsp_symbol_kind(12), Some(SymbolKind::Function));
    assert_eq!(map_lsp_symbol_kind(6), Some(SymbolKind::Function));
    assert_eq!(map_lsp_symbol_kind(9), Some(SymbolKind::Function));
    assert_eq!(map_lsp_symbol_kind(5), Some(SymbolKind::Struct));
    assert_eq!(map_lsp_symbol_kind(23), Some(SymbolKind::Struct));
    assert_eq!(map_lsp_symbol_kind(10), Some(SymbolKind::Enum));
    assert_eq!(map_lsp_symbol_kind(11), Some(SymbolKind::Trait));
    assert_eq!(map_lsp_symbol_kind(2), Some(SymbolKind::Module));
    for unmapped in [7, 8, 13, 14, 26] {
        assert_eq!(map_lsp_symbol_kind(unmapped), None);
    }

    // 3. `parse_definition_range` prefers `targetSelectionRange` / `selectionRange` and ignores foreign URIs.
    let src = "pub fn target() {
    let x = 1;
}
";
    let loc_link = json!([{
        "targetUri": "file:///repo/src/lib.rs",
        "targetRange": { "start": { "line": 0, "character": 0 }, "end": { "line": 2, "character": 1 } },
        "targetSelectionRange": { "start": { "line": 0, "character": 7 }, "end": { "line": 0, "character": 13 } }
    }]);
    let r = parse_definition_range(&loc_link, src, "file:///repo/src/lib.rs").unwrap();
    assert_eq!(r.start.row, 0);
    assert_eq!(r.start.column, 7);
    assert_eq!(&src[r.start_byte..r.end_byte], "target");
    assert!(parse_definition_range(&loc_link, src, "file:///repo/src/other.rs").is_none());

    // 4. End-to-end `find_definition` uses `textDocument/definition` and falls back to `documentSymbol`.
    let _guard = pool_test_lock();
    reap_lsp_sessions(Duration::ZERO, 0);

    let dir = std::env::temp_dir().join(format!(
        "mcp_studio_lsp_tsh8_def_{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(dir.join("src")).unwrap();
    let mock_script = dir.join("mock_def.py");
    let log_path = dir.join("events.log");
    let log_lit = serde_json::to_string(&log_path.to_string_lossy().into_owned()).unwrap();
    fs::write(
        &mock_script,
        format!(
            r#"#!/usr/bin/env python3
import sys, json

LOG_PATH = {log_lit}

def log_event(m):
    with open(LOG_PATH, "a", encoding="utf-8") as lf:
        lf.write(m + "\n")

def read_msg():
    headers = {{}}
    while True:
        line = sys.stdin.readline()
        if not line: return None
        line = line.strip()
        if not line: break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    length = int(headers.get("content-length", "0"))
    return json.loads(sys.stdin.read(length)) if length > 0 else None

def send_msg(obj):
    raw = json.dumps(obj).encode("utf-8")
    sys.stdout.buffer.write(f"Content-Length: {{len(raw)}}\r\n\r\n".encode("ascii") + raw)
    sys.stdout.buffer.flush()

doc_uri = ""
while True:
    msg = read_msg()
    if msg is None: break
    method, req_id = msg.get("method"), msg.get("id")
    if method == "initialize":
        send_msg({{
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {{
                "capabilities": {{
                    "textDocumentSync": 1,
                    "documentSymbolProvider": True,
                    "definitionProvider": True
                }}
            }}
        }})
    elif method == "textDocument/didOpen":
        doc_uri = msg["params"]["textDocument"]["uri"]
    elif method == "textDocument/definition":
        log_event("definition")
        line = msg["params"]["position"]["line"]
        if line == 0:
            send_msg({{
                "jsonrpc": "2.0",
                "id": req_id,
                "result": [{{
                    "targetUri": doc_uri,
                    "targetRange": {{"start": {{"line": 0, "character": 0}}, "end": {{"line": 0, "character": 18}}}},
                    "targetSelectionRange": {{"start": {{"line": 0, "character": 5}}, "end": {{"line": 0, "character": 13}}}}
                }}]
            }})
        else:
            send_msg({{"jsonrpc": "2.0", "id": req_id, "result": None}})
    elif method == "textDocument/documentSymbol":
        log_event("documentSymbol")
        send_msg({{
            "jsonrpc": "2.0",
            "id": req_id,
            "result": [
                {{
                    "name": "Exported",
                    "kind": 12,
                    "range": {{"start": {{"line": 0, "character": 0}}, "end": {{"line": 0, "character": 18}}}},
                    "selectionRange": {{"start": {{"line": 0, "character": 5}}, "end": {{"line": 0, "character": 13}}}}
                }},
                {{
                    "name": "local",
                    "kind": 12,
                    "range": {{"start": {{"line": 1, "character": 0}}, "end": {{"line": 1, "character": 15}}}},
                    "selectionRange": {{"start": {{"line": 1, "character": 5}}, "end": {{"line": 1, "character": 10}}}}
                }}
            ]
        }})
    elif method == "shutdown":
        send_msg({{"jsonrpc": "2.0", "id": req_id, "result": None}})
    elif method == "exit":
        break
"#
        ),
    )
    .unwrap();

    let go_src = r"func Exported() {}
func local() {}
";
    let lsp = LspSidecarSource::new(&dir)
        .with_file_path("src/main.go")
        .with_binary("python3")
        .with_args([mock_script.to_string_lossy().to_string()]);

    let sym_exp = lsp.find_definition(go_src, "Exported").unwrap().unwrap();
    assert_eq!(sym_exp.name, "Exported");
    assert!(sym_exp.is_public);
    assert_eq!(sym_exp.kind, SymbolKind::Function);

    let sym_loc = lsp.find_definition(go_src, "local").unwrap().unwrap();
    assert_eq!(sym_loc.name, "local");
    assert!(!sym_loc.is_public);

    let events = fs::read_to_string(&log_path).unwrap();
    assert!(events.contains("definition"), "{events}");
    assert!(events.contains("documentSymbol"), "{events}");

    reap_lsp_sessions(Duration::ZERO, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn t_sh_9_separate_init_and_warm_timeouts_and_warm_check() {
    // 1. Default constants separate cold-start initialize vs warm request timeouts.
    let default_lsp = LspSidecarSource::new(".");
    assert_eq!(
        default_lsp.init_timeout(),
        Duration::from_millis(DEFAULT_LSP_INIT_TIMEOUT_MS)
    );
    assert_eq!(
        default_lsp.timeout(),
        Duration::from_millis(DEFAULT_LSP_TIMEOUT_MS)
    );
    assert!(default_lsp.init_timeout() > default_lsp.timeout());

    // Setting warm timeout alone caps init timeout too (back-compat for tight budgets).
    let tight = LspSidecarSource::new(".").with_timeout(Duration::from_millis(250));
    assert_eq!(tight.timeout(), Duration::from_millis(250));
    assert_eq!(tight.init_timeout(), Duration::from_millis(250));

    // Setting init timeout independently keeps both distinct regardless of builder order.
    let split_a = LspSidecarSource::new(".")
        .with_timeout(Duration::from_millis(200))
        .with_init_timeout(Duration::from_millis(1_500));
    assert_eq!(split_a.timeout(), Duration::from_millis(200));
    assert_eq!(split_a.init_timeout(), Duration::from_millis(1_500));

    let split_b = LspSidecarSource::new(".")
        .with_init_timeout(Duration::from_millis(1_500))
        .with_timeout(Duration::from_millis(200));
    assert_eq!(split_b.timeout(), Duration::from_millis(200));
    assert_eq!(split_b.init_timeout(), Duration::from_millis(1_500));

    // 2. Runtime behavior: cold-start sleeps 350ms (> 180ms warm timeout, < 1500ms init timeout),
    //    warm request succeeds fast, and a slow warm request times out at the warm timeout.
    let _guard = pool_test_lock();
    reap_lsp_sessions(Duration::ZERO, 0);

    let dir = std::env::temp_dir().join(format!(
        "mcp_studio_lsp_tsh9_to_{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(dir.join("src")).unwrap();
    let mock_script = dir.join("mock_split_timeout.py");
    let lines = [
        "#!/usr/bin/env python3",
        "import sys, json, time",
        "def read_msg():",
        "    headers = {}",
        "    while True:",
        "        line = sys.stdin.readline()",
        "        if not line: return None",
        "        line = line.strip()",
        "        if not line: break",
        "        if ':' in line:",
        "            k, v = line.split(':', 1)",
        "            headers[k.strip().lower()] = v.strip()",
        "    n = int(headers.get('content-length', '0'))",
        "    return json.loads(sys.stdin.read(n)) if n > 0 else None",
        "def send_msg(obj):",
        "    raw = json.dumps(obj).encode('utf-8')",
        "    hdr = ('Content-Length: ' + str(len(raw))).encode('ascii') + b'\\r\\n\\r\\n'",
        "    sys.stdout.buffer.write(hdr + raw)",
        "    sys.stdout.buffer.flush()",
        "slow_warm = False",
        "while True:",
        "    msg = read_msg()",
        "    if msg is None: break",
        "    method, req_id = msg.get('method'), msg.get('id')",
        "    if method == 'initialize':",
        "        time.sleep(0.35)",
        "        send_msg({'jsonrpc': '2.0', 'id': req_id, 'result': {'capabilities': {'textDocumentSync': 1, 'documentSymbolProvider': True}}})",
        "    elif method == 'textDocument/didChange':",
        "        changes = msg.get('params', {}).get('contentChanges', [])",
        "        if changes and 'SLOW_WARM' in changes[0].get('text', ''):",
        "            slow_warm = True",
        "    elif method == 'textDocument/documentSymbol':",
        "        if slow_warm: time.sleep(0.45)",
        "        send_msg({'jsonrpc': '2.0', 'id': req_id, 'result': []})",
        "    elif method == 'shutdown':",
        "        send_msg({'jsonrpc': '2.0', 'id': req_id, 'result': None})",
        "    elif method == 'exit':",
        "        break",
    ];
    fs::write(&mock_script, lines.join("\n")).unwrap();

    let lsp = LspSidecarSource::new(&dir)
        .with_file_path("src/lib.rs")
        .with_binary("python3")
        .with_args([mock_script.to_string_lossy().to_string()])
        .with_init_timeout(Duration::from_millis(1_500))
        .with_timeout(Duration::from_millis(180));

    assert!(!lsp.is_session_warm());
    assert!(
        lsp.list_symbols(
            "fn ok() {}
"
        )
        .unwrap()
        .is_empty()
    );
    assert!(lsp.is_session_warm());

    let warm_err = lsp
        .list_symbols(
            "fn SLOW_WARM() {}
",
        )
        .unwrap_err();
    let warm_msg = warm_err.to_string();
    assert!(warm_msg.contains("timed out after 180ms"), "{warm_msg}");
    assert!(!lsp.is_session_warm());

    reap_lsp_sessions(Duration::ZERO, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn t_sh_10_doc_hashes_pull_diagnostics_refresh_and_content_modified_retry() {
    // 1. Capability parsing for LSP 3.17 `diagnosticProvider`.
    let caps_diag = parse_server_capabilities(&json!({
        "capabilities": {
            "diagnosticProvider": {
                "identifier": "rust-analyzer",
                "interFileDependencies": true,
                "workspaceDiagnostics": false
            }
        }
    }));
    assert!(caps_diag.diagnostic_provider);
    assert!(!parse_server_capabilities(&json!({ "capabilities": {} })).diagnostic_provider);

    // 2. Pull diagnostic report parsing (`full` vs `unchanged`).
    let full_report = json!({
        "kind": "full",
        "items": [{
            "range": { "start": { "line": 1, "character": 4 }, "end": { "line": 1, "character": 8 } },
            "severity": 1,
            "code": "E0308",
            "message": "mismatched types"
        }]
    });
    let full_items = parse_diagnostic_report(&full_report).unwrap();
    assert_eq!(full_items.len(), 1);
    assert_eq!(full_items[0].severity, "error");
    assert_eq!(full_items[0].code.as_deref(), Some("E0308"));
    assert_eq!(full_items[0].line, 2);
    assert_eq!(full_items[0].column, 5);
    assert!(parse_diagnostic_report(&json!({ "kind": "unchanged" })).is_none());

    // 3. End-to-end mock LSP exercising:
    //    - `workspace/diagnostic/refresh` -> `result: null`
    //    - `doc_hashes` skips redundant `didChange` on identical source
    //    - `textDocument/diagnostic` retries `-32802` when `retriggerRequest: true`
    //    - `textDocument/diagnostic` fails fast on `-32802` when `retriggerRequest: false`
    //    - `textDocument/documentSymbol` retries `-32801` (`ContentModified`) with monotonic IDs
    let _guard = pool_test_lock();
    reap_lsp_sessions(Duration::ZERO, 0);

    let dir = std::env::temp_dir().join(format!(
        "mcp_studio_lsp_tsh10_{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(dir.join("src")).unwrap();
    let mock_script = dir.join("mock_pull_retry.py");
    let log_path = dir.join("events.log");
    let log_lit = serde_json::to_string(&log_path.to_string_lossy().into_owned()).unwrap();
    let header = format!(
        "#!/usr/bin/env python3
import sys, json
LOG_PATH = {log_lit}
"
    );
    let lines = [
        "def log(obj):",
        "    with open(LOG_PATH, 'a', encoding='utf-8') as lf:",
        "        lf.write(json.dumps(obj) + '\\n')",
        "def read_msg():",
        "    headers = {}",
        "    while True:",
        "        line = sys.stdin.readline()",
        "        if not line: return None",
        "        line = line.strip()",
        "        if not line: break",
        "        if ':' in line:",
        "            k, v = line.split(':', 1)",
        "            headers[k.strip().lower()] = v.strip()",
        "    n = int(headers.get('content-length', '0'))",
        "    return json.loads(sys.stdin.read(n)) if n > 0 else None",
        "def send_msg(obj):",
        "    raw = json.dumps(obj).encode('utf-8')",
        "    hdr = ('Content-Length: ' + str(len(raw))).encode('ascii') + b'\\r\\n\\r\\n'",
        "    sys.stdout.buffer.write(hdr + raw)",
        "    sys.stdout.buffer.flush()",
        "sym_calls = 0",
        "diag_calls = 0",
        "current_text = ''",
        "while True:",
        "    msg = read_msg()",
        "    if msg is None: break",
        "    method, req_id = msg.get('method'), msg.get('id')",
        "    if method == 'initialize':",
        "        send_msg({'jsonrpc': '2.0', 'id': 1, 'method': 'workspace/diagnostic/refresh', 'params': None})",
        "        ref_reply = read_msg()",
        "        log({'kind': 'refresh_reply', 'msg': ref_reply})",
        "        send_msg({'jsonrpc': '2.0', 'id': req_id, 'result': {'capabilities': {'textDocumentSync': 1, 'documentSymbolProvider': True, 'diagnosticProvider': {'identifier': 'mock', 'interFileDependencies': False, 'workspaceDiagnostics': False}}}})",
        "    elif method == 'textDocument/didOpen':",
        "        current_text = msg['params']['textDocument']['text']",
        "        log({'kind': 'didOpen', 'ver': msg['params']['textDocument']['version']})",
        "    elif method == 'textDocument/didChange':",
        "        current_text = msg['params']['contentChanges'][0]['text']",
        "        log({'kind': 'didChange', 'ver': msg['params']['textDocument']['version']})",
        "    elif method == 'textDocument/documentSymbol':",
        "        sym_calls += 1",
        "        log({'kind': 'docSym', 'id': req_id, 'attempt': sym_calls})",
        "        if sym_calls == 1:",
        "            send_msg({'jsonrpc': '2.0', 'id': req_id, 'error': {'code': -32801, 'message': 'content modified'}})",
        "        else:",
        "            send_msg({'jsonrpc': '2.0', 'id': req_id, 'result': []})",
        "    elif method == 'textDocument/diagnostic':",
        "        diag_calls += 1",
        "        log({'kind': 'diag', 'id': req_id, 'attempt': diag_calls})",
        "        if 'NON_RETRY_CANCEL' in current_text:",
        "            send_msg({'jsonrpc': '2.0', 'id': req_id, 'error': {'code': -32802, 'message': 'cancelled permanently', 'data': {'retriggerRequest': False}}})",
        "        elif diag_calls == 1:",
        "            send_msg({'jsonrpc': '2.0', 'id': req_id, 'error': {'code': -32802, 'message': 'server cancelled', 'data': {'retriggerRequest': True}}})",
        "        else:",
        "            items = [{'range': {'start': {'line': 0, 'character': 0}, 'end': {'line': 0, 'character': 3}}, 'severity': 1, 'code': 'E0308', 'message': 'bad type'}] if 'BROKEN' in current_text else []",
        "            send_msg({'jsonrpc': '2.0', 'id': req_id, 'result': {'kind': 'full', 'items': items}})",
        "    elif method == 'shutdown':",
        "        log({'kind': 'shutdown', 'id': req_id})",
        "        send_msg({'jsonrpc': '2.0', 'id': req_id, 'result': None})",
        "    elif method == 'exit':",
        "        break",
    ];
    fs::write(
        &mock_script,
        format!(
            "{header}{}",
            lines.join(
                "
"
            )
        ),
    )
    .unwrap();

    let lsp = LspSidecarSource::new(&dir)
        .with_file_path("src/lib.rs")
        .with_binary("python3")
        .with_args([mock_script.to_string_lossy().to_string()])
        .with_init_timeout(Duration::from_secs(2))
        .with_timeout(Duration::from_secs(2));

    // First call opens v1, retries `-32801` once, and succeeds.
    assert!(
        lsp.list_symbols(
            "pub fn ok() {}
"
        )
        .unwrap()
        .is_empty()
    );
    // Identical source skips `didChange`; pull diagnostics retries `-32802` (`retriggerRequest: true`).
    let clean_diags = lsp
        .check_overlay_diagnostics(
            "pub fn ok() {}
",
            Duration::from_secs(2),
        )
        .unwrap();
    assert!(clean_diags.is_empty());
    // Changed source sends `didChange` v2 and pulls `E0308`.
    let broken_diags = lsp
        .check_overlay_diagnostics(
            "pub fn BROKEN() {}
",
            Duration::from_secs(2),
        )
        .unwrap();
    assert_eq!(broken_diags.len(), 1);
    assert_eq!(broken_diags[0].code.as_deref(), Some("E0308"));
    // Same broken source skips redundant `didChange`.
    let broken_again = lsp
        .check_overlay_diagnostics(
            "pub fn BROKEN() {}
",
            Duration::from_secs(2),
        )
        .unwrap();
    assert_eq!(broken_again.len(), 1);
    // Non-retriggerable `-32802` fails closed without retrying.
    let cancel_err = lsp
        .check_overlay_diagnostics(
            "pub fn NON_RETRY_CANCEL() {}
",
            Duration::from_secs(2),
        )
        .unwrap_err();
    assert!(
        cancel_err.to_string().contains("cancelled permanently"),
        "{cancel_err}"
    );

    reap_lsp_sessions(Duration::ZERO, 0);

    let entries: Vec<Value> = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let refresh = entries
        .iter()
        .find(|e| e["kind"] == "refresh_reply")
        .unwrap();
    assert_eq!(refresh["msg"]["id"], 1);
    assert_eq!(refresh["msg"]["result"], Value::Null);

    assert_eq!(entries.iter().filter(|e| e["kind"] == "didOpen").count(), 1);
    // Only 2 didChanges: BROKEN and NON_RETRY_CANCEL (identical calls skipped).
    assert_eq!(
        entries.iter().filter(|e| e["kind"] == "didChange").count(),
        2
    );
    // docSym retried once (-32801).
    assert_eq!(entries.iter().filter(|e| e["kind"] == "docSym").count(), 2);
    // diag calls: 2 (retrigger + success for ok) + 1 (BROKEN) + 1 (BROKEN cached) + 1 (NON_RETRY_CANCEL no retry) = 5.
    assert_eq!(entries.iter().filter(|e| e["kind"] == "diag").count(), 5);

    // Verify all client request IDs were strictly monotonically increasing without collisions or +100_000 jumps.
    let req_ids: Vec<i64> = entries
        .iter()
        .filter(|e| matches!(e["kind"].as_str(), Some("docSym" | "diag" | "shutdown")))
        .map(|e| e["id"].as_i64().unwrap())
        .collect();
    assert_eq!(req_ids, vec![2, 3, 4, 5, 6, 7, 8, 9]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn t_sh_15_foundation_uri_caps_project_session_references_gate_and_hover() {
    // 1. Capabilities parsing across rename/prepareRename, workspace/symbol, and formatting.
    let caps_bool_rename = parse_server_capabilities(&json!({
        "capabilities": {
            "renameProvider": true,
            "workspaceSymbolProvider": { "resolveProvider": true },
            "documentFormattingProvider": true,
            "documentRangeFormattingProvider": { "workDoneProgress": false }
        }
    }));
    assert!(caps_bool_rename.rename_provider);
    assert!(!caps_bool_rename.prepare_rename_provider);
    assert!(caps_bool_rename.workspace_symbol_provider);
    assert!(caps_bool_rename.document_formatting_provider);
    assert!(caps_bool_rename.document_range_formatting_provider);

    let caps_prepare_false = parse_server_capabilities(&json!({
        "capabilities": {
            "renameProvider": { "prepareProvider": false }
        }
    }));
    assert!(caps_prepare_false.rename_provider);
    assert!(!caps_prepare_false.prepare_rename_provider);

    // 2. UTF-8 <-> UTF-16 position round-trip.
    let utf8_src = "let x = \"🚀\"; fn target() {}\n";
    let target_byte = utf8_src.find("target").unwrap();
    let pos = byte_offset_to_line_col_utf16(utf8_src, target_byte);
    assert_eq!(pos.row, 0);
    // "🚀" is 4 UTF-8 bytes but 2 UTF-16 code units.
    assert_eq!(pos.column, target_byte - 2);
    assert_eq!(
        line_col_to_byte_offset(utf8_src, pos.row, pos.column),
        target_byte
    );

    // 3. Hover response parsing across LSP 3.17 shapes.
    let md_hover = parse_hover_response(
        &json!({
            "contents": { "kind": "markdown", "value": "```rust\npub fn compute(x: i32) -> i32\n```\n" },
            "range": {
                "start": { "line": 0, "character": 17 },
                "end": { "line": 0, "character": 23 }
            }
        }),
        utf8_src,
    )
    .unwrap();
    assert!(md_hover.is_markdown);
    assert!(md_hover.contents.contains("pub fn compute"));
    assert_eq!(md_hover.range.unwrap().start.row, 0);

    let plain_hover = parse_hover_response(
        &json!({ "contents": { "kind": "plaintext", "value": "  fn plain()  " } }),
        utf8_src,
    )
    .unwrap();
    assert!(!plain_hover.is_markdown);
    assert_eq!(plain_hover.contents, "fn plain()");
    assert!(plain_hover.range.is_none());

    let bare_hover = parse_hover_response(&json!({ "contents": "doc line" }), utf8_src).unwrap();
    assert!(bare_hover.is_markdown);
    assert_eq!(bare_hover.contents, "doc line");

    let obj_marked = parse_hover_response(
        &json!({ "contents": { "language": "go", "value": "func Compute(x int) int" } }),
        utf8_src,
    )
    .unwrap();
    assert!(obj_marked.is_markdown);
    assert_eq!(obj_marked.contents, "```go\nfunc Compute(x int) int\n```");

    let arr_marked = parse_hover_response(
        &json!({
            "contents": [
                { "language": "rust", "value": "fn f()" },
                "   ",
                "Helper docs"
            ]
        }),
        utf8_src,
    )
    .unwrap();
    assert_eq!(arr_marked.contents, "```rust\nfn f()\n```\n\nHelper docs");

    assert!(parse_hover_response(&Value::Null, utf8_src).is_none());
    assert!(parse_hover_response(&json!({ "contents": [] }), utf8_src).is_none());
    assert!(
        parse_hover_response(
            &json!({ "contents": { "kind": "markdown", "value": "  " } }),
            utf8_src
        )
        .is_none()
    );

    // 4. URI percent-encoding/decoding & strict containment checks.
    let base_tmp = std::env::temp_dir().join(format!(
        "mcp_studio_lsp_tsh15_uri_{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj = base_tmp.join("my proj");
    let outside = base_tmp.join("outside.rs");
    let spaced_file = proj.join("src").join("hello world.rs");
    let hash_file = proj.join("src").join("a#1?2.rs");
    fs::create_dir_all(proj.join("src")).unwrap();
    fs::write(&spaced_file, "fn spaced() {}\n").unwrap();
    fs::write(&hash_file, "fn hashed() {}\n").unwrap();
    fs::write(&outside, "fn secret() {}\n").unwrap();

    let encoded_spaced = path_to_file_uri(&spaced_file);
    assert!(encoded_spaced.contains("my%20proj"), "{encoded_spaced}");
    assert!(
        encoded_spaced.contains("hello%20world.rs"),
        "{encoded_spaced}"
    );
    assert_eq!(
        file_uri_to_rel_path(&proj, &encoded_spaced).as_deref(),
        Some("src/hello world.rs")
    );
    let unencoded_spaced = encoded_spaced.replace("%20", " ");
    assert!(file_uris_equal(&encoded_spaced, &unencoded_spaced));
    let localhost_uri = encoded_spaced.replacen("file://", "file://localhost", 1);
    assert_eq!(
        file_uri_to_rel_path(&proj, &localhost_uri).as_deref(),
        Some("src/hello world.rs")
    );

    // Percent-encoded `#` and `?` in filename survive while trailing raw fragment is stripped.
    let encoded_hash = path_to_file_uri(&hash_file);
    assert!(encoded_hash.contains("a%231%3F2.rs"), "{encoded_hash}");
    assert_eq!(
        file_uri_to_rel_path(&proj, &format!("{encoded_hash}#L10")).as_deref(),
        Some("src/a#1?2.rs")
    );

    // Nonexistent overlay file inside a real project directory is allowed.
    let new_file_uri = path_to_file_uri(&proj.join("src").join("future_overlay.rs"));
    assert_eq!(
        file_uri_to_rel_path(&proj, &new_file_uri).as_deref(),
        Some("src/future_overlay.rs")
    );

    // Rejections: scheme, authority, malformed escapes, NUL, invalid UTF-8, traversal, root, outside.
    let proj_uri = path_to_file_uri(&proj);
    assert!(file_uri_to_rel_path(&proj, &proj_uri).is_none());
    assert!(file_uri_to_rel_path(&proj, "untitled:/src/a.rs").is_none());
    assert!(file_uri_to_rel_path(&proj, "custom-scheme://host/src/a.rs").is_none());
    assert!(file_uri_to_rel_path(&proj, "file://evil.example/tmp/a.rs").is_none());
    assert!(file_uri_to_rel_path(&proj, &format!("{proj_uri}/src/%2")).is_none());
    assert!(file_uri_to_rel_path(&proj, &format!("{proj_uri}/src/%ZZ.rs")).is_none());
    assert!(file_uri_to_rel_path(&proj, &format!("{proj_uri}/src/bad%00.rs")).is_none());
    assert!(file_uri_to_rel_path(&proj, &format!("{proj_uri}/src/%FF.rs")).is_none());
    assert!(
        file_uri_to_rel_path(&proj, &format!("{proj_uri}/src/../src/hello%20world.rs")).is_none()
    );
    assert!(file_uri_to_rel_path(&proj, &format!("{proj_uri}/src/%2E%2E/outside.rs")).is_none());
    assert!(file_uri_to_rel_path(&proj, &format!("{proj_uri}/src/..%5C..%5Cetc/passwd")).is_none());
    assert!(file_uri_to_rel_path(&proj, &path_to_file_uri(&outside)).is_none());

    #[cfg(unix)]
    {
        let escape_link = proj.join("src").join("escape_link.rs");
        std::os::unix::fs::symlink(&outside, &escape_link).unwrap();
        assert!(file_uri_to_rel_path(&proj, &path_to_file_uri(&escape_link)).is_none());

        let dangling_dir = proj.join("src").join("dangling_dir");
        std::os::unix::fs::symlink(base_tmp.join("nonexistent_outside_dir"), &dangling_dir)
            .unwrap();
        let raw_dangling = format!("{proj_uri}/src/dangling_dir/new.rs");
        assert!(file_uri_to_rel_path(&proj, &raw_dangling).is_none());
    }

    // 5. Mock LSP checks: `with_warm_project_session` (no didOpen), capability gating on
    //    `references_provider`/`hover_provider`, and full `hover` + UTF-16 position flow.
    let _guard = pool_test_lock();
    reap_lsp_sessions(Duration::ZERO, 0);

    let log_gated = base_tmp.join("gated.jsonl");
    let log_gated_lit = serde_json::to_string(&log_gated.to_string_lossy().into_owned()).unwrap();
    let mock_gated = base_tmp.join("mock_gated.py");
    fs::write(
        &mock_gated,
        [
            "#!/usr/bin/env python3",
            "import sys, json",
            &format!("LOG_PATH = {log_gated_lit}"),
            "def log(ev):",
            "    with open(LOG_PATH, 'a', encoding='utf-8') as f: f.write(json.dumps(ev) + '\\n')",
            "def read_msg():",
            "    hdr = {}",
            "    while True:",
            "        line = sys.stdin.buffer.readline().decode('ascii')",
            "        if not line: return None",
            "        line = line.strip()",
            "        if not line: break",
            "        if ':' in line:",
            "            k, v = line.split(':', 1); hdr[k.strip().lower()] = v.strip()",
            "    n = int(hdr.get('content-length', '0'))",
            "    return json.loads(sys.stdin.buffer.read(n).decode('utf-8')) if n > 0 else None",
            "def send_msg(obj):",
            "    raw = json.dumps(obj).encode('utf-8')",
            "    sys.stdout.buffer.write(f'Content-Length: {len(raw)}\\r\\n\\r\\n'.encode('ascii') + raw)",
            "    sys.stdout.buffer.flush()",
            "while True:",
            "    msg = read_msg()",
            "    if msg is None: break",
            "    m = msg.get('method')",
            "    rid = msg.get('id')",
            "    log({'method': m})",
            "    if m == 'initialize':",
            "        log({'caps': msg['params']['capabilities']})",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': {'capabilities': {'documentSymbolProvider': True, 'referencesProvider': False, 'hoverProvider': False}}})",
            "    elif m == 'textDocument/references':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': [{'uri': 'file:///should-not-run', 'range': {'start': {'line': 0, 'character': 0}, 'end': {'line': 0, 'character': 1}}}]})",
            "    elif m == 'textDocument/hover':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': {'contents': 'should-not-run'}})",
            "    elif m == 'shutdown':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': None})",
            "    elif m == 'exit':",
            "        break",
            "",
        ]
        .join("\n"),
    )
    .unwrap();

    let lsp_gated = LspSidecarSource::new(&proj)
        .with_file_path("src/hello world.rs")
        .with_binary("python3")
        .with_args([mock_gated.to_string_lossy().to_string()])
        .with_init_timeout(Duration::from_secs(2))
        .with_timeout(Duration::from_secs(2));

    let caps = lsp_gated.server_capabilities().unwrap();
    assert!(caps.document_symbol_provider);
    assert!(!caps.references_provider);
    assert!(!caps.hover_provider);
    assert_eq!(lsp_session_count(), 1);

    // Before any document call, zero `didOpen` was sent.
    let before_doc: Vec<Value> = fs::read_to_string(&log_gated)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        before_doc
            .iter()
            .all(|e| e.get("method").and_then(Value::as_str) != Some("textDocument/didOpen")),
        "server_capabilities() must not emit didOpen: {before_doc:?}"
    );
    let client_caps = before_doc
        .iter()
        .find_map(|e| e.get("caps"))
        .expect("initialize client capabilities logged");
    assert_eq!(
        client_caps["textDocument"]["hover"]["contentFormat"],
        json!(["markdown", "plaintext"])
    );
    assert!(client_caps["workspace"].get("applyEdit").is_none());

    let sample_src = "pub fn target() {}\n";
    assert!(
        lsp_gated
            .find_references(sample_src, "target")
            .unwrap()
            .is_empty()
    );
    assert!(
        lsp_gated
            .hover_symbol(sample_src, "target")
            .unwrap()
            .is_none()
    );
    assert!(lsp_gated.hover_at(sample_src, 0, 7).unwrap().is_none());
    reap_lsp_sessions(Duration::ZERO, 0);

    let after_gated: Vec<Value> = fs::read_to_string(&log_gated)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        after_gated
            .iter()
            .all(|e| e.get("method").and_then(Value::as_str) != Some("textDocument/references")),
        "references_provider=false must suppress textDocument/references RPC: {after_gated:?}"
    );
    assert!(
        after_gated
            .iter()
            .all(|e| e.get("method").and_then(Value::as_str) != Some("textDocument/hover")),
        "hover_provider=false must suppress textDocument/hover RPC: {after_gated:?}"
    );

    // Enabled mock server: hover + UTF-16 position + unencoded spaced URI matching in references.
    let log_ok = base_tmp.join("ok.jsonl");
    let log_ok_lit = serde_json::to_string(&log_ok.to_string_lossy().into_owned()).unwrap();
    let mock_ok = base_tmp.join("mock_ok.py");
    fs::write(
        &mock_ok,
        [
            "#!/usr/bin/env python3",
            "import sys, json",
            "from urllib.parse import unquote",
            &format!("LOG_PATH = {log_ok_lit}"),
            "def log(ev):",
            "    with open(LOG_PATH, 'a', encoding='utf-8') as f: f.write(json.dumps(ev) + '\\n')",
            "def read_msg():",
            "    hdr = {}",
            "    while True:",
            "        line = sys.stdin.buffer.readline().decode('ascii')",
            "        if not line: return None",
            "        line = line.strip()",
            "        if not line: break",
            "        if ':' in line:",
            "            k, v = line.split(':', 1); hdr[k.strip().lower()] = v.strip()",
            "    n = int(hdr.get('content-length', '0'))",
            "    return json.loads(sys.stdin.buffer.read(n).decode('utf-8')) if n > 0 else None",
            "def send_msg(obj):",
            "    raw = json.dumps(obj).encode('utf-8')",
            "    sys.stdout.buffer.write(f'Content-Length: {len(raw)}\\r\\n\\r\\n'.encode('ascii') + raw)",
            "    sys.stdout.buffer.flush()",
            "doc_uri = ''",
            "while True:",
            "    msg = read_msg()",
            "    if msg is None: break",
            "    m = msg.get('method')",
            "    rid = msg.get('id')",
            "    if m == 'initialize':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': {'capabilities': {'hoverProvider': True, 'referencesProvider': True, 'renameProvider': {'prepareProvider': True}, 'workspaceSymbolProvider': True, 'documentFormattingProvider': True}}})",
            "    elif m == 'textDocument/didOpen':",
            "        doc_uri = msg['params']['textDocument']['uri']",
            "    elif m == 'textDocument/hover':",
            "        pos = msg['params']['position']",
            "        log({'kind': 'hover', 'pos': pos})",
            "        if pos['line'] == 0:",
            "            send_msg({'jsonrpc': '2.0', 'id': rid, 'result': {'contents': {'kind': 'markdown', 'value': '```rust\\npub fn target()\\n```'}, 'range': {'start': pos, 'end': {'line': pos['line'], 'character': pos['character'] + 6}}}})",
            "        else:",
            "            send_msg({'jsonrpc': '2.0', 'id': rid, 'result': None})",
            "    elif m == 'textDocument/references':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': [{'uri': unquote(doc_uri), 'range': {'start': {'line': 0, 'character': 0}, 'end': {'line': 0, 'character': 6}}}]})",
            "    elif m == 'shutdown':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': None})",
            "    elif m == 'exit':",
            "        break",
            "",
        ]
        .join("\n"),
    )
    .unwrap();

    let lsp_ok = LspSidecarSource::new(&proj)
        .with_file_path("src/hello world.rs")
        .with_binary("python3")
        .with_args([mock_ok.to_string_lossy().to_string()])
        .with_init_timeout(Duration::from_secs(2))
        .with_timeout(Duration::from_secs(2));

    let ok_caps = lsp_ok.server_capabilities().unwrap();
    assert!(ok_caps.hover_provider);
    assert!(ok_caps.references_provider);
    assert!(ok_caps.prepare_rename_provider);
    assert!(ok_caps.workspace_symbol_provider);
    assert!(ok_caps.document_formatting_provider);

    let emoji_src = "/* 🚀 */ pub fn target() {}\n\n";
    let hover = lsp_ok.hover_symbol(emoji_src, "target").unwrap().unwrap();
    assert!(hover.is_markdown);
    assert!(hover.contents.contains("pub fn target()"));
    assert!(lsp_ok.hover_at(emoji_src, 1, 0).unwrap().is_none());

    let refs = lsp_ok.find_references(emoji_src, "target").unwrap();
    assert_eq!(refs.len(), 1);
    reap_lsp_sessions(Duration::ZERO, 0);

    let ok_entries: Vec<Value> = fs::read_to_string(&log_ok)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let expected_col =
        byte_offset_to_line_col_utf16(emoji_src, emoji_src.find("target").unwrap()).column;
    assert_eq!(ok_entries[0]["pos"]["line"], 0);
    assert_eq!(ok_entries[0]["pos"]["character"], expected_col);

    let _ = fs::remove_dir_all(&base_tmp);
}

#[test]
fn t_sh_15_cross_file_references_and_workspace_symbols() {
    let base_tmp = std::env::temp_dir().join(format!(
        "mcp_studio_lsp_tsh15_xf_{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj = base_tmp.join("proj");
    let outside = base_tmp.join("outside.rs");
    fs::create_dir_all(proj.join("src")).unwrap();

    let alpha_disk = "pub fn target() {}\n// disk version\n";
    let alpha_overlay = "pub fn target() {}\npub fn call() { target(); }\n";
    let beta_disk = "/* 🚀 */ pub fn caller() { target(); }\n";
    let binary_path = proj.join("src").join("bin.rs");
    let huge_path = proj.join("src").join("huge.rs");

    fs::write(proj.join("src").join("alpha.rs"), alpha_disk).unwrap();
    fs::write(proj.join("src").join("beta.rs"), beta_disk).unwrap();
    fs::write(&binary_path, [0xff, 0xfe, 0x80]).unwrap();
    fs::write(&huge_path, vec![b'a'; MAX_CROSS_FILE_SOURCE_BYTES + 1]).unwrap();
    fs::write(&outside, "pub fn secret() {}\n").unwrap();

    let alpha_uri = path_to_file_uri(&proj.join("src").join("alpha.rs"));
    let beta_uri = path_to_file_uri(&proj.join("src").join("beta.rs"));
    let binary_uri = path_to_file_uri(&binary_path);
    let huge_uri = path_to_file_uri(&huge_path);
    let missing_uri = path_to_file_uri(&proj.join("src").join("ghost.rs"));
    let outside_uri = path_to_file_uri(&outside);

    #[cfg(unix)]
    let escape_uri = {
        let link = proj.join("src").join("escape.rs");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        path_to_file_uri(&link)
    };

    let beta_col =
        byte_offset_to_line_col_utf16(beta_disk, beta_disk.find("target").unwrap()).column;
    let overlay_call_col =
        byte_offset_to_line_col_utf16(alpha_overlay, alpha_overlay.rfind("target").unwrap()).column;

    // 1. Cross-file references parsing (overlay vs disk, non-UTF-8, oversized, missing, LocationLink, rejects).
    let mut raw_refs = vec![
        // Active overlay file (line 1 exists only in overlay, not disk!)
        json!({
            "uri": alpha_uri,
            "range": {
                "start": { "line": 1, "character": overlay_call_col },
                "end": { "line": 1, "character": overlay_call_col + 6 }
            }
        }),
        // Sibling file with multi-byte emoji before `target` (UTF-16 column)
        json!({
            "targetUri": beta_uri,
            "targetSelectionRange": {
                "start": { "line": 0, "character": beta_col },
                "end": { "line": 0, "character": beta_col + 6 }
            }
        }),
        // Valid contained paths whose contents cannot be decoded / exceed cap / do not exist
        json!({
            "uri": binary_uri,
            "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 0, "character": 3 } }
        }),
        json!({
            "uri": huge_uri,
            "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 0, "character": 6 } }
        }),
        json!({
            "uri": missing_uri,
            "range": { "start": { "line": 2, "character": 4 }, "end": { "line": 2, "character": 10 } }
        }),
        // Rejected entries: outside, missing uri, malformed range, traversal
        json!({
            "uri": outside_uri,
            "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 0, "character": 6 } }
        }),
        json!({
            "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 0, "character": 6 } }
        }),
        json!({
            "uri": beta_uri,
            "range": { "start": { "line": 0 } }
        }),
        json!({
            "uri": format!("{}/src/%2E%2E/outside.rs", path_to_file_uri(&proj)),
            "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 0, "character": 6 } }
        }),
    ];
    #[cfg(unix)]
    raw_refs.push(json!({
        "uri": escape_uri,
        "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 0, "character": 6 } }
    }));

    let xf_refs = parse_cross_file_references(
        &Value::Array(raw_refs),
        &proj,
        Some(("src/alpha.rs", alpha_overlay)),
        "target",
    );
    assert_eq!(xf_refs.len(), 5, "{xf_refs:?}");

    assert_eq!(xf_refs[0].path, "src/alpha.rs");
    assert_eq!(xf_refs[0].name, "target");
    let (as_, ae) = xf_refs[0].span.byte_range.unwrap();
    assert_eq!(&alpha_overlay[as_..ae], "target");
    assert_eq!(xf_refs[0].span.to_range().unwrap().start_byte, as_);

    assert_eq!(xf_refs[1].path, "src/beta.rs");
    let (bs, be) = xf_refs[1].span.byte_range.unwrap();
    assert_eq!(&beta_disk[bs..be], "target");

    assert_eq!(xf_refs[2].path, "src/bin.rs");
    assert!(xf_refs[2].span.byte_range.is_none());
    assert!(xf_refs[2].span.to_range().is_none());

    assert_eq!(xf_refs[3].path, "src/huge.rs");
    assert!(xf_refs[3].span.byte_range.is_none());

    assert_eq!(xf_refs[4].path, "src/ghost.rs");
    assert!(xf_refs[4].span.byte_range.is_none());
    assert_eq!(xf_refs[4].span.start, Position { row: 2, column: 4 });

    // 2. Workspace symbols parsing (SymbolInformation, URI-only WorkspaceSymbol, null range, rejects).
    let raw_ws = json!([
        {
            "name": "target",
            "kind": 12,
            "containerName": "alpha",
            "location": {
                "uri": alpha_uri,
                "range": {
                    "start": { "line": 0, "character": 7 },
                    "end": { "line": 0, "character": 13 }
                }
            }
        },
        {
            "name": "caller",
            "kind": 12,
            "location": { "uri": beta_uri }
        },
        {
            "name": "AlphaStruct",
            "kind": 23,
            "containerName": "   ",
            "location": { "uri": alpha_uri, "range": null }
        },
        // Dropped: unmapped kind (Constant = 14), malformed range, empty name, outside URI
        {
            "name": "CONST_VAL",
            "kind": 14,
            "location": { "uri": alpha_uri }
        },
        {
            "name": "bad_range",
            "kind": 12,
            "location": { "uri": alpha_uri, "range": { "start": "oops" } }
        },
        {
            "name": "   ",
            "kind": 12,
            "location": { "uri": alpha_uri }
        },
        {
            "name": "secret",
            "kind": 12,
            "location": { "uri": outside_uri }
        }
    ]);
    let ws_hits = parse_workspace_symbols(&raw_ws, &proj);
    assert_eq!(ws_hits.len(), 3, "{ws_hits:?}");

    assert_eq!(ws_hits[0].name, "target");
    assert_eq!(ws_hits[0].container_name.as_deref(), Some("alpha"));
    assert_eq!(ws_hits[0].kind, SymbolKind::Function);
    assert_eq!(ws_hits[0].location.path, "src/alpha.rs");
    let r0 = ws_hits[0].location.range().unwrap();
    assert_eq!(&alpha_disk[r0.start_byte..r0.end_byte], "target");

    assert_eq!(ws_hits[1].name, "caller");
    assert!(ws_hits[1].container_name.is_none());
    assert_eq!(ws_hits[1].location.path, "src/beta.rs");
    assert!(ws_hits[1].location.span.is_none());
    assert!(ws_hits[1].location.range().is_none());

    assert_eq!(ws_hits[2].name, "AlphaStruct");
    assert!(ws_hits[2].container_name.is_none());
    assert_eq!(ws_hits[2].kind, SymbolKind::Struct);
    assert!(ws_hits[2].location.span.is_none());

    // 3. Mock LSP verification: `workspace.symbol` advertised (no `applyEdit`),
    //    capability gating suppresses `workspace/symbol` RPC, and live call uses
    //    `with_warm_project_session` with zero `didOpen`.
    let _guard = pool_test_lock();
    reap_lsp_sessions(Duration::ZERO, 0);

    let log_gated = base_tmp.join("ws_gated.jsonl");
    let log_gated_lit = serde_json::to_string(&log_gated.to_string_lossy().into_owned()).unwrap();
    let mock_gated = base_tmp.join("mock_ws_gated.py");
    fs::write(
        &mock_gated,
        [
            "#!/usr/bin/env python3",
            "import sys, json",
            &format!("LOG_PATH = {log_gated_lit}"),
            "def log(ev):",
            "    with open(LOG_PATH, 'a', encoding='utf-8') as f: f.write(json.dumps(ev) + '\\n')",
            "def read_msg():",
            "    hdr = {}",
            "    while True:",
            "        line = sys.stdin.buffer.readline().decode('ascii')",
            "        if not line: return None",
            "        line = line.strip()",
            "        if not line: break",
            "        if ':' in line:",
            "            k, v = line.split(':', 1); hdr[k.strip().lower()] = v.strip()",
            "    n = int(hdr.get('content-length', '0'))",
            "    return json.loads(sys.stdin.buffer.read(n).decode('utf-8')) if n > 0 else None",
            "def send_msg(obj):",
            "    raw = json.dumps(obj).encode('utf-8')",
            "    sys.stdout.buffer.write(f'Content-Length: {len(raw)}\\r\\n\\r\\n'.encode('ascii') + raw)",
            "    sys.stdout.buffer.flush()",
            "while True:",
            "    msg = read_msg()",
            "    if msg is None: break",
            "    m = msg.get('method')",
            "    rid = msg.get('id')",
            "    log({'method': m})",
            "    if m == 'initialize':",
            "        log({'caps': msg['params']['capabilities']})",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': {'capabilities': {'workspaceSymbolProvider': False, 'referencesProvider': False}}})",
            "    elif m == 'workspace/symbol':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': [{'name': 'should_not_run', 'kind': 12, 'location': {'uri': 'file:///tmp/x.rs'}}]})",
            "    elif m == 'textDocument/references':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': []})",
            "    elif m == 'shutdown':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': None})",
            "    elif m == 'exit':",
            "        break",
            "",
        ]
        .join("\n"),
    )
    .unwrap();

    let lsp_gated = LspSidecarSource::new(&proj)
        .with_file_path("src/alpha.rs")
        .with_binary("python3")
        .with_args([mock_gated.to_string_lossy().to_string()])
        .with_init_timeout(Duration::from_secs(2))
        .with_timeout(Duration::from_secs(2));

    assert!(lsp_gated.workspace_symbols("target").unwrap().is_empty());
    assert!(
        lsp_gated
            .find_references_cross_file(alpha_overlay, "target")
            .unwrap()
            .is_empty()
    );
    reap_lsp_sessions(Duration::ZERO, 0);

    let gated_events: Vec<Value> = fs::read_to_string(&log_gated)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let client_caps = gated_events
        .iter()
        .find_map(|e| e.get("caps"))
        .expect("client caps logged");
    assert!(client_caps["workspace"].get("symbol").is_some());
    assert!(client_caps["workspace"].get("applyEdit").is_none());
    assert!(
        gated_events
            .iter()
            .all(|e| e.get("method").and_then(Value::as_str) != Some("workspace/symbol")),
        "workspace_symbol_provider=false must suppress RPC: {gated_events:?}"
    );
    assert!(
        gated_events
            .iter()
            .all(|e| e.get("method").and_then(Value::as_str) != Some("textDocument/references")),
        "references_provider=false must suppress RPC: {gated_events:?}"
    );

    // Live mock server supporting both `workspace/symbol` and cross-file `textDocument/references`.
    let log_ok = base_tmp.join("ws_ok.jsonl");
    let log_ok_lit = serde_json::to_string(&log_ok.to_string_lossy().into_owned()).unwrap();
    let alpha_uri_lit = serde_json::to_string(&alpha_uri).unwrap();
    let beta_uri_lit = serde_json::to_string(&beta_uri).unwrap();
    let outside_uri_lit = serde_json::to_string(&outside_uri).unwrap();
    let mock_ok = base_tmp.join("mock_ws_ok.py");
    fs::write(
        &mock_ok,
        [
            "#!/usr/bin/env python3",
            "import sys, json",
            &format!("LOG_PATH = {log_ok_lit}"),
            &format!("ALPHA_URI = {alpha_uri_lit}"),
            &format!("BETA_URI = {beta_uri_lit}"),
            &format!("OUTSIDE_URI = {outside_uri_lit}"),
            &format!("BETA_COL = {beta_col}"),
            &format!("OVERLAY_COL = {overlay_call_col}"),
            "def log(ev):",
            "    with open(LOG_PATH, 'a', encoding='utf-8') as f: f.write(json.dumps(ev) + '\\n')",
            "def read_msg():",
            "    hdr = {}",
            "    while True:",
            "        line = sys.stdin.buffer.readline().decode('ascii')",
            "        if not line: return None",
            "        line = line.strip()",
            "        if not line: break",
            "        if ':' in line:",
            "            k, v = line.split(':', 1); hdr[k.strip().lower()] = v.strip()",
            "    n = int(hdr.get('content-length', '0'))",
            "    return json.loads(sys.stdin.buffer.read(n).decode('utf-8')) if n > 0 else None",
            "def send_msg(obj):",
            "    raw = json.dumps(obj).encode('utf-8')",
            "    sys.stdout.buffer.write(f'Content-Length: {len(raw)}\\r\\n\\r\\n'.encode('ascii') + raw)",
            "    sys.stdout.buffer.flush()",
            "while True:",
            "    msg = read_msg()",
            "    if msg is None: break",
            "    m = msg.get('method')",
            "    rid = msg.get('id')",
            "    log({'method': m})",
            "    if m == 'initialize':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': {'capabilities': {'workspaceSymbolProvider': True, 'referencesProvider': True}}})",
            "    elif m == 'workspace/symbol':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': [",
            "            {'name': 'target', 'kind': 12, 'containerName': 'alpha', 'location': {'uri': ALPHA_URI, 'range': {'start': {'line': 0, 'character': 7}, 'end': {'line': 0, 'character': 13}}}},",
            "            {'name': 'caller', 'kind': 12, 'location': {'uri': BETA_URI}},",
            "            {'name': 'secret', 'kind': 12, 'location': {'uri': OUTSIDE_URI}}",
            "        ]})",
            "    elif m == 'textDocument/references':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': [",
            "            {'uri': ALPHA_URI, 'range': {'start': {'line': 1, 'character': OVERLAY_COL}, 'end': {'line': 1, 'character': OVERLAY_COL + 6}}},",
            "            {'uri': BETA_URI, 'range': {'start': {'line': 0, 'character': BETA_COL}, 'end': {'line': 0, 'character': BETA_COL + 6}}},",
            "            {'uri': OUTSIDE_URI, 'range': {'start': {'line': 0, 'character': 7}, 'end': {'line': 0, 'character': 13}}}",
            "        ]})",
            "    elif m == 'shutdown':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': None})",
            "    elif m == 'exit':",
            "        break",
            "",
        ]
        .join("\n"),
    )
    .unwrap();

    let lsp_ok = LspSidecarSource::new(&proj)
        .with_file_path("src/alpha.rs")
        .with_binary("python3")
        .with_args([mock_ok.to_string_lossy().to_string()])
        .with_init_timeout(Duration::from_secs(2))
        .with_timeout(Duration::from_secs(2));

    let hits = lsp_ok.workspace_symbols("target").unwrap();
    assert_eq!(hits.len(), 2, "{hits:?}");
    assert_eq!(hits[0].location.path, "src/alpha.rs");
    assert_eq!(hits[1].location.path, "src/beta.rs");
    assert!(hits[1].location.span.is_none());

    // `workspace_symbols` used `with_warm_project_session`: zero `didOpen` emitted so far.
    let before_refs: Vec<Value> = fs::read_to_string(&log_ok)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        before_refs
            .iter()
            .all(|e| e.get("method").and_then(Value::as_str) != Some("textDocument/didOpen")),
        "workspace_symbols() must not emit didOpen: {before_refs:?}"
    );

    let refs = lsp_ok
        .find_references_cross_file(alpha_overlay, "target")
        .unwrap();
    assert_eq!(refs.len(), 2, "{refs:?}");
    assert_eq!(refs[0].path, "src/alpha.rs");
    assert_eq!(refs[1].path, "src/beta.rs");
    let (r0s, r0e) = refs[0].span.byte_range.unwrap();
    assert_eq!(&alpha_overlay[r0s..r0e], "target");
    let (r1s, r1e) = refs[1].span.byte_range.unwrap();
    assert_eq!(&beta_disk[r1s..r1e], "target");

    reap_lsp_sessions(Duration::ZERO, 0);
    let _ = fs::remove_dir_all(&base_tmp);
}

#[test]
fn t_sh_15_prepare_rename_and_workspace_edit_without_apply_edit() {
    let base_tmp = std::env::temp_dir().join(format!(
        "mcp_studio_lsp_tsh15_ren_{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj = base_tmp.join("proj");
    let outside = base_tmp.join("outside.rs");
    fs::create_dir_all(proj.join("src")).unwrap();

    let alpha_disk = "pub fn compute(x: i32) -> i32 { x + 1 }\n";
    let alpha_overlay = "/* 🚀 */ pub fn compute(x: i32) -> i32 { compute(x) }\n";
    let beta_disk = "pub fn other() -> i32 { crate::alpha::compute(40) }\n";
    fs::write(proj.join("src").join("alpha.rs"), alpha_disk).unwrap();
    fs::write(proj.join("src").join("beta.rs"), beta_disk).unwrap();
    fs::write(&outside, "pub fn secret() {}\n").unwrap();

    let alpha_uri = path_to_file_uri(&proj.join("src").join("alpha.rs"));
    let beta_uri = path_to_file_uri(&proj.join("src").join("beta.rs"));
    let outside_uri = path_to_file_uri(&outside);
    #[cfg(unix)]
    let escape_uri = {
        let link = proj.join("src").join("escape.rs");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        path_to_file_uri(&link)
    };

    let alpha_def_col =
        byte_offset_to_line_col_utf16(alpha_overlay, alpha_overlay.find("compute").unwrap()).column;
    let alpha_call_col =
        byte_offset_to_line_col_utf16(alpha_overlay, alpha_overlay.rfind("compute").unwrap())
            .column;
    let beta_call_col =
        byte_offset_to_line_col_utf16(beta_disk, beta_disk.find("compute").unwrap()).column;

    // 1. new_name validation.
    for bad in ["", "   ", "a\nb", "a\rb", "a\0b"] {
        assert!(
            validate_rename_new_name(bad).is_err(),
            "expected error for {bad:?}"
        );
    }
    assert!(validate_rename_new_name("recompute").is_ok());

    // 2. prepareRename response parsing across LSP 3.17 variants and malformed shapes.
    assert!(
        parse_prepare_rename_response(&Value::Null, alpha_overlay)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        parse_prepare_rename_response(&json!({ "defaultBehavior": true }), alpha_overlay).unwrap(),
        Some(LspPrepareRename::DefaultBehavior)
    );
    assert!(
        parse_prepare_rename_response(&json!({ "defaultBehavior": false }), alpha_overlay)
            .unwrap()
            .is_none()
    );
    let bare = parse_prepare_rename_response(
        &json!({
            "start": { "line": 0, "character": alpha_def_col },
            "end": { "line": 0, "character": alpha_def_col + 7 }
        }),
        alpha_overlay,
    )
    .unwrap()
    .unwrap();
    match bare {
        LspPrepareRename::Range { span, placeholder } => {
            assert!(placeholder.is_none());
            let (s, e) = span.byte_range.unwrap();
            assert_eq!(&alpha_overlay[s..e], "compute");
        }
        LspPrepareRename::DefaultBehavior => panic!("expected Range"),
    }
    let with_ph = parse_prepare_rename_response(
        &json!({
            "range": {
                "start": { "line": 0, "character": alpha_def_col },
                "end": { "line": 0, "character": alpha_def_col + 7 }
            },
            "placeholder": "compute"
        }),
        alpha_overlay,
    )
    .unwrap()
    .unwrap();
    match with_ph {
        LspPrepareRename::Range { span, placeholder } => {
            assert_eq!(placeholder.as_deref(), Some("compute"));
            let (s, e) = span.byte_range.unwrap();
            assert_eq!(&alpha_overlay[s..e], "compute");
        }
        LspPrepareRename::DefaultBehavior => panic!("expected Range"),
    }
    for bad_prep in [
        json!("oops"),
        json!({ "defaultBehavior": "yes" }),
        json!({ "foo": 1 }),
        json!({ "range": { "start": { "line": 0, "character": 5 }, "end": { "line": 0, "character": 2 } } }),
        json!({ "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 0, "character": 1 } }, "placeholder": 123 }),
        json!({ "start": { "line": 0, "character": 5 }, "end": { "line": 0, "character": 2 } }),
    ] {
        assert!(
            parse_prepare_rename_response(&bad_prep, alpha_overlay).is_err(),
            "expected prepareRename error for {bad_prep}"
        );
    }

    // 3. WorkspaceEdit parsing: null, empty, documentChanges (preferred), changes, and fail-closed errors.
    assert!(
        parse_workspace_edit(&Value::Null, &proj, None)
            .unwrap()
            .is_empty()
    );
    assert!(
        parse_workspace_edit(&json!({}), &proj, None)
            .unwrap()
            .is_empty()
    );

    let doc_changes_val = json!({
        "documentChanges": [
            {
                "textDocument": { "uri": alpha_uri, "version": 3 },
                "edits": [
                    {
                        "range": { "start": { "line": 0, "character": alpha_def_col }, "end": { "line": 0, "character": alpha_def_col + 7 } },
                        "newText": "recompute",
                        "annotationId": "rename-1"
                    },
                    {
                        "range": { "start": { "line": 0, "character": alpha_call_col }, "end": { "line": 0, "character": alpha_call_col + 7 } },
                        "newText": "recompute"
                    }
                ]
            },
            {
                "textDocument": { "uri": beta_uri, "version": null },
                "edits": [
                    {
                        "range": { "start": { "line": 0, "character": beta_call_col }, "end": { "line": 0, "character": beta_call_col + 7 } },
                        "newText": "recompute"
                    }
                ]
            },
            {
                "textDocument": { "uri": beta_uri, "version": 0 },
                "edits": []
            }
        ],
        "changes": {
            "file:///ignored-because-documentChanges-wins": []
        }
    });
    let we_dc = parse_workspace_edit(
        &doc_changes_val,
        &proj,
        Some(("src/alpha.rs", alpha_overlay)),
    )
    .unwrap();
    assert!(we_dc.from_document_changes);
    assert!(!we_dc.is_empty());
    assert_eq!(we_dc.documents.len(), 2);
    assert_eq!(we_dc.total_edits(), 3);
    assert_eq!(we_dc.documents[0].path, "src/alpha.rs");
    assert_eq!(we_dc.documents[0].version, Some(3));
    let (s0, e0) = we_dc.documents[0].edits[0].span.byte_range.unwrap();
    assert_eq!(&alpha_overlay[s0..e0], "compute");
    assert_eq!(we_dc.documents[0].edits[0].new_text, "recompute");
    let (s1, e1) = we_dc.documents[0].edits[1].span.byte_range.unwrap();
    assert_eq!(&alpha_overlay[s1..e1], "compute");
    assert_eq!(we_dc.documents[1].path, "src/beta.rs");
    assert_eq!(we_dc.documents[1].version, None);
    let (bs, be) = we_dc.documents[1].edits[0].span.byte_range.unwrap();
    assert_eq!(&beta_disk[bs..be], "compute");

    let changes_val = json!({
        "changes": {
            alpha_uri.clone(): [
                {
                    "range": { "start": { "line": 0, "character": 7 }, "end": { "line": 0, "character": 14 } },
                    "newText": "recompute"
                }
            ],
            beta_uri.clone(): [
                {
                    "range": { "start": { "line": 0, "character": beta_call_col }, "end": { "line": 0, "character": beta_call_col + 7 } },
                    "newText": "recompute"
                }
            ]
        }
    });
    let we_map = parse_workspace_edit(&changes_val, &proj, None).unwrap();
    assert!(!we_map.from_document_changes);
    assert_eq!(we_map.documents.len(), 2);
    assert_eq!(we_map.total_edits(), 2);
    assert!(we_map.documents.iter().all(|d| d.version.is_none()));
    let alpha_entry = we_map
        .documents
        .iter()
        .find(|d| d.path == "src/alpha.rs")
        .unwrap();
    let (as_, ae) = alpha_entry.edits[0].span.byte_range.unwrap();
    assert_eq!(&alpha_disk[as_..ae], "compute");

    let mut bad_edits = vec![
        // Resource operations rejected fail-closed.
        json!({ "documentChanges": [{ "kind": "create", "uri": alpha_uri }] }),
        json!({ "documentChanges": [{ "kind": "rename", "oldUri": alpha_uri, "newUri": beta_uri }] }),
        json!({ "documentChanges": [{ "kind": "delete", "uri": beta_uri }] }),
        // Escaping / traversal URIs rejected fail-closed.
        json!({ "documentChanges": [{ "textDocument": { "uri": outside_uri, "version": 1 }, "edits": [] }] }),
        json!({ "changes": { outside_uri.clone(): [] } }),
        json!({ "changes": { format!("{}/src/%2E%2E/outside.rs", path_to_file_uri(&proj)): [] } }),
        // Malformed structures rejected fail-closed.
        json!([]),
        json!({ "documentChanges": {} }),
        json!({ "changes": [] }),
        json!({ "documentChanges": [{ "textDocument": { "uri": alpha_uri, "version": "1" }, "edits": [] }] }),
        json!({ "documentChanges": [{ "textDocument": { "uri": alpha_uri }, "edits": [{ "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 0, "character": 1 } }, "snippet": "$1" }] }] }),
        json!({ "changes": { alpha_uri.clone(): [{ "range": { "start": { "line": 1, "character": 0 }, "end": { "line": 0, "character": 0 } }, "newText": "x" }] } }),
    ];
    #[cfg(unix)]
    bad_edits.push(json!({ "changes": { escape_uri: [] } }));
    for bad_val in bad_edits {
        assert!(
            parse_workspace_edit(&bad_val, &proj, Some(("src/alpha.rs", alpha_overlay))).is_err(),
            "expected WorkspaceEdit error for {bad_val}"
        );
    }

    // 4. Mock LSP: capabilities negotiation, capability gating, applyEdit rejection (-32601),
    //    and cross-file rename returning edits without modifying disk.
    let _guard = pool_test_lock();
    reap_lsp_sessions(Duration::ZERO, 0);

    let log_gated = base_tmp.join("ren_gated.jsonl");
    let log_gated_lit = serde_json::to_string(&log_gated.to_string_lossy().into_owned()).unwrap();
    let mock_gated = base_tmp.join("mock_ren_gated.py");
    fs::write(
        &mock_gated,
        [
            "#!/usr/bin/env python3",
            "import sys, json",
            &format!("LOG_PATH = {log_gated_lit}"),
            "def log(ev):",
            "    with open(LOG_PATH, 'a', encoding='utf-8') as f: f.write(json.dumps(ev) + '\\n')",
            "def read_msg():",
            "    hdr = {}",
            "    while True:",
            "        line = sys.stdin.buffer.readline().decode('ascii')",
            "        if not line: return None",
            "        line = line.strip()",
            "        if not line: break",
            "        if ':' in line:",
            "            k, v = line.split(':', 1); hdr[k.strip().lower()] = v.strip()",
            "    n = int(hdr.get('content-length', '0'))",
            "    return json.loads(sys.stdin.buffer.read(n).decode('utf-8')) if n > 0 else None",
            "def send_msg(obj):",
            "    raw = json.dumps(obj).encode('utf-8')",
            "    sys.stdout.buffer.write(f'Content-Length: {len(raw)}\\r\\n\\r\\n'.encode('ascii') + raw)",
            "    sys.stdout.buffer.flush()",
            "while True:",
            "    msg = read_msg()",
            "    if msg is None: break",
            "    m = msg.get('method')",
            "    rid = msg.get('id')",
            "    log({'method': m})",
            "    if m == 'initialize':",
            "        log({'caps': msg['params']['capabilities']})",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': {'capabilities': {'renameProvider': True}}})",
            "    elif m == 'textDocument/prepareRename':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': {'defaultBehavior': True}})",
            "    elif m == 'textDocument/rename':",
            "        send_msg({'jsonrpc': '2.0', 'id': 77, 'method': 'workspace/applyEdit', 'params': {'edit': {}}})",
            "        reply = read_msg()",
            "        log({'apply_edit_reply': reply})",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': None})",
            "    elif m == 'shutdown':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': None})",
            "    elif m == 'exit':",
            "        break",
            "",
        ]
        .join("\n"),
    )
    .unwrap();

    let lsp_gated = LspSidecarSource::new(&proj)
        .with_file_path("src/alpha.rs")
        .with_binary("python3")
        .with_args([mock_gated.to_string_lossy().to_string()])
        .with_init_timeout(Duration::from_secs(2))
        .with_timeout(Duration::from_secs(2));

    // renameProvider: true without prepareProvider skips prepareRename RPC.
    assert!(
        lsp_gated
            .prepare_rename_symbol(alpha_overlay, "compute")
            .unwrap()
            .is_none()
    );
    // rename RPC runs, server attempts workspace/applyEdit which client rejects with -32601.
    assert!(
        lsp_gated
            .rename_symbol(alpha_overlay, "compute", "recompute")
            .unwrap()
            .is_none()
    );
    reap_lsp_sessions(Duration::ZERO, 0);

    let gated_events: Vec<Value> = fs::read_to_string(&log_gated)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let client_caps = gated_events
        .iter()
        .find_map(|e| e.get("caps"))
        .expect("initialize caps logged");
    assert_eq!(
        client_caps["textDocument"]["rename"]["prepareSupport"],
        true
    );
    assert_eq!(
        client_caps["textDocument"]["rename"]["dynamicRegistration"],
        false
    );
    assert_eq!(
        client_caps["workspace"]["workspaceEdit"]["documentChanges"],
        true
    );
    assert!(client_caps["workspace"].get("applyEdit").is_none());
    assert!(
        gated_events
            .iter()
            .all(|e| e.get("method").and_then(Value::as_str) != Some("textDocument/prepareRename")),
        "prepare_provider=false must suppress prepareRename RPC: {gated_events:?}"
    );
    let apply_reply = gated_events
        .iter()
        .find_map(|e| e.get("apply_edit_reply"))
        .expect("applyEdit rejection logged");
    assert_eq!(apply_reply["id"], 77);
    assert_eq!(apply_reply["error"]["code"], -32601);

    // Full mock with prepareProvider=true returning cross-file edits + disk immutability check.
    let mock_ok = base_tmp.join("mock_ren_ok.py");
    let alpha_uri_lit = serde_json::to_string(&alpha_uri).unwrap();
    let beta_uri_lit = serde_json::to_string(&beta_uri).unwrap();
    let outside_uri_lit = serde_json::to_string(&outside_uri).unwrap();
    fs::write(
        &mock_ok,
        [
            "#!/usr/bin/env python3",
            "import sys, json",
            &format!("ALPHA_URI = {alpha_uri_lit}"),
            &format!("BETA_URI = {beta_uri_lit}"),
            &format!("OUTSIDE_URI = {outside_uri_lit}"),
            &format!("ALPHA_DEF_COL = {alpha_def_col}"),
            &format!("BETA_CALL_COL = {beta_call_col}"),
            "def read_msg():",
            "    hdr = {}",
            "    while True:",
            "        line = sys.stdin.buffer.readline().decode('ascii')",
            "        if not line: return None",
            "        line = line.strip()",
            "        if not line: break",
            "        if ':' in line:",
            "            k, v = line.split(':', 1); hdr[k.strip().lower()] = v.strip()",
            "    n = int(hdr.get('content-length', '0'))",
            "    return json.loads(sys.stdin.buffer.read(n).decode('utf-8')) if n > 0 else None",
            "def send_msg(obj):",
            "    raw = json.dumps(obj).encode('utf-8')",
            "    sys.stdout.buffer.write(f'Content-Length: {len(raw)}\\r\\n\\r\\n'.encode('ascii') + raw)",
            "    sys.stdout.buffer.flush()",
            "while True:",
            "    msg = read_msg()",
            "    if msg is None: break",
            "    m = msg.get('method')",
            "    rid = msg.get('id')",
            "    if m == 'initialize':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': {'capabilities': {'renameProvider': {'prepareProvider': True}}}})",
            "    elif m == 'textDocument/prepareRename':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': {'range': {'start': {'line': 0, 'character': ALPHA_DEF_COL}, 'end': {'line': 0, 'character': ALPHA_DEF_COL + 7}}, 'placeholder': 'compute'}})",
            "    elif m == 'textDocument/rename':",
            "        new_name = msg['params']['newName']",
            "        if new_name == 'escape_target':",
            "            send_msg({'jsonrpc': '2.0', 'id': rid, 'result': {'changes': {OUTSIDE_URI: [{'range': {'start': {'line': 0, 'character': 7}, 'end': {'line': 0, 'character': 13}}, 'newText': new_name}]}}})",
            "        else:",
            "            send_msg({'jsonrpc': '2.0', 'id': rid, 'result': {'documentChanges': [{'textDocument': {'uri': ALPHA_URI, 'version': 1}, 'edits': [{'range': {'start': {'line': 0, 'character': ALPHA_DEF_COL}, 'end': {'line': 0, 'character': ALPHA_DEF_COL + 7}}, 'newText': new_name}]}, {'textDocument': {'uri': BETA_URI, 'version': None}, 'edits': [{'range': {'start': {'line': 0, 'character': BETA_CALL_COL}, 'end': {'line': 0, 'character': BETA_CALL_COL + 7}}, 'newText': new_name}]}]}})",
            "    elif m == 'shutdown':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': None})",
            "    elif m == 'exit':",
            "        break",
            "",
        ]
        .join("\n"),
    )
    .unwrap();

    let lsp_ok = LspSidecarSource::new(&proj)
        .with_file_path("src/alpha.rs")
        .with_binary("python3")
        .with_args([mock_ok.to_string_lossy().to_string()])
        .with_init_timeout(Duration::from_secs(2))
        .with_timeout(Duration::from_secs(2));

    let prep = lsp_ok
        .prepare_rename_symbol(alpha_overlay, "compute")
        .unwrap()
        .unwrap();
    assert!(matches!(
        prep,
        LspPrepareRename::Range { placeholder: Some(ref p), .. } if p == "compute"
    ));

    let ren = lsp_ok
        .rename_symbol(alpha_overlay, "compute", "recompute")
        .unwrap()
        .unwrap();
    assert!(ren.from_document_changes);
    assert_eq!(ren.documents.len(), 2);
    assert_eq!(ren.total_edits(), 2);

    // Disk files remain untouched.
    assert_eq!(
        fs::read_to_string(proj.join("src").join("alpha.rs")).unwrap(),
        alpha_disk
    );
    assert_eq!(
        fs::read_to_string(proj.join("src").join("beta.rs")).unwrap(),
        beta_disk
    );

    // Escaping URI from server fails closed.
    let esc_err = lsp_ok
        .rename_symbol(alpha_overlay, "compute", "escape_target")
        .unwrap_err();
    assert!(esc_err.to_string().contains("rejected URI"), "{esc_err}");

    reap_lsp_sessions(Duration::ZERO, 0);
    let _ = fs::remove_dir_all(&base_tmp);
}

#[test]
fn t_sh_15_formatting_options_edits_and_apply() {
    // 1. Language defaults and tab_size validation in to_json().
    assert!(LspFormattingOptions::for_language(AstLanguage::Rust).insert_spaces);
    assert!(LspFormattingOptions::for_language(AstLanguage::TypeScript).insert_spaces);
    assert!(LspFormattingOptions::for_language(AstLanguage::Python).insert_spaces);
    assert!(!LspFormattingOptions::for_language(AstLanguage::Go).insert_spaces);
    assert!(!LspFormattingOptions::for_language(AstLanguage::GdScript).insert_spaces);

    let opts_json = LspFormattingOptions {
        tab_size: 2,
        insert_spaces: true,
        trim_trailing_whitespace: Some(true),
        insert_final_newline: None,
        trim_final_newlines: Some(false),
    }
    .to_json()
    .unwrap();
    assert_eq!(opts_json["tabSize"], 2);
    assert_eq!(opts_json["insertSpaces"], true);
    assert_eq!(opts_json["trimTrailingWhitespace"], true);
    assert!(opts_json.get("insertFinalNewline").is_none());
    assert_eq!(opts_json["trimFinalNewlines"], false);

    let zero_err = LspFormattingOptions {
        tab_size: 0,
        ..LspFormattingOptions::default()
    }
    .to_json()
    .unwrap_err();
    assert!(zero_err.to_string().contains("tab_size"), "{zero_err}");

    // 2. parse_formatting_edits and apply_text_edits edge cases.
    let src = "/* 🚀 */ fn  bad(x:i32)->i32{x}\n";
    assert!(
        parse_formatting_edits(&Value::Null, src, "a.rs")
            .unwrap()
            .is_empty()
    );
    assert!(
        parse_formatting_edits(&json!([]), src, "a.rs")
            .unwrap()
            .is_empty()
    );
    assert!(parse_formatting_edits(&json!({}), src, "a.rs").is_err());
    assert!(
        parse_formatting_edits(
            &json!([{
                "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 0, "character": 1 } },
                "snippet": "$1"
            }]),
            src,
            "a.rs"
        )
        .is_err()
    );
    assert!(
        parse_formatting_edits(
            &json!([{
                "range": { "start": { "line": 0, "character": 5 }, "end": { "line": 0, "character": 2 } },
                "newText": "x"
            }]),
            src,
            "a.rs"
        )
        .is_err()
    );

    assert_eq!(apply_text_edits(src, &[]).unwrap(), src);

    let fn_col = byte_offset_to_line_col_utf16(src, src.find("  ").unwrap()).column;
    let colon_col = byte_offset_to_line_col_utf16(src, src.find(":i32").unwrap()).column;
    let raw_edits = json!([
        {
            "range": { "start": { "line": 0, "character": colon_col + 1 }, "end": { "line": 0, "character": colon_col + 1 } },
            "newText": " "
        },
        {
            "range": { "start": { "line": 0, "character": fn_col }, "end": { "line": 0, "character": fn_col + 2 } },
            "newText": " "
        }
    ]);
    let parsed = parse_formatting_edits(&raw_edits, src, "a.rs").unwrap();
    assert_eq!(
        apply_text_edits(src, &parsed).unwrap(),
        "/* 🚀 */ fn bad(x: i32)->i32{x}\n"
    );

    // Zero-length inserts at identical offset preserve input order; adjacent insert + replace works.
    let mk_edit = |s_col: usize, e_col: usize, br: Option<(usize, usize)>, txt: &str| LspTextEdit {
        span: TextSpan {
            start: Position {
                row: 0,
                column: s_col,
            },
            end: Position {
                row: 0,
                column: e_col,
            },
            byte_range: br,
        },
        new_text: txt.to_string(),
    };
    let ordered = apply_text_edits(
        "abc",
        &[
            mk_edit(1, 1, Some((1, 1)), "X"),
            mk_edit(1, 1, Some((1, 1)), "Y"),
            mk_edit(1, 2, Some((1, 2)), "Z"),
        ],
    )
    .unwrap();
    assert_eq!(ordered, "aXYZc");

    // Fail-closed errors: reversed span, out-of-bounds, split UTF-8, overlapping, duplicate.
    let emoji_src = "🚀";
    for bad in [
        vec![mk_edit(2, 1, Some((2, 1)), "x")],
        vec![mk_edit(0, 99, Some((0, 99)), "x")],
        vec![mk_edit(0, 1, Some((0, 2)), "x")],
        vec![
            mk_edit(0, 2, Some((0, 2)), "a"),
            mk_edit(1, 3, Some((1, 3)), "b"),
        ],
        vec![
            mk_edit(0, 2, Some((0, 2)), "a"),
            mk_edit(0, 2, Some((0, 2)), "b"),
        ],
    ] {
        let target = if bad[0].span.byte_range == Some((0, 2)) && bad.len() == 1 {
            emoji_src
        } else {
            "abcd"
        };
        assert!(
            apply_text_edits(target, &bad).is_err(),
            "expected error for {bad:?}"
        );
    }

    // 3. Mock stdio LSP formatting checks (capability negotiation, gating, null, disk immutability).
    let base_tmp = std::env::temp_dir().join(format!(
        "mcp_studio_lsp_tsh15_fmt_{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj = base_tmp.join("proj");
    fs::create_dir_all(proj.join("src")).unwrap();
    let disk_src = "pub fn   bad(x:i32)->i32{x+1}\n";
    fs::write(proj.join("src").join("lib.rs"), disk_src).unwrap();

    let _guard = pool_test_lock();
    reap_lsp_sessions(Duration::ZERO, 0);

    let log_gated = base_tmp.join("fmt_gated.jsonl");
    let log_gated_lit = serde_json::to_string(&log_gated.to_string_lossy().into_owned()).unwrap();
    let mock_gated = base_tmp.join("mock_fmt_gated.py");
    fs::write(
        &mock_gated,
        [
            "#!/usr/bin/env python3",
            "import sys, json",
            &format!("LOG_PATH = {log_gated_lit}"),
            "def log(ev):",
            "    with open(LOG_PATH, 'a', encoding='utf-8') as f: f.write(json.dumps(ev) + '\\n')",
            "def read_msg():",
            "    hdr = {}",
            "    while True:",
            "        line = sys.stdin.buffer.readline().decode('ascii')",
            "        if not line: return None",
            "        line = line.strip()",
            "        if not line: break",
            "        if ':' in line:",
            "            k, v = line.split(':', 1); hdr[k.strip().lower()] = v.strip()",
            "    n = int(hdr.get('content-length', '0'))",
            "    return json.loads(sys.stdin.buffer.read(n).decode('utf-8')) if n > 0 else None",
            "def send_msg(obj):",
            "    raw = json.dumps(obj).encode('utf-8')",
            "    sys.stdout.buffer.write(f'Content-Length: {len(raw)}\\r\\n\\r\\n'.encode('ascii') + raw)",
            "    sys.stdout.buffer.flush()",
            "while True:",
            "    msg = read_msg()",
            "    if msg is None: break",
            "    m = msg.get('method')",
            "    rid = msg.get('id')",
            "    log({'method': m})",
            "    if m == 'initialize':",
            "        log({'caps': msg['params']['capabilities']})",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': {'capabilities': {'documentFormattingProvider': False}}})",
            "    elif m == 'textDocument/formatting':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': []})",
            "    elif m == 'shutdown':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': None})",
            "    elif m == 'exit':",
            "        break",
            "",
        ]
        .join("\n"),
    )
    .unwrap();

    let lsp_gated = LspSidecarSource::new(&proj)
        .with_file_path("src/lib.rs")
        .with_binary("python3")
        .with_args([mock_gated.to_string_lossy().to_string()])
        .with_init_timeout(Duration::from_secs(2))
        .with_timeout(Duration::from_secs(2));

    // Zero tab_size fails before spawning a session.
    let bad_opts = LspFormattingOptions {
        tab_size: 0,
        ..LspFormattingOptions::default()
    };
    assert!(lsp_gated.format_document(disk_src, &bad_opts).is_err());
    assert_eq!(lsp_session_count(), 0);

    assert!(
        lsp_gated
            .format_document(
                disk_src,
                &LspFormattingOptions::for_language(AstLanguage::Rust)
            )
            .unwrap()
            .is_none()
    );
    reap_lsp_sessions(Duration::ZERO, 0);

    let gated_events: Vec<Value> = fs::read_to_string(&log_gated)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let client_caps = gated_events
        .iter()
        .find_map(|e| e.get("caps"))
        .expect("caps logged");
    assert_eq!(
        client_caps["textDocument"]["formatting"]["dynamicRegistration"],
        false
    );
    assert!(
        gated_events
            .iter()
            .all(|e| e.get("method").and_then(Value::as_str) != Some("textDocument/formatting"))
    );

    let mock_ok = base_tmp.join("mock_fmt_ok.py");
    fs::write(
        &mock_ok,
        [
            "#!/usr/bin/env python3",
            "import sys, json",
            "def read_msg():",
            "    hdr = {}",
            "    while True:",
            "        line = sys.stdin.buffer.readline().decode('ascii')",
            "        if not line: return None",
            "        line = line.strip()",
            "        if not line: break",
            "        if ':' in line:",
            "            k, v = line.split(':', 1); hdr[k.strip().lower()] = v.strip()",
            "    n = int(hdr.get('content-length', '0'))",
            "    return json.loads(sys.stdin.buffer.read(n).decode('utf-8')) if n > 0 else None",
            "def send_msg(obj):",
            "    raw = json.dumps(obj).encode('utf-8')",
            "    sys.stdout.buffer.write(f'Content-Length: {len(raw)}\\r\\n\\r\\n'.encode('ascii') + raw)",
            "    sys.stdout.buffer.flush()",
            "doc_text = ''",
            "while True:",
            "    msg = read_msg()",
            "    if msg is None: break",
            "    m = msg.get('method')",
            "    rid = msg.get('id')",
            "    if m == 'initialize':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': {'capabilities': {'documentFormattingProvider': True}}})",
            "    elif m == 'textDocument/didOpen' or m == 'textDocument/didChange':",
            "        doc_text = msg['params']['textDocument']['text'] if m == 'textDocument/didOpen' else msg['params']['contentChanges'][0]['text']",
            "    elif m == 'textDocument/formatting':",
            "        if 'already_clean' in doc_text:",
            "            send_msg({'jsonrpc': '2.0', 'id': rid, 'result': None})",
            "        else:",
            "            send_msg({'jsonrpc': '2.0', 'id': rid, 'result': [{'range': {'start': {'line': 0, 'character': 7}, 'end': {'line': 0, 'character': 9}}, 'newText': ''}]})",
            "    elif m == 'shutdown':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': None})",
            "    elif m == 'exit':",
            "        break",
            "",
        ]
        .join("\n"),
    )
    .unwrap();

    let lsp_ok = LspSidecarSource::new(&proj)
        .with_file_path("src/lib.rs")
        .with_binary("python3")
        .with_args([mock_ok.to_string_lossy().to_string()])
        .with_init_timeout(Duration::from_secs(2))
        .with_timeout(Duration::from_secs(2));

    let formatted = lsp_ok
        .format_document(
            disk_src,
            &LspFormattingOptions::for_language(AstLanguage::Rust),
        )
        .unwrap()
        .unwrap();
    assert_eq!(formatted, "pub fn bad(x:i32)->i32{x+1}\n");
    assert_eq!(
        fs::read_to_string(proj.join("src").join("lib.rs")).unwrap(),
        disk_src
    );

    let clean = "pub fn already_clean() {}\n";
    assert_eq!(
        lsp_ok
            .format_document(
                clean,
                &LspFormattingOptions::for_language(AstLanguage::Rust)
            )
            .unwrap()
            .as_deref(),
        Some(clean)
    );

    reap_lsp_sessions(Duration::ZERO, 0);
    let _ = fs::remove_dir_all(&base_tmp);
}

#[test]
fn t_sh_15_tcp_loopback_env_godot_and_attach_lifecycle() {
    // 1. parse_tcp_endpoint loopback-only policy.
    for (raw, expected) in [
        ("127.0.0.1:6005", ("127.0.0.1", 6005)),
        ("tcp://127.0.0.1:6005", ("127.0.0.1", 6005)),
        ("127.0.0.2:6006", ("127.0.0.2", 6006)),
        ("[::1]:6005", ("::1", 6005)),
        ("tcp://[::1]:6005", ("::1", 6005)),
        ("localhost:6005", ("localhost", 6005)),
        ("tcp://LOCALHOST:6005", ("LOCALHOST", 6005)),
    ] {
        let parsed = parse_tcp_endpoint(raw).unwrap_or_else(|| panic!("expected valid: {raw}"));
        assert_eq!((parsed.0.as_str(), parsed.1), expected);
    }
    let wrong_scheme = format!("{}://127.0.0.1:6005", "http");
    for rejected in [
        "",
        "0.0.0.0:6005",
        "[::]:6005",
        "192.168.1.10:6005",
        "10.0.0.1:6005",
        "169.254.169.254:80",
        "remote.invalid:6005",
        "tcp://[::ffff:127.0.0.1]:6005",
        "127.0.0.1:0",
        wrong_scheme.as_str(),
        "127.0.0.1:6005/path",
        "127.0.0.1:abc",
        "::1:6005",
        "127.0.0.1: 6005",
    ] {
        assert!(
            parse_tcp_endpoint(rejected).is_none(),
            "expected parse_tcp_endpoint to reject {rejected:?}"
        );
    }

    // 2. Pure env var parser fails closed on invalid/non-loopback/non-UTF-8 overrides.
    assert_eq!(
        parse_env_tcp_endpoints(
            Err(std::env::VarError::NotPresent),
            Err(std::env::VarError::NotPresent),
        )
        .unwrap(),
        None
    );
    assert_eq!(
        parse_env_tcp_endpoints(Ok("   ".into()), Ok("/usr/bin/godot".into())).unwrap(),
        None
    );
    assert_eq!(
        parse_env_tcp_endpoints(Ok("127.0.0.1:6005".into()), Ok("tcp://bad".into())).unwrap(),
        Some(("127.0.0.1".into(), 6005))
    );
    assert!(
        parse_env_tcp_endpoints(
            Ok("192.168.1.5:6005".into()),
            Ok("tcp://127.0.0.1:6005".into())
        )
        .is_err()
    );
    assert!(
        parse_env_tcp_endpoints(
            Ok("not-an-addr".into()),
            Err(std::env::VarError::NotPresent)
        )
        .is_err()
    );
    assert!(
        parse_env_tcp_endpoints(
            Err(std::env::VarError::NotPresent),
            Ok("tcp://remote.invalid:6005".into()),
        )
        .is_err()
    );
    assert!(
        parse_env_tcp_endpoints(
            Err(std::env::VarError::NotUnicode(std::ffi::OsString::from(
                "bad"
            ))),
            Err(std::env::VarError::NotPresent),
        )
        .is_err()
    );

    // 3. Godot binary classification and project.godot gate.
    assert!(is_godot_editor_binary(Path::new("/usr/bin/godot")));
    assert!(is_godot_editor_binary(Path::new("/usr/bin/godot4")));
    assert!(is_godot_editor_binary(Path::new("/tmp/godot-mock")));
    assert!(is_godot_editor_binary(Path::new("godot4_linux.exe")));
    assert!(!is_godot_editor_binary(Path::new(
        "/usr/bin/gdscript-language-server"
    )));

    let base_tmp = std::env::temp_dir().join(format!(
        "mcp_studio_lsp_tsh15_tcp_{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let proj = base_tmp.join("gd_proj");
    let non_gd = base_tmp.join("plain");
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&non_gd).unwrap();
    assert!(!is_candidate_allowed_for_project(
        AstLanguage::GdScript,
        Path::new("/usr/bin/godot"),
        None
    ));
    assert!(!is_candidate_allowed_for_project(
        AstLanguage::GdScript,
        Path::new("/usr/bin/godot"),
        Some(&non_gd)
    ));
    assert!(is_candidate_allowed_for_project(
        AstLanguage::GdScript,
        Path::new("/usr/bin/gdscript-language-server"),
        Some(&non_gd)
    ));
    fs::write(proj.join("project.godot"), "config_version=5\n").unwrap();
    assert!(is_candidate_allowed_for_project(
        AstLanguage::GdScript,
        Path::new("/usr/bin/godot"),
        Some(&proj)
    ));

    let gd_src = "extends Node\n\nfunc greet(label: String) -> String:\n\treturn label\n";
    fs::write(proj.join("player.gd"), gd_src).unwrap();

    // with_tcp_endpoint and with_tcp_addr enforce loopback only.
    assert!(
        LspSidecarSource::new(&proj)
            .with_tcp_endpoint("tcp://192.168.1.10:6005")
            .is_err()
    );
    let non_loopback = LspSidecarSource::new(&proj)
        .with_file_path("player.gd")
        .with_tcp_addr("10.0.0.1", 6005);
    assert!(!non_loopback.is_installed());
    assert!(!non_loopback.is_session_warm());
    let lb_err = non_loopback.server_capabilities().unwrap_err();
    assert!(lb_err.to_string().contains("loopback"), "{lb_err}");

    // 4. TcpAttach against an in-process loopback server simulating Godot LSP framing.
    let _guard = pool_test_lock();
    reap_lsp_sessions(Duration::ZERO, 0);

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let methods_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let methods_bg = Arc::clone(&methods_log);

    let server_handle = thread::spawn(move || {
        let write_frame = |stream: &mut TcpStream, obj: &Value| {
            let raw = serde_json::to_vec(obj).unwrap();
            let hdr = format!("Content-Length: {}\r\n\r\n", raw.len());
            stream.write_all(hdr.as_bytes()).unwrap();
            stream.write_all(&raw).unwrap();
            stream.flush().unwrap();
        };
        // Accept two sequential connections to prove first reap did NOT shut down the listener.
        for conn_idx in 0..2 {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            while let Ok(Some(msg)) = read_lsp_frame(&mut reader) {
                let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
                let id = msg.get("id").cloned();
                methods_bg
                    .lock()
                    .unwrap()
                    .push(format!("{conn_idx}:{method}"));
                match method {
                    "initialize" => {
                        write_frame(
                            &mut writer,
                            &json!({
                                "jsonrpc": "2.0",
                                "method": "gdscript_client/changeWorkspace",
                                "params": { "path": "/tmp/mock" }
                            }),
                        );
                        write_frame(
                            &mut writer,
                            &json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "capabilities": {
                                        "textDocumentSync": { "openClose": true, "change": 1 },
                                        "documentSymbolProvider": true,
                                        "hoverProvider": true,
                                        "documentFormattingProvider": false
                                    }
                                }
                            }),
                        );
                    }
                    "initialized" => {
                        write_frame(
                            &mut writer,
                            &json!({
                                "jsonrpc": "2.0",
                                "method": "gdscript/capabilities",
                                "params": { "native_classes": [] }
                            }),
                        );
                    }
                    "textDocument/documentSymbol" => {
                        write_frame(
                            &mut writer,
                            &json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": [{
                                    "name": "greet",
                                    "kind": 6,
                                    "range": {
                                        "start": { "line": 2, "character": 0 },
                                        "end": { "line": 3, "character": 13 }
                                    },
                                    "selectionRange": {
                                        "start": { "line": 2, "character": 5 },
                                        "end": { "line": 2, "character": 10 }
                                    }
                                }]
                            }),
                        );
                    }
                    "textDocument/hover" => {
                        write_frame(
                            &mut writer,
                            &json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "contents": {
                                        "kind": "markdown",
                                        "value": "func greet(label: String) -> String"
                                    }
                                }
                            }),
                        );
                    }
                    _ => {}
                }
            }
        }
    });

    let attach_lsp = LspSidecarSource::new(&proj)
        .with_file_path("player.gd")
        .with_tcp_endpoint(&format!("tcp://127.0.0.1:{port}"))
        .unwrap()
        .with_init_timeout(Duration::from_secs(2))
        .with_timeout(Duration::from_secs(2));

    let caps = attach_lsp.server_capabilities().unwrap();
    assert!(caps.document_symbol_provider);
    assert!(caps.hover_provider);
    assert!(!caps.document_formatting_provider);

    let syms = attach_lsp.list_symbols(gd_src).unwrap();
    assert_eq!(syms.len(), 1);
    assert_eq!(syms[0].name, "greet");

    let hover = attach_lsp.hover_symbol(gd_src, "greet").unwrap().unwrap();
    assert!(hover.contents.contains("func greet"));

    assert!(
        attach_lsp
            .format_document(
                gd_src,
                &LspFormattingOptions::for_language(AstLanguage::GdScript)
            )
            .unwrap()
            .is_none()
    );

    assert_eq!(reap_lsp_sessions(Duration::ZERO, 0), 1);

    // Reconnect proves the external TCP server remained alive after reap.
    let syms_2 = attach_lsp.list_symbols(gd_src).unwrap();
    assert_eq!(syms_2.len(), 1);
    assert_eq!(reap_lsp_sessions(Duration::ZERO, 0), 1);
    server_handle.join().unwrap();

    let recorded = methods_log.lock().unwrap().clone();
    assert!(
        recorded.contains(&"0:textDocument/didClose".to_string()),
        "{recorded:?}"
    );
    assert!(
        recorded
            .iter()
            .all(|m| !m.ends_with(":shutdown") && !m.ends_with(":exit")),
        "TcpAttach must never send shutdown/exit to external server: {recorded:?}"
    );

    // 5. Managed GodotTcp spawn via mock executable named `godot-mock`.
    let mock_godot = base_tmp.join("godot-mock");
    let args_log = base_tmp.join("godot_args.json");
    let args_log_lit = serde_json::to_string(&args_log.to_string_lossy().into_owned()).unwrap();
    fs::write(
        &mock_godot,
        [
            "#!/usr/bin/env python3",
            "import sys, json, socket",
            &format!("ARGS_LOG = {args_log_lit}"),
            "with open(ARGS_LOG, 'w', encoding='utf-8') as f: json.dump(sys.argv[1:], f)",
            "port = int(sys.argv[sys.argv.index('--lsp-port') + 1])",
            "# Emit noisy startup stdout (> 64 KiB) to verify stdout discard prevents pipe deadlock.",
            "sys.stdout.write(('loading_editor_layout\\n') * 5000)",
            "sys.stdout.flush()",
            "srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
            "srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)",
            "srv.bind(('127.0.0.1', port))",
            "srv.listen(1)",
            "conn, _ = srv.accept()",
            "rf = conn.makefile('rb')",
            "def read_msg():",
            "    hdr = {}",
            "    while True:",
            "        line = rf.readline().decode('ascii')",
            "        if not line: return None",
            "        line = line.strip()",
            "        if not line: break",
            "        if ':' in line:",
            "            k, v = line.split(':', 1); hdr[k.strip().lower()] = v.strip()",
            "    n = int(hdr.get('content-length', '0'))",
            "    return json.loads(rf.read(n).decode('utf-8')) if n > 0 else None",
            "def send_msg(obj):",
            "    raw = json.dumps(obj).encode('utf-8')",
            "    conn.sendall(f'Content-Length: {len(raw)}\\r\\n\\r\\n'.encode('ascii') + raw)",
            "while True:",
            "    msg = read_msg()",
            "    if msg is None: break",
            "    m = msg.get('method')",
            "    rid = msg.get('id')",
            "    if m == 'initialize':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': {'capabilities': {'documentSymbolProvider': True, 'hoverProvider': True, 'documentFormattingProvider': False}}})",
            "    elif m == 'textDocument/documentSymbol':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'result': [{'name': 'greet', 'kind': 6, 'range': {'start': {'line': 2, 'character': 0}, 'end': {'line': 3, 'character': 13}}}]})",
            "    elif m == 'shutdown':",
            "        send_msg({'jsonrpc': '2.0', 'id': rid, 'error': {'code': -32601, 'message': 'Method not found: shutdown'}})",
            "    elif m == 'exit':",
            "        break",
            "rf.close(); conn.close(); srv.close()",
            "",
        ]
        .join("\n"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&mock_godot).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&mock_godot, perms).unwrap();
    }

    let spawn_lsp = LspSidecarSource::new(&proj)
        .with_file_path("player.gd")
        .with_binary(&mock_godot)
        .with_init_timeout(Duration::from_secs(5))
        .with_timeout(Duration::from_secs(3));
    assert!(matches!(
        spawn_lsp.resolve_target().unwrap(),
        Some(LspPoolTransport::GodotTcp { .. })
    ));
    let spawned_syms = spawn_lsp.list_symbols(gd_src).unwrap();
    assert_eq!(spawned_syms.len(), 1);
    assert_eq!(spawned_syms[0].name, "greet");
    assert_eq!(reap_lsp_sessions(Duration::ZERO, 0), 1);

    let cli_args: Vec<String> =
        serde_json::from_str(&fs::read_to_string(&args_log).unwrap()).unwrap();
    assert!(cli_args.contains(&"--headless".to_string()), "{cli_args:?}");
    assert!(cli_args.contains(&"--editor".to_string()), "{cli_args:?}");
    assert!(cli_args.contains(&"--lsp-port".to_string()), "{cli_args:?}");
    assert!(!cli_args.contains(&"--stdio".to_string()), "{cli_args:?}");

    let _ = fs::remove_dir_all(&base_tmp);
}

#[test]
fn t_sh_15_utf8_prefix_diag_uri_exec_bit_and_env_not_unicode() {
    // 1. UTF-8 safe `tcp://` prefix detection (multi-byte strings spanning byte offset 6).
    for multi_byte in ["🦀🦀", "éééé", "éa", "🚀tcp://127.0.0.1:6005", "tc", ""] {
        assert!(
            !starts_with_tcp_scheme(multi_byte),
            "unexpected tcp:// match for {multi_byte:?}"
        );
    }
    assert!(starts_with_tcp_scheme("tcp://127.0.0.1:6005"));
    assert!(starts_with_tcp_scheme("TCP://[::1]:6005"));
    assert_eq!(
        parse_env_tcp_endpoints(Err(std::env::VarError::NotPresent), Ok("🦀🦀".to_string()),)
            .unwrap(),
        None
    );

    // 2. Fail-closed `VarError::NotUnicode` handling in `parse_env_lsp_binary`.
    assert_eq!(
        parse_env_lsp_binary(
            "MCP_STUDIO_LSP_RUST",
            Err(std::env::VarError::NotPresent),
            Err(std::env::VarError::NotPresent),
        )
        .unwrap(),
        None
    );
    assert_eq!(
        parse_env_lsp_binary(
            "MCP_STUDIO_LSP_GDSCRIPT",
            Ok("🦀🦀".to_string()),
            Ok("/bin/fallback".to_string()),
        )
        .unwrap(),
        Some("🦀🦀".to_string())
    );
    assert_eq!(
        parse_env_lsp_binary(
            "MCP_STUDIO_LSP_GDSCRIPT",
            Ok("TCP://127.0.0.1:6005".to_string()),
            Ok("/bin/fallback".to_string()),
        )
        .unwrap(),
        Some("/bin/fallback".to_string())
    );
    let err_spec = parse_env_lsp_binary(
        "MCP_STUDIO_LSP_RUST",
        Err(std::env::VarError::NotUnicode(std::ffi::OsString::from(
            "bad",
        ))),
        Ok("/bin/fallback".to_string()),
    )
    .unwrap_err();
    assert!(
        err_spec
            .to_string()
            .contains("MCP_STUDIO_LSP_RUST must be valid UTF-8"),
        "{err_spec}"
    );
    let err_glob = parse_env_lsp_binary(
        "MCP_STUDIO_LSP_RUST",
        Ok("   ".to_string()),
        Err(std::env::VarError::NotUnicode(std::ffi::OsString::from(
            "bad",
        ))),
    )
    .unwrap_err();
    assert!(
        err_glob
            .to_string()
            .contains("MCP_STUDIO_LSP_BIN must be valid UTF-8"),
        "{err_glob}"
    );

    // 3. Executable bit enforcement on Unix inside `resolve_executable`.
    let base_tmp = std::env::temp_dir().join(format!(
        "mcp_studio_lsp_tsh15_fixes_{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&base_tmp).unwrap();
    let non_exec = base_tmp.join("not_executable_lsp");
    let yes_exec = base_tmp.join("yes_executable_lsp");
    fs::write(
        &non_exec,
        "#!/bin/sh
",
    )
    .unwrap();
    fs::write(
        &yes_exec,
        "#!/bin/sh
",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&yes_exec, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            resolve_executable(&non_exec.to_string_lossy()).is_none(),
            "non-executable file must not resolve as LSP binary"
        );
        assert_eq!(
            resolve_executable(&yes_exec.to_string_lossy()),
            Some(yes_exec.clone())
        );
    }

    // 4. `capture_published_diagnostics` and `drain_diagnostics_until` compare URIs via `file_uris_equal`.
    let (tx, rx) = mpsc::channel();
    let mut session = LspClientSession {
        child: None,
        writer: None,
        rx,
        stderr_tail: None,
        capabilities: LspServerCapabilities::default(),
        timeout: Duration::from_secs(1),
        next_req_id: 1,
        target_doc_uri: Some("file:///tmp/my%20dir/a.rs".to_string()),
        collected_diagnostics: Vec::new(),
    };
    session.capture_published_diagnostics(&json!({
        "uri": "file:///tmp/my%20dir/b.rs",
        "diagnostics": [{ "severity": 1, "message": "wrong file", "range": { "start": { "line": 0, "character": 0 } } }]
    }));
    session.capture_published_diagnostics(&json!({
        "uri": "file:///tmp/my dir/a.rs",
        "diagnostics": [{ "severity": 1, "message": "captured decoded", "range": { "start": { "line": 0, "character": 0 } } }]
    }));
    assert_eq!(session.collected_diagnostics.len(), 1);
    assert_eq!(session.collected_diagnostics[0].message, "captured decoded");

    session.collected_diagnostics.clear();
    tx.send(Ok(json!({
        "jsonrpc": "2.0",
        "method": "textDocument/publishDiagnostics",
        "params": {
            "uri": "file:///tmp/my dir/other.rs",
            "diagnostics": [{ "severity": 1, "message": "ignore", "range": { "start": { "line": 0, "character": 0 } } }]
        }
    })))
    .unwrap();
    tx.send(Ok(json!({
        "jsonrpc": "2.0",
        "method": "textDocument/publishDiagnostics",
        "params": {
            "uri": "file:///tmp/my dir/a.rs",
            "diagnostics": [{ "severity": 2, "message": "drained decoded", "range": { "start": { "line": 1, "character": 2 } } }]
        }
    })))
    .unwrap();
    session.drain_diagnostics_until("file:///tmp/my%20dir/a.rs", Duration::from_millis(500));
    assert_eq!(session.collected_diagnostics.len(), 1);
    assert_eq!(session.collected_diagnostics[0].message, "drained decoded");

    let _ = fs::remove_dir_all(&base_tmp);
}

#[test]
fn close_lsp_document_emits_did_close_and_preserves_other_docs() {
    let _guard = pool_test_lock();
    reap_lsp_sessions(Duration::ZERO, 0);

    let dir = std::env::temp_dir().join(format!(
        "mcp_studio_lsp_didclose_{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let real_proj = dir.join("real_proj");
    fs::create_dir_all(&real_proj).unwrap();
    let file_a = real_proj.join("a.rs");
    let file_b = real_proj.join("b.rs");
    fs::write(&file_a, "fn alpha() {}\n").unwrap();
    fs::write(&file_b, "fn beta() {}\n").unwrap();

    let log_path = dir.join("didclose.log");
    let log_literal = serde_json::to_string(&log_path.to_string_lossy().into_owned()).unwrap();
    let mock_script = dir.join("mock_didclose_lsp.py");
    fs::write(
        &mock_script,
        format!(
            r#"#!/usr/bin/env python3
import sys, json

LOG_PATH = {log_literal}

def log_event(text):
    with open(LOG_PATH, "a", encoding="utf-8") as lf:
        lf.write(text + "\n")

def read_msg():
    headers = {{}}
    while True:
        line = sys.stdin.readline()
        if not line:
            return None
        line = line.strip()
        if not line:
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    length = int(headers.get("content-length", "0"))
    if length <= 0:
        return None
    body = sys.stdin.read(length)
    return json.loads(body)

def send_msg(obj):
    raw = json.dumps(obj).encode("utf-8")
    sys.stdout.write(f"Content-Length: {{len(raw)}}\r\n\r\n")
    sys.stdout.flush()
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.flush()

while True:
    msg = read_msg()
    if msg is None:
        break
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        send_msg({{"jsonrpc": "2.0", "id": req_id, "result": {{"capabilities": {{"textDocumentSync": {{"openClose": True, "change": 1}}, "documentSymbolProvider": True}}}}}})
    elif method == "textDocument/didClose":
        uri = msg["params"]["textDocument"]["uri"]
        log_event("close:" + uri)
    elif method == "textDocument/documentSymbol":
        send_msg({{"jsonrpc": "2.0", "id": req_id, "result": []}})
    elif method == "shutdown":
        send_msg({{"jsonrpc": "2.0", "id": req_id, "result": None}})
    elif method == "exit":
        break
"#
        ),
    )
    .unwrap();

    let lsp_a = LspSidecarSource::new(&real_proj)
        .with_file_path("a.rs")
        .with_binary("python3")
        .with_args([mock_script.to_string_lossy().to_string()]);
    let lsp_b = LspSidecarSource::new(&real_proj)
        .with_file_path("b.rs")
        .with_binary("python3")
        .with_args([mock_script.to_string_lossy().to_string()]);

    let _ = lsp_a.list_symbols("fn alpha() {}\n").unwrap();
    let _ = lsp_b.list_symbols("fn beta() {}\n").unwrap();
    assert_eq!(lsp_session_count(), 1);

    let uri_a = path_to_file_uri(&file_a);
    let uri_b = path_to_file_uri(&file_b);
    fs::remove_file(&file_a).unwrap();

    #[cfg(unix)]
    let close_dir = {
        let link_proj = dir.join("link_proj");
        std::os::unix::fs::symlink(&real_proj, &link_proj).unwrap();
        link_proj
    };
    #[cfg(not(unix))]
    let close_dir = real_proj.clone();

    assert_eq!(close_lsp_document(&close_dir, "a.rs"), 1);
    assert_eq!(close_lsp_document(&close_dir, "a.rs"), 0);
    assert_eq!(lsp_session_count(), 1);

    reap_lsp_sessions(Duration::ZERO, 0);

    let log = fs::read_to_string(&log_path).unwrap_or_default();
    let events: Vec<&str> = log.lines().collect();
    assert_eq!(
        events.len(),
        2,
        "expected a.rs then b.rs didClose: {events:?}"
    );
    assert!(
        file_uris_equal(events[0].strip_prefix("close:").unwrap_or(""), &uri_a),
        "first didClose must target a.rs, got {:?}",
        events[0]
    );
    assert!(
        file_uris_equal(events[1].strip_prefix("close:").unwrap_or(""), &uri_b),
        "b.rs must remain open until session reap, got {:?}",
        events[1]
    );

    let _ = fs::remove_dir_all(&dir);
}
