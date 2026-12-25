//! Bounded stdio and loopback TCP JSON-RPC 2.0 LSP transport, session lifecycle, and stderr tail capture.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::process::{Child, ChildStderr, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::symbol::AstError;

use super::discovery::is_valid_tcp_host_port;
use super::parse::{parse_diagnostic_report, parse_published_diagnostics};
use super::uri::file_uris_equal;
use super::{LspDiagnostic, LspServerCapabilities, PooledLspEntry};

const MAX_LSP_FRAME_BYTES: usize = 2 * 1024 * 1024;
pub(super) const MAX_LSP_STDERR_BYTES: usize = 4 * 1024;
const LSP_STDERR_EOF_WAIT_MS: u64 = 50;
const LSP_EXIT_GRACE_MS: u64 = 150;
const LSP_EXIT_POLL_MS: u64 = 5;
// Bounded polling interval and per-attempt connect slice while waiting for a spawned
// loopback TCP LSP (e.g. Godot `--headless --editor --lsp-port`) to begin listening.
const LSP_TCP_CONNECT_POLL_MS: u64 = 50;
const LSP_TCP_ATTEMPT_TIMEOUT_MS: u64 = 200;
const LSP_ERR_CONTENT_MODIFIED: i64 = -32801;
const LSP_ERR_SERVER_CANCELLED: i64 = -32802;
const MAX_CONTENT_MODIFIED_RETRIES: usize = 6;
const CONTENT_MODIFIED_BASE_BACKOFF_MS: u64 = 100;

#[derive(Default)]
pub(super) struct StderrTailState {
    buf: VecDeque<u8>,
    done: bool,
}

pub(super) fn append_stderr_tail(buf: &mut VecDeque<u8>, chunk: &[u8], cap: usize) {
    if cap == 0 || chunk.is_empty() {
        return;
    }
    if chunk.len() >= cap {
        buf.clear();
        buf.extend(&chunk[chunk.len() - cap..]);
        return;
    }
    let overflow = (buf.len() + chunk.len()).saturating_sub(cap);
    for _ in 0..overflow {
        buf.pop_front();
    }
    buf.extend(chunk);
}

pub(super) fn decode_stderr_tail(buf: &VecDeque<u8>) -> String {
    let mut bytes: Vec<u8> = buf.iter().copied().collect();
    // Skip leading UTF-8 continuation bytes left after front truncation.
    let start = bytes
        .iter()
        .position(|b| (b & 0b1100_0000) != 0b1000_0000)
        .unwrap_or(bytes.len());
    if start > 0 {
        bytes.drain(..start);
    }
    String::from_utf8_lossy(&bytes).trim().to_string()
}

// ------------------------------------------------------------ stdio / TCP session

pub(super) struct ChildGuard {
    child: Child,
}

fn terminate_lsp_child(child: &mut std::process::Child) {
    match child.try_wait() {
        Ok(Some(_)) => return,
        Ok(None) => {}
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => return,
        Err(e) => eprintln!("mcp-studio-ast-engine: failed to poll LSP child: {e}"),
    }
    if let Err(e) = child.kill()
        && e.kind() != std::io::ErrorKind::InvalidInput
    {
        eprintln!("mcp-studio-ast-engine: failed to kill LSP child: {e}");
    }
    if let Err(e) = child.wait()
        && e.kind() != std::io::ErrorKind::InvalidInput
    {
        eprintln!("mcp-studio-ast-engine: failed to reap LSP child: {e}");
    }
}

fn wait_for_graceful_exit(child: &mut Child, grace: Duration) {
    let deadline = Instant::now() + grace;
    let poll = Duration::from_millis(LSP_EXIT_POLL_MS);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    return;
                }
                thread::sleep(poll.min(deadline - now));
            }
            Err(e) => {
                if e.kind() != std::io::ErrorKind::InvalidInput {
                    eprintln!("mcp-studio-ast-engine: failed waiting for LSP exit: {e}");
                }
                return;
            }
        }
    }
}

pub(super) enum LspTransportWriter {
    Stdio(ChildStdin),
    Tcp(TcpStream),
}

impl LspTransportWriter {
    fn write_frame(&mut self, header: &[u8], body: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Stdio(stdin) => stdin
                .write_all(header)
                .and_then(|_| stdin.write_all(body))
                .and_then(|_| stdin.flush()),
            Self::Tcp(stream) => stream
                .write_all(header)
                .and_then(|_| stream.write_all(body))
                .and_then(|_| stream.flush()),
        }
    }

    fn set_write_timeout(&self, timeout: Duration) {
        if let Self::Tcp(stream) = self {
            let effective = timeout.max(Duration::from_millis(1));
            if let Err(e) = stream.set_write_timeout(Some(effective)) {
                eprintln!("mcp-studio-ast-engine: LSP TCP set_write_timeout warning: {e}");
            }
        }
    }

    fn close(self) {
        match self {
            Self::Stdio(stdin) => drop(stdin),
            Self::Tcp(stream) => {
                if let Err(e) = stream.shutdown(Shutdown::Both)
                    && e.kind() != std::io::ErrorKind::NotConnected
                {
                    eprintln!("mcp-studio-ast-engine: LSP TCP shutdown warning: {e}");
                }
            }
        }
    }
}

fn spawn_stderr_tail_reader(stderr: ChildStderr) -> Arc<(Mutex<StderrTailState>, Condvar)> {
    let stderr_tail = Arc::new((
        Mutex::new(StderrTailState {
            buf: VecDeque::with_capacity(MAX_LSP_STDERR_BYTES),
            done: false,
        }),
        Condvar::new(),
    ));
    let tail_writer = Arc::clone(&stderr_tail);
    thread::spawn(move || {
        let mut reader = stderr;
        let mut buf = [0u8; 1024];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let (lock, _) = &*tail_writer;
                    let mut state = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                    append_stderr_tail(&mut state.buf, &buf[..n], MAX_LSP_STDERR_BYTES);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let (lock, cvar) = &*tail_writer;
        let mut state = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        state.done = true;
        cvar.notify_all();
    });
    stderr_tail
}

fn read_stderr_tail(
    stderr_tail: &Arc<(Mutex<StderrTailState>, Condvar)>,
    wait_for_eof: bool,
) -> String {
    let (lock, cvar) = &**stderr_tail;
    let guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let state = if wait_for_eof && !guard.done {
        let (waited, _) = cvar
            .wait_timeout_while(guard, Duration::from_millis(LSP_STDERR_EOF_WAIT_MS), |s| {
                !s.done
            })
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        waited
    } else {
        guard
    };
    decode_stderr_tail(&state.buf)
}

fn spawn_frame_reader<R: Read + Send + 'static>(stream: R) -> Receiver<Result<Value, String>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(stream);
        loop {
            match read_lsp_frame(&mut reader) {
                Ok(Some(msg)) => {
                    if tx.send(Ok(msg)).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    if tx.send(Err(err)).is_err() {
                        // Receiver dropped before error delivery.
                    }
                    break;
                }
            }
        }
    });
    rx
}

fn configure_tcp_stream(stream: &TcpStream, write_timeout: Duration) -> Result<(), AstError> {
    if let Err(e) = stream.set_nodelay(true) {
        eprintln!("mcp-studio-ast-engine: LSP TCP set_nodelay warning: {e}");
    }
    let effective = write_timeout.max(Duration::from_millis(1));
    stream.set_write_timeout(Some(effective)).map_err(|e| {
        AstError::ExternalUnavailable(format!("failed to set LSP TCP write timeout: {e}"))
    })
}

fn connect_tcp_bounded(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, AstError> {
    if !is_valid_tcp_host_port(host, port) {
        return Err(AstError::ExternalUnavailable(format!(
            "invalid or non-loopback LSP TCP endpoint '{host}:{port}': only loopback hosts are permitted"
        )));
    }
    let unbracketed = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());
    let mut addrs: Vec<std::net::SocketAddr> = (unbracketed, port)
        .to_socket_addrs()
        .map_err(|e| {
            AstError::ExternalUnavailable(format!(
                "failed to resolve LSP TCP endpoint '{host}:{port}': {e}"
            ))
        })?
        // Re-check resolved IPs so a modified hosts entry cannot redirect `localhost` off loopback.
        .filter(|addr| addr.ip().is_loopback())
        .collect();
    // Prefer IPv4 loopback because Godot binds `127.0.0.1` by default.
    addrs.sort_by_key(|addr| u8::from(!addr.is_ipv4()));
    addrs.dedup();
    if addrs.is_empty() {
        return Err(AstError::ExternalUnavailable(format!(
            "LSP TCP endpoint '{host}:{port}' resolved to no loopback addresses"
        )));
    }
    let deadline = Instant::now() + timeout;
    let mut last_err = None;
    for addr in addrs {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        match TcpStream::connect_timeout(&addr, deadline - now) {
            Ok(stream) => {
                configure_tcp_stream(&stream, timeout)?;
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    let detail = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "connection deadline exhausted".to_string());
    Err(AstError::ExternalUnavailable(format!(
        "failed to connect to LSP TCP endpoint '{host}:{port}': {detail}"
    )))
}

fn reserve_loopback_port() -> Result<u16, AstError> {
    // Godot `--lsp-port` binds IPv4 loopback (`127.0.0.1`) by default; dropping the listener
    // before spawning carries the standard ephemeral-port TOCTOU race if another process binds it.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| {
        AstError::ExternalUnavailable(format!(
            "failed to reserve loopback port for Godot LSP: {e}"
        ))
    })?;
    let port = listener
        .local_addr()
        .map_err(|e| {
            AstError::ExternalUnavailable(format!("failed to inspect reserved Godot LSP port: {e}"))
        })?
        .port();
    drop(listener);
    Ok(port)
}

pub(super) fn shutdown_lsp_session(entry: &mut PooledLspEntry) {
    if entry.session.capabilities.open_close {
        let mut uris: Vec<String> = entry.doc_versions.keys().cloned().collect();
        uris.sort();
        for uri in uris {
            if let Err(e) = entry.session.notify(
                "textDocument/didClose",
                json!({ "textDocument": { "uri": uri } }),
            ) {
                eprintln!("mcp-studio-ast-engine: LSP didClose notify warning: {e}");
            }
        }
    }
    entry.doc_versions.clear();
    entry.doc_hashes.clear();
    let exit_sent = if entry.session.child.is_some() {
        if let Err(e) = entry.session.request_best_effort("shutdown", Value::Null) {
            // Server already closed or unresponsive (Godot returns -32601); still attempt exit.
            eprintln!("mcp-studio-ast-engine: LSP shutdown request warning: {e}");
        }
        match entry.session.notify("exit", Value::Null) {
            Ok(()) => true,
            Err(e) => {
                eprintln!("mcp-studio-ast-engine: LSP exit notify warning: {e}");
                false
            }
        }
    } else {
        // Attached external TCP server (e.g. a running Godot editor): close only our socket
        // so the external editor process stays alive.
        false
    };
    // Close stdin/socket so the peer sees EOF before any forced SIGKILL on owned child drop.
    if let Some(writer) = entry.session.writer.take() {
        writer.close();
    }
    if exit_sent && let Some(guard) = entry.session.child.as_mut() {
        wait_for_graceful_exit(&mut guard.child, Duration::from_millis(LSP_EXIT_GRACE_MS));
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        terminate_lsp_child(&mut self.child);
    }
}

pub(super) struct LspClientSession {
    pub(super) child: Option<ChildGuard>,
    pub(super) writer: Option<LspTransportWriter>,
    pub(super) rx: Receiver<Result<Value, String>>,
    pub(super) stderr_tail: Option<Arc<(Mutex<StderrTailState>, Condvar)>>,
    pub(super) capabilities: LspServerCapabilities,
    pub(super) timeout: Duration,
    pub(super) next_req_id: i64,
    pub(super) target_doc_uri: Option<String>,
    pub(super) collected_diagnostics: Vec<LspDiagnostic>,
}

impl LspClientSession {
    pub(super) fn spawn_stdio(
        bin: &Path,
        args: &[String],
        cwd: &Path,
        timeout: Duration,
    ) -> Result<Self, AstError> {
        let mut child = Command::new(bin)
            .args(args)
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| AstError::ExternalUnavailable(format!("failed to spawn LSP: {e}")))?;

        let Some(stdin) = child.stdin.take() else {
            terminate_lsp_child(&mut child);
            return Err(AstError::ExternalUnavailable(
                "LSP stdin pipe unavailable".to_string(),
            ));
        };
        let Some(stdout) = child.stdout.take() else {
            terminate_lsp_child(&mut child);
            return Err(AstError::ExternalUnavailable(
                "LSP stdout pipe unavailable".to_string(),
            ));
        };
        let Some(stderr) = child.stderr.take() else {
            terminate_lsp_child(&mut child);
            return Err(AstError::ExternalUnavailable(
                "LSP stderr pipe unavailable".to_string(),
            ));
        };

        let stderr_tail = spawn_stderr_tail_reader(stderr);
        let rx = spawn_frame_reader(stdout);

        Ok(Self {
            child: Some(ChildGuard { child }),
            writer: Some(LspTransportWriter::Stdio(stdin)),
            rx,
            stderr_tail: Some(stderr_tail),
            capabilities: LspServerCapabilities::default(),
            timeout,
            next_req_id: 1,
            target_doc_uri: None,
            collected_diagnostics: Vec::new(),
        })
    }

    pub(super) fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<Self, AstError> {
        let write_stream = connect_tcp_bounded(host, port, timeout)?;
        let read_stream = write_stream.try_clone().map_err(|e| {
            AstError::ExternalUnavailable(format!("failed to clone LSP TCP stream: {e}"))
        })?;
        let rx = spawn_frame_reader(read_stream);
        Ok(Self {
            child: None,
            writer: Some(LspTransportWriter::Tcp(write_stream)),
            rx,
            stderr_tail: None,
            capabilities: LspServerCapabilities::default(),
            timeout,
            next_req_id: 1,
            target_doc_uri: None,
            collected_diagnostics: Vec::new(),
        })
    }

    pub(super) fn spawn_godot_tcp(
        bin: &Path,
        extra_args: &[String],
        cwd: &Path,
        init_timeout: Duration,
    ) -> Result<Self, AstError> {
        let port = reserve_loopback_port()?;
        let mut child = Command::new(bin)
            .args(["--headless", "--editor", "--path"])
            .arg(cwd)
            .arg("--lsp-port")
            .arg(port.to_string())
            .args(extra_args)
            .current_dir(cwd)
            .stdin(Stdio::null())
            // Discard stdout so verbose headless editor logs never block on a full pipe.
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                AstError::ExternalUnavailable(format!("failed to spawn Godot LSP editor: {e}"))
            })?;

        let Some(stderr) = child.stderr.take() else {
            terminate_lsp_child(&mut child);
            return Err(AstError::ExternalUnavailable(
                "Godot LSP stderr pipe unavailable".to_string(),
            ));
        };
        let stderr_tail = spawn_stderr_tail_reader(stderr);
        let mut guard = ChildGuard { child };
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let deadline = Instant::now() + init_timeout;
        let poll = Duration::from_millis(LSP_TCP_CONNECT_POLL_MS);

        let write_stream = loop {
            match guard.child.try_wait() {
                Ok(Some(status)) => {
                    let tail = read_stderr_tail(&stderr_tail, true);
                    let base = format!("Godot LSP exited early with status {status}");
                    let msg = if tail.is_empty() {
                        base
                    } else {
                        format!("{base} (stderr tail: {tail})")
                    };
                    return Err(AstError::ExternalUnavailable(msg));
                }
                Ok(None) => {}
                Err(e) => {
                    return Err(AstError::ExternalUnavailable(format!(
                        "failed polling Godot LSP child: {e}"
                    )));
                }
            }
            let now = Instant::now();
            if now >= deadline {
                let tail = read_stderr_tail(&stderr_tail, false);
                let base = format!(
                    "Godot LSP TCP port {addr} did not become ready within {}ms",
                    init_timeout.as_millis()
                );
                let msg = if tail.is_empty() {
                    base
                } else {
                    format!("{base} (stderr tail: {tail})")
                };
                return Err(AstError::ExternalUnavailable(msg));
            }
            let attempt = Duration::from_millis(LSP_TCP_ATTEMPT_TIMEOUT_MS).min(deadline - now);
            if let Ok(stream) = TcpStream::connect_timeout(&addr, attempt) {
                configure_tcp_stream(&stream, init_timeout)?;
                break stream;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !remaining.is_zero() {
                thread::sleep(poll.min(remaining));
            }
        };

        let read_stream = write_stream.try_clone().map_err(|e| {
            AstError::ExternalUnavailable(format!("failed to clone Godot LSP TCP stream: {e}"))
        })?;
        let rx = spawn_frame_reader(read_stream);
        Ok(Self {
            child: Some(guard),
            writer: Some(LspTransportWriter::Tcp(write_stream)),
            rx,
            stderr_tail: Some(stderr_tail),
            capabilities: LspServerCapabilities::default(),
            timeout: init_timeout,
            next_req_id: 1,
            target_doc_uri: None,
            collected_diagnostics: Vec::new(),
        })
    }

    pub(super) fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
        if let Some(ref writer) = self.writer {
            writer.set_write_timeout(timeout);
        }
    }

    fn stderr_tail_text(&self, wait_for_eof: bool) -> String {
        match self.stderr_tail.as_ref() {
            Some(tail) => read_stderr_tail(tail, wait_for_eof),
            None => String::new(),
        }
    }

    fn format_error_with_stderr(&self, msg: String, wait_for_eof: bool) -> String {
        let tail = self.stderr_tail_text(wait_for_eof);
        if tail.is_empty() {
            msg
        } else {
            format!("{msg} (stderr tail: {tail})")
        }
    }

    fn send_json(&mut self, payload: &Value) -> Result<(), AstError> {
        let body = serde_json::to_vec(payload)
            .map_err(|e| AstError::ExternalUnavailable(format!("LSP serialize error: {e}")))?;
        let header = format!("Content-Length: {}\r\n\r\n", body.len());
        let Some(writer) = self.writer.as_mut() else {
            return Err(AstError::ExternalUnavailable(
                self.format_error_with_stderr("LSP transport closed".to_string(), true),
            ));
        };
        writer.write_frame(header.as_bytes(), &body).map_err(|e| {
            AstError::ExternalUnavailable(
                self.format_error_with_stderr(format!("LSP write failed: {e}"), true),
            )
        })
    }

    pub(super) fn notify(&mut self, method: &str, params: Value) -> Result<(), AstError> {
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }))
    }

    fn handle_server_request(&mut self, msg: &Value) -> Result<bool, AstError> {
        let Some(method) = msg.get("method").and_then(|m| m.as_str()) else {
            return Ok(false);
        };
        let Some(req_id) = msg.get("id").filter(|v| !v.is_null()) else {
            return Ok(false);
        };
        let reply = match method {
            "workspace/configuration" => {
                let count = msg
                    .get("params")
                    .and_then(|p| p.get("items"))
                    .and_then(|i| i.as_array())
                    .map(|a| a.len().max(1))
                    .unwrap_or(1);
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": vec![Value::Null; count],
                })
            }
            "window/workDoneProgress/create"
            | "client/registerCapability"
            | "workspace/diagnostic/refresh" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": Value::Null,
            }),
            other => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": format!("method not supported by client: {other}"),
                }
            }),
        };
        self.send_json(&reply)?;
        Ok(true)
    }

    pub(super) fn capture_published_diagnostics(&mut self, params: &Value) {
        let Some(target) = self.target_doc_uri.as_deref() else {
            return;
        };
        let uri = params.get("uri").and_then(|u| u.as_str()).unwrap_or("");
        if file_uris_equal(uri, target) {
            self.collected_diagnostics
                .extend(parse_published_diagnostics(params));
        }
    }

    fn alloc_req_id(&mut self) -> i64 {
        let id = self.next_req_id;
        self.next_req_id = self.next_req_id.saturating_add(1);
        id
    }

    pub(super) fn request(&mut self, method: &str, params: Value) -> Result<Value, AstError> {
        let mut cur_id = self.alloc_req_id();
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": cur_id,
            "method": method,
            "params": params,
        }))?;

        let deadline = Instant::now() + self.timeout;
        let mut retries = 0usize;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(AstError::ExternalUnavailable(
                    self.format_error_with_stderr(
                        format!(
                            "LSP request '{method}' timed out after {}ms",
                            self.timeout.as_millis()
                        ),
                        false,
                    ),
                ));
            }
            let remaining = deadline - now;
            let frame = self.rx.recv_timeout(remaining).map_err(|err| {
                let (reason, wait_eof) = match err {
                    mpsc::RecvTimeoutError::Timeout => (
                        format!(
                            "LSP request '{method}' timed out after {}ms",
                            self.timeout.as_millis()
                        ),
                        false,
                    ),
                    mpsc::RecvTimeoutError::Disconnected => {
                        (format!("LSP request '{method}' closed unexpectedly"), true)
                    }
                };
                AstError::ExternalUnavailable(self.format_error_with_stderr(reason, wait_eof))
            })?;
            let msg = frame.map_err(|e| {
                AstError::ExternalUnavailable(self.format_error_with_stderr(e, true))
            })?;

            // Reply to server-initiated requests before matching our own `id` so colliding ids never misroute.
            if self.handle_server_request(&msg)? {
                continue;
            }

            // Capture server-pushed diagnostics notifications strictly for the active document URI.
            if msg.get("method").and_then(|m| m.as_str()) == Some("textDocument/publishDiagnostics")
            {
                if let Some(params) = msg.get("params") {
                    self.capture_published_diagnostics(params);
                }
                continue;
            }

            if msg.get("id").and_then(|v| v.as_i64()) == Some(cur_id) {
                if let Some(err) = msg.get("error") {
                    let code = err.get("code").and_then(|c| c.as_i64());
                    let retrigger = code == Some(LSP_ERR_CONTENT_MODIFIED)
                        || (code == Some(LSP_ERR_SERVER_CANCELLED)
                            && method == "textDocument/diagnostic"
                            && err
                                .get("data")
                                .and_then(|d| d.get("retriggerRequest"))
                                .and_then(|b| b.as_bool())
                                == Some(true));
                    if retrigger
                        && retries < MAX_CONTENT_MODIFIED_RETRIES
                        && method != "initialize"
                        && method != "shutdown"
                    {
                        let backoff_ms =
                            CONTENT_MODIFIED_BASE_BACKOFF_MS.saturating_mul(1u64 << retries.min(4));
                        let now = Instant::now();
                        if now < deadline {
                            let wait = Duration::from_millis(backoff_ms).min(deadline - now);
                            if !wait.is_zero() {
                                thread::sleep(wait);
                            }
                            if Instant::now() < deadline {
                                retries += 1;
                                cur_id = self.alloc_req_id();
                                self.send_json(&json!({
                                    "jsonrpc": "2.0",
                                    "id": cur_id,
                                    "method": method,
                                    "params": params,
                                }))?;
                                continue;
                            }
                        }
                    }
                    let message = err
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("LSP error");
                    return Err(AstError::ExternalUnavailable(
                        self.format_error_with_stderr(
                            format!("LSP '{method}' failed: {message}"),
                            false,
                        ),
                    ));
                }
                return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
            }
        }
    }

    pub(super) fn pull_diagnostics(
        &mut self,
        target_uri: &str,
        budget: Duration,
    ) -> Result<Option<Vec<LspDiagnostic>>, AstError> {
        let prev = self.timeout;
        self.set_timeout(budget);
        let res = self.request(
            "textDocument/diagnostic",
            json!({ "textDocument": { "uri": target_uri } }),
        );
        self.set_timeout(prev);
        res.map(|v| parse_diagnostic_report(&v))
    }

    fn request_best_effort(&mut self, method: &str, params: Value) -> Result<Value, AstError> {
        let prev = self.timeout;
        self.set_timeout(Duration::from_millis(200));
        let res = self.request(method, params);
        self.set_timeout(prev);
        res
    }

    pub(super) fn drain_diagnostics_until(&mut self, target_uri: &str, budget: Duration) {
        let deadline = Instant::now() + budget;
        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let Ok(frame) = self.rx.recv_timeout(deadline - now) else {
                break;
            };
            let Ok(msg) = frame else {
                break;
            };
            match self.handle_server_request(&msg) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => {
                    eprintln!("mcp-studio-ast-engine: failed replying to LSP server request: {e}");
                    break;
                }
            }
            if msg.get("method").and_then(|m| m.as_str()) == Some("textDocument/publishDiagnostics")
                && let Some(params) = msg.get("params")
            {
                let uri = params.get("uri").and_then(|u| u.as_str()).unwrap_or("");
                if file_uris_equal(uri, target_uri) {
                    self.collected_diagnostics
                        .extend(parse_published_diagnostics(params));
                    break;
                }
            }
        }
    }
}

pub(super) fn read_lsp_frame<R: BufRead>(reader: &mut R) -> Result<Option<Value>, String> {
    let mut content_length: Option<usize> = None;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("LSP header read error: {e}"))?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("Content-Length")
        {
            let parsed = v
                .trim()
                .parse::<usize>()
                .map_err(|_| "invalid LSP Content-Length header".to_string())?;
            if parsed > MAX_LSP_FRAME_BYTES {
                return Err(format!("LSP frame exceeds {MAX_LSP_FRAME_BYTES} bytes"));
            }
            content_length = Some(parsed);
        }
    }
    let Some(len) = content_length else {
        return Err("missing Content-Length header in LSP frame".to_string());
    };
    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .map_err(|e| format!("LSP body read error: {e}"))?;
    let parsed: Value =
        serde_json::from_slice(&body).map_err(|e| format!("invalid LSP JSON body: {e}"))?;
    Ok(Some(parsed))
}
