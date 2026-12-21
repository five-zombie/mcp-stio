//! Optional stdio / TCP JSON-RPC 2.0 LSP sidecar adapter (`T-15.3` / `D37` / `T-SH.15`).
//!
//! Architectural rules:
//! - Never embeds or requires an external LSP daemon by default.
//! - When `symbol_source` is `"lsp"` (or `"auto"` with a configured/detected LSP server),
//!   communicates over standard LSP `Content-Length` framing via either stdio pipes or TCP
//!   (for Godot `--lsp-port` attach or headless loopback spawn) with bounded timeouts and
//!   RAII `kill()` + `wait()` cleanup for owned child processes (zero zombie processes).
//! - Converts LSP 0-based `(line, character)` ranges into exact UTF-8 byte offsets
//!   under the exact same `SymbolSource` contract as `TreeSitterSource`.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::source::SymbolSource;
use crate::symbol::{
    AstError, AstLanguage, CrossFileReference, FileLocation, Position, Range, Reference, Symbol,
    SymbolKind, TextSpan, WorkspaceSymbolHit,
};
use crate::treesitter::{TreeSitterSource, definition_name_range_in};

/// Default timeout for warm per-request LSP RPC calls (`documentSymbol`, `definition`, `references`).
pub const DEFAULT_LSP_TIMEOUT_MS: u64 = 2_500;
/// Default timeout for cold-start LSP `initialize` handshakes (gives `rust-analyzer`/`gopls` room to boot).
pub const DEFAULT_LSP_INIT_TIMEOUT_MS: u64 = 10_000;
/// Default wait budget when draining `textDocument/publishDiagnostics` after an in-memory overlay update.
pub const DEFAULT_LSP_OVERLAY_WAIT_MS: u64 = 2_000;
pub const DEFAULT_LSP_IDLE_TTL_SECS: u64 = 120;
pub const MAX_POOLED_LSP_SESSIONS: usize = 4;
const MAX_LSP_FRAME_BYTES: usize = 2 * 1024 * 1024;
const MAX_CROSS_FILE_SOURCE_BYTES: usize = 2 * 1024 * 1024;
const MAX_CROSS_FILE_SOURCE_CACHE_BYTES: usize = 8 * 1024 * 1024;
const MAX_LSP_STDERR_BYTES: usize = 4 * 1024;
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

/// Sync mode advertised by the LSP server's `textDocumentSync` capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LspTextDocumentSync {
    None,
    Full,
    Incremental,
}

/// Parsed subset of LSP `ServerCapabilities` used by `mcp-studio` (`T-SH.7`, `T-SH.15`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LspServerCapabilities {
    pub text_document_sync: LspTextDocumentSync,
    pub open_close: bool,
    pub document_symbol_provider: bool,
    pub definition_provider: bool,
    pub references_provider: bool,
    pub hover_provider: bool,
    pub rename_provider: bool,
    pub prepare_rename_provider: bool,
    pub workspace_symbol_provider: bool,
    pub document_formatting_provider: bool,
    pub document_range_formatting_provider: bool,
    pub diagnostic_provider: bool,
}

impl Default for LspServerCapabilities {
    fn default() -> Self {
        Self {
            text_document_sync: LspTextDocumentSync::Full,
            open_close: true,
            document_symbol_provider: false,
            definition_provider: false,
            references_provider: false,
            hover_provider: false,
            rename_provider: false,
            prepare_rename_provider: false,
            workspace_symbol_provider: false,
            document_formatting_provider: false,
            document_range_formatting_provider: false,
            diagnostic_provider: false,
        }
    }
}

#[derive(Default)]
struct StderrTailState {
    buf: VecDeque<u8>,
    done: bool,
}

fn append_stderr_tail(buf: &mut VecDeque<u8>, chunk: &[u8], cap: usize) {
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

fn decode_stderr_tail(buf: &VecDeque<u8>) -> String {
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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum LspPoolTransport {
    Stdio { bin: PathBuf, args: Vec<String> },
    GodotTcp { bin: PathBuf, args: Vec<String> },
    TcpAttach { host: String, port: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct LspPoolKey {
    project_dir: PathBuf,
    lang: AstLanguage,
    transport: LspPoolTransport,
}

struct PooledLspEntry {
    session: LspClientSession,
    last_used: Instant,
    doc_versions: HashMap<String, i64>,
    doc_hashes: HashMap<String, [u8; 32]>,
}

fn hash_source_bytes(source: &str) -> [u8; 32] {
    let digest = Sha256::digest(source.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn lsp_session_pool() -> &'static Mutex<HashMap<LspPoolKey, PooledLspEntry>> {
    static POOL: OnceLock<Mutex<HashMap<LspPoolKey, PooledLspEntry>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn drain_evicted_entries(
    pool: &mut HashMap<LspPoolKey, PooledLspEntry>,
    idle_ttl: Duration,
    max_sessions: usize,
) -> Vec<PooledLspEntry> {
    let mut evicted = Vec::new();
    let expired_keys: Vec<LspPoolKey> = pool
        .iter()
        .filter(|(_, entry)| entry.last_used.elapsed() >= idle_ttl)
        .map(|(k, _)| k.clone())
        .collect();
    for key in expired_keys {
        if let Some(entry) = pool.remove(&key) {
            evicted.push(entry);
        }
    }
    while pool.len() > max_sessions {
        let Some(oldest_key) = pool
            .iter()
            .min_by_key(|(_, e)| e.last_used)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        if let Some(entry) = pool.remove(&oldest_key) {
            evicted.push(entry);
        }
    }
    evicted
}

fn shutdown_evicted_sessions(evicted: Vec<PooledLspEntry>) {
    for mut entry in evicted {
        shutdown_lsp_session(&mut entry);
    }
}

/// Number of warm LSP sidecar sessions currently held in the pool.
pub fn lsp_session_count() -> usize {
    let pool = lsp_session_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    pool.len()
}

/// Reap idle sessions (`elapsed >= idle_ttl`) and oldest excess entries (`len > max_sessions`).
/// Releases the pool lock before sending `shutdown`/`exit` and reaping child processes.
pub fn reap_lsp_sessions(idle_ttl: Duration, max_sessions: usize) -> usize {
    let evicted = {
        let mut pool = lsp_session_pool()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        drain_evicted_entries(&mut pool, idle_ttl, max_sessions)
    };
    let count = evicted.len();
    shutdown_evicted_sessions(evicted);
    count
}

/// A single diagnostic reported by an LSP server (`textDocument/publishDiagnostics`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LspDiagnostic {
    pub severity: &'static str,
    pub code: Option<String>,
    pub message: String,
    pub line: usize,
    pub column: usize,
}

/// Hover documentation and type signature returned by `textDocument/hover`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LspHoverInfo {
    pub contents: String,
    pub is_markdown: bool,
    pub range: Option<Range>,
}

/// Result returned by `textDocument/prepareRename` (`T-SH.15`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LspPrepareRename {
    /// Editable span returned directly as `Range` or `{ range, placeholder }`.
    Range {
        span: TextSpan,
        placeholder: Option<String>,
    },
    /// Server requested default client rename behavior (`{ "defaultBehavior": true }`).
    DefaultBehavior,
}

/// A single replacement edit inside an `LspDocumentEdit` (`T-SH.15`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LspTextEdit {
    pub span: TextSpan,
    pub new_text: String,
}

/// All text edits targeting a single workspace-relative file inside an `LspWorkspaceEdit` (`T-SH.15`).
///
/// `version` carries `OptionalVersionedTextDocumentIdentifier.version` when parsed from
/// `documentChanges` (`None` for `changes` maps or when omitted/null by the server).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LspDocumentEdit {
    pub path: String,
    pub version: Option<i64>,
    pub edits: Vec<LspTextEdit>,
}

/// Parsed LSP `WorkspaceEdit` (`changes` or `documentChanges`) with every URI validated
/// against `project_dir` via `file_uri_to_rel_path` (`T-SH.15`).
///
/// `mcp-studio` never advertises or executes `workspace/applyEdit` and never writes directly
/// to disk; callers convert these edits into Virtual Editor patches or previews.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LspWorkspaceEdit {
    pub documents: Vec<LspDocumentEdit>,
    /// `true` when parsed from `documentChanges`; `false` when parsed from `changes` or empty.
    pub from_document_changes: bool,
}

impl LspWorkspaceEdit {
    /// True when the edit carries no document edit entries.
    pub fn is_empty(&self) -> bool {
        self.documents.is_empty()
    }

    /// Total number of individual `TextEdit` replacements across all documents.
    pub fn total_edits(&self) -> usize {
        self.documents.iter().map(|doc| doc.edits.len()).sum()
    }
}

/// LSP `FormattingOptions` sent with `textDocument/formatting` (`T-SH.15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LspFormattingOptions {
    pub tab_size: u32,
    pub insert_spaces: bool,
    pub trim_trailing_whitespace: Option<bool>,
    pub insert_final_newline: Option<bool>,
    pub trim_final_newlines: Option<bool>,
}

impl Default for LspFormattingOptions {
    fn default() -> Self {
        Self {
            tab_size: 4,
            insert_spaces: true,
            trim_trailing_whitespace: None,
            insert_final_newline: None,
            trim_final_newlines: None,
        }
    }
}

impl LspFormattingOptions {
    /// Default formatting options tailored to language indentation conventions.
    pub fn for_language(lang: AstLanguage) -> Self {
        Self {
            insert_spaces: !matches!(lang, AstLanguage::Go | AstLanguage::GdScript),
            ..Self::default()
        }
    }

    fn to_json(self) -> Result<Value, AstError> {
        if self.tab_size == 0 {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP formatting tab_size: must be >= 1".to_string(),
            ));
        }
        let mut obj = serde_json::Map::new();
        obj.insert("tabSize".to_string(), json!(self.tab_size));
        obj.insert("insertSpaces".to_string(), json!(self.insert_spaces));
        if let Some(v) = self.trim_trailing_whitespace {
            obj.insert("trimTrailingWhitespace".to_string(), json!(v));
        }
        if let Some(v) = self.insert_final_newline {
            obj.insert("insertFinalNewline".to_string(), json!(v));
        }
        if let Some(v) = self.trim_final_newlines {
            obj.insert("trimFinalNewlines".to_string(), json!(v));
        }
        Ok(Value::Object(obj))
    }
}

/// Optional stdio / TCP JSON-RPC LSP adapter for a single workspace + file (`T-15.3` / `T-SH.15`).
#[derive(Debug, Clone)]
pub struct LspSidecarSource {
    project_dir: PathBuf,
    rel_file: Option<String>,
    lang: AstLanguage,
    bin_override: Option<PathBuf>,
    args_override: Option<Vec<String>>,
    tcp_override: Option<(String, u16)>,
    timeout: Duration,
    init_timeout: Duration,
    init_timeout_explicit: bool,
}

impl LspSidecarSource {
    pub fn new(project_dir: impl Into<PathBuf>) -> Self {
        Self {
            project_dir: project_dir.into(),
            rel_file: None,
            lang: AstLanguage::Rust,
            bin_override: None,
            args_override: None,
            tcp_override: None,
            timeout: Duration::from_millis(DEFAULT_LSP_TIMEOUT_MS),
            init_timeout: Duration::from_millis(DEFAULT_LSP_INIT_TIMEOUT_MS),
            init_timeout_explicit: false,
        }
    }

    pub fn with_file_path(mut self, rel_file: impl Into<String>) -> Self {
        let rel = rel_file.into();
        if let Some(detected) = AstLanguage::from_path(&rel) {
            self.lang = detected;
        }
        self.rel_file = Some(rel);
        self
    }

    pub fn with_language(mut self, lang: AstLanguage) -> Self {
        self.lang = lang;
        self
    }

    pub fn with_binary(mut self, bin: impl Into<PathBuf>) -> Self {
        self.tcp_override = None;
        self.bin_override = Some(bin.into());
        self
    }

    /// Attach to an already-running loopback LSP TCP server (such as Godot editor `--lsp-port`).
    /// Non-loopback hosts are rejected when resolving the connection. Reaping or dropping an
    /// attached session closes only the socket and never stops the external server process.
    pub fn with_tcp_addr(mut self, host: impl Into<String>, port: u16) -> Self {
        self.bin_override = None;
        self.tcp_override = Some((host.into(), port));
        self
    }

    /// Parse and configure a loopback TCP LSP endpoint (`tcp://host:port` or `host:port`).
    pub fn with_tcp_endpoint(self, endpoint: &str) -> Result<Self, AstError> {
        let (host, port) = parse_tcp_endpoint(endpoint).ok_or_else(|| {
            AstError::ExternalUnavailable(format!(
                "invalid or non-loopback LSP TCP endpoint: '{endpoint}' (only loopback hosts are permitted)"
            ))
        })?;
        Ok(self.with_tcp_addr(host, port))
    }

    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args_override = Some(args.into_iter().map(Into::into).collect());
        self
    }

    /// Set the warm per-request timeout. If `with_init_timeout` has not been called,
    /// this also caps the cold-start `initialize` timeout so callers requesting a tight
    /// budget are never blocked by the longer cold-start default.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        if !self.init_timeout_explicit {
            self.init_timeout = timeout;
        }
        self
    }

    /// Override the cold-start `initialize` handshake timeout independently of warm requests.
    pub fn with_init_timeout(mut self, timeout: Duration) -> Self {
        self.init_timeout = timeout;
        self.init_timeout_explicit = true;
        self
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn init_timeout(&self) -> Duration {
        self.init_timeout
    }

    /// True if an LSP server binary or valid loopback TCP endpoint is explicitly configured
    /// or discoverable for `self.lang` in `self.project_dir`.
    pub fn is_installed(&self) -> bool {
        matches!(self.resolve_target(), Ok(Some(_)))
    }

    /// True when a non-expired warm sidecar session for `(project_dir, lang, transport)`
    /// is already present in the pool (avoids triggering a cold-start spawn or connect).
    pub fn is_session_warm(&self) -> bool {
        let Ok(Some(transport)) = self.resolve_target() else {
            return false;
        };
        let key = LspPoolKey {
            project_dir: self.project_dir.clone(),
            lang: self.lang,
            transport,
        };
        let idle_ttl = Duration::from_secs(DEFAULT_LSP_IDLE_TTL_SECS);
        let pool = lsp_session_pool()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pool.get(&key)
            .is_some_and(|entry| entry.last_used.elapsed() < idle_ttl)
    }

    fn resolve_target(&self) -> Result<Option<LspPoolTransport>, AstError> {
        if let Some((ref host, port)) = self.tcp_override {
            let trimmed = host.trim();
            if is_valid_tcp_host_port(trimmed, port) {
                return Ok(Some(LspPoolTransport::TcpAttach {
                    host: trimmed.to_string(),
                    port,
                }));
            }
            return Err(AstError::ExternalUnavailable(format!(
                "invalid or non-loopback LSP TCP endpoint '{trimmed}:{port}': only loopback hosts are permitted"
            )));
        }
        if let Some(ref explicit) = self.bin_override {
            let Some(resolved) = resolve_executable(&explicit.to_string_lossy()) else {
                return Ok(None);
            };
            let args = self
                .args_override
                .clone()
                .unwrap_or_else(|| default_args_for_binary(&resolved, self.lang));
            return Ok(Some(classify_binary_transport(resolved, args, self.lang)));
        }
        if let Some((host, port)) = env_lsp_tcp_for(self.lang)? {
            return Ok(Some(LspPoolTransport::TcpAttach { host, port }));
        }
        if let Some(env_bin) = env_lsp_binary_for(self.lang)?
            && let Some(resolved) = resolve_executable(&env_bin)
        {
            let args = self
                .args_override
                .clone()
                .unwrap_or_else(|| default_args_for_binary(&resolved, self.lang));
            return Ok(Some(classify_binary_transport(resolved, args, self.lang)));
        }
        for (candidate, default_args) in default_candidates_for(self.lang) {
            if let Some(resolved) = resolve_executable(candidate) {
                if !is_candidate_allowed_for_project(self.lang, &resolved, Some(&self.project_dir))
                {
                    // Avoid spawning a headless Godot editor for stray `.gd` files outside a Godot project.
                    continue;
                }
                let args = self
                    .args_override
                    .clone()
                    .unwrap_or_else(|| default_args.iter().map(|s| (*s).to_string()).collect());
                return Ok(Some(classify_binary_transport(resolved, args, self.lang)));
            }
        }
        Ok(None)
    }

    fn document_uri(&self) -> String {
        let rel = self.rel_file.as_deref().unwrap_or("buffer.rs");
        let full = self.project_dir.join(rel);
        path_to_file_uri(&full)
    }

    fn root_uri(&self) -> String {
        path_to_file_uri(&self.project_dir)
    }

    fn acquire_warm_entry(&self) -> Result<(LspPoolKey, Duration, PooledLspEntry), AstError> {
        let transport = self.resolve_target()?.ok_or_else(|| {
            AstError::ExternalUnavailable(format!(
                "no LSP server binary or TCP endpoint available for {}",
                self.lang.as_str()
            ))
        })?;

        let key = LspPoolKey {
            project_dir: self.project_dir.clone(),
            lang: self.lang,
            transport: transport.clone(),
        };
        let idle_ttl = Duration::from_secs(DEFAULT_LSP_IDLE_TTL_SECS);
        let (existing, evicted) = {
            let mut pool = lsp_session_pool()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut evicted = drain_evicted_entries(&mut pool, idle_ttl, MAX_POOLED_LSP_SESSIONS);
            let existing = pool.remove(&key);
            if existing.is_none() {
                evicted.extend(drain_evicted_entries(
                    &mut pool,
                    idle_ttl,
                    MAX_POOLED_LSP_SESSIONS.saturating_sub(1),
                ));
            }
            (existing, evicted)
        };
        shutdown_evicted_sessions(evicted);

        let entry = if let Some(existing) = existing {
            existing
        } else {
            let mut session = match &transport {
                LspPoolTransport::Stdio { bin, args } => {
                    LspClientSession::spawn_stdio(bin, args, &self.project_dir, self.init_timeout)?
                }
                LspPoolTransport::GodotTcp { bin, args } => LspClientSession::spawn_godot_tcp(
                    bin,
                    args,
                    &self.project_dir,
                    self.init_timeout,
                )?,
                LspPoolTransport::TcpAttach { host, port } => {
                    LspClientSession::connect_tcp(host, *port, self.init_timeout)?
                }
            };
            let root_uri = self.root_uri();
            let init_res = session.request(
                "initialize",
                json!({
                    "processId": std::process::id(),
                    "rootUri": root_uri,
                    "capabilities": {
                        "textDocument": {
                            "documentSymbol": {
                                "hierarchicalDocumentSymbolSupport": true
                            },
                            "definition": {},
                            "references": {},
                            "hover": {
                                "contentFormat": ["markdown", "plaintext"]
                            },
                            "rename": {
                                "dynamicRegistration": false,
                                "prepareSupport": true
                            },
                            "formatting": {
                                "dynamicRegistration": false
                            },
                            "publishDiagnostics": {},
                            "diagnostic": {}
                        },
                        "workspace": {
                            "symbol": {},
                            "workspaceEdit": {
                                "documentChanges": true
                            },
                            "diagnostics": {
                                "refreshSupport": true
                            }
                        }
                    }
                }),
            )?;
            session.capabilities = parse_server_capabilities(&init_res);
            session.notify("initialized", json!({}))?;
            PooledLspEntry {
                session,
                last_used: Instant::now(),
                doc_versions: HashMap::new(),
                doc_hashes: HashMap::new(),
            }
        };
        Ok((key, idle_ttl, entry))
    }

    fn finish_warm_entry<T>(
        key: LspPoolKey,
        idle_ttl: Duration,
        mut entry: PooledLspEntry,
        res: Result<T, AstError>,
    ) -> Result<(T, Vec<LspDiagnostic>), AstError> {
        match res {
            Ok(out) => {
                let diags = std::mem::take(&mut entry.session.collected_diagnostics);
                entry.session.target_doc_uri = None;
                entry.last_used = Instant::now();
                let overflow = {
                    let mut pool = lsp_session_pool()
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let mut overflow = drain_evicted_entries(
                        &mut pool,
                        idle_ttl,
                        MAX_POOLED_LSP_SESSIONS.saturating_sub(1),
                    );
                    if let Some(prev) = pool.insert(key, entry) {
                        overflow.push(prev);
                    }
                    overflow
                };
                shutdown_evicted_sessions(overflow);
                Ok((out, diags))
            }
            Err(e) => {
                entry.session.target_doc_uri = None;
                shutdown_lsp_session(&mut entry);
                Err(e)
            }
        }
    }

    /// Execute a project-scoped LSP operation on a warm pooled session without opening
    /// or mutating any document overlay (avoids dummy `buffer.rs` `didOpen` calls for
    /// capability inspection, `workspace/symbol`, and other project-wide queries).
    fn with_warm_project_session<T, F>(&self, op: F) -> Result<T, AstError>
    where
        F: FnOnce(&mut LspClientSession) -> Result<T, AstError>,
    {
        let (key, idle_ttl, mut entry) = self.acquire_warm_entry()?;
        entry.session.set_timeout(self.timeout);
        entry.session.collected_diagnostics.clear();
        entry.session.target_doc_uri = None;
        let res = op(&mut entry.session);
        Self::finish_warm_entry(key, idle_ttl, entry, res).map(|(out, _)| out)
    }

    /// Execute a bounded LSP request using a warm pooled session (reusing initialized
    /// sidecar processes across calls and reaping idle sessions past TTL).
    fn with_warm_session<T, F>(
        &self,
        source: &str,
        op: F,
    ) -> Result<(T, Vec<LspDiagnostic>), AstError>
    where
        F: FnOnce(&mut LspClientSession, &str) -> Result<T, AstError>,
    {
        let (key, idle_ttl, mut entry) = self.acquire_warm_entry()?;
        entry.session.set_timeout(self.timeout);
        entry.session.collected_diagnostics.clear();
        let doc_uri = self.document_uri();
        entry.session.target_doc_uri = Some(doc_uri.clone());
        let prev_ver = entry.doc_versions.get(&doc_uri).copied().unwrap_or(0);
        let source_hash = hash_source_bytes(source);
        let unchanged = prev_ver > 0 && entry.doc_hashes.get(&doc_uri) == Some(&source_hash);
        let next_ver = prev_ver + 1;

        let sync_res = if prev_ver == 0 {
            if entry.session.capabilities.open_close {
                entry.doc_versions.insert(doc_uri.clone(), next_ver);
                entry.doc_hashes.insert(doc_uri.clone(), source_hash);
                entry.session.notify(
                    "textDocument/didOpen",
                    json!({
                        "textDocument": {
                            "uri": doc_uri,
                            "languageId": lsp_language_id(self.lang),
                            "version": next_ver,
                            "text": source,
                        }
                    }),
                )
            } else {
                Ok(())
            }
        } else if unchanged {
            // Skip redundant didChange when overlay bytes match so servers like `rust-analyzer`
            // do not cancel in-flight requests with `-32801 ContentModified`.
            Ok(())
        } else if entry.session.capabilities.text_document_sync != LspTextDocumentSync::None {
            // Whole-document contentChanges (without `range`) are valid for both Full and Incremental sync.
            entry.doc_versions.insert(doc_uri.clone(), next_ver);
            entry.doc_hashes.insert(doc_uri.clone(), source_hash);
            entry.session.notify(
                "textDocument/didChange",
                json!({
                    "textDocument": {
                        "uri": doc_uri,
                        "version": next_ver,
                    },
                    "contentChanges": [{ "text": source }],
                }),
            )
        } else {
            Ok(())
        };
        if let Err(e) = sync_res {
            if prev_ver == 0 {
                entry.doc_versions.remove(&doc_uri);
                entry.doc_hashes.remove(&doc_uri);
            }
            entry.session.target_doc_uri = None;
            shutdown_lsp_session(&mut entry);
            return Err(e);
        }

        let res = op(&mut entry.session, &doc_uri);
        Self::finish_warm_entry(key, idle_ttl, entry, res)
    }

    fn query_method(
        &self,
        source: &str,
        method: &str,
        params: Value,
    ) -> Result<(Value, Vec<LspDiagnostic>), AstError> {
        self.with_warm_session(source, |session, _| session.request(method, params))
    }

    /// Push `source` as an in-memory document overlay (`didOpen` / `didChange`) and collect
    /// diagnostics via pull (`textDocument/diagnostic`) when advertised by the server or
    /// push (`textDocument/publishDiagnostics`) otherwise within `wait_budget`.
    pub fn check_overlay_diagnostics(
        &self,
        source: &str,
        wait_budget: Duration,
    ) -> Result<Vec<LspDiagnostic>, AstError> {
        let (_, diags) = self.with_warm_session(source, |session, doc_uri| {
            if session.capabilities.diagnostic_provider {
                let pulled = session.pull_diagnostics(doc_uri, wait_budget)?;
                if let Some(items) = pulled {
                    session.collected_diagnostics = items;
                }
            } else {
                session.drain_diagnostics_until(doc_uri, wait_budget);
            }
            Ok(())
        })?;
        Ok(diags)
    }

    /// Return the server's parsed capabilities using a project-level session without
    /// opening any document overlay.
    pub fn server_capabilities(&self) -> Result<LspServerCapabilities, AstError> {
        self.with_warm_project_session(|session| Ok(session.capabilities.clone()))
    }

    /// Query `textDocument/hover` at a 0-based `(line, character_utf16)` position.
    /// Returns `Ok(None)` when the server does not advertise `hoverProvider` or returns null/empty.
    pub fn hover_at(
        &self,
        source: &str,
        line: usize,
        character_utf16: usize,
    ) -> Result<Option<LspHoverInfo>, AstError> {
        let (val, _) = self.with_warm_session(source, |session, uri| {
            if !session.capabilities.hover_provider {
                return Ok(Value::Null);
            }
            session.request(
                "textDocument/hover",
                json!({
                    "textDocument": { "uri": uri },
                    "position": { "line": line, "character": character_utf16 }
                }),
            )
        })?;
        Ok(parse_hover_response(&val, source))
    }

    /// Resolve `name` in `source` and query `textDocument/hover` at its identifier position.
    pub fn hover_symbol(&self, source: &str, name: &str) -> Result<Option<LspHoverInfo>, AstError> {
        let Some(pos) = self.resolve_symbol_position(source, name)? else {
            return Ok(None);
        };
        self.hover_at(source, pos.row, pos.column)
    }

    fn resolve_symbol_position(
        &self,
        source: &str,
        name: &str,
    ) -> Result<Option<Position>, AstError> {
        match definition_name_range_in(source, name, self.lang) {
            Ok(Some(nr)) => Ok(Some(byte_offset_to_line_col_utf16(source, nr.start_byte))),
            Ok(None) => Ok(self.find_definition(source, name)?.map(|s| s.range.start)),
            Err(e) => {
                eprintln!(
                    "mcp-studio-ast-engine: definition_name_range_in failed for '{name}', falling back to find_definition: {e}"
                );
                Ok(self.find_definition(source, name)?.map(|s| s.range.start))
            }
        }
    }

    fn request_references_raw(&self, source: &str, pos: Position) -> Result<Value, AstError> {
        let (val, _) = self.with_warm_session(source, |session, uri| {
            if !session.capabilities.references_provider {
                return Ok(Value::Null);
            }
            session.request(
                "textDocument/references",
                json!({
                    "textDocument": { "uri": uri },
                    "position": { "line": pos.row, "character": pos.column },
                    "context": { "includeDeclaration": false }
                }),
            )
        })?;
        Ok(val)
    }

    /// Query `textDocument/references` across all files contained within `project_dir`.
    ///
    /// Foreign URIs outside `project_dir`, symlink escapes, and malformed `file://` URIs are
    /// dropped via `file_uri_to_rel_path`. Active document overlays use `source`; other files
    /// use bounded cached UTF-8 disk reads for `byte_range` computation.
    pub fn find_references_cross_file(
        &self,
        source: &str,
        name: &str,
    ) -> Result<Vec<CrossFileReference>, AstError> {
        let leaf = name.rsplit("::").next().unwrap_or(name);
        let Some(pos) = self.resolve_symbol_position(source, name)? else {
            return Ok(Vec::new());
        };
        let val = self.request_references_raw(source, pos)?;
        let active_rel = file_uri_to_rel_path(&self.project_dir, &self.document_uri());
        Ok(parse_cross_file_references(
            &val,
            &self.project_dir,
            active_rel.as_deref().map(|rel| (rel, source)),
            leaf,
        ))
    }

    /// Query `workspace/symbol` using a project-level session without opening any document
    /// overlay. Returns `Ok(Vec::new())` when `workspaceSymbolProvider` is not advertised.
    pub fn workspace_symbols(&self, query: &str) -> Result<Vec<WorkspaceSymbolHit>, AstError> {
        let val = self.with_warm_project_session(|session| {
            if !session.capabilities.workspace_symbol_provider {
                return Ok(Value::Null);
            }
            session.request("workspace/symbol", json!({ "query": query }))
        })?;
        Ok(parse_workspace_symbols(&val, &self.project_dir))
    }

    /// Query `textDocument/prepareRename` at a 0-based `(line, character_utf16)` position.
    ///
    /// Returns `Ok(None)` when the server does not advertise both `renameProvider` and
    /// `prepareProvider`, returns `null`, or sets `defaultBehavior: false`.
    pub fn prepare_rename_at(
        &self,
        source: &str,
        line: usize,
        character_utf16: usize,
    ) -> Result<Option<LspPrepareRename>, AstError> {
        let (val, _) = self.with_warm_session(source, |session, uri| {
            if !session.capabilities.rename_provider
                || !session.capabilities.prepare_rename_provider
            {
                return Ok(Value::Null);
            }
            session.request(
                "textDocument/prepareRename",
                json!({
                    "textDocument": { "uri": uri },
                    "position": { "line": line, "character": character_utf16 }
                }),
            )
        })?;
        parse_prepare_rename_response(&val, source)
    }

    /// Resolve `name` in `source` and query `textDocument/prepareRename` at its identifier position.
    pub fn prepare_rename_symbol(
        &self,
        source: &str,
        name: &str,
    ) -> Result<Option<LspPrepareRename>, AstError> {
        let Some(pos) = self.resolve_symbol_position(source, name)? else {
            return Ok(None);
        };
        self.prepare_rename_at(source, pos.row, pos.column)
    }

    /// Query `textDocument/rename` at a 0-based `(line, character_utf16)` position and parse the
    /// returned `WorkspaceEdit` without modifying any file on disk.
    ///
    /// Returns `Ok(None)` when the server does not advertise `renameProvider` or returns `null`.
    /// Fails closed if `new_name` is invalid, if the edit contains resource operations
    /// (`create`/`rename`/`delete`), or if any URI fails `file_uri_to_rel_path`.
    pub fn rename_at(
        &self,
        source: &str,
        line: usize,
        character_utf16: usize,
        new_name: &str,
    ) -> Result<Option<LspWorkspaceEdit>, AstError> {
        validate_rename_new_name(new_name)?;
        let (val, _) = self.with_warm_session(source, |session, uri| {
            if !session.capabilities.rename_provider {
                return Ok(Value::Null);
            }
            session.request(
                "textDocument/rename",
                json!({
                    "textDocument": { "uri": uri },
                    "position": { "line": line, "character": character_utf16 },
                    "newName": new_name
                }),
            )
        })?;
        if val.is_null() {
            return Ok(None);
        }
        let active_rel = file_uri_to_rel_path(&self.project_dir, &self.document_uri());
        let edit = parse_workspace_edit(
            &val,
            &self.project_dir,
            active_rel.as_deref().map(|rel| (rel, source)),
        )?;
        Ok(Some(edit))
    }

    /// Resolve `name` in `source` and query `textDocument/rename` at its identifier position.
    pub fn rename_symbol(
        &self,
        source: &str,
        name: &str,
        new_name: &str,
    ) -> Result<Option<LspWorkspaceEdit>, AstError> {
        validate_rename_new_name(new_name)?;
        let Some(pos) = self.resolve_symbol_position(source, name)? else {
            return Ok(None);
        };
        self.rename_at(source, pos.row, pos.column, new_name)
    }

    /// Query `textDocument/formatting` for the active overlay without mutating disk files.
    ///
    /// Returns `Ok(None)` when the server does not advertise `documentFormattingProvider`.
    /// Returns `Ok(Some(edits))` when supported (`edits` is empty if no changes are needed).
    pub fn format_document_edits(
        &self,
        source: &str,
        options: &LspFormattingOptions,
    ) -> Result<Option<Vec<LspTextEdit>>, AstError> {
        let doc_path = self.rel_file.as_deref().unwrap_or("buffer");
        let opts_json = options.to_json()?;
        let (val, _) = self.with_warm_session(source, |session, uri| {
            if !session.capabilities.document_formatting_provider {
                return Ok((false, Value::Null));
            }
            let res = session.request(
                "textDocument/formatting",
                json!({
                    "textDocument": { "uri": uri },
                    "options": opts_json,
                }),
            )?;
            Ok((true, res))
        })?;
        let (supported, raw) = val;
        if !supported {
            return Ok(None);
        }
        parse_formatting_edits(&raw, source, doc_path).map(Some)
    }

    /// Format `source` via `textDocument/formatting` and apply the returned edits in memory.
    ///
    /// Returns `Ok(None)` when the server does not advertise `documentFormattingProvider`.
    pub fn format_document(
        &self,
        source: &str,
        options: &LspFormattingOptions,
    ) -> Result<Option<String>, AstError> {
        let Some(edits) = self.format_document_edits(source, options)? else {
            return Ok(None);
        };
        if edits.is_empty() {
            return Ok(Some(source.to_string()));
        }
        apply_text_edits(source, &edits).map(Some)
    }

    /// Query `textDocument/documentSymbol` and also return any published diagnostics.
    pub fn document_symbols_with_diagnostics(
        &self,
        source: &str,
    ) -> Result<(Vec<Symbol>, Vec<LspDiagnostic>), AstError> {
        let doc_uri = self.document_uri();
        let (val, diags) = self.query_method(
            source,
            "textDocument/documentSymbol",
            json!({ "textDocument": { "uri": doc_uri } }),
        )?;
        Ok((parse_document_symbols_for(&val, source, self.lang), diags))
    }
}

impl SymbolSource for LspSidecarSource {
    fn list_symbols(&self, source: &str) -> Result<Vec<Symbol>, AstError> {
        let (syms, _) = self.document_symbols_with_diagnostics(source)?;
        Ok(syms)
    }

    fn find_definition(&self, source: &str, name: &str) -> Result<Option<Symbol>, AstError> {
        let doc_uri = self.document_uri();
        let pos = match definition_name_range_in(source, name, self.lang) {
            Ok(opt) => opt.map(|r| byte_offset_to_line_col_utf16(source, r.start_byte)),
            Err(e) => {
                eprintln!(
                    "mcp-studio-ast-engine: definition_name_range_in failed for '{name}', falling back to documentSymbol: {e}"
                );
                None
            }
        };

        // First query `textDocument/definition` when we have a position and the server advertises it.
        if let Some(pos) = pos {
            let (def_val, _) = self.with_warm_session(source, |session, uri| {
                if !session.capabilities.definition_provider {
                    return Ok(Value::Null);
                }
                session.request(
                    "textDocument/definition",
                    json!({
                        "textDocument": { "uri": uri },
                        "position": { "line": pos.row, "character": pos.column }
                    }),
                )
            })?;
            if let Some(def_range) = parse_definition_range(&def_val, source, &doc_uri) {
                let syms = self.list_symbols(source)?;
                if let Some(matched) = syms.iter().find(|s| {
                    s.range.start_byte <= def_range.start_byte
                        && def_range.start_byte <= s.range.end_byte
                        && s.name == name
                }) {
                    return Ok(Some(matched.clone()));
                }
                if let Some(matched) = syms.into_iter().find(|s| {
                    s.range.start_byte <= def_range.start_byte
                        && def_range.start_byte <= s.range.end_byte
                }) {
                    return Ok(Some(matched));
                }
                let snippet = source
                    .get(def_range.start_byte..def_range.end_byte)
                    .unwrap_or("");
                return Ok(Some(Symbol {
                    name: name.to_string(),
                    kind: SymbolKind::Function,
                    is_public: infer_symbol_visibility(name, snippet, self.lang),
                    range: def_range,
                }));
            }
        }

        // Fallback to `documentSymbol` matching when definition returns null/empty/foreign URI
        // or the server does not advertise `definitionProvider`.
        let (doc_val, _) = self.query_method(
            source,
            "textDocument/documentSymbol",
            json!({ "textDocument": { "uri": doc_uri } }),
        )?;
        let syms = parse_document_symbols_for(&doc_val, source, self.lang);
        Ok(syms.into_iter().find(|s| s.name == name))
    }

    fn find_references(&self, source: &str, name: &str) -> Result<Vec<Reference>, AstError> {
        let doc_uri = self.document_uri();
        let leaf = name.rsplit("::").next().unwrap_or(name);

        let Some(pos) = self.resolve_symbol_position(source, name)? else {
            return Ok(Vec::new());
        };

        let val = self.request_references_raw(source, pos)?;
        Ok(parse_references(&val, source, &doc_uri, leaf))
    }

    fn enclosing_symbol(&self, source: &str, offset: usize) -> Result<Option<Symbol>, AstError> {
        let mut best: Option<Symbol> = None;
        for symbol in self.list_symbols(source)? {
            let contains = symbol.range.start_byte <= offset && offset < symbol.range.end_byte;
            if contains {
                let smaller = best
                    .as_ref()
                    .map(|b| {
                        symbol.range.end_byte - symbol.range.start_byte
                            < b.range.end_byte - b.range.start_byte
                    })
                    .unwrap_or(true);
                if smaller {
                    best = Some(symbol);
                }
            }
        }
        Ok(best)
    }

    fn ast_boundaries(&self, source: &str) -> Result<Vec<Range>, AstError> {
        if !self.is_installed() {
            return Err(AstError::ExternalUnavailable(format!(
                "no LSP server binary or TCP endpoint available for {}",
                self.lang.as_str()
            )));
        }
        TreeSitterSource::for_language(self.lang).ast_boundaries(source)
    }
}

fn is_candidate_allowed_for_project(
    lang: AstLanguage,
    resolved: &Path,
    project_dir: Option<&Path>,
) -> bool {
    if lang == AstLanguage::GdScript && is_godot_editor_binary(resolved) {
        return project_dir.is_some_and(|dir| dir.join("project.godot").is_file());
    }
    true
}

fn detect_lsp_binary(lang: AstLanguage, project_dir: Option<&Path>) -> Option<PathBuf> {
    // Do not fall through to unrelated binaries when an explicit TCP env var is set or malformed.
    match env_lsp_tcp_for(lang) {
        Ok(Some(_)) => return None,
        Err(e) => {
            eprintln!("mcp-studio-ast-engine: {e}");
            return None;
        }
        Ok(None) => {}
    }
    let env_bin = match env_lsp_binary_for(lang) {
        Ok(opt) => opt,
        Err(e) => {
            eprintln!("mcp-studio-ast-engine: {e}");
            return None;
        }
    };
    if let Some(env_bin) = env_bin
        && let Some(resolved) = resolve_executable(&env_bin)
    {
        return Some(resolved);
    }
    for (cand, _) in default_candidates_for(lang) {
        if let Some(resolved) = resolve_executable(cand)
            && is_candidate_allowed_for_project(lang, &resolved, project_dir)
        {
            return Some(resolved);
        }
    }
    None
}

/// Detect whether any default (or env-configured) LSP binary is installed in `PATH` for `lang`.
///
/// Godot editor binaries are skipped here because no project directory is supplied to verify
/// `project.godot`; use [`detect_lsp_in_path_for_project`] when checking a specific workspace.
pub fn detect_lsp_in_path(lang: AstLanguage) -> Option<PathBuf> {
    detect_lsp_binary(lang, None)
}

/// Detect an installed LSP binary for `lang` within `project_dir`, matching `LspSidecarSource`
/// discovery rules (including requiring `project.godot` before selecting `godot`/`godot4`).
pub fn detect_lsp_in_path_for_project(lang: AstLanguage, project_dir: &Path) -> Option<PathBuf> {
    detect_lsp_binary(lang, Some(project_dir))
}

fn is_loopback_tcp_host(host: &str) -> bool {
    let h = host.trim();
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = h
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(h);
    unbracketed
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn is_valid_tcp_host_port(host: &str, port: u16) -> bool {
    port > 0
        && !host.is_empty()
        && !host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '?' | '#'))
        && is_loopback_tcp_host(host)
}

/// Parse a loopback-only LSP TCP endpoint formatted as `tcp://host:port`, `host:port`,
/// `tcp://[::1]:port`, or `[::1]:port`. Accepts only `127.0.0.0/8`, `::1`, or `localhost`
/// and rejects non-loopback hosts, zero ports, paths, whitespace, and non-`tcp` schemes.
pub fn parse_tcp_endpoint(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let addr = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if !scheme.eq_ignore_ascii_case("tcp") {
            return None;
        }
        rest
    } else if trimmed.contains("://") {
        return None;
    } else {
        trimmed
    };
    let (host, port_str) = if let Some(after_open) = addr.strip_prefix('[') {
        let (v6_host, rest) = after_open.split_once(']')?;
        let port_str = rest.strip_prefix(':')?;
        (v6_host, port_str)
    } else {
        addr.rsplit_once(':')?
    };
    if host.contains(':') && !addr.starts_with('[') {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    if !is_valid_tcp_host_port(host, port) {
        return None;
    }
    Some((host.to_string(), port))
}

fn is_godot_editor_binary(bin: &Path) -> bool {
    let fname = bin
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if fname.contains("gdscript-language-server") {
        return false;
    }
    let stem = fname.strip_suffix(".exe").unwrap_or(&fname);
    stem == "godot"
        || stem == "godot4"
        || stem.starts_with("godot-")
        || stem.starts_with("godot_")
        || stem.starts_with("godot4-")
        || stem.starts_with("godot4_")
}

fn classify_binary_transport(
    bin: PathBuf,
    args: Vec<String>,
    lang: AstLanguage,
) -> LspPoolTransport {
    if lang == AstLanguage::GdScript && is_godot_editor_binary(&bin) {
        LspPoolTransport::GodotTcp { bin, args }
    } else {
        LspPoolTransport::Stdio { bin, args }
    }
}

fn starts_with_tcp_scheme(s: &str) -> bool {
    // Use `str::get` so multi-byte UTF-8 values spanning byte 6 never panic.
    s.get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("tcp://"))
}

fn parse_env_tcp_endpoints(
    dedicated: Result<String, std::env::VarError>,
    generic: Result<String, std::env::VarError>,
) -> Result<Option<(String, u16)>, AstError> {
    match dedicated {
        Ok(raw) => {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return parse_tcp_endpoint(trimmed).map(Some).ok_or_else(|| {
                    AstError::ExternalUnavailable(format!(
                        "invalid or non-loopback MCP_STUDIO_LSP_GDSCRIPT_TCP endpoint: '{trimmed}' (only loopback hosts are permitted)"
                    ))
                });
            }
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(AstError::ExternalUnavailable(
                "MCP_STUDIO_LSP_GDSCRIPT_TCP must be valid UTF-8".to_string(),
            ));
        }
    }
    match generic {
        Ok(raw) => {
            let trimmed = raw.trim();
            if starts_with_tcp_scheme(trimmed) {
                return parse_tcp_endpoint(trimmed).map(Some).ok_or_else(|| {
                    AstError::ExternalUnavailable(format!(
                        "invalid or non-loopback MCP_STUDIO_LSP_GDSCRIPT TCP endpoint: '{trimmed}' (only loopback hosts are permitted)"
                    ))
                });
            }
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(AstError::ExternalUnavailable(
                "MCP_STUDIO_LSP_GDSCRIPT must be valid UTF-8".to_string(),
            ));
        }
    }
    Ok(None)
}

fn env_lsp_tcp_for(lang: AstLanguage) -> Result<Option<(String, u16)>, AstError> {
    if lang != AstLanguage::GdScript {
        return Ok(None);
    }
    parse_env_tcp_endpoints(
        std::env::var("MCP_STUDIO_LSP_GDSCRIPT_TCP"),
        std::env::var("MCP_STUDIO_LSP_GDSCRIPT"),
    )
}

fn env_lsp_binary_key(lang: AstLanguage) -> &'static str {
    match lang {
        AstLanguage::Rust => "MCP_STUDIO_LSP_RUST",
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            "MCP_STUDIO_LSP_TYPESCRIPT"
        }
        AstLanguage::Python => "MCP_STUDIO_LSP_PYTHON",
        AstLanguage::Go => "MCP_STUDIO_LSP_GO",
        AstLanguage::GdScript => "MCP_STUDIO_LSP_GDSCRIPT",
    }
}

fn parse_env_lsp_binary(
    specific_key: &str,
    specific: Result<String, std::env::VarError>,
    global: Result<String, std::env::VarError>,
) -> Result<Option<String>, AstError> {
    match specific {
        Ok(raw) => {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !starts_with_tcp_scheme(trimmed) {
                return Ok(Some(trimmed.to_string()));
            }
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(AstError::ExternalUnavailable(format!(
                "{specific_key} must be valid UTF-8"
            )));
        }
    }
    match global {
        Ok(raw) => {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(AstError::ExternalUnavailable(
                "MCP_STUDIO_LSP_BIN must be valid UTF-8".to_string(),
            ));
        }
    }
    Ok(None)
}

fn env_lsp_binary_for(lang: AstLanguage) -> Result<Option<String>, AstError> {
    let specific_key = env_lsp_binary_key(lang);
    parse_env_lsp_binary(
        specific_key,
        std::env::var(specific_key),
        std::env::var("MCP_STUDIO_LSP_BIN"),
    )
}

fn default_candidates_for(lang: AstLanguage) -> &'static [(&'static str, &'static [&'static str])] {
    match lang {
        AstLanguage::Rust => &[("rust-analyzer", &[])],
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            &[("typescript-language-server", &["--stdio"])]
        }
        AstLanguage::Python => &[("pyright-langserver", &["--stdio"]), ("pylsp", &[])],
        AstLanguage::Go => &[("gopls", &[])],
        AstLanguage::GdScript => &[
            ("gdscript-language-server", &["--stdio"]),
            ("godot", &[]),
            ("godot4", &[]),
        ],
    }
}

fn default_args_for_binary(bin: &Path, lang: AstLanguage) -> Vec<String> {
    let fname = bin
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if fname.contains("typescript-language-server") || fname.contains("pyright-langserver") {
        return vec!["--stdio".to_string()];
    }
    if fname.contains("rust-analyzer")
        || fname.contains("gopls")
        || fname.contains("pylsp")
        || is_godot_editor_binary(bin)
    {
        return Vec::new();
    }
    default_candidates_for(lang)
        .first()
        .map(|(_, args)| args.iter().map(|s| (*s).to_string()).collect())
        .unwrap_or_default()
}

fn is_executable_file(path: &Path) -> bool {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound
                && e.kind() != std::io::ErrorKind::NotADirectory
            {
                eprintln!(
                    "mcp-studio-ast-engine: failed inspecting candidate executable '{}': {e}",
                    path.display()
                );
            }
            return false;
        }
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn resolve_executable(name_or_path: &str) -> Option<PathBuf> {
    let p = Path::new(name_or_path);
    if p.components().count() > 1 {
        return is_executable_file(p).then(|| p.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    let exe_suffix = if cfg!(windows) { ".exe" } else { "" };
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name_or_path);
        if is_executable_file(&cand) {
            return Some(cand);
        }
        if !exe_suffix.is_empty() && !name_or_path.ends_with(exe_suffix) {
            let cand_exe = dir.join(format!("{name_or_path}{exe_suffix}"));
            if is_executable_file(&cand_exe) {
                return Some(cand_exe);
            }
        }
    }
    None
}

fn lsp_language_id(lang: AstLanguage) -> &'static str {
    match lang {
        AstLanguage::Rust => "rust",
        AstLanguage::TypeScript => "typescript",
        AstLanguage::Tsx => "typescriptreact",
        AstLanguage::JavaScript => "javascript",
        AstLanguage::Python => "python",
        AstLanguage::Go => "go",
        AstLanguage::GdScript => "gdscript",
    }
}

fn percent_encode_uri_path(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        let safe = matches!(
            b,
            b'A'..=b'Z'
                | b'a'..=b'z'
                | b'0'..=b'9'
                | b'-'
                | b'.'
                | b'_'
                | b'~'
                | b'/'
                | b':'
                | b'@'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
        );
        if safe {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_uri_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_nibble(*bytes.get(i + 1)?)?;
            let lo = hex_nibble(*bytes.get(i + 2)?)?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 {
                return None;
            }
            out.push(decoded);
            i += 3;
        } else {
            if bytes[i] == 0 {
                return None;
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn decode_file_uri_path(uri: &str) -> Option<PathBuf> {
    let (scheme, rest) = uri.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("file") {
        return None;
    }
    // Strip raw query/fragment before decoding so percent-encoded `%23`/`%3F` in filenames survive.
    let before_query = rest.split(['?', '#']).next().unwrap_or(rest);
    let slash_idx = before_query.find('/')?;
    let authority = &before_query[..slash_idx];
    let raw_path = &before_query[slash_idx..];
    if !authority.is_empty() && !authority.eq_ignore_ascii_case("localhost") {
        return None;
    }
    let decoded = percent_decode_uri_path(raw_path)?;
    if decoded.split(['/', '\\']).any(|seg| seg == "..") {
        return None;
    }
    #[cfg(windows)]
    let normalized = {
        let b = decoded.as_bytes();
        if b.len() >= 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':' {
            decoded[1..].to_string()
        } else {
            decoded
        }
    };
    #[cfg(not(windows))]
    let normalized = decoded;
    let candidate = PathBuf::from(normalized);
    if !candidate.is_absolute() {
        return None;
    }
    Some(candidate)
}

fn file_uris_equal(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    match (decode_file_uri_path(a), decode_file_uri_path(b)) {
        (Some(pa), Some(pb)) => pa == pb,
        _ => false,
    }
}

/// Convert a `file://` LSP URI to a workspace-relative POSIX path, enforcing strict
/// percent-decoding (rejecting non-hex escapes, NUL bytes, and invalid UTF-8), empty or
/// `localhost` authority, no `..` traversal, and canonicalized containment inside `project_dir`
/// (rejecting symlinks and dangling intermediate symlinks that escape the workspace).
pub fn file_uri_to_rel_path(project_dir: &Path, uri: &str) -> Option<String> {
    let candidate = decode_file_uri_path(uri)?;
    if candidate
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let root = fs::canonicalize(project_dir).ok()?;
    let resolved = match fs::canonicalize(&candidate) {
        Ok(canon) => canon,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Walk up to the deepest existing ancestor while rejecting any dangling symlink.
            let mut cur = candidate.as_path();
            let mut tail: Vec<std::ffi::OsString> = Vec::new();
            let canon_anc = loop {
                if let Ok(meta) = fs::symlink_metadata(cur)
                    && meta.file_type().is_symlink()
                {
                    return None;
                }
                match fs::canonicalize(cur) {
                    Ok(anc) => break anc,
                    Err(ae) if ae.kind() == std::io::ErrorKind::NotFound => {
                        let name = cur.file_name()?;
                        tail.push(name.to_os_string());
                        cur = cur.parent()?;
                    }
                    Err(_) => return None,
                }
            };
            let mut rebuilt = canon_anc;
            for part in tail.into_iter().rev() {
                if part == "." {
                    continue;
                }
                rebuilt.push(part);
            }
            rebuilt
        }
        Err(_) => return None,
    };
    if !resolved.starts_with(&root) {
        return None;
    }
    let rel = resolved.strip_prefix(&root).ok()?;
    let parts: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn path_to_file_uri(path: &Path) -> String {
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let s = percent_encode_uri_path(&abs.to_string_lossy().replace('\\', "/"));
    if s.starts_with('/') {
        format!("file://{s}")
    } else {
        format!("file:///{s}")
    }
}

// ------------------------------------------------------------ stdio / TCP session

struct ChildGuard {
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

enum LspTransportWriter {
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
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| {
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

fn shutdown_lsp_session(entry: &mut PooledLspEntry) {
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

struct LspClientSession {
    child: Option<ChildGuard>,
    writer: Option<LspTransportWriter>,
    rx: Receiver<Result<Value, String>>,
    stderr_tail: Option<Arc<(Mutex<StderrTailState>, Condvar)>>,
    capabilities: LspServerCapabilities,
    timeout: Duration,
    next_req_id: i64,
    target_doc_uri: Option<String>,
    collected_diagnostics: Vec<LspDiagnostic>,
}

impl LspClientSession {
    fn spawn_stdio(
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

    fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<Self, AstError> {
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

    fn spawn_godot_tcp(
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
        let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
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
                    "Godot LSP TCP port 127.0.0.1:{port} did not become ready within {}ms",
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

    fn set_timeout(&mut self, timeout: Duration) {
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

    fn notify(&mut self, method: &str, params: Value) -> Result<(), AstError> {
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

    fn capture_published_diagnostics(&mut self, params: &Value) {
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

    fn request(&mut self, method: &str, params: Value) -> Result<Value, AstError> {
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

    fn pull_diagnostics(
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

    fn drain_diagnostics_until(&mut self, target_uri: &str, budget: Duration) {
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

fn read_lsp_frame<R: BufRead>(reader: &mut R) -> Result<Option<Value>, String> {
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

// ------------------------------------------------------------ response parsing

fn capability_enabled(caps: &Value, key: &str) -> bool {
    match caps.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Object(_)) => true,
        _ => false,
    }
}

fn parse_text_document_sync(val: Option<&Value>) -> (LspTextDocumentSync, bool) {
    match val {
        Some(Value::Number(n)) => match n.as_u64() {
            Some(0) => (LspTextDocumentSync::None, false),
            Some(1) => (LspTextDocumentSync::Full, true),
            Some(2) => (LspTextDocumentSync::Incremental, true),
            _ => (LspTextDocumentSync::Full, true),
        },
        Some(Value::Object(obj)) => {
            let sync = match obj.get("change").and_then(|v| v.as_u64()) {
                Some(0) => LspTextDocumentSync::None,
                Some(1) => LspTextDocumentSync::Full,
                Some(2) => LspTextDocumentSync::Incremental,
                _ => LspTextDocumentSync::Full,
            };
            let open_close = obj
                .get("openClose")
                .and_then(|v| v.as_bool())
                .unwrap_or(sync != LspTextDocumentSync::None);
            (sync, open_close)
        }
        _ => (LspTextDocumentSync::Full, true),
    }
}

fn parse_prepare_rename_capability(caps: &Value) -> bool {
    caps.get("renameProvider")
        .and_then(|v| v.as_object())
        .and_then(|obj| obj.get("prepareProvider"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

fn parse_server_capabilities(init_result: &Value) -> LspServerCapabilities {
    let caps = init_result.get("capabilities").unwrap_or(&Value::Null);
    let (text_document_sync, open_close) = parse_text_document_sync(caps.get("textDocumentSync"));
    LspServerCapabilities {
        text_document_sync,
        open_close,
        document_symbol_provider: capability_enabled(caps, "documentSymbolProvider"),
        definition_provider: capability_enabled(caps, "definitionProvider"),
        references_provider: capability_enabled(caps, "referencesProvider"),
        hover_provider: capability_enabled(caps, "hoverProvider"),
        rename_provider: capability_enabled(caps, "renameProvider"),
        prepare_rename_provider: parse_prepare_rename_capability(caps),
        workspace_symbol_provider: capability_enabled(caps, "workspaceSymbolProvider"),
        document_formatting_provider: capability_enabled(caps, "documentFormattingProvider"),
        document_range_formatting_provider: capability_enabled(
            caps,
            "documentRangeFormattingProvider",
        ),
        diagnostic_provider: capability_enabled(caps, "diagnosticProvider"),
    }
}

fn byte_offset_to_line_col_utf16(source: &str, byte_offset: usize) -> Position {
    let clamped = byte_offset.min(source.len());
    let mut row = 0usize;
    let mut col_utf16 = 0usize;
    for (idx, ch) in source.char_indices() {
        if idx >= clamped {
            break;
        }
        if ch == '\n' {
            row += 1;
            col_utf16 = 0;
        } else {
            col_utf16 += ch.len_utf16();
        }
    }
    Position {
        row,
        column: col_utf16,
    }
}

fn line_col_to_byte_offset(source: &str, target_line: usize, target_col_utf16: usize) -> usize {
    let mut cur_line = 0usize;
    let mut line_start = 0usize;
    for (idx, ch) in source.char_indices() {
        if cur_line == target_line {
            break;
        }
        if ch == '\n' {
            cur_line += 1;
            line_start = idx + 1;
        }
    }
    if cur_line < target_line {
        return source.len();
    }
    let rest = &source[line_start..];
    let mut utf16_units = 0usize;
    for (rel_idx, ch) in rest.char_indices() {
        if ch == '\n' || utf16_units >= target_col_utf16 {
            return line_start + rel_idx;
        }
        utf16_units += ch.len_utf16();
    }
    line_start + rest.find('\n').unwrap_or(rest.len())
}

fn parse_lsp_positions(val: &Value) -> Option<(Position, Position)> {
    let start = val.get("start")?;
    let end = val.get("end")?;
    let s_line = start.get("line")?.as_u64()? as usize;
    let s_col = start.get("character")?.as_u64()? as usize;
    let e_line = end.get("line")?.as_u64()? as usize;
    let e_col = end.get("character")?.as_u64()? as usize;
    Some((
        Position {
            row: s_line,
            column: s_col,
        },
        Position {
            row: e_line,
            column: e_col,
        },
    ))
}

fn parse_text_span(val: &Value, source: Option<&str>) -> Option<TextSpan> {
    let (start, end) = parse_lsp_positions(val)?;
    let byte_range = source.map(|src| {
        let start_byte = line_col_to_byte_offset(src, start.row, start.column);
        let end_byte = line_col_to_byte_offset(src, end.row, end.column).max(start_byte);
        (start_byte, end_byte)
    });
    Some(TextSpan {
        start,
        end,
        byte_range,
    })
}

fn parse_lsp_range(val: &Value, source: &str) -> Option<Range> {
    parse_text_span(val, Some(source))?.to_range()
}

fn read_bounded_project_utf8(root: &Path, rel_path: &str, max_bytes: usize) -> Option<String> {
    let full = root.join(rel_path);
    let sym_meta = fs::symlink_metadata(&full).ok()?;
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
        return None;
    }
    let canon = fs::canonicalize(&full).ok()?;
    if !canon.starts_with(root) || canon == *root {
        return None;
    }
    let file = fs::File::open(&canon).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes as u64 {
        return None;
    }
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit).read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

struct CrossFileSourceCache<'a> {
    root: Option<PathBuf>,
    active_doc: Option<(&'a str, &'a str)>,
    disk_cache: HashMap<String, Option<String>>,
    cached_bytes: usize,
}

impl<'a> CrossFileSourceCache<'a> {
    fn new(project_dir: &Path, active_doc: Option<(&'a str, &'a str)>) -> Self {
        let root = match fs::canonicalize(project_dir) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!(
                    "mcp-studio-ast-engine: failed to canonicalize project_dir for cross-file read '{}': {e}",
                    project_dir.display()
                );
                None
            }
        };
        Self {
            root,
            active_doc,
            disk_cache: HashMap::new(),
            cached_bytes: 0,
        }
    }

    fn get(&mut self, rel_path: &str) -> Option<&str> {
        if let Some((active_rel, active_src)) = self.active_doc
            && active_rel == rel_path
        {
            return Some(active_src);
        }
        if !self.disk_cache.contains_key(rel_path) {
            let loaded = self.root.as_ref().and_then(|root| {
                read_bounded_project_utf8(root, rel_path, MAX_CROSS_FILE_SOURCE_BYTES)
            });
            let added = loaded.as_ref().map_or(0, String::len);
            if loaded.is_some()
                && self.cached_bytes.saturating_add(added) <= MAX_CROSS_FILE_SOURCE_CACHE_BYTES
            {
                self.cached_bytes = self.cached_bytes.saturating_add(added);
                self.disk_cache.insert(rel_path.to_string(), loaded);
            } else {
                // Record `None` to avoid re-reading oversized/unreadable files or exceeding cache cap.
                self.disk_cache.insert(rel_path.to_string(), None);
            }
        }
        self.disk_cache.get(rel_path).and_then(|o| o.as_deref())
    }
}

/// Map LSP `SymbolKind` numbers to `mcp-studio`'s 5-kind contract aligned with
/// `ticket_contracts.kind` (`function`, `struct`, `enum`, `trait`, `module`).
/// Kinds outside that contract (`Constant` 14, `Variable` 13, `Field` 8, `Property` 7,
/// `TypeParameter` 26) are intentionally unmapped.
fn map_lsp_symbol_kind(kind_num: u64) -> Option<SymbolKind> {
    match kind_num {
        12 | 6 | 9 => Some(SymbolKind::Function), // Function, Method, Constructor
        5 | 23 => Some(SymbolKind::Struct),       // Class, Struct
        10 => Some(SymbolKind::Enum),             // Enum
        11 => Some(SymbolKind::Trait),            // Interface
        2..=4 => Some(SymbolKind::Module),        // Module, Namespace, Package
        _ => None,
    }
}

fn infer_public_from_name(name: &str) -> bool {
    let leaf = name.rsplit("::").next().unwrap_or(name);
    !leaf.starts_with('_') && !leaf.starts_with('#')
}

fn infer_symbol_visibility(full_name: &str, snippet: &str, lang: AstLanguage) -> bool {
    let leaf = full_name.rsplit("::").next().unwrap_or(full_name);
    let trimmed = snippet.trim_start();
    match lang {
        // In Go, visibility is determined solely by whether the identifier starts with an uppercase rune.
        AstLanguage::Go => leaf.chars().next().is_some_and(char::is_uppercase),
        AstLanguage::Rust => {
            if trimmed.starts_with("pub ") || trimmed.starts_with("pub(") {
                true
            } else if trimmed.is_empty() {
                infer_public_from_name(full_name)
            } else {
                false
            }
        }
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            if trimmed.starts_with("export ") {
                true
            } else if trimmed.starts_with("private ") || trimmed.starts_with("protected ") {
                false
            } else {
                infer_public_from_name(full_name)
            }
        }
        AstLanguage::Python | AstLanguage::GdScript => infer_public_from_name(full_name),
    }
}

fn parse_definition_range(result: &Value, source: &str, expected_uri: &str) -> Option<Range> {
    let first = match result {
        Value::Object(_) => result,
        Value::Array(arr) => arr.first()?,
        _ => return None,
    };
    let uri = first
        .get("uri")
        .or_else(|| first.get("targetUri"))
        .and_then(|v| v.as_str())
        .unwrap_or(expected_uri);
    if !file_uris_equal(uri, expected_uri) {
        return None;
    }
    let range_val = first
        .get("targetSelectionRange")
        .or_else(|| first.get("selectionRange"))
        .or_else(|| first.get("targetRange"))
        .or_else(|| first.get("range"))?;
    parse_lsp_range(range_val, source)
}

fn collect_doc_symbols(
    items: &[Value],
    source: &str,
    lang: AstLanguage,
    qualifier: Option<&str>,
    out: &mut Vec<Symbol>,
) {
    for item in items {
        let Some(raw_name) = item.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let kind_num = item.get("kind").and_then(|v| v.as_u64()).unwrap_or(0);
        let full_name = match qualifier {
            Some(q) => format!("{q}::{raw_name}"),
            None => raw_name.to_string(),
        };

        if let Some(kind) = map_lsp_symbol_kind(kind_num) {
            let range_val = item
                .get("range")
                .or_else(|| item.get("location").and_then(|l| l.get("range")))
                .or_else(|| item.get("selectionRange"));
            if let Some(rv) = range_val
                && let Some(range) = parse_lsp_range(rv, source)
            {
                let snippet = source.get(range.start_byte..range.end_byte).unwrap_or("");
                let is_public = infer_symbol_visibility(&full_name, snippet, lang);
                out.push(Symbol {
                    name: full_name.clone(),
                    kind,
                    is_public,
                    range,
                });
            }
        }

        if let Some(children) = item.get("children").and_then(|c| c.as_array()) {
            collect_doc_symbols(children, source, lang, Some(&full_name), out);
        }
    }
}

fn parse_document_symbols_for(result: &Value, source: &str, lang: AstLanguage) -> Vec<Symbol> {
    let Some(arr) = result.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    collect_doc_symbols(arr, source, lang, None, &mut out);
    out
}

fn parse_references(
    result: &Value,
    source: &str,
    expected_uri: &str,
    leaf_name: &str,
) -> Vec<Reference> {
    let Some(arr) = result.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let uri = item
            .get("uri")
            .or_else(|| item.get("targetUri"))
            .and_then(|v| v.as_str())
            .unwrap_or(expected_uri);
        if !file_uris_equal(uri, expected_uri) {
            continue;
        }
        let range_val = item
            .get("range")
            .or_else(|| item.get("targetSelectionRange"))
            .or_else(|| item.get("targetRange"));
        if let Some(rv) = range_val
            && let Some(range) = parse_lsp_range(rv, source)
        {
            out.push(Reference {
                name: leaf_name.to_string(),
                range,
            });
        }
    }
    out
}

fn parse_cross_file_references(
    result: &Value,
    project_dir: &Path,
    active_doc: Option<(&str, &str)>,
    leaf_name: &str,
) -> Vec<CrossFileReference> {
    let Some(arr) = result.as_array() else {
        return Vec::new();
    };
    let mut cache = CrossFileSourceCache::new(project_dir, active_doc);
    let mut out = Vec::new();
    for item in arr {
        let Some(uri) = item
            .get("uri")
            .or_else(|| item.get("targetUri"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let Some(path) = file_uri_to_rel_path(project_dir, uri) else {
            continue;
        };
        let Some(range_val) = item
            .get("range")
            .or_else(|| item.get("targetSelectionRange"))
            .or_else(|| item.get("targetRange"))
        else {
            continue;
        };
        let src = cache.get(&path);
        let Some(span) = parse_text_span(range_val, src) else {
            continue;
        };
        out.push(CrossFileReference {
            name: leaf_name.to_string(),
            path,
            span,
        });
    }
    out
}

fn parse_workspace_symbols(result: &Value, project_dir: &Path) -> Vec<WorkspaceSymbolHit> {
    let Some(arr) = result.as_array() else {
        return Vec::new();
    };
    let mut cache = CrossFileSourceCache::new(project_dir, None);
    let mut out = Vec::new();
    for item in arr {
        let Some(name) = item
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(kind) = item
            .get("kind")
            .and_then(Value::as_u64)
            .and_then(map_lsp_symbol_kind)
        else {
            continue;
        };
        let Some(loc) = item.get("location") else {
            continue;
        };
        let Some(uri) = loc.get("uri").and_then(Value::as_str) else {
            continue;
        };
        let Some(path) = file_uri_to_rel_path(project_dir, uri) else {
            continue;
        };
        let span = match loc.get("range") {
            None | Some(Value::Null) => None,
            Some(range_val) => {
                let src = cache.get(&path);
                let Some(parsed) = parse_text_span(range_val, src) else {
                    continue;
                };
                Some(parsed)
            }
        };
        let container_name = item
            .get("containerName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        out.push(WorkspaceSymbolHit {
            name: name.to_string(),
            container_name,
            kind,
            location: FileLocation { path, span },
        });
    }
    out
}

fn format_marked_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Object(obj) => {
            let text = obj.get("value").and_then(|v| v.as_str())?.trim();
            if text.is_empty() {
                return None;
            }
            let lang = obj
                .get("language")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if lang.is_empty() {
                Some(text.to_string())
            } else {
                Some(format!("```{lang}\n{text}\n```"))
            }
        }
        _ => None,
    }
}

fn validate_rename_new_name(new_name: &str) -> Result<(), AstError> {
    if new_name.trim().is_empty() || new_name.contains(['\0', '\r', '\n']) {
        return Err(AstError::ExternalUnavailable(
            "invalid rename new_name: must be non-empty single-line text without NUL".to_string(),
        ));
    }
    Ok(())
}

fn is_valid_span_order(span: TextSpan) -> bool {
    (span.end.row, span.end.column) >= (span.start.row, span.start.column)
}

fn parse_prepare_rename_response(
    result: &Value,
    source: &str,
) -> Result<Option<LspPrepareRename>, AstError> {
    if result.is_null() {
        return Ok(None);
    }
    let Some(obj) = result.as_object() else {
        return Err(AstError::ExternalUnavailable(
            "invalid LSP prepareRename response: expected object or null".to_string(),
        ));
    };
    if let Some(flag_val) = obj.get("defaultBehavior") {
        let Some(flag) = flag_val.as_bool() else {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP prepareRename defaultBehavior: expected boolean".to_string(),
            ));
        };
        return if flag {
            Ok(Some(LspPrepareRename::DefaultBehavior))
        } else {
            Ok(None)
        };
    }
    if let Some(range_val) = obj.get("range") {
        let Some(span) = parse_text_span(range_val, Some(source)) else {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP prepareRename range".to_string(),
            ));
        };
        if !is_valid_span_order(span) {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP prepareRename range: end precedes start".to_string(),
            ));
        }
        let placeholder = match obj.get("placeholder") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(AstError::ExternalUnavailable(
                    "invalid LSP prepareRename placeholder: expected string".to_string(),
                ));
            }
        };
        return Ok(Some(LspPrepareRename::Range { span, placeholder }));
    }
    if obj.contains_key("start") && obj.contains_key("end") {
        let Some(span) = parse_text_span(result, Some(source)) else {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP prepareRename bare range".to_string(),
            ));
        };
        if !is_valid_span_order(span) {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP prepareRename range: end precedes start".to_string(),
            ));
        }
        return Ok(Some(LspPrepareRename::Range {
            span,
            placeholder: None,
        }));
    }
    Err(AstError::ExternalUnavailable(
        "invalid LSP prepareRename response: unrecognized object shape".to_string(),
    ))
}

fn parse_text_edit(val: &Value, source: Option<&str>, path: &str) -> Result<LspTextEdit, AstError> {
    let Some(obj) = val.as_object() else {
        return Err(AstError::ExternalUnavailable(format!(
            "invalid LSP TextEdit for '{path}': expected object"
        )));
    };
    let Some(range_val) = obj.get("range") else {
        return Err(AstError::ExternalUnavailable(format!(
            "invalid LSP TextEdit for '{path}': missing range"
        )));
    };
    let Some(span) = parse_text_span(range_val, source) else {
        return Err(AstError::ExternalUnavailable(format!(
            "invalid LSP TextEdit range for '{path}'"
        )));
    };
    if !is_valid_span_order(span) {
        return Err(AstError::ExternalUnavailable(format!(
            "invalid LSP TextEdit range for '{path}': end precedes start"
        )));
    }
    let Some(new_text) = obj.get("newText").and_then(Value::as_str) else {
        return Err(AstError::ExternalUnavailable(format!(
            "invalid LSP TextEdit for '{path}': missing string newText"
        )));
    };
    Ok(LspTextEdit {
        span,
        new_text: new_text.to_string(),
    })
}

fn parse_workspace_edit_array(
    arr: &[Value],
    project_dir: &Path,
    cache: &mut CrossFileSourceCache<'_>,
) -> Result<Vec<LspDocumentEdit>, AstError> {
    let mut documents = Vec::new();
    for entry in arr {
        let Some(obj) = entry.as_object() else {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP WorkspaceEdit documentChanges entry: expected object".to_string(),
            ));
        };
        if let Some(kind_val) = obj.get("kind") {
            let kind = kind_val.as_str().unwrap_or("<non-string>");
            return Err(AstError::ExternalUnavailable(format!(
                "unsupported LSP WorkspaceEdit resource operation '{kind}'"
            )));
        }
        let Some(td) = obj.get("textDocument").and_then(Value::as_object) else {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP TextDocumentEdit: missing textDocument object".to_string(),
            ));
        };
        let Some(uri) = td.get("uri").and_then(Value::as_str) else {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP TextDocumentEdit: missing string uri".to_string(),
            ));
        };
        let Some(path) = file_uri_to_rel_path(project_dir, uri) else {
            return Err(AstError::ExternalUnavailable(format!(
                "LSP WorkspaceEdit rejected URI outside workspace or invalid: {uri}"
            )));
        };
        let version = match td.get("version") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_i64().ok_or_else(|| {
                AstError::ExternalUnavailable(format!(
                    "invalid LSP TextDocumentEdit version for '{path}': expected integer or null"
                ))
            })?),
        };
        let Some(edits_arr) = obj.get("edits").and_then(Value::as_array) else {
            return Err(AstError::ExternalUnavailable(format!(
                "invalid LSP TextDocumentEdit for '{path}': missing edits array"
            )));
        };
        let src = cache.get(&path);
        let mut edits = Vec::with_capacity(edits_arr.len());
        for edit_val in edits_arr {
            edits.push(parse_text_edit(edit_val, src, &path)?);
        }
        if !edits.is_empty() {
            documents.push(LspDocumentEdit {
                path,
                version,
                edits,
            });
        }
    }
    Ok(documents)
}

fn parse_workspace_edit_map(
    map: &serde_json::Map<String, Value>,
    project_dir: &Path,
    cache: &mut CrossFileSourceCache<'_>,
) -> Result<Vec<LspDocumentEdit>, AstError> {
    let mut documents = Vec::new();
    for (uri, edits_val) in map {
        let Some(path) = file_uri_to_rel_path(project_dir, uri) else {
            return Err(AstError::ExternalUnavailable(format!(
                "LSP WorkspaceEdit rejected URI outside workspace or invalid: {uri}"
            )));
        };
        let Some(edits_arr) = edits_val.as_array() else {
            return Err(AstError::ExternalUnavailable(format!(
                "invalid LSP WorkspaceEdit changes entry for '{path}': expected edits array"
            )));
        };
        let src = cache.get(&path);
        let mut edits = Vec::with_capacity(edits_arr.len());
        for edit_val in edits_arr {
            edits.push(parse_text_edit(edit_val, src, &path)?);
        }
        if !edits.is_empty() {
            documents.push(LspDocumentEdit {
                path,
                version: None,
                edits,
            });
        }
    }
    Ok(documents)
}

/// Parse an LSP `WorkspaceEdit` preferring `documentChanges` over `changes` per LSP 3.17.
///
/// Fails closed if any URI fails `file_uri_to_rel_path`, if any `documentChanges` entry is a
/// resource operation (`create`/`rename`/`delete`), or if any edit entry is malformed.
fn parse_workspace_edit(
    result: &Value,
    project_dir: &Path,
    active_doc: Option<(&str, &str)>,
) -> Result<LspWorkspaceEdit, AstError> {
    if result.is_null() {
        return Ok(LspWorkspaceEdit::default());
    }
    let Some(obj) = result.as_object() else {
        return Err(AstError::ExternalUnavailable(
            "invalid LSP WorkspaceEdit: expected object or null".to_string(),
        ));
    };
    let mut cache = CrossFileSourceCache::new(project_dir, active_doc);
    if let Some(doc_changes) = obj.get("documentChanges").filter(|v| !v.is_null()) {
        let Some(arr) = doc_changes.as_array() else {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP WorkspaceEdit documentChanges: expected array".to_string(),
            ));
        };
        let documents = parse_workspace_edit_array(arr, project_dir, &mut cache)?;
        return Ok(LspWorkspaceEdit {
            documents,
            from_document_changes: true,
        });
    }
    if let Some(changes) = obj.get("changes").filter(|v| !v.is_null()) {
        let Some(map) = changes.as_object() else {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP WorkspaceEdit changes: expected object map".to_string(),
            ));
        };
        let documents = parse_workspace_edit_map(map, project_dir, &mut cache)?;
        return Ok(LspWorkspaceEdit {
            documents,
            from_document_changes: false,
        });
    }
    Ok(LspWorkspaceEdit::default())
}

fn parse_formatting_edits(
    result: &Value,
    source: &str,
    path: &str,
) -> Result<Vec<LspTextEdit>, AstError> {
    if result.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = result.as_array() else {
        return Err(AstError::ExternalUnavailable(format!(
            "invalid LSP formatting response for '{path}': expected array or null"
        )));
    };
    let mut edits = Vec::with_capacity(arr.len());
    for edit_val in arr {
        edits.push(parse_text_edit(edit_val, Some(source), path)?);
    }
    Ok(edits)
}

/// Apply LSP `TextEdit` replacements to `source` in a single linear pass.
///
/// Preserves the original order of zero-length insertions at the same offset and fails closed
/// on invalid span ordering, out-of-bounds/non-UTF-8 offsets, or overlapping edit ranges.
pub fn apply_text_edits(source: &str, edits: &[LspTextEdit]) -> Result<String, AstError> {
    if edits.is_empty() {
        return Ok(source.to_string());
    }
    let mut resolved: Vec<(usize, usize, usize, &str)> = Vec::with_capacity(edits.len());
    for (idx, edit) in edits.iter().enumerate() {
        if !is_valid_span_order(edit.span) {
            return Err(AstError::ExternalUnavailable(
                "invalid LSP TextEdit range: end precedes start".to_string(),
            ));
        }
        let (start_byte, end_byte) = match edit.span.byte_range {
            Some((s, e)) => (s, e),
            None => {
                let s =
                    line_col_to_byte_offset(source, edit.span.start.row, edit.span.start.column);
                let e =
                    line_col_to_byte_offset(source, edit.span.end.row, edit.span.end.column).max(s);
                (s, e)
            }
        };
        if start_byte > end_byte
            || end_byte > source.len()
            || !source.is_char_boundary(start_byte)
            || !source.is_char_boundary(end_byte)
        {
            return Err(AstError::ExternalUnavailable(format!(
                "invalid LSP TextEdit byte range [{start_byte}..{end_byte}] for source length {}",
                source.len()
            )));
        }
        resolved.push((start_byte, end_byte, idx, edit.new_text.as_str()));
    }
    resolved.sort_by_key(|&(start, end, idx, _)| (start, end, idx));

    let mut out = String::with_capacity(source.len());
    let mut cursor = 0usize;
    for (start, end, _, new_text) in resolved {
        if start < cursor {
            return Err(AstError::ExternalUnavailable(format!(
                "overlapping LSP TextEdit ranges at byte offset {start} (previous end {cursor})"
            )));
        }
        out.push_str(&source[cursor..start]);
        out.push_str(new_text);
        cursor = end;
    }
    out.push_str(&source[cursor..]);
    Ok(out)
}

fn parse_hover_response(result: &Value, source: &str) -> Option<LspHoverInfo> {
    let obj = result.as_object()?;
    let contents_val = obj.get("contents")?;
    let (contents, is_markdown) = match contents_val {
        Value::Object(c_obj) if c_obj.get("kind").is_some() => {
            let is_md = c_obj.get("kind").and_then(|v| v.as_str()) == Some("markdown");
            let text = c_obj.get("value").and_then(|v| v.as_str())?.trim();
            (text.to_string(), is_md)
        }
        Value::Array(arr) => {
            let parts: Vec<String> = arr.iter().filter_map(format_marked_string).collect();
            (parts.join("\n\n"), true)
        }
        other => (format_marked_string(other)?, true),
    };
    if contents.is_empty() {
        return None;
    }
    let range = obj.get("range").and_then(|r| parse_lsp_range(r, source));
    Some(LspHoverInfo {
        contents,
        is_markdown,
        range,
    })
}

fn parse_diagnostic_report(result: &Value) -> Option<Vec<LspDiagnostic>> {
    match result.get("kind").and_then(|v| v.as_str()) {
        Some("unchanged") => None,
        Some("full") | None => result
            .get("items")
            .and_then(|v| v.as_array())
            .map(|arr| parse_diagnostic_items(arr)),
        _ => None,
    }
}

fn parse_published_diagnostics(params: &Value) -> Vec<LspDiagnostic> {
    let Some(arr) = params.get("diagnostics").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    parse_diagnostic_items(arr)
}

fn parse_diagnostic_items(arr: &[Value]) -> Vec<LspDiagnostic> {
    let mut out = Vec::new();
    for d in arr {
        let severity = match d.get("severity").and_then(|v| v.as_u64()).unwrap_or(1) {
            1 => "error",
            2 => "warning",
            3 => "info",
            _ => "hint",
        };
        let code = d.get("code").and_then(|v| {
            v.as_str()
                .map(ToOwned::to_owned)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        });
        let message = d
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let start = d
            .get("range")
            .and_then(|r| r.get("start"))
            .cloned()
            .unwrap_or(Value::Null);
        let line = start.get("line").and_then(|v| v.as_u64()).unwrap_or(0) as usize + 1;
        let column = start.get("character").and_then(|v| v.as_u64()).unwrap_or(0) as usize + 1;
        out.push(LspDiagnostic {
            severity,
            code,
            message,
            line,
            column,
        });
    }
    out
}

#[cfg(test)]
mod tests {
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
        let ns_log_lit =
            serde_json::to_string(&no_sync_log.to_string_lossy().into_owned()).unwrap();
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

        let bare_hover =
            parse_hover_response(&json!({ "contents": "doc line" }), utf8_src).unwrap();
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
            file_uri_to_rel_path(&proj, &format!("{proj_uri}/src/../src/hello%20world.rs"))
                .is_none()
        );
        assert!(
            file_uri_to_rel_path(&proj, &format!("{proj_uri}/src/%2E%2E/outside.rs")).is_none()
        );
        assert!(
            file_uri_to_rel_path(&proj, &format!("{proj_uri}/src/..%5C..%5Cetc/passwd")).is_none()
        );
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
        let log_gated_lit =
            serde_json::to_string(&log_gated.to_string_lossy().into_owned()).unwrap();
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
            byte_offset_to_line_col_utf16(alpha_overlay, alpha_overlay.rfind("target").unwrap())
                .column;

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
        let log_gated_lit =
            serde_json::to_string(&log_gated.to_string_lossy().into_owned()).unwrap();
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
            byte_offset_to_line_col_utf16(alpha_overlay, alpha_overlay.find("compute").unwrap())
                .column;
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
            parse_prepare_rename_response(&json!({ "defaultBehavior": true }), alpha_overlay)
                .unwrap(),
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
                parse_workspace_edit(&bad_val, &proj, Some(("src/alpha.rs", alpha_overlay)))
                    .is_err(),
                "expected WorkspaceEdit error for {bad_val}"
            );
        }

        // 4. Mock LSP: capabilities negotiation, capability gating, applyEdit rejection (-32601),
        //    and cross-file rename returning edits without modifying disk.
        let _guard = pool_test_lock();
        reap_lsp_sessions(Duration::ZERO, 0);

        let log_gated = base_tmp.join("ren_gated.jsonl");
        let log_gated_lit =
            serde_json::to_string(&log_gated.to_string_lossy().into_owned()).unwrap();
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
                .all(|e| e.get("method").and_then(Value::as_str)
                    != Some("textDocument/prepareRename")),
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
        let mk_edit =
            |s_col: usize, e_col: usize, br: Option<(usize, usize)>, txt: &str| LspTextEdit {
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
        let log_gated_lit =
            serde_json::to_string(&log_gated.to_string_lossy().into_owned()).unwrap();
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
}
