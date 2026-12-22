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

mod discovery;
mod parse;
mod transport;
mod uri;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::source::SymbolSource;
use crate::symbol::{
    AstError, AstLanguage, CrossFileReference, Position, Range, Reference, Symbol, SymbolKind,
    TextSpan, WorkspaceSymbolHit,
};
use crate::treesitter::{TreeSitterSource, definition_name_range_in};

use discovery::{
    classify_binary_transport, default_args_for_binary, default_candidates_for, env_lsp_binary_for,
    env_lsp_tcp_for, is_candidate_allowed_for_project, is_valid_tcp_host_port, lsp_language_id,
    resolve_executable,
};
use parse::{
    byte_offset_to_line_col_utf16, infer_symbol_visibility, parse_cross_file_references,
    parse_definition_range, parse_document_symbols_for, parse_formatting_edits,
    parse_hover_response, parse_prepare_rename_response, parse_references,
    parse_server_capabilities, parse_workspace_edit, parse_workspace_symbols,
    validate_rename_new_name,
};
use transport::{LspClientSession, shutdown_lsp_session};
use uri::{file_uris_equal, path_to_file_uri};

pub use discovery::{detect_lsp_in_path, detect_lsp_in_path_for_project, parse_tcp_endpoint};
pub use parse::apply_text_edits;
pub use uri::file_uri_to_rel_path;

/// Default timeout for warm per-request LSP RPC calls (`documentSymbol`, `definition`, `references`).
pub const DEFAULT_LSP_TIMEOUT_MS: u64 = 2_500;
/// Default timeout for cold-start LSP `initialize` handshakes (gives `rust-analyzer`/`gopls` room to boot).
pub const DEFAULT_LSP_INIT_TIMEOUT_MS: u64 = 10_000;
/// Default wait budget when draining `textDocument/publishDiagnostics` after an in-memory overlay update.
pub const DEFAULT_LSP_OVERLAY_WAIT_MS: u64 = 2_000;
pub const DEFAULT_LSP_IDLE_TTL_SECS: u64 = 120;
pub const MAX_POOLED_LSP_SESSIONS: usize = 4;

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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum LspPoolTransport {
    Stdio { bin: PathBuf, args: Vec<String> },
    GodotTcp { bin: PathBuf, args: Vec<String> },
    TcpAttach { host: String, port: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct LspPoolKey {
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

/// Close open document overlays matching `(project_dir, rel_path)` across warm pooled LSP
/// sessions (for example after file deletion or revert-to-deleted outside session eviction).
///
/// Matches `project_dir` directly or via canonical path (`AUD-CI-02`), removes matching URIs
/// from `doc_versions`/`doc_hashes`, and sends `textDocument/didClose` outside the global pool
/// mutex when the server advertises `open_close`. Returns the number of closed document entries.
pub fn close_lsp_document(project_dir: &std::path::Path, rel_path: &str) -> usize {
    let rel = rel_path.trim().trim_start_matches("./");
    if rel.is_empty() {
        return 0;
    }

    let canon_dir = std::fs::canonicalize(project_dir).ok();
    let mut target_uris = vec![path_to_file_uri(&project_dir.join(rel))];
    if let Some(cd) = canon_dir.as_ref() {
        let canon_uri = path_to_file_uri(&cd.join(rel));
        if !target_uris.iter().any(|u| file_uris_equal(u, &canon_uri)) {
            target_uris.push(canon_uri);
        }
    }

    let candidate_keys: Vec<LspPoolKey> = {
        let pool = lsp_session_pool()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pool.keys().cloned().collect()
    };

    let matching_keys: Vec<LspPoolKey> = candidate_keys
        .into_iter()
        .filter(|key| {
            if key.project_dir == project_dir {
                return true;
            }
            let Some(cd) = canon_dir.as_deref() else {
                return false;
            };
            if key.project_dir == cd {
                return true;
            }
            std::fs::canonicalize(&key.project_dir)
                .ok()
                .as_deref()
                .is_some_and(|key_canon| key_canon == cd)
        })
        .collect();

    if matching_keys.is_empty() {
        return 0;
    }

    let entries: Vec<(LspPoolKey, PooledLspEntry)> = {
        let mut pool = lsp_session_pool()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        matching_keys
            .into_iter()
            .filter_map(|key| pool.remove(&key).map(|entry| (key, entry)))
            .collect()
    };

    let mut closed_count = 0usize;
    let mut healthy: Vec<(LspPoolKey, PooledLspEntry)> = Vec::with_capacity(entries.len());
    let mut broken: Vec<PooledLspEntry> = Vec::new();

    for (key, mut entry) in entries {
        let key_canon_dir = std::fs::canonicalize(&key.project_dir).ok();
        let mut per_entry_targets = target_uris.clone();
        let entry_raw_uri = path_to_file_uri(&key.project_dir.join(rel));
        if !per_entry_targets
            .iter()
            .any(|u| file_uris_equal(u, &entry_raw_uri))
        {
            per_entry_targets.push(entry_raw_uri);
        }
        if let Some(ecd) = key_canon_dir.as_ref() {
            let entry_canon_uri = path_to_file_uri(&ecd.join(rel));
            if !per_entry_targets
                .iter()
                .any(|u| file_uris_equal(u, &entry_canon_uri))
            {
                per_entry_targets.push(entry_canon_uri);
            }
        }

        let mut uris_to_close: Vec<String> = entry
            .doc_versions
            .keys()
            .filter(|uri| per_entry_targets.iter().any(|t| file_uris_equal(uri, t)))
            .cloned()
            .collect();
        uris_to_close.sort();

        let mut transport_failed = false;
        for uri in uris_to_close {
            entry.doc_versions.remove(&uri);
            entry.doc_hashes.remove(&uri);
            closed_count = closed_count.saturating_add(1);
            if entry.session.capabilities.open_close
                && let Err(e) = entry.session.notify(
                    "textDocument/didClose",
                    json!({ "textDocument": { "uri": uri } }),
                )
            {
                eprintln!("mcp-studio-ast-engine: LSP didClose notify warning for '{uri}': {e}");
                transport_failed = true;
            }
        }

        if transport_failed {
            broken.push(entry);
        } else {
            healthy.push((key, entry));
        }
    }

    let idle_ttl = Duration::from_secs(DEFAULT_LSP_IDLE_TTL_SECS);
    let overflow = {
        let mut pool = lsp_session_pool()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut overflow = broken;
        for (key, entry) in healthy {
            if let std::collections::hash_map::Entry::Vacant(e) = pool.entry(key) {
                e.insert(entry);
            } else {
                overflow.push(entry);
            }
        }
        overflow.extend(drain_evicted_entries(
            &mut pool,
            idle_ttl,
            MAX_POOLED_LSP_SESSIONS,
        ));
        overflow
    };
    shutdown_evicted_sessions(overflow);

    closed_count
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
        // Intentional delegation: LSP has no byte-level syntax-node-boundary RPC
        // (`documentSymbol` covers semantic declarations, not arbitrary syntax blocks).
        TreeSitterSource::for_language(self.lang).ast_boundaries(source)
    }
}
