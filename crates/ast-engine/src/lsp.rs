//! Optional stdio JSON-RPC 2.0 LSP sidecar adapter (`T-15.3` / `D37`).
//!
//! Architectural rules:
//! - Never embeds or requires an external LSP daemon by default.
//! - When `symbol_source` is `"lsp"` (or `"auto"` with a configured/detected LSP server),
//!   communicates over standard LSP `Content-Length` stdio framing with bounded
//!   timeouts and RAII `kill()` + `wait()` cleanup (zero zombie processes).
//! - Converts LSP 0-based `(line, character)` ranges into exact UTF-8 byte offsets
//!   under the exact same `SymbolSource` contract as `TreeSitterSource`.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::source::SymbolSource;
use crate::symbol::{AstError, AstLanguage, Position, Range, Reference, Symbol, SymbolKind};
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
const MAX_LSP_STDERR_BYTES: usize = 4 * 1024;
const LSP_STDERR_EOF_WAIT_MS: u64 = 50;
const LSP_EXIT_GRACE_MS: u64 = 150;
const LSP_EXIT_POLL_MS: u64 = 5;
const LSP_ERR_CONTENT_MODIFIED: i64 = -32801;
const LSP_ERR_SERVER_CANCELLED: i64 = -32802;
const MAX_CONTENT_MODIFIED_RETRIES: usize = 6;
const CONTENT_MODIFIED_BASE_BACKOFF_MS: u64 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LspTextDocumentSync {
    None,
    Full,
    Incremental,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LspServerCapabilities {
    text_document_sync: LspTextDocumentSync,
    open_close: bool,
    document_symbol_provider: bool,
    definition_provider: bool,
    references_provider: bool,
    hover_provider: bool,
    rename_provider: bool,
    diagnostic_provider: bool,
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
struct LspPoolKey {
    project_dir: PathBuf,
    lang: AstLanguage,
    bin: PathBuf,
    args: Vec<String>,
}

struct PooledLspEntry {
    session: LspStdioSession,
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

/// Optional stdio JSON-RPC LSP adapter for a single workspace + file (`T-15.3`).
#[derive(Debug, Clone)]
pub struct LspSidecarSource {
    project_dir: PathBuf,
    rel_file: Option<String>,
    lang: AstLanguage,
    bin_override: Option<PathBuf>,
    args_override: Option<Vec<String>>,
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
        self.bin_override = Some(bin.into());
        self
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

    /// True if an LSP server binary is explicitly configured or discoverable for `self.lang`.
    pub fn is_installed(&self) -> bool {
        self.resolve_command().is_some()
    }

    /// True when a non-expired warm sidecar session for `(project_dir, lang, bin, args)`
    /// is already present in the pool (avoids triggering a cold-start spawn).
    pub fn is_session_warm(&self) -> bool {
        let Some((bin, args)) = self.resolve_command() else {
            return false;
        };
        let key = LspPoolKey {
            project_dir: self.project_dir.clone(),
            lang: self.lang,
            bin,
            args,
        };
        let idle_ttl = Duration::from_secs(DEFAULT_LSP_IDLE_TTL_SECS);
        let pool = lsp_session_pool()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pool.get(&key)
            .is_some_and(|entry| entry.last_used.elapsed() < idle_ttl)
    }

    fn resolve_command(&self) -> Option<(PathBuf, Vec<String>)> {
        if let Some(ref explicit) = self.bin_override {
            let resolved = resolve_executable(&explicit.to_string_lossy())?;
            let args = self
                .args_override
                .clone()
                .unwrap_or_else(|| default_args_for_binary(&resolved, self.lang));
            return Some((resolved, args));
        }
        if let Some(env_bin) = env_lsp_binary_for(self.lang)
            && let Some(resolved) = resolve_executable(&env_bin)
        {
            let args = self
                .args_override
                .clone()
                .unwrap_or_else(|| default_args_for_binary(&resolved, self.lang));
            return Some((resolved, args));
        }
        for (candidate, default_args) in default_candidates_for(self.lang) {
            if let Some(resolved) = resolve_executable(candidate) {
                let args = self
                    .args_override
                    .clone()
                    .unwrap_or_else(|| default_args.iter().map(|s| (*s).to_string()).collect());
                return Some((resolved, args));
            }
        }
        None
    }

    fn document_uri(&self) -> String {
        let rel = self.rel_file.as_deref().unwrap_or("buffer.rs");
        let full = self.project_dir.join(rel);
        path_to_file_uri(&full)
    }

    fn root_uri(&self) -> String {
        path_to_file_uri(&self.project_dir)
    }

    /// Execute a bounded LSP request using a warm pooled session (reusing initialized
    /// sidecar processes across calls and reaping idle sessions past TTL).
    fn with_warm_session<T, F>(
        &self,
        source: &str,
        op: F,
    ) -> Result<(T, Vec<LspDiagnostic>), AstError>
    where
        F: FnOnce(&mut LspStdioSession, &str) -> Result<T, AstError>,
    {
        let (bin, args) = self.resolve_command().ok_or_else(|| {
            AstError::ExternalUnavailable(format!(
                "no LSP server binary available for {}",
                self.lang.as_str()
            ))
        })?;

        let key = LspPoolKey {
            project_dir: self.project_dir.clone(),
            lang: self.lang,
            bin: bin.clone(),
            args: args.clone(),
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

        let mut entry = if let Some(existing) = existing {
            existing
        } else {
            let mut session =
                LspStdioSession::spawn(&bin, &args, &self.project_dir, self.init_timeout)?;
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
                            "publishDiagnostics": {},
                            "diagnostic": {}
                        },
                        "workspace": {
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

        entry.session.timeout = self.timeout;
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

        match op(&mut entry.session, &doc_uri) {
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
            Ok(opt) => opt.map(|r| r.start),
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

        let pos = if let Ok(Some(nr)) = definition_name_range_in(source, name, self.lang) {
            nr.start
        } else if let Some(sym) = self.find_definition(source, name)? {
            sym.range.start
        } else {
            return Ok(Vec::new());
        };

        let (val, _) = self.query_method(
            source,
            "textDocument/references",
            json!({
                "textDocument": { "uri": doc_uri },
                "position": { "line": pos.row, "character": pos.column },
                "context": { "includeDeclaration": false }
            }),
        )?;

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
                "no LSP server binary available for {}",
                self.lang.as_str()
            )));
        }
        TreeSitterSource::for_language(self.lang).ast_boundaries(source)
    }
}

/// Detect whether any default (or env-configured) LSP binary is installed in `PATH` for `lang`.
pub fn detect_lsp_in_path(lang: AstLanguage) -> Option<PathBuf> {
    if let Some(env_bin) = env_lsp_binary_for(lang)
        && let Some(resolved) = resolve_executable(&env_bin)
    {
        return Some(resolved);
    }
    for (cand, _) in default_candidates_for(lang) {
        if let Some(resolved) = resolve_executable(cand) {
            return Some(resolved);
        }
    }
    None
}

fn env_lsp_binary_for(lang: AstLanguage) -> Option<String> {
    let specific_key = match lang {
        AstLanguage::Rust => "MCP_STUDIO_LSP_RUST",
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            "MCP_STUDIO_LSP_TYPESCRIPT"
        }
        AstLanguage::Python => "MCP_STUDIO_LSP_PYTHON",
        AstLanguage::Go => "MCP_STUDIO_LSP_GO",
        AstLanguage::GdScript => "MCP_STUDIO_LSP_GDSCRIPT",
    };
    std::env::var(specific_key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("MCP_STUDIO_LSP_BIN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

fn default_candidates_for(lang: AstLanguage) -> &'static [(&'static str, &'static [&'static str])] {
    match lang {
        AstLanguage::Rust => &[("rust-analyzer", &[])],
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            &[("typescript-language-server", &["--stdio"])]
        }
        AstLanguage::Python => &[("pyright-langserver", &["--stdio"]), ("pylsp", &[])],
        AstLanguage::Go => &[("gopls", &[])],
        AstLanguage::GdScript => &[("gdscript-language-server", &["--stdio"])],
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
    if fname.contains("rust-analyzer") || fname.contains("gopls") || fname.contains("pylsp") {
        return Vec::new();
    }
    default_candidates_for(lang)
        .first()
        .map(|(_, args)| args.iter().map(|s| (*s).to_string()).collect())
        .unwrap_or_default()
}

fn resolve_executable(name_or_path: &str) -> Option<PathBuf> {
    let p = Path::new(name_or_path);
    if p.components().count() > 1 {
        return fs::metadata(p)
            .ok()
            .filter(|m| m.is_file())
            .map(|_| p.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    let exe_suffix = if cfg!(windows) { ".exe" } else { "" };
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name_or_path);
        if fs::metadata(&cand).ok().is_some_and(|m| m.is_file()) {
            return Some(cand);
        }
        if !exe_suffix.is_empty() && !name_or_path.ends_with(exe_suffix) {
            let cand_exe = dir.join(format!("{name_or_path}{exe_suffix}"));
            if fs::metadata(&cand_exe).ok().is_some_and(|m| m.is_file()) {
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

fn path_to_file_uri(path: &Path) -> String {
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let s = abs.to_string_lossy().replace('\\', "/");
    if s.starts_with('/') {
        format!("file://{s}")
    } else {
        format!("file:///{s}")
    }
}

// ------------------------------------------------------------------ stdio session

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
    if let Err(e) = entry.session.request_best_effort("shutdown", Value::Null) {
        // Server already closed or unresponsive; still attempt exit notification.
        eprintln!("mcp-studio-ast-engine: LSP shutdown request warning: {e}");
    }
    let exit_sent = match entry.session.notify("exit", Value::Null) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("mcp-studio-ast-engine: LSP exit notify warning: {e}");
            false
        }
    };
    // Close stdin so the child sees EOF right after `exit` before any forced SIGKILL on drop.
    drop(entry.session.guard.child.stdin.take());
    if exit_sent {
        wait_for_graceful_exit(
            &mut entry.session.guard.child,
            Duration::from_millis(LSP_EXIT_GRACE_MS),
        );
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        terminate_lsp_child(&mut self.child);
    }
}

struct LspStdioSession {
    guard: ChildGuard,
    rx: Receiver<Result<Value, String>>,
    stderr_tail: Arc<(Mutex<StderrTailState>, Condvar)>,
    capabilities: LspServerCapabilities,
    timeout: Duration,
    next_req_id: i64,
    target_doc_uri: Option<String>,
    collected_diagnostics: Vec<LspDiagnostic>,
}

impl LspStdioSession {
    fn spawn(bin: &Path, args: &[String], cwd: &Path, timeout: Duration) -> Result<Self, AstError> {
        let mut child = Command::new(bin)
            .args(args)
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| AstError::ExternalUnavailable(format!("failed to spawn LSP: {e}")))?;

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
                        let mut state =
                            lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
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

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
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

        Ok(Self {
            guard: ChildGuard { child },
            rx,
            stderr_tail,
            capabilities: LspServerCapabilities::default(),
            timeout,
            next_req_id: 1,
            target_doc_uri: None,
            collected_diagnostics: Vec::new(),
        })
    }

    fn stderr_tail_text(&self, wait_for_eof: bool) -> String {
        let (lock, cvar) = &*self.stderr_tail;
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
        let Some(stdin) = self.guard.child.stdin.as_mut() else {
            return Err(AstError::ExternalUnavailable(
                self.format_error_with_stderr("LSP stdin pipe closed".to_string(), true),
            ));
        };
        stdin
            .write_all(header.as_bytes())
            .and_then(|_| stdin.write_all(&body))
            .and_then(|_| stdin.flush())
            .map_err(|e| {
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
        if uri == target {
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
        self.timeout = budget;
        let res = self.request(
            "textDocument/diagnostic",
            json!({ "textDocument": { "uri": target_uri } }),
        );
        self.timeout = prev;
        res.map(|v| parse_diagnostic_report(&v))
    }

    fn request_best_effort(&mut self, method: &str, params: Value) -> Result<Value, AstError> {
        let prev = self.timeout;
        self.timeout = Duration::from_millis(200);
        let res = self.request(method, params);
        self.timeout = prev;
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
                if uri == target_uri {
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
        diagnostic_provider: capability_enabled(caps, "diagnosticProvider"),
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

fn parse_lsp_range(val: &Value, source: &str) -> Option<Range> {
    let start = val.get("start")?;
    let end = val.get("end")?;
    let s_line = start.get("line")?.as_u64()? as usize;
    let s_col = start.get("character")?.as_u64()? as usize;
    let e_line = end.get("line")?.as_u64()? as usize;
    let e_col = end.get("character")?.as_u64()? as usize;

    let start_byte = line_col_to_byte_offset(source, s_line, s_col);
    let end_byte = line_col_to_byte_offset(source, e_line, e_col).max(start_byte);

    Some(Range {
        start_byte,
        end_byte,
        start: Position {
            row: s_line,
            column: s_col,
        },
        end: Position {
            row: e_line,
            column: e_col,
        },
    })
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
    if uri != expected_uri {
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
        if uri != expected_uri {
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
                bin: PathBuf::from("python3"),
                args: vec![script_arg.clone()],
            };
            let session = LspStdioSession::spawn(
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
}
