//! Optional stdio JSON-RPC 2.0 LSP sidecar adapter (`T-15.3` / `D37`).
//!
//! Architectural rules:
//! - Never embeds or requires an external LSP daemon by default.
//! - When `symbol_source` is `"lsp"` (or `"auto"` with a configured/detected LSP server),
//!   communicates over standard LSP `Content-Length` stdio framing with bounded
//!   timeouts and RAII `kill()` + `wait()` cleanup (zero zombie processes).
//! - Converts LSP 0-based `(line, character)` ranges into exact UTF-8 byte offsets
//!   under the exact same `SymbolSource` contract as `TreeSitterSource`.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::source::SymbolSource;
use crate::symbol::{AstError, AstLanguage, Position, Range, Reference, Symbol, SymbolKind};
use crate::treesitter::{TreeSitterSource, definition_name_range_in};

const DEFAULT_LSP_TIMEOUT_MS: u64 = 2_500;
pub const DEFAULT_LSP_IDLE_TTL_SECS: u64 = 120;
pub const MAX_POOLED_LSP_SESSIONS: usize = 4;
const MAX_LSP_FRAME_BYTES: usize = 2 * 1024 * 1024;
const LSP_EXIT_GRACE_MS: u64 = 150;
const LSP_EXIT_POLL_MS: u64 = 5;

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
    next_req_id: i64,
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

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// True if an LSP server binary is explicitly configured or discoverable for `self.lang`.
    pub fn is_installed(&self) -> bool {
        self.resolve_command().is_some()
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
        F: FnOnce(&mut LspStdioSession, i64, &str) -> Result<T, AstError>,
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
            let mut session = LspStdioSession::spawn(&bin, &args, &self.project_dir, self.timeout)?;
            let root_uri = self.root_uri();
            let _init_res = session.request(
                1,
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
                            "publishDiagnostics": {}
                        }
                    }
                }),
            )?;
            session.notify("initialized", json!({}))?;
            PooledLspEntry {
                session,
                last_used: Instant::now(),
                doc_versions: HashMap::new(),
                next_req_id: 2,
            }
        };

        entry.session.timeout = self.timeout;
        entry.session.collected_diagnostics.clear();
        let doc_uri = self.document_uri();
        let next_ver = entry.doc_versions.get(&doc_uri).copied().unwrap_or(0) + 1;
        entry.doc_versions.insert(doc_uri.clone(), next_ver);

        let sync_res = if next_ver == 1 {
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
        };
        if let Err(e) = sync_res {
            shutdown_lsp_session(&mut entry);
            return Err(e);
        }

        let req_id = entry.next_req_id;
        entry.next_req_id = entry.next_req_id.saturating_add(1);
        match op(&mut entry.session, req_id, &doc_uri) {
            Ok(out) => {
                let diags = std::mem::take(&mut entry.session.collected_diagnostics);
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
        self.with_warm_session(source, |session, req_id, _| {
            session.request(req_id, method, params)
        })
    }

    /// Push `source` as an in-memory document overlay (`didOpen` / `didChange`) and drain
    /// published diagnostics within a short bounded window (for pre-commit diagnostic gating).
    pub fn check_overlay_diagnostics(
        &self,
        source: &str,
        wait_budget: Duration,
    ) -> Result<Vec<LspDiagnostic>, AstError> {
        let (_, diags) = self.with_warm_session(source, |session, _, doc_uri| {
            session.drain_diagnostics_until(doc_uri, wait_budget);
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
        Ok((parse_document_symbols(&val, source), diags))
    }
}

impl SymbolSource for LspSidecarSource {
    fn list_symbols(&self, source: &str) -> Result<Vec<Symbol>, AstError> {
        let (syms, _) = self.document_symbols_with_diagnostics(source)?;
        Ok(syms)
    }

    fn find_definition(&self, source: &str, name: &str) -> Result<Option<Symbol>, AstError> {
        let syms = self.list_symbols(source)?;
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
    if let Err(e) = entry
        .session
        .request_best_effort(entry.next_req_id, "shutdown", Value::Null)
    {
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
    timeout: Duration,
    collected_diagnostics: Vec<LspDiagnostic>,
}

impl LspStdioSession {
    fn spawn(bin: &Path, args: &[String], cwd: &Path, timeout: Duration) -> Result<Self, AstError> {
        let mut child = Command::new(bin)
            .args(args)
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| AstError::ExternalUnavailable(format!("failed to spawn LSP: {e}")))?;

        let Some(stdout) = child.stdout.take() else {
            terminate_lsp_child(&mut child);
            return Err(AstError::ExternalUnavailable(
                "LSP stdout pipe unavailable".to_string(),
            ));
        };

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
            timeout,
            collected_diagnostics: Vec::new(),
        })
    }

    fn send_json(&mut self, payload: &Value) -> Result<(), AstError> {
        let body = serde_json::to_vec(payload)
            .map_err(|e| AstError::ExternalUnavailable(format!("LSP serialize error: {e}")))?;
        let header = format!(
            "Content-Length: {}

",
            body.len()
        );
        let Some(stdin) = self.guard.child.stdin.as_mut() else {
            return Err(AstError::ExternalUnavailable(
                "LSP stdin pipe closed".to_string(),
            ));
        };
        stdin
            .write_all(header.as_bytes())
            .and_then(|_| stdin.write_all(&body))
            .and_then(|_| stdin.flush())
            .map_err(|e| AstError::ExternalUnavailable(format!("LSP write failed: {e}")))
    }

    fn notify(&mut self, method: &str, params: Value) -> Result<(), AstError> {
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }))
    }

    fn request(&mut self, id: i64, method: &str, params: Value) -> Result<Value, AstError> {
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))?;

        let deadline = Instant::now() + self.timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(AstError::ExternalUnavailable(format!(
                    "LSP request '{method}' timed out after {}ms",
                    self.timeout.as_millis()
                )));
            }
            let remaining = deadline - now;
            let frame = self.rx.recv_timeout(remaining).map_err(|_| {
                AstError::ExternalUnavailable(format!("LSP request '{method}' timed out or closed"))
            })?;
            let msg = frame.map_err(AstError::ExternalUnavailable)?;

            // Capture server-pushed diagnostics notifications while waiting for response.
            if msg.get("method").and_then(|m| m.as_str()) == Some("textDocument/publishDiagnostics")
            {
                if let Some(params) = msg.get("params") {
                    self.collected_diagnostics
                        .extend(parse_published_diagnostics(params));
                }
                continue;
            }

            if msg.get("id").and_then(|v| v.as_i64()) == Some(id) {
                if let Some(err) = msg.get("error") {
                    let message = err
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("LSP error");
                    return Err(AstError::ExternalUnavailable(format!(
                        "LSP '{method}' failed: {message}"
                    )));
                }
                return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
            }
        }
    }

    fn request_best_effort(
        &mut self,
        id: i64,
        method: &str,
        params: Value,
    ) -> Result<Value, AstError> {
        let prev = self.timeout;
        self.timeout = Duration::from_millis(200);
        let res = self.request(id, method, params);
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
            if msg.get("method").and_then(|m| m.as_str()) == Some("textDocument/publishDiagnostics")
                && let Some(params) = msg.get("params")
            {
                let uri = params.get("uri").and_then(|u| u.as_str()).unwrap_or("");
                self.collected_diagnostics
                    .extend(parse_published_diagnostics(params));
                if uri == target_uri {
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

fn collect_doc_symbols(
    items: &[Value],
    source: &str,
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
                .or_else(|| item.get("location").and_then(|l| l.get("range")));
            if let Some(rv) = range_val
                && let Some(range) = parse_lsp_range(rv, source)
            {
                let snippet = source.get(range.start_byte..range.end_byte).unwrap_or("");
                let is_public = if snippet.trim_start().starts_with("pub ")
                    || snippet.trim_start().starts_with("pub(")
                    || snippet.trim_start().starts_with("export ")
                {
                    true
                } else {
                    infer_public_from_name(&full_name)
                };
                out.push(Symbol {
                    name: full_name.clone(),
                    kind,
                    is_public,
                    range,
                });
            }
        }

        if let Some(children) = item.get("children").and_then(|c| c.as_array()) {
            collect_doc_symbols(children, source, Some(&full_name), out);
        }
    }
}

fn parse_document_symbols(result: &Value, source: &str) -> Vec<Symbol> {
    let Some(arr) = result.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    collect_doc_symbols(arr, source, None, &mut out);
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

fn parse_published_diagnostics(params: &Value) -> Vec<LspDiagnostic> {
    let Some(arr) = params.get("diagnostics").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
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
                    next_req_id: 2,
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
}
