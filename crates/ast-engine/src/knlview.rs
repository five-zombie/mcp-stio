//! Optional `knl-view`-first `SymbolSource` adapter (T-10.1, D25, D30).
//!
//! Architectural rule:
//! - `knl-view` is never embedded or vendored; when installed in `PATH` (or configured),
//!   MCP Studio prioritizes `knl-view` first because `knl-view` maintains a mature
//!   whole-project DAG graph connected directly to `.knowledges/`.
//! - Single-file AST byte-offset slicing (`list_symbols`, `find_definition`,
//!   `enclosing_symbol`, `ast_boundaries`) and fallback when `knl-view` is absent or
//!   partial are handled by `TreeSitterSource` under the exact same `SymbolSource` contract.

use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::lsp::LspSidecarSource;
use crate::source::SymbolSource;
use crate::symbol::{AstError, AstLanguage, Range, Reference, Symbol};
use crate::treesitter::TreeSitterSource;

const MAX_KNL_VIEW_OUTPUT_BYTES: usize = 512 * 1024;
/// Temporary kill switch disabling runtime `knl-view` subprocess execution and detection
/// pending upstream fixes (anchorwire-ts#1, anchordb#1, knl-view#1).
const KNL_VIEW_RUNTIME_ENABLED: bool = false;
const KNL_VIEW_DISABLED_MSG: &str = "knl-view integration is temporarily disabled";

/// Configured workspace symbol resolution mode (`workspaces.symbol_source`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SymbolSourceMode {
    /// Prioritize LSP sidecar (when configured/available), then `knl-view`, with
    /// automatic fallback to built-in `tree-sitter`.
    #[default]
    Auto,
    /// Require `knl-view` to be installed; fail explicitly if unavailable.
    External,
    /// Require an LSP sidecar server for the file's language; fail explicitly if unavailable.
    Lsp,
    /// Always use built-in `tree-sitter` directly without invoking external binaries.
    TreeSitter,
}

impl SymbolSourceMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "external" | "knl-view" | "knlview" => Some(Self::External),
            "lsp" => Some(Self::Lsp),
            "treesitter" | "tree-sitter" => Some(Self::TreeSitter),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::External => "external",
            Self::Lsp => "lsp",
            Self::TreeSitter => "treesitter",
        }
    }
}

/// Directed edge returned by `knl-view sources trace`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphEdge {
    pub id: String,
    pub hop: u32,
    pub lineage: String,
}

/// Structured graph trace summary returned by `knl-view sources trace`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphTraceSummary {
    pub center: String,
    pub server: String,
    pub as_of: String,
    pub inbound: Vec<GraphEdge>,
    pub outbound: Vec<GraphEdge>,
    pub warnings: Vec<String>,
}

/// Adapter backed by the external `knl-view` CLI binary (optional if installed).
#[derive(Debug, Clone)]
pub struct KnlViewSource {
    project_dir: PathBuf,
    rel_file: Option<String>,
    bin_override: Option<PathBuf>,
    lang: AstLanguage,
}

impl KnlViewSource {
    pub fn new(project_dir: impl Into<PathBuf>) -> Self {
        Self {
            project_dir: project_dir.into(),
            rel_file: None,
            bin_override: None,
            lang: AstLanguage::Rust,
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

    /// Detect whether the `knl-view` binary is installed and executable.
    pub fn is_installed(&self) -> bool {
        self.resolve_binary().is_some()
    }

    fn unavailable_error(&self) -> AstError {
        let msg = if KNL_VIEW_RUNTIME_ENABLED {
            "knl-view binary is not installed in PATH"
        } else {
            KNL_VIEW_DISABLED_MSG
        };
        AstError::ExternalUnavailable(msg.to_string())
    }

    fn resolve_binary(&self) -> Option<PathBuf> {
        if !KNL_VIEW_RUNTIME_ENABLED {
            return None;
        }
        if let Some(ref explicit) = self.bin_override {
            return fs::metadata(explicit)
                .ok()
                .filter(|m| m.is_file())
                .map(|_| explicit.clone());
        }
        detect_knl_view_in_path()
    }

    /// Query `knl-view sources trace --target=<target>` in `project_dir`.
    pub fn trace_target(&self, target: &str) -> Result<GraphTraceSummary, AstError> {
        if !KNL_VIEW_RUNTIME_ENABLED {
            return Err(AstError::ExternalUnavailable(
                KNL_VIEW_DISABLED_MSG.to_string(),
            ));
        }
        let bin = self
            .resolve_binary()
            .ok_or_else(|| self.unavailable_error())?;
        let trimmed = target.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            return Err(AstError::ExternalUnavailable(
                "invalid trace target for knl-view".to_string(),
            ));
        }
        let mut child = Command::new(&bin)
            .arg("sources")
            .arg("trace")
            .arg(format!("--target={trimmed}"))
            .current_dir(&self.project_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| AstError::ExternalUnavailable(format!("failed to spawn knl-view: {e}")))?;

        let mut buf = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            stdout
                .take(MAX_KNL_VIEW_OUTPUT_BYTES as u64)
                .read_to_end(&mut buf)
                .map_err(|e| {
                    AstError::ExternalUnavailable(format!("failed reading knl-view output: {e}"))
                })?;
        }
        let status = child.wait().map_err(|e| {
            AstError::ExternalUnavailable(format!("failed waiting on knl-view: {e}"))
        })?;
        if !status.success() {
            return Err(AstError::ExternalUnavailable(format!(
                "knl-view exited with status {status}"
            )));
        }

        parse_trace_json(&buf)
    }

    /// Query graph lineage for a symbol in the bound `rel_file` (e.g. `src/lib.rs#foo`).
    pub fn trace_symbol(&self, symbol_name: &str) -> Result<Option<GraphTraceSummary>, AstError> {
        let Some(ref rel) = self.rel_file else {
            return Ok(None);
        };
        let target = if symbol_name.trim().is_empty() {
            rel.clone()
        } else {
            format!("{rel}#{}", symbol_name.trim())
        };
        self.trace_target(&target).map(Some)
    }
}

impl SymbolSource for KnlViewSource {
    fn list_symbols(&self, source: &str) -> Result<Vec<Symbol>, AstError> {
        if !self.is_installed() {
            return Err(self.unavailable_error());
        }
        // Delegate byte-accurate AST range slicing to TreeSitterSource under the same contract.
        TreeSitterSource::for_language(self.lang).list_symbols(source)
    }

    fn find_definition(&self, source: &str, name: &str) -> Result<Option<Symbol>, AstError> {
        if !self.is_installed() {
            return Err(self.unavailable_error());
        }
        TreeSitterSource::for_language(self.lang).find_definition(source, name)
    }

    fn find_references(&self, source: &str, name: &str) -> Result<Vec<Reference>, AstError> {
        if !self.is_installed() {
            return Err(self.unavailable_error());
        }
        TreeSitterSource::for_language(self.lang).find_references(source, name)
    }

    fn enclosing_symbol(&self, source: &str, offset: usize) -> Result<Option<Symbol>, AstError> {
        if !self.is_installed() {
            return Err(self.unavailable_error());
        }
        TreeSitterSource::for_language(self.lang).enclosing_symbol(source, offset)
    }

    fn ast_boundaries(&self, source: &str) -> Result<Vec<Range>, AstError> {
        if !self.is_installed() {
            return Err(self.unavailable_error());
        }
        TreeSitterSource::for_language(self.lang).ast_boundaries(source)
    }
}

/// Composite symbol resolver (`D25` / `D30` / `D37`):
/// - `Auto`: prioritizes LSP sidecar when configured/installed, then `knl-view`, falling back
///   transparently to built-in `tree-sitter`.
/// - `Lsp`: requires an LSP sidecar server for the target language; errors if unavailable.
/// - `External`: requires `knl-view`; errors if unavailable.
/// - `TreeSitter`: uses built-in `tree-sitter` directly.
#[derive(Debug, Clone)]
pub struct CompositeSymbolSource {
    mode: SymbolSourceMode,
    lsp_allowed: bool,
    knl_view: KnlViewSource,
    lsp: LspSidecarSource,
    tree_sitter: TreeSitterSource,
}

impl CompositeSymbolSource {
    pub fn new(mode: SymbolSourceMode, project_dir: impl Into<PathBuf>) -> Self {
        let dir = project_dir.into();
        Self {
            mode,
            lsp_allowed: true,
            knl_view: KnlViewSource::new(dir.clone()),
            lsp: LspSidecarSource::new(dir),
            tree_sitter: TreeSitterSource::new(),
        }
    }

    pub fn with_file_path(mut self, rel_file: impl Into<String>) -> Self {
        let rel = rel_file.into();
        if let Some(detected) = AstLanguage::from_path(&rel) {
            self.tree_sitter = TreeSitterSource::for_language(detected);
        }
        self.knl_view = self.knl_view.with_file_path(rel.clone());
        self.lsp = self.lsp.with_file_path(rel);
        self
    }

    pub fn with_language(mut self, lang: AstLanguage) -> Self {
        self.tree_sitter = TreeSitterSource::for_language(lang);
        self.knl_view = self.knl_view.with_language(lang);
        self.lsp = self.lsp.with_language(lang);
        self
    }

    pub fn with_knl_view_binary(mut self, bin: impl Into<PathBuf>) -> Self {
        self.knl_view = self.knl_view.with_binary(bin);
        self
    }

    pub fn with_lsp_binary(mut self, bin: impl Into<PathBuf>) -> Self {
        self.lsp = self.lsp.with_binary(bin);
        self
    }

    pub fn with_lsp_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.lsp = self.lsp.with_args(args);
        self
    }

    pub fn with_lsp_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.lsp = self.lsp.with_timeout(timeout);
        self
    }

    pub fn with_lsp_init_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.lsp = self.lsp.with_init_timeout(timeout);
        self
    }

    pub fn is_lsp_warm(&self) -> bool {
        if !self.lsp_allowed {
            return false;
        }
        match self.mode {
            SymbolSourceMode::TreeSitter | SymbolSourceMode::External => false,
            SymbolSourceMode::Auto | SymbolSourceMode::Lsp => self.lsp.is_session_warm(),
        }
    }

    pub fn mode(&self) -> SymbolSourceMode {
        self.mode
    }

    /// Control whether executing external LSP sidecar processes is permitted for the caller/session.
    pub fn with_lsp_allowed(mut self, allowed: bool) -> Self {
        self.lsp_allowed = allowed;
        self
    }

    pub fn is_lsp_allowed(&self) -> bool {
        self.lsp_allowed
    }

    /// True when an LSP sidecar binary is permitted for this session, available, and active.
    pub fn is_lsp_active(&self) -> bool {
        if !self.lsp_allowed {
            return false;
        }
        match self.mode {
            SymbolSourceMode::TreeSitter | SymbolSourceMode::External => false,
            SymbolSourceMode::Auto | SymbolSourceMode::Lsp => self.lsp.is_installed(),
        }
    }

    /// True when `knl-view` is active for this resolver.
    pub fn is_knl_view_active(&self) -> bool {
        if !KNL_VIEW_RUNTIME_ENABLED {
            return false;
        }
        match self.mode {
            SymbolSourceMode::TreeSitter | SymbolSourceMode::Lsp => false,
            SymbolSourceMode::Auto | SymbolSourceMode::External => self.knl_view.is_installed(),
        }
    }

    /// Run an in-memory LSP overlay diagnostic check when LSP is active (`Lsp` mode, or `Auto`
    /// with an installed LSP server). Returns `Ok(Vec::new())` when LSP is inactive/absent.
    pub fn check_overlay_diagnostics(
        &self,
        source: &str,
        wait_budget: std::time::Duration,
    ) -> Result<Vec<crate::lsp::LspDiagnostic>, AstError> {
        if !self.lsp_allowed {
            return match self.mode {
                SymbolSourceMode::Lsp => Err(AstError::ExternalUnavailable(
                    "LSP execution is not delegated for this session".to_string(),
                )),
                _ => Ok(Vec::new()),
            };
        }
        match self.mode {
            SymbolSourceMode::TreeSitter | SymbolSourceMode::External => Ok(Vec::new()),
            SymbolSourceMode::Lsp => self.lsp.check_overlay_diagnostics(source, wait_budget),
            SymbolSourceMode::Auto => {
                if !self.lsp.is_installed() {
                    return Ok(Vec::new());
                }
                match self.lsp.check_overlay_diagnostics(source, wait_budget) {
                    Ok(diags) => Ok(diags),
                    // Best-effort in `Auto`: LSP timeout falls back cleanly to tree-sitter preflight.
                    Err(_) => Ok(Vec::new()),
                }
            }
        }
    }

    /// Human-readable label of the resolved backend (`lsp+treesitter`, `knl-view+treesitter`, or `treesitter`).
    pub fn active_backend_label(&self) -> &'static str {
        if self.is_lsp_active() {
            "lsp+treesitter"
        } else if self.is_knl_view_active() {
            "knl-view+treesitter"
        } else {
            "treesitter"
        }
    }

    /// Best-effort graph trace via `knl-view` when active (`None` when `knl-view` is absent
    /// in `Auto` mode or when mode is `TreeSitter` / `Lsp`).
    pub fn trace_symbol_graph(
        &self,
        symbol_name: &str,
    ) -> Result<Option<GraphTraceSummary>, AstError> {
        match self.mode {
            SymbolSourceMode::TreeSitter | SymbolSourceMode::Lsp => Ok(None),
            SymbolSourceMode::External => {
                if !KNL_VIEW_RUNTIME_ENABLED {
                    return Err(AstError::ExternalUnavailable(
                        KNL_VIEW_DISABLED_MSG.to_string(),
                    ));
                }
                self.knl_view.trace_symbol(symbol_name)
            }
            SymbolSourceMode::Auto => {
                if !KNL_VIEW_RUNTIME_ENABLED || !self.knl_view.is_installed() {
                    return Ok(None);
                }
                match self.knl_view.trace_symbol(symbol_name) {
                    Ok(summary) => Ok(summary),
                    // Best-effort in `Auto`: graph failure falls back gracefully to tree-sitter.
                    Err(_) => Ok(None),
                }
            }
        }
    }

    fn auto_fallback_with_backend<T, F>(&self, op: F) -> Result<(&'static str, T), AstError>
    where
        F: Fn(&dyn SymbolSource) -> Result<T, AstError>,
    {
        if self.lsp_allowed
            && self.lsp.is_installed()
            && let Ok(res) = op(&self.lsp)
        {
            return Ok(("lsp+treesitter", res));
        }
        if KNL_VIEW_RUNTIME_ENABLED
            && self.knl_view.is_installed()
            && let Ok(res) = op(&self.knl_view)
        {
            return Ok(("knl-view+treesitter", res));
        }
        op(&self.tree_sitter).map(|res| ("treesitter", res))
    }

    fn run_with_backend<T, F>(&self, op: F) -> Result<(&'static str, T), AstError>
    where
        F: Fn(&dyn SymbolSource) -> Result<T, AstError>,
    {
        if !self.lsp_allowed && matches!(self.mode, SymbolSourceMode::Lsp) {
            return Err(AstError::ExternalUnavailable(
                "LSP execution is not delegated for this session".to_string(),
            ));
        }
        match self.mode {
            SymbolSourceMode::TreeSitter => op(&self.tree_sitter).map(|res| ("treesitter", res)),
            SymbolSourceMode::External => {
                if !KNL_VIEW_RUNTIME_ENABLED {
                    return Err(AstError::ExternalUnavailable(
                        KNL_VIEW_DISABLED_MSG.to_string(),
                    ));
                }
                op(&self.knl_view).map(|res| ("knl-view+treesitter", res))
            }
            SymbolSourceMode::Lsp => op(&self.lsp).map(|res| ("lsp+treesitter", res)),
            SymbolSourceMode::Auto => self.auto_fallback_with_backend(op),
        }
    }

    /// Return `(actual_backend_label, symbols)` reflecting whichever backend actually succeeded.
    pub fn list_symbols_with_backend(
        &self,
        source: &str,
    ) -> Result<(&'static str, Vec<Symbol>), AstError> {
        self.run_with_backend(|s| s.list_symbols(source))
    }

    /// Return `(actual_backend_label, symbol)` reflecting whichever backend actually succeeded.
    pub fn find_definition_with_backend(
        &self,
        source: &str,
        name: &str,
    ) -> Result<(&'static str, Option<Symbol>), AstError> {
        self.run_with_backend(|s| s.find_definition(source, name))
    }

    /// Return `(actual_backend_label, references)` reflecting whichever backend actually succeeded.
    pub fn find_references_with_backend(
        &self,
        source: &str,
        name: &str,
    ) -> Result<(&'static str, Vec<Reference>), AstError> {
        self.run_with_backend(|s| s.find_references(source, name))
    }
}

impl SymbolSource for CompositeSymbolSource {
    fn list_symbols(&self, source: &str) -> Result<Vec<Symbol>, AstError> {
        self.list_symbols_with_backend(source).map(|(_, v)| v)
    }

    fn find_definition(&self, source: &str, name: &str) -> Result<Option<Symbol>, AstError> {
        self.find_definition_with_backend(source, name)
            .map(|(_, v)| v)
    }

    fn find_references(&self, source: &str, name: &str) -> Result<Vec<Reference>, AstError> {
        self.find_references_with_backend(source, name)
            .map(|(_, v)| v)
    }

    fn enclosing_symbol(&self, source: &str, offset: usize) -> Result<Option<Symbol>, AstError> {
        self.run_with_backend(|s| s.enclosing_symbol(source, offset))
            .map(|(_, v)| v)
    }

    fn ast_boundaries(&self, source: &str) -> Result<Vec<Range>, AstError> {
        self.run_with_backend(|s| s.ast_boundaries(source))
            .map(|(_, v)| v)
    }
}

/// Detect `knl-view` binary on the system `PATH`.
pub fn detect_knl_view_in_path() -> Option<PathBuf> {
    if !KNL_VIEW_RUNTIME_ENABLED {
        return None;
    }
    let bin = if cfg!(windows) {
        "knl-view.exe"
    } else {
        "knl-view"
    };
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(bin);
        if let Ok(md) = fs::metadata(&cand)
            && md.is_file()
        {
            return Some(cand);
        }
    }
    None
}

fn parse_trace_json(bytes: &[u8]) -> Result<GraphTraceSummary, AstError> {
    let v: Value = serde_json::from_slice(bytes).map_err(|e| {
        AstError::ExternalUnavailable(format!("invalid JSON from knl-view sources trace: {e}"))
    })?;
    let center = v
        .get("center")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let server = v
        .get("server")
        .and_then(|x| x.as_str())
        .unwrap_or("local")
        .to_string();
    let as_of = v
        .get("asOf")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let parse_edges = |key: &str| -> Vec<GraphEdge> {
        v.get(key)
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| {
                        let id = item.get("id").and_then(|x| x.as_str())?.to_string();
                        let hop = item.get("hop").and_then(|x| x.as_u64()).unwrap_or(1) as u32;
                        let lineage = item
                            .get("lineage")
                            .and_then(|x| x.as_str())
                            .unwrap_or("exact")
                            .to_string();
                        Some(GraphEdge { id, hop, lineage })
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let warnings = v
        .get("warnings")
        .and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    Ok(GraphTraceSummary {
        center,
        server,
        as_of,
        inbound: parse_edges("in"),
        outbound: parse_edges("out"),
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_RUST: &str = "pub fn greet(name: &str) -> usize { name.len() }\nfn helper() {}\n";

    #[test]
    fn auto_mode_falls_back_cleanly_when_knl_view_missing() {
        let missing_bin = PathBuf::from("/nonexistent-bin-dir/knl-view-missing");
        let missing_lsp = PathBuf::from("/nonexistent-bin-dir/lsp-missing");
        let src = CompositeSymbolSource::new(SymbolSourceMode::Auto, ".")
            .with_knl_view_binary(&missing_bin)
            .with_lsp_binary(&missing_lsp)
            .with_file_path("src/lib.rs");
        assert!(!src.is_knl_view_active());
        assert!(!src.is_lsp_active());
        assert_eq!(src.active_backend_label(), "treesitter");

        let syms = src.list_symbols(SAMPLE_RUST).unwrap();
        assert_eq!(syms.len(), 2);
        assert_eq!(syms[0].name, "greet");
        assert!(src.trace_symbol_graph("greet").unwrap().is_none());
    }

    #[test]
    fn external_mode_errors_when_knl_view_missing() {
        let missing_bin = PathBuf::from("/nonexistent-bin-dir/knl-view-missing");
        let src = CompositeSymbolSource::new(SymbolSourceMode::External, ".")
            .with_knl_view_binary(&missing_bin);
        let err = src.list_symbols(SAMPLE_RUST).unwrap_err();
        assert!(matches!(err, AstError::ExternalUnavailable(_)));
    }

    #[test]
    fn parses_knl_view_trace_json_payload() {
        let raw = br#"{
            "center": "crates/server/src/tools.rs#ToolRuntime",
            "asOf": "2026-12-05T11:00:00Z",
            "server": "reachable",
            "warnings": [],
            "in": [{"id": "crates/server/src/http.rs", "hop": 1, "lineage": "exact"}],
            "out": [{"id": "crates/core/src/queue.rs", "hop": 1, "lineage": "exact"}]
        }"#;
        let parsed = parse_trace_json(raw).unwrap();
        assert_eq!(parsed.center, "crates/server/src/tools.rs#ToolRuntime");
        assert_eq!(parsed.inbound.len(), 1);
        assert_eq!(parsed.inbound[0].id, "crates/server/src/http.rs");
        assert_eq!(parsed.outbound.len(), 1);
    }

    #[test]
    fn lsp_disallowed_blocks_strict_lsp_mode_and_falls_back_in_auto_mode() {
        let strict = CompositeSymbolSource::new(SymbolSourceMode::Lsp, ".")
            .with_lsp_allowed(false)
            .with_file_path("src/lib.rs");
        assert!(!strict.is_lsp_allowed());
        assert!(!strict.is_lsp_active());
        assert_eq!(strict.active_backend_label(), "treesitter");

        let err = strict.list_symbols(SAMPLE_RUST).unwrap_err();
        assert!(matches!(err, AstError::ExternalUnavailable(ref m) if m.contains("not delegated")));
        let err_def = strict.find_definition(SAMPLE_RUST, "greet").unwrap_err();
        assert!(
            matches!(err_def, AstError::ExternalUnavailable(ref m) if m.contains("not delegated"))
        );
        let err_refs = strict.find_references(SAMPLE_RUST, "greet").unwrap_err();
        assert!(
            matches!(err_refs, AstError::ExternalUnavailable(ref m) if m.contains("not delegated"))
        );
        let err_enc = strict.enclosing_symbol(SAMPLE_RUST, 0).unwrap_err();
        assert!(
            matches!(err_enc, AstError::ExternalUnavailable(ref m) if m.contains("not delegated"))
        );
        let err_bounds = strict.ast_boundaries(SAMPLE_RUST).unwrap_err();
        assert!(
            matches!(err_bounds, AstError::ExternalUnavailable(ref m) if m.contains("not delegated"))
        );
        let err_diag = strict
            .check_overlay_diagnostics(SAMPLE_RUST, std::time::Duration::from_millis(10))
            .unwrap_err();
        assert!(
            matches!(err_diag, AstError::ExternalUnavailable(ref m) if m.contains("not delegated"))
        );

        let auto = CompositeSymbolSource::new(SymbolSourceMode::Auto, ".")
            .with_lsp_allowed(false)
            .with_knl_view_binary("/nonexistent-bin-dir/knl-view-missing")
            .with_file_path("src/lib.rs");
        assert!(!auto.is_lsp_active());
        assert_eq!(auto.active_backend_label(), "treesitter");
        let syms = auto.list_symbols(SAMPLE_RUST).unwrap();
        assert_eq!(syms.len(), 2);
        assert_eq!(syms[0].name, "greet");
        assert!(
            auto.check_overlay_diagnostics(SAMPLE_RUST, std::time::Duration::from_millis(10))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn t_sh_9_actual_backend_label_reflects_fallback_in_auto_mode() {
        let dir = std::env::temp_dir().join(format!(
            "mcp_studio_knl_tsh9_{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let failing_lsp = dir.join("fail_lsp.py");
        fs::write(
            &failing_lsp,
            "import sys
sys.exit(1)
",
        )
        .unwrap();

        let auto_fallback = CompositeSymbolSource::new(SymbolSourceMode::Auto, &dir)
            .with_knl_view_binary("/nonexistent-bin-dir/knl-view-missing")
            .with_lsp_binary("python3")
            .with_lsp_args([failing_lsp.to_string_lossy().to_string()])
            .with_file_path("src/lib.rs");
        // Pre-flight check sees `python3` installed, but actual execution falls back to tree-sitter.
        assert_eq!(auto_fallback.active_backend_label(), "lsp+treesitter");

        let (list_backend, syms) = auto_fallback
            .list_symbols_with_backend(SAMPLE_RUST)
            .unwrap();
        assert_eq!(list_backend, "treesitter");
        assert_eq!(syms.len(), 2);

        let (def_backend, def) = auto_fallback
            .find_definition_with_backend(SAMPLE_RUST, "greet")
            .unwrap();
        assert_eq!(def_backend, "treesitter");
        assert!(def.is_some());

        let (refs_backend, refs) = auto_fallback
            .find_references_with_backend(SAMPLE_RUST, "greet")
            .unwrap();
        assert_eq!(refs_backend, "treesitter");
        assert!(refs.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn knl_view_disabled_never_executes_even_when_binary_present() {
        let dir = std::env::temp_dir().join(format!(
            "mcp_studio_knl_disabled_{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("ran.marker");
        let stub = dir.join(if cfg!(windows) {
            "knl-view.cmd"
        } else {
            "knl-view"
        });
        if cfg!(windows) {
            fs::write(
                &stub,
                format!(
                    "@echo off\r\necho ran > \"{}\"\r\necho {{}}\r\n",
                    marker.display()
                ),
            )
            .unwrap();
        } else {
            fs::write(
                &stub,
                format!(
                    "#!/bin/sh\necho ran > '{}'\nprintf '{{}}'\n",
                    marker.display()
                ),
            )
            .unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&stub).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&stub, perms).unwrap();
        }

        // Direct adapter calls stay fail-safe and never spawn the stub.
        assert!(detect_knl_view_in_path().is_none());
        let direct = KnlViewSource::new(&dir)
            .with_binary(&stub)
            .with_file_path("src/lib.rs");
        assert!(!direct.is_installed());
        let err = direct.trace_target("src/lib.rs#greet").unwrap_err();
        assert!(matches!(
            err,
            AstError::ExternalUnavailable(ref m) if m.contains("temporarily disabled")
        ));
        let list_err = direct.list_symbols(SAMPLE_RUST).unwrap_err();
        assert!(matches!(
            list_err,
            AstError::ExternalUnavailable(ref m) if m.contains("temporarily disabled")
        ));

        // Auto mode skips knl-view and falls back directly to tree-sitter.
        let auto = CompositeSymbolSource::new(SymbolSourceMode::Auto, &dir)
            .with_knl_view_binary(&stub)
            .with_lsp_binary("/nonexistent-bin-dir/lsp-missing")
            .with_file_path("src/lib.rs");
        assert!(!auto.is_knl_view_active());
        assert_eq!(auto.active_backend_label(), "treesitter");
        assert!(auto.trace_symbol_graph("greet").unwrap().is_none());
        let (backend, syms) = auto.list_symbols_with_backend(SAMPLE_RUST).unwrap();
        assert_eq!(backend, "treesitter");
        assert_eq!(syms.len(), 2);

        // External mode fails explicitly without running the stub.
        let ext = CompositeSymbolSource::new(SymbolSourceMode::External, &dir)
            .with_knl_view_binary(&stub)
            .with_file_path("src/lib.rs");
        assert!(!ext.is_knl_view_active());
        assert_eq!(ext.active_backend_label(), "treesitter");
        let ext_trace_err = ext.trace_symbol_graph("greet").unwrap_err();
        assert!(matches!(
            ext_trace_err,
            AstError::ExternalUnavailable(ref m) if m.contains("temporarily disabled")
        ));
        let ext_list_err = ext.list_symbols(SAMPLE_RUST).unwrap_err();
        assert!(matches!(
            ext_list_err,
            AstError::ExternalUnavailable(ref m) if m.contains("temporarily disabled")
        ));

        assert!(
            !marker.exists(),
            "knl-view stub must never execute while disabled"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
