//! Composite `SymbolSource` resolver (`LspSidecarSource` with automatic fallback
//! to built-in `TreeSitterSource`; T-10.1, D25, D30, D37).

use std::path::PathBuf;

use crate::lsp::LspSidecarSource;
use crate::source::SymbolSource;
use crate::symbol::{AstError, AstLanguage, Range, Reference, Symbol};
use crate::treesitter::TreeSitterSource;

/// Configured workspace symbol resolution mode (`workspaces.symbol_source`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SymbolSourceMode {
    /// Prioritize LSP sidecar (when configured/available), with automatic
    /// fallback to built-in `tree-sitter`.
    #[default]
    Auto,
    /// Require an LSP sidecar server for the file's language; fail explicitly if unavailable.
    Lsp,
    /// Always use built-in `tree-sitter` directly without invoking external binaries.
    TreeSitter,
}

impl SymbolSourceMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            // Legacy compatibility alias kept because Stage 5 DB migration was skipped;
            // maps old `'knl-view'`/`'external'` values safely to `Auto`.
            "external" | "knl-view" | "knlview" => Some(Self::Auto),
            "lsp" => Some(Self::Lsp),
            "treesitter" | "tree-sitter" => Some(Self::TreeSitter),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Lsp => "lsp",
            Self::TreeSitter => "treesitter",
        }
    }
}

/// Composite symbol resolver (`D25` / `D30` / `D37`):
/// - `Auto`: prioritizes LSP sidecar when configured/installed, falling back
///   transparently to built-in `tree-sitter`.
/// - `Lsp`: requires an LSP sidecar server for the target language; errors if unavailable.
/// - `TreeSitter`: uses built-in `tree-sitter` directly.
#[derive(Debug, Clone)]
pub struct CompositeSymbolSource {
    mode: SymbolSourceMode,
    lsp_allowed: bool,
    lsp: LspSidecarSource,
    tree_sitter: TreeSitterSource,
}

impl CompositeSymbolSource {
    pub fn new(mode: SymbolSourceMode, project_dir: impl Into<PathBuf>) -> Self {
        let dir = project_dir.into();
        Self {
            mode,
            lsp_allowed: true,
            lsp: LspSidecarSource::new(dir),
            tree_sitter: TreeSitterSource::new(),
        }
    }

    pub fn with_file_path(mut self, rel_file: impl Into<String>) -> Self {
        let rel = rel_file.into();
        if let Some(detected) = AstLanguage::from_path(&rel) {
            self.tree_sitter = TreeSitterSource::for_language(detected);
        }
        self.lsp = self.lsp.with_file_path(rel);
        self
    }

    pub fn with_language(mut self, lang: AstLanguage) -> Self {
        self.tree_sitter = TreeSitterSource::for_language(lang);
        self.lsp = self.lsp.with_language(lang);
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
            SymbolSourceMode::TreeSitter => false,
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
            SymbolSourceMode::TreeSitter => false,
            SymbolSourceMode::Auto | SymbolSourceMode::Lsp => self.lsp.is_installed(),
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
            SymbolSourceMode::TreeSitter => Ok(Vec::new()),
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

    /// Human-readable label of the resolved backend (`lsp+treesitter` or `treesitter`).
    pub fn active_backend_label(&self) -> &'static str {
        if self.is_lsp_active() {
            "lsp+treesitter"
        } else {
            "treesitter"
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

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    const SAMPLE_RUST: &str = "pub fn greet(name: &str) -> usize { name.len() }
fn helper() {}
";

    #[test]
    fn legacy_external_aliases_parse_to_auto_mode() {
        assert_eq!(
            SymbolSourceMode::parse("auto"),
            Some(SymbolSourceMode::Auto)
        );
        assert_eq!(
            SymbolSourceMode::parse("external"),
            Some(SymbolSourceMode::Auto)
        );
        assert_eq!(
            SymbolSourceMode::parse("knl-view"),
            Some(SymbolSourceMode::Auto)
        );
        assert_eq!(
            SymbolSourceMode::parse(" KNLVIEW "),
            Some(SymbolSourceMode::Auto)
        );
        assert_eq!(SymbolSourceMode::parse("lsp"), Some(SymbolSourceMode::Lsp));
        assert_eq!(
            SymbolSourceMode::parse("treesitter"),
            Some(SymbolSourceMode::TreeSitter)
        );
        assert_eq!(
            SymbolSourceMode::parse("tree-sitter"),
            Some(SymbolSourceMode::TreeSitter)
        );
        assert_eq!(SymbolSourceMode::parse("unknown"), None);
    }

    #[test]
    fn auto_mode_falls_back_to_treesitter_when_lsp_missing() {
        let missing_lsp = PathBuf::from("/nonexistent-bin-dir/lsp-missing");
        let src = CompositeSymbolSource::new(SymbolSourceMode::Auto, ".")
            .with_lsp_binary(&missing_lsp)
            .with_file_path("src/lib.rs");
        assert!(!src.is_lsp_active());
        assert_eq!(src.active_backend_label(), "treesitter");

        let syms = src.list_symbols(SAMPLE_RUST).unwrap();
        assert_eq!(syms.len(), 2);
        assert_eq!(syms[0].name, "greet");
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
            "mcp_studio_resolver_tsh9_{}-{}",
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
}
