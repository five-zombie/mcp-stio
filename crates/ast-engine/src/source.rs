//! `SymbolSource` interface (T-1.6).
//!
//! One contract, two planned implementations: `external` (best-effort) and
//! `treesitter` (mandatory fallback). F2a implements only `treesitter`; the
//! trait stays separate so an external source can be added without changing
//! callers (features/symbol-integration.md).

use crate::symbol::{AstError, Range, Reference, Symbol};

/// Symbol queries for **a single source file**. Cross-file indexing is not
/// available in Phase 2 (a project-wide index is in the backlog), so every
/// operation takes the source text explicitly.
pub trait SymbolSource {
    /// All known symbol definitions in the file (top-level + impl methods).
    fn list_symbols(&self, source: &str) -> Result<Vec<Symbol>, AstError>;

    /// Find a definition by simple or qualified name (`Point::init`).
    /// Ambiguous names do not return `Err` here; the caller selects among
    /// candidates via `list_symbols`.
    fn find_definition(&self, source: &str, name: &str) -> Result<Option<Symbol>, AstError>;

    /// All reference occurrences of `name` (not definitions) in the file.
    fn find_references(&self, source: &str, name: &str) -> Result<Vec<Reference>, AstError>;

    /// The innermost symbol containing byte `offset`, if any.
    fn enclosing_symbol(&self, source: &str, offset: usize) -> Result<Option<Symbol>, AstError>;

    /// Top-level AST boundaries (range of each item) — used for slicing.
    fn ast_boundaries(&self, source: &str) -> Result<Vec<Range>, AstError>;
}
