//! AST engine (T-1.6 / T-2.1, Phase 2): AST slicing, the `SymbolSource`
//! interface, and `public_contract_hash` (D24 #3) via the official tree-sitter
//! bindings.
//!
//! The priority grammar is **Rust** (D20; this project's core is Rust). Other
//! languages are loaded on demand when a real need arises. The implementation
//! touches only one source file per query; cross-file indexing is in the
//! backlog.
//!
//! External symbol sources (best-effort) are not implemented yet; `treesitter`
//! is the mandatory fallback that always runs (features/symbol-integration.md).

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod contract;
pub mod knlview;
pub mod source;
pub mod symbol;
pub mod treesitter;

pub use contract::hash_signature;
pub use knlview::{
    CompositeSymbolSource, GraphEdge, GraphTraceSummary, KnlViewSource, SymbolSourceMode,
    detect_knl_view_in_path,
};
pub use source::SymbolSource;
pub use symbol::{
    AstError, ContractHash, Position, Range, Reference, Symbol, SymbolKind, SyntaxError,
};
pub use treesitter::{
    TreeSitterSource, ast_boundaries, check_syntax, definition_name_range, enclosing_symbol,
    find_definition, find_references, list_symbols, public_contract_hash,
    public_contract_hash_detail,
};
