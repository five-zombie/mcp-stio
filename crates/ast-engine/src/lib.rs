//! AST engine (T-1.6 / T-2.1, Fase 2): slicing AST, antarmuka `SymbolSource`,
//! dan `public_contract_hash` (D24 #3) via binding resmi tree-sitter.
//!
//! Grammar prioritas adalah **Rust** (D20; core proyek ini Rust). Bahasa lain
//! dimuat on-demand saat kebutuhan nyata muncul. Implementasi hanya menyentuh
//! satu berkas sumber per query; pengindeksan lintas berkas ada di backlog.
//!
//! Sumber simbol eksternal (best-effort) belum diimplementasikan; `treesitter`
//! adalah fallback wajib yang selalu berjalan (features/symbol-integration.md).

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod contract;
pub mod source;
pub mod symbol;
pub mod treesitter;

pub use contract::hash_signature;
pub use source::SymbolSource;
pub use symbol::{
    AstError, ContractHash, Position, Range, Reference, Symbol, SymbolKind, SyntaxError,
};
pub use treesitter::{
    TreeSitterSource, ast_boundaries, check_syntax, definition_name_range, enclosing_symbol,
    find_definition, find_references, list_symbols, public_contract_hash,
    public_contract_hash_detail,
};
