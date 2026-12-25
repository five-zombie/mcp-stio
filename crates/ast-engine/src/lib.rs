//! AST engine (T-1.6 / T-2.1 / T-15.1): AST slicing, the `SymbolSource`
//! interface, and `public_contract_hash` (D24 #3, D37) via the official
//! tree-sitter bindings for Rust, TypeScript/TSX, JavaScript, Python, Go, and
//! GDScript.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod contract;
pub mod knlview;
pub mod lsp;
pub mod parity;
pub mod source;
pub mod srp;
pub mod symbol;
pub mod treesitter;

pub use contract::hash_signature;
pub use knlview::{
    CompositeSymbolSource, GraphEdge, GraphTraceSummary, KnlViewSource, SymbolSourceMode,
    detect_knl_view_in_path,
};
pub use lsp::{
    DEFAULT_LSP_IDLE_TTL_SECS, DEFAULT_LSP_INIT_TIMEOUT_MS, DEFAULT_LSP_OVERLAY_WAIT_MS,
    DEFAULT_LSP_TIMEOUT_MS, LspDiagnostic, LspDocumentEdit, LspFormattingOptions, LspHoverInfo,
    LspPrepareRename, LspServerCapabilities, LspSidecarSource, LspTextDocumentSync, LspTextEdit,
    LspWorkspaceEdit, MAX_POOLED_LSP_SESSIONS, apply_text_edits, close_lsp_document,
    detect_lsp_in_path, detect_lsp_in_path_for_project, file_uri_to_rel_path, lsp_session_count,
    parse_tcp_endpoint, reap_lsp_sessions,
};
pub use parity::{
    FileParitySurface, JsonParityDiff, JsonParityIssue, JsonParityKind, ParitySymbol,
    ReExportEntry, SymbolVisibility, compare_json_parity, compare_json_str_parity,
    extract_file_parity_surface, extract_file_parity_surface_from_tree,
};
pub use source::SymbolSource;
pub use srp::{
    DEFAULT_MIN_MEANINGFUL_TOKENS, DEFAULT_MIN_STATEMENT_COUNT, DEFAULT_SHINGLE_NGRAM_SIZE,
    FileSrpProfile, SrpAnalyzeOptions, SymbolSrpProfile, analyze_file_srp, analyze_file_srp_in,
    analyze_tree_srp, analyze_tree_srp_with_options, is_test_file_path, shingle_similarity,
};
pub use symbol::{
    AstError, AstLanguage, ContractHash, CrossFileReference, FileLocation, Position, Range,
    Reference, Symbol, SymbolKind, SyntaxError, TextSpan, WorkspaceSymbolHit,
};
pub use tree_sitter::Tree as AstTree;
pub use treesitter::{
    AstTransformMatch, ImportDecl, ImportDeclKind, TREE_SITTER_GO_VERSION, TreeSitterSource,
    ast_boundaries, ast_boundaries_in, ast_transform_in, check_syntax, check_syntax_in,
    definition_name_range, definition_name_range_in, enclosing_symbol, enclosing_symbol_in,
    extract_file_index, find_definition, find_definition_in, find_references, find_references_in,
    go_grammar_info, list_imports_in, list_symbols, list_symbols_in, parse_and_check_syntax_in,
    public_contract_hash, public_contract_hash_detail, public_contract_hash_detail_in,
    public_contract_hash_in, render_capture_template, render_skeleton, render_skeleton_in,
};

/// Split `input` on commas at delimiter depth 0 (ignoring commas inside `{}`, `()`, or `[]`),
/// trimming whitespace and skipping empty segments.
pub(crate) fn split_top_level_commas(input: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in input.char_indices() {
        match ch {
            '{' | '(' | '[' => depth = depth.saturating_add(1),
            '}' | ')' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let seg = input[start..idx].trim();
                if !seg.is_empty() {
                    out.push(seg);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = input[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::split_top_level_commas;

    #[test]
    fn split_top_level_commas_respects_nested_delimiters_and_skips_empty() {
        assert_eq!(
            split_top_level_commas("a, b::{c, d}, e(f, g), h[i, j], "),
            vec!["a", "b::{c, d}", "e(f, g)", "h[i, j]"]
        );
        assert_eq!(
            split_top_level_commas("test, , feature = \"α\""),
            vec!["test", "feature = \"α\""]
        );
        assert!(split_top_level_commas("   ,  , ").is_empty());
    }
}
