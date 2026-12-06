//! Core symbol types: `SymbolKind`, `Symbol`, `Range`, and typed errors.
//!
//! This module does not touch the grammar; it is the vocabulary used by
//! `SymbolSource` implementations and by `public_contract_hash` computation.

/// Supported source languages for built-in tree-sitter AST analysis (`D37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AstLanguage {
    #[default]
    Rust,
    TypeScript,
    Tsx,
    JavaScript,
    Python,
    Go,
    GdScript,
}

impl AstLanguage {
    /// Canonical lowercase identifier for this language.
    pub fn as_str(self) -> &'static str {
        match self {
            AstLanguage::Rust => "rust",
            AstLanguage::TypeScript => "typescript",
            AstLanguage::Tsx => "tsx",
            AstLanguage::JavaScript => "javascript",
            AstLanguage::Python => "python",
            AstLanguage::Go => "go",
            AstLanguage::GdScript => "gdscript",
        }
    }

    /// Parse a language name or file extension alias (case-insensitive).
    pub fn parse(raw: &str) -> Option<AstLanguage> {
        match raw
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase()
            .as_str()
        {
            "rs" | "rust" => Some(AstLanguage::Rust),
            "ts" | "mts" | "cts" | "typescript" => Some(AstLanguage::TypeScript),
            "tsx" => Some(AstLanguage::Tsx),
            "js" | "jsx" | "mjs" | "cjs" | "javascript" => Some(AstLanguage::JavaScript),
            "py" | "pyi" | "python" => Some(AstLanguage::Python),
            "go" | "golang" => Some(AstLanguage::Go),
            "gd" | "gdscript" => Some(AstLanguage::GdScript),
            _ => None,
        }
    }

    /// Detect the language from a relative or absolute file path's extension.
    pub fn from_path(path: &str) -> Option<AstLanguage> {
        let file_name = path.rsplit(['/', '\\']).next().unwrap_or(path);
        let (_, ext) = file_name.rsplit_once('.')?;
        Self::parse(ext)
    }

    /// True if `path` has a file extension handled by a built-in grammar.
    pub fn is_supported_path(path: &str) -> bool {
        Self::from_path(path).is_some()
    }
}

/// The AST unit kinds used by ticket contracts.
///
/// This set is intentionally aligned with `ticket_contracts.kind`
/// (data-model.md): `function`, `struct`, `enum`, `trait`, `module`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolKind {
    Function,
    Struct,
    Enum,
    Trait,
    Module,
}

impl SymbolKind {
    /// Canonical representation (aligned with the `ticket_contracts` CHECK constraint).
    pub fn as_str(self) -> &'static str {
        match self {
            SymbolKind::Function => "function",
            SymbolKind::Struct => "struct",
            SymbolKind::Enum => "enum",
            SymbolKind::Trait => "trait",
            SymbolKind::Module => "module",
        }
    }

    /// Parse from a `ticket_contracts.kind` string.
    pub fn parse(s: &str) -> Option<SymbolKind> {
        match s {
            "function" => Some(SymbolKind::Function),
            "struct" => Some(SymbolKind::Struct),
            "enum" => Some(SymbolKind::Enum),
            "trait" => Some(SymbolKind::Trait),
            "module" => Some(SymbolKind::Module),
            _ => None,
        }
    }
}

/// 0-based position (row, column) — tree-sitter convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub row: usize,
    pub column: usize,
}

/// Byte range + position of a symbol within a single file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub start_byte: usize,
    pub end_byte: usize,
    pub start: Position,
    pub end: Position,
}

/// A single symbol definition.
///
/// `name` uses a simple name for top-level items (`add`, `Point`) and a
/// qualified name for methods (`Point::init`) so impls on different types do
/// not collide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub kind: SymbolKind,
    pub is_public: bool,
    pub range: Range,
}

/// A single reference occurrence (name usage) at a range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub name: String,
    pub range: Range,
}

/// Result of looking up a symbol's public contract hash — distinguishes a
/// public symbol, a private symbol, and a missing symbol so callers can return
/// an explicit error instead of silently degrading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractHash {
    /// Public symbol found; contains the public-surface hash.
    Public(String),
    /// The symbol exists but is not `pub` → no public contract to protect.
    NonPublic,
    /// The symbol was not found in the AST (or its kind has no contract).
    NotFound,
}

/// Typed module error (no `anyhow`; follows the style of other workspace crates).
#[derive(Debug)]
pub enum AstError {
    /// The grammar could not be set on the parser (incompatible binding).
    Language(String),
    /// The parser returned `None` (usually OOM, not a syntax error — a syntax
    /// error still produces a tree containing `ERROR` nodes).
    ParseFailed,
    /// Mandatory external symbol source (`knl-view`) is not installed or unreachable.
    ExternalUnavailable(String),
    /// Invalid tree-sitter S-expression query or target capture specification.
    Query(String),
}

impl std::fmt::Display for AstError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AstError::Language(m) => write!(f, "failed to set grammar: {m}"),
            AstError::ParseFailed => write!(f, "parser failed to produce an AST"),
            AstError::ExternalUnavailable(m) => {
                write!(f, "external symbol source unavailable: {m}")
            }
            AstError::Query(m) => write!(f, "invalid AST query: {m}"),
        }
    }
}

impl std::error::Error for AstError {}

/// Syntax error: position of the first `ERROR`/`MISSING` node from the parse
/// result (tree-sitter recovers on its own, so broken syntax appears as a node,
/// not as an `Err`). Used by the commit preflight (F2d) so invalid code does not
/// enter the trunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxError {
    pub message: String,
    pub start_byte: usize,
    pub end_byte: usize,
}

impl std::fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "invalid syntax at [{}..{}]: {}",
            self.start_byte, self.end_byte, self.message
        )
    }
}

impl std::error::Error for SyntaxError {}
