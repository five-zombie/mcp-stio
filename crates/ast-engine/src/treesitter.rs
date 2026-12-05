//! `SymbolSource` implementation using the official tree-sitter bindings (Rust
//! grammar) and `public_contract_hash` computation (D24 #3).
//!
//! The grammar is loaded once per parser invocation; the caller (server)
//! already serializes tool dispatch through `Mutex<Db>`, so no shared parser
//! state needs protection.

use tree_sitter::{Node, Parser, Tree};

use crate::contract::canonical_signature;
use crate::source::SymbolSource;
use crate::symbol::{
    AstError, ContractHash, Position, Range, Reference, Symbol, SymbolKind, SyntaxError,
};

/// Tree-sitter-based symbol source. Currently only the Rust grammar (D20);
/// other languages are loaded on demand when a real need arises (YAGNI).
#[derive(Debug, Default, Clone, Copy)]
pub struct TreeSitterSource;

impl TreeSitterSource {
    pub fn new() -> Self {
        Self
    }
}

impl SymbolSource for TreeSitterSource {
    fn list_symbols(&self, source: &str) -> Result<Vec<Symbol>, AstError> {
        list_symbols(source)
    }

    fn find_definition(&self, source: &str, name: &str) -> Result<Option<Symbol>, AstError> {
        find_definition(source, name)
    }

    fn find_references(&self, source: &str, name: &str) -> Result<Vec<Reference>, AstError> {
        find_references(source, name)
    }

    fn enclosing_symbol(&self, source: &str, offset: usize) -> Result<Option<Symbol>, AstError> {
        enclosing_symbol(source, offset)
    }

    fn ast_boundaries(&self, source: &str) -> Result<Vec<Range>, AstError> {
        ast_boundaries(source)
    }
}

// ------------------------------------------------------------------ parsing

fn parse(source: &str) -> Result<Tree, AstError> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .map_err(|e| AstError::Language(e.to_string()))?;
    parser.parse(source, None).ok_or(AstError::ParseFailed)
}

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    source.get(node.byte_range()).unwrap_or("")
}

fn range_of(node: Node<'_>) -> Range {
    let start = node.start_position();
    let end = node.end_position();
    Range {
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        start: Position {
            row: start.row,
            column: start.column,
        },
        end: Position {
            row: end.row,
            column: end.column,
        },
    }
}

fn has_visibility(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|c| c.kind() == "visibility_modifier")
}

/// Name + kind for an item that has a contract.
fn name_and_kind(node: Node<'_>, source: &str) -> Option<(String, SymbolKind)> {
    let kind = match node.kind() {
        "function_item" => SymbolKind::Function,
        "struct_item" | "union_item" => SymbolKind::Struct,
        "enum_item" => SymbolKind::Enum,
        "trait_item" => SymbolKind::Trait,
        "mod_item" => SymbolKind::Module,
        _ => return None,
    };
    let name = node_text(node.child_by_field_name("name")?, source);
    Some((name.to_string(), kind))
}

fn push_symbol(out: &mut Vec<Symbol>, node: Node<'_>, source: &str, qualifier: Option<&str>) {
    let Some((name, kind)) = name_and_kind(node, source) else {
        return;
    };
    let name = match qualifier {
        Some(q) => format!("{q}::{name}"),
        None => name,
    };
    out.push(Symbol {
        name,
        kind,
        is_public: has_visibility(node),
        range: range_of(node),
    });
}

fn collect_symbols(root: Node<'_>, source: &str) -> Vec<Symbol> {
    let mut out = Vec::new();
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "impl_item" => {
                let qualifier = child
                    .child_by_field_name("type")
                    .map(|n| node_text(n, source).to_string());
                if let Some(body) = child.child_by_field_name("body") {
                    let mut bc = body.walk();
                    for method in body.named_children(&mut bc) {
                        if method.kind() == "function_item" {
                            push_symbol(&mut out, method, source, qualifier.as_deref());
                        }
                    }
                }
            }
            "function_item" | "struct_item" | "union_item" | "enum_item" | "trait_item"
            | "mod_item" => push_symbol(&mut out, child, source, None),
            _ => {}
        }
    }
    out
}

// ---------------------------------------------------------------- operations

/// All symbol definitions (top-level + impl methods), in source order.
pub fn list_symbols(source: &str) -> Result<Vec<Symbol>, AstError> {
    let tree = parse(source)?;
    Ok(collect_symbols(tree.root_node(), source))
}

pub fn find_definition(source: &str, name: &str) -> Result<Option<Symbol>, AstError> {
    Ok(list_symbols(source)?.into_iter().find(|s| s.name == name))
}

/// Range of the name token for the `symbol` item (supports `Type::method`) for
/// symbol-based rename operations (T-2.7). `None` if the item is not found.
pub fn definition_name_range(source: &str, symbol: &str) -> Result<Option<Range>, AstError> {
    let tree = parse(source)?;
    Ok(find_item_node(tree.root_node(), source, symbol)
        .and_then(|n| n.child_by_field_name("name"))
        .map(range_of))
}

/// Find the item node for `name` (supports `Type::method`).
fn find_item_node<'t>(root: Node<'t>, source: &str, name: &str) -> Option<Node<'t>> {
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "impl_item" => {
                let qualifier = child
                    .child_by_field_name("type")
                    .map(|n| node_text(n, source).to_string());
                if let Some(body) = child.child_by_field_name("body") {
                    let mut bc = body.walk();
                    for method in body.named_children(&mut bc) {
                        if method.kind() != "function_item" {
                            continue;
                        }
                        let simple = node_text_opt(method, source, "name");
                        let full = match (&qualifier, &simple) {
                            (Some(q), Some(n)) => format!("{q}::{n}"),
                            (None, Some(n)) => n.clone(),
                            _ => continue,
                        };
                        if full == name {
                            return Some(method);
                        }
                    }
                }
            }
            _ => {
                if name_and_kind(child, source).map(|(n, _)| n).as_deref() == Some(name) {
                    return Some(child);
                }
            }
        }
    }
    None
}

fn node_text_opt(node: Node<'_>, source: &str, field: &str) -> Option<String> {
    node.child_by_field_name(field)
        .map(|n| node_text(n, source).to_string())
}

fn is_identifier(kind: &str) -> bool {
    matches!(kind, "identifier" | "type_identifier" | "field_identifier")
}

/// True if the node is the `name` node of an item declaration — not a reference.
fn is_definition_name(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let item = matches!(
        parent.kind(),
        "function_item"
            | "struct_item"
            | "union_item"
            | "enum_item"
            | "trait_item"
            | "mod_item"
            | "const_item"
            | "static_item"
            | "type_item"
            | "field_declaration"
            | "enum_variant"
    );
    if !item {
        return false;
    }
    parent
        .child_by_field_name("name")
        .map(|n| n.id() == node.id())
        .unwrap_or(false)
}

fn collect_references(node: Node<'_>, source: &str, name: &str, out: &mut Vec<Reference>) {
    if is_identifier(node.kind()) && node_text(node, source) == name && !is_definition_name(node) {
        out.push(Reference {
            name: name.to_string(),
            range: range_of(node),
        });
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_references(child, source, name, out);
    }
}

pub fn find_references(source: &str, name: &str) -> Result<Vec<Reference>, AstError> {
    let tree = parse(source)?;
    let mut out = Vec::new();
    collect_references(tree.root_node(), source, name, &mut out);
    Ok(out)
}

pub fn enclosing_symbol(source: &str, offset: usize) -> Result<Option<Symbol>, AstError> {
    let mut best: Option<Symbol> = None;
    for symbol in list_symbols(source)? {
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

pub fn ast_boundaries(source: &str) -> Result<Vec<Range>, AstError> {
    let tree = parse(source)?;
    let root = tree.root_node();
    let mut out = Vec::new();
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        out.push(range_of(child));
    }
    Ok(out)
}

/// Check Rust syntax: `Err(SyntaxError)` when the AST contains an `ERROR`/`MISSING`
/// node (tree-sitter recovers on its own, so broken syntax appears as a node,
/// not as a parse `Err`). Used by the commit preflight (T-2.4).
pub fn check_syntax(source: &str) -> Result<(), SyntaxError> {
    let tree = parse(source).map_err(|e| SyntaxError {
        message: e.to_string(),
        start_byte: 0,
        end_byte: 0,
    })?;
    match first_syntax_error(tree.root_node()) {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn first_syntax_error(node: Node<'_>) -> Option<SyntaxError> {
    if node.is_error() || node.is_missing() {
        let kind = node.kind();
        let message = if node.is_missing() {
            format!("missing required token: {kind}")
        } else {
            format!("error node: {kind}")
        };
        return Some(SyntaxError {
            message,
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
        });
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(e) = first_syntax_error(child) {
            return Some(e);
        }
    }
    None
}

/// Public contract hash for a single symbol (D24 #3), distinguishing
/// public/private/not-found.
///
/// - `Public(hash)` when a `pub` symbol is found.
/// - `NonPublic` when the symbol exists but is not `pub`.
/// - `NotFound` when the symbol does not exist (or its kind has no contract).
/// - `Err` when the source cannot be parsed into an AST.
pub fn public_contract_hash_detail(source: &str, symbol: &str) -> Result<ContractHash, AstError> {
    let tree = parse(source)?;
    let Some(node) = find_item_node(tree.root_node(), source, symbol) else {
        return Ok(ContractHash::NotFound);
    };
    if !has_visibility(node) {
        return Ok(ContractHash::NonPublic);
    }
    match canonical_signature(node, source) {
        Some(canonical) => Ok(ContractHash::Public(crate::contract::hash_signature(
            &canonical,
        ))),
        None => Ok(ContractHash::NotFound),
    }
}

/// Shorthand version: `Some(hash)` only when a public symbol exists.
pub fn public_contract_hash(source: &str, symbol: &str) -> Result<Option<String>, AstError> {
    Ok(match public_contract_hash_detail(source, symbol)? {
        ContractHash::Public(h) => Some(h),
        ContractHash::NonPublic | ContractHash::NotFound => None,
    })
}
