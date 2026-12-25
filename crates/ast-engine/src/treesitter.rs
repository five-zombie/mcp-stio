//! `SymbolSource` implementation using the official tree-sitter bindings
//! (Rust, TypeScript/TSX, JavaScript, Python, Go, GDScript) and
//! `public_contract_hash` computation (D24 #3, D37).
//!
//! The grammar is loaded once per parser invocation; the caller (server)
//! already serializes tool dispatch through `Mutex<Db>`, so no shared parser
//! state needs protection.

use std::collections::BTreeMap;
use tree_sitter::{Language, Node, Parser, Query, QueryCursor, StreamingIterator, Tree};

use crate::contract::canonical_signature_in;
use crate::source::SymbolSource;
use crate::symbol::{
    AstError, AstLanguage, ContractHash, Position, Range, Reference, Symbol, SymbolKind,
    SyntaxError,
};

/// Tree-sitter-based symbol source supporting Rust, TypeScript/TSX, JavaScript,
/// Python, Go, and GDScript (`D37`). Defaults to `AstLanguage::Rust`.
#[derive(Debug, Default, Clone, Copy)]
pub struct TreeSitterSource {
    lang: AstLanguage,
}

impl TreeSitterSource {
    pub fn new() -> Self {
        Self {
            lang: AstLanguage::Rust,
        }
    }

    pub fn for_language(lang: AstLanguage) -> Self {
        Self { lang }
    }

    pub fn for_path(path: &str) -> Self {
        Self {
            lang: AstLanguage::from_path(path).unwrap_or(AstLanguage::Rust),
        }
    }

    pub fn language(self) -> AstLanguage {
        self.lang
    }
}

impl SymbolSource for TreeSitterSource {
    fn list_symbols(&self, source: &str) -> Result<Vec<Symbol>, AstError> {
        list_symbols_in(source, self.lang)
    }

    fn find_definition(&self, source: &str, name: &str) -> Result<Option<Symbol>, AstError> {
        find_definition_in(source, name, self.lang)
    }

    fn find_references(&self, source: &str, name: &str) -> Result<Vec<Reference>, AstError> {
        find_references_in(source, name, self.lang)
    }

    fn enclosing_symbol(&self, source: &str, offset: usize) -> Result<Option<Symbol>, AstError> {
        enclosing_symbol_in(source, offset, self.lang)
    }

    fn ast_boundaries(&self, source: &str) -> Result<Vec<Range>, AstError> {
        ast_boundaries_in(source, self.lang)
    }
}

// ------------------------------------------------------------------ parsing

fn ts_language(lang: AstLanguage) -> Language {
    match lang {
        AstLanguage::Rust => tree_sitter_rust::LANGUAGE.into(),
        AstLanguage::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        AstLanguage::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
        AstLanguage::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        AstLanguage::Python => tree_sitter_python::LANGUAGE.into(),
        AstLanguage::Go => tree_sitter_go::LANGUAGE.into(),
        AstLanguage::GdScript => tree_sitter_gdscript::LANGUAGE.into(),
    }
}

pub(crate) fn parse_in(source: &str, lang: AstLanguage) -> Result<Tree, AstError> {
    let mut parser = Parser::new();
    parser
        .set_language(&ts_language(lang))
        .map_err(|e| AstError::Language(e.to_string()))?;
    parser.parse(source, None).ok_or(AstError::ParseFailed)
}

pub(crate) fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    source.get(node.byte_range()).unwrap_or("")
}

pub(crate) fn range_of(node: Node<'_>) -> Range {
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

pub(crate) fn rust_has_visibility(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|c| c.kind() == "visibility_modifier")
}

pub(crate) fn rust_visibility_text(node: Node<'_>, source: &str) -> Option<String> {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .find(|c| c.kind() == "visibility_modifier")
        .map(|c| {
            node_text(c, source)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
}

/// Name + kind for a Rust item that has a contract.
fn rust_name_and_kind(node: Node<'_>, source: &str) -> Option<(String, SymbolKind)> {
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

fn push_rust_symbol(out: &mut Vec<Symbol>, node: Node<'_>, source: &str, qualifier: Option<&str>) {
    let Some((name, kind)) = rust_name_and_kind(node, source) else {
        return;
    };
    let name = match qualifier {
        Some(q) => format!("{q}::{name}"),
        None => name,
    };
    out.push(Symbol {
        name,
        kind,
        is_public: rust_has_visibility(node),
        range: range_of(node),
    });
}

fn collect_rust_symbols(root: Node<'_>, source: &str) -> Vec<Symbol> {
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
                            push_rust_symbol(&mut out, method, source, qualifier.as_deref());
                        }
                    }
                }
            }
            "function_item" | "struct_item" | "union_item" | "enum_item" | "trait_item"
            | "mod_item" => push_rust_symbol(&mut out, child, source, None),
            _ => {}
        }
    }
    out
}

// ------------------------------------------------ TypeScript / TSX / JavaScript

pub(crate) fn ts_member_is_private(node: Node<'_>, source: &str) -> bool {
    let name = node_text_opt(node, source, "name").unwrap_or_default();
    if name.starts_with('#') {
        return true;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "accessibility_modifier" {
            let mod_txt = node_text(child, source).trim();
            if matches!(mod_txt, "private" | "protected") {
                return true;
            }
        }
    }
    false
}

fn collect_ts_js_symbols(root: Node<'_>, source: &str) -> Vec<Symbol> {
    let mut out = Vec::new();
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        let (exported, decl) = if child.kind() == "export_statement" {
            match child.child_by_field_name("declaration") {
                Some(d) => (true, d),
                None => continue,
            }
        } else {
            (false, child)
        };
        let outer_range = range_of(child);
        match decl.kind() {
            "function_declaration" | "generator_function_declaration" => {
                if let Some(name) = node_text_opt(decl, source, "name") {
                    out.push(Symbol {
                        name,
                        kind: SymbolKind::Function,
                        is_public: exported,
                        range: outer_range,
                    });
                }
            }
            "class_declaration" | "abstract_class_declaration" => {
                if let Some(cname) = node_text_opt(decl, source, "name") {
                    out.push(Symbol {
                        name: cname.clone(),
                        kind: SymbolKind::Struct,
                        is_public: exported,
                        range: outer_range,
                    });
                    if let Some(body) = decl.child_by_field_name("body") {
                        let mut bc = body.walk();
                        for member in body.named_children(&mut bc) {
                            if matches!(
                                member.kind(),
                                "method_definition"
                                    | "method_signature"
                                    | "abstract_method_signature"
                            ) && let Some(mname) = node_text_opt(member, source, "name")
                            {
                                let m_pub = exported && !ts_member_is_private(member, source);
                                out.push(Symbol {
                                    name: format!("{cname}::{mname}"),
                                    kind: SymbolKind::Function,
                                    is_public: m_pub,
                                    range: range_of(member),
                                });
                            }
                        }
                    }
                }
            }
            "interface_declaration" => {
                if let Some(name) = node_text_opt(decl, source, "name") {
                    out.push(Symbol {
                        name,
                        kind: SymbolKind::Trait,
                        is_public: exported,
                        range: outer_range,
                    });
                }
            }
            "enum_declaration" => {
                if let Some(name) = node_text_opt(decl, source, "name") {
                    out.push(Symbol {
                        name,
                        kind: SymbolKind::Enum,
                        is_public: exported,
                        range: outer_range,
                    });
                }
            }
            "type_alias_declaration" => {
                if let Some(name) = node_text_opt(decl, source, "name") {
                    out.push(Symbol {
                        name,
                        kind: SymbolKind::Struct,
                        is_public: exported,
                        range: outer_range,
                    });
                }
            }
            "internal_module" => {
                if let Some(name) = node_text_opt(decl, source, "name") {
                    out.push(Symbol {
                        name,
                        kind: SymbolKind::Module,
                        is_public: exported,
                        range: outer_range,
                    });
                }
            }
            "lexical_declaration" => {
                let mut dc = decl.walk();
                let declarators: Vec<Node<'_>> = decl
                    .named_children(&mut dc)
                    .filter(|c| c.kind() == "variable_declarator")
                    .collect();
                let single = declarators.len() == 1;
                for d in declarators {
                    let Some(val) = d.child_by_field_name("value") else {
                        continue;
                    };
                    if !matches!(
                        val.kind(),
                        "arrow_function" | "function_expression" | "generator_function"
                    ) {
                        continue;
                    }
                    if let Some(name) = node_text_opt(d, source, "name") {
                        out.push(Symbol {
                            name,
                            kind: SymbolKind::Function,
                            is_public: exported,
                            range: if single { outer_range } else { range_of(d) },
                        });
                    }
                }
            }
            _ => {}
        }
    }
    out
}

// ---------------------------------------------------------------------- Python

fn collect_py_symbols(root: Node<'_>, source: &str) -> Vec<Symbol> {
    let mut out = Vec::new();
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        let decl = if child.kind() == "decorated_definition" {
            match child.child_by_field_name("definition") {
                Some(d) => d,
                None => continue,
            }
        } else {
            child
        };
        let outer_range = range_of(child);
        match decl.kind() {
            "function_definition" => {
                if let Some(name) = node_text_opt(decl, source, "name") {
                    let is_public = !name.starts_with('_');
                    out.push(Symbol {
                        name,
                        kind: SymbolKind::Function,
                        is_public,
                        range: outer_range,
                    });
                }
            }
            "class_definition" => {
                if let Some(cname) = node_text_opt(decl, source, "name") {
                    let c_public = !cname.starts_with('_');
                    out.push(Symbol {
                        name: cname.clone(),
                        kind: SymbolKind::Struct,
                        is_public: c_public,
                        range: outer_range,
                    });
                    if let Some(body) = decl.child_by_field_name("body") {
                        let mut bc = body.walk();
                        for m_outer in body.named_children(&mut bc) {
                            let m_decl = if m_outer.kind() == "decorated_definition" {
                                match m_outer.child_by_field_name("definition") {
                                    Some(d) => d,
                                    None => continue,
                                }
                            } else {
                                m_outer
                            };
                            if m_decl.kind() == "function_definition"
                                && let Some(mname) = node_text_opt(m_decl, source, "name")
                            {
                                let m_public = c_public && !mname.starts_with('_');
                                out.push(Symbol {
                                    name: format!("{cname}::{mname}"),
                                    kind: SymbolKind::Function,
                                    is_public: m_public,
                                    range: range_of(m_outer),
                                });
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

// -------------------------------------------------------------------------- Go

pub(crate) fn go_is_exported(name: &str) -> bool {
    name.chars().next().is_some_and(|c| c.is_ascii_uppercase())
}

pub(crate) fn go_receiver_type(method_node: Node<'_>, source: &str) -> Option<String> {
    let recv = method_node.child_by_field_name("receiver")?;
    let mut cursor = recv.walk();
    for param in recv.named_children(&mut cursor) {
        if param.kind() != "parameter_declaration" {
            continue;
        }
        let ty = param.child_by_field_name("type")?;
        let raw = node_text(ty, source).trim().trim_start_matches('*').trim();
        let base = raw.split('[').next().unwrap_or(raw).trim();
        if !base.is_empty() {
            return Some(base.to_string());
        }
    }
    None
}

fn collect_go_symbols(root: Node<'_>, source: &str) -> Vec<Symbol> {
    let mut out = Vec::new();
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "function_declaration" => {
                if let Some(name) = node_text_opt(child, source, "name") {
                    let is_public = go_is_exported(&name);
                    out.push(Symbol {
                        name,
                        kind: SymbolKind::Function,
                        is_public,
                        range: range_of(child),
                    });
                }
            }
            "method_declaration" => {
                if let Some(mname) = node_text_opt(child, source, "name") {
                    let recv = go_receiver_type(child, source);
                    let name = match &recv {
                        Some(r) => format!("{r}::{mname}"),
                        None => mname.clone(),
                    };
                    let recv_pub = recv.as_deref().map(go_is_exported).unwrap_or(true);
                    let is_public = recv_pub && go_is_exported(&mname);
                    out.push(Symbol {
                        name,
                        kind: SymbolKind::Function,
                        is_public,
                        range: range_of(child),
                    });
                }
            }
            "type_declaration" => {
                let mut tc = child.walk();
                let specs: Vec<Node<'_>> = child
                    .named_children(&mut tc)
                    .filter(|c| matches!(c.kind(), "type_spec" | "type_alias"))
                    .collect();
                let single = specs.len() == 1;
                for spec in specs {
                    let Some(name) = node_text_opt(spec, source, "name") else {
                        continue;
                    };
                    let kind = match spec.child_by_field_name("type").map(|t| t.kind()) {
                        Some("interface_type") => SymbolKind::Trait,
                        _ => SymbolKind::Struct,
                    };
                    let is_public = go_is_exported(&name);
                    out.push(Symbol {
                        name,
                        kind,
                        is_public,
                        range: if single {
                            range_of(child)
                        } else {
                            range_of(spec)
                        },
                    });
                }
            }
            _ => {}
        }
    }
    out
}

// -------------------------------------------------------------------- GDScript

fn collect_gd_symbols(root: Node<'_>, source: &str) -> Vec<Symbol> {
    let mut out = Vec::new();
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "class_name_statement" => {
                if let Some(name) = node_text_opt(child, source, "name") {
                    let is_public = !name.starts_with('_');
                    out.push(Symbol {
                        name,
                        kind: SymbolKind::Struct,
                        is_public,
                        range: range_of(child),
                    });
                }
            }
            "function_definition" => {
                if let Some(name) = node_text_opt(child, source, "name") {
                    let is_public = !name.starts_with('_');
                    out.push(Symbol {
                        name,
                        kind: SymbolKind::Function,
                        is_public,
                        range: range_of(child),
                    });
                }
            }
            "constructor_definition" => {
                out.push(Symbol {
                    name: "_init".to_string(),
                    kind: SymbolKind::Function,
                    is_public: false,
                    range: range_of(child),
                });
            }
            "enum_definition" => {
                if let Some(name) = node_text_opt(child, source, "name") {
                    let is_public = !name.starts_with('_');
                    out.push(Symbol {
                        name,
                        kind: SymbolKind::Enum,
                        is_public,
                        range: range_of(child),
                    });
                }
            }
            "class_definition" => {
                if let Some(cname) = node_text_opt(child, source, "name") {
                    let c_public = !cname.starts_with('_');
                    out.push(Symbol {
                        name: cname.clone(),
                        kind: SymbolKind::Struct,
                        is_public: c_public,
                        range: range_of(child),
                    });
                    if let Some(body) = child.child_by_field_name("body") {
                        let mut bc = body.walk();
                        for member in body.named_children(&mut bc) {
                            match member.kind() {
                                "function_definition" => {
                                    if let Some(mname) = node_text_opt(member, source, "name") {
                                        let m_public = c_public && !mname.starts_with('_');
                                        out.push(Symbol {
                                            name: format!("{cname}::{mname}"),
                                            kind: SymbolKind::Function,
                                            is_public: m_public,
                                            range: range_of(member),
                                        });
                                    }
                                }
                                "constructor_definition" => {
                                    out.push(Symbol {
                                        name: format!("{cname}::_init"),
                                        kind: SymbolKind::Function,
                                        is_public: false,
                                        range: range_of(member),
                                    });
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

pub(crate) fn collect_symbols_in(root: Node<'_>, source: &str, lang: AstLanguage) -> Vec<Symbol> {
    match lang {
        AstLanguage::Rust => collect_rust_symbols(root, source),
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            collect_ts_js_symbols(root, source)
        }
        AstLanguage::Python => collect_py_symbols(root, source),
        AstLanguage::Go => collect_go_symbols(root, source),
        AstLanguage::GdScript => collect_gd_symbols(root, source),
    }
}

// ---------------------------------------------------------------- operations

/// All Rust symbol definitions (top-level + impl methods), in source order.
pub fn list_symbols(source: &str) -> Result<Vec<Symbol>, AstError> {
    list_symbols_in(source, AstLanguage::Rust)
}

/// All symbol definitions in `lang` (top-level + class/impl/receiver methods), in source order.
pub fn list_symbols_in(source: &str, lang: AstLanguage) -> Result<Vec<Symbol>, AstError> {
    let tree = parse_in(source, lang)?;
    Ok(collect_symbols_in(tree.root_node(), source, lang))
}

pub fn find_definition(source: &str, name: &str) -> Result<Option<Symbol>, AstError> {
    find_definition_in(source, name, AstLanguage::Rust)
}

pub fn find_definition_in(
    source: &str,
    name: &str,
    lang: AstLanguage,
) -> Result<Option<Symbol>, AstError> {
    Ok(list_symbols_in(source, lang)?
        .into_iter()
        .find(|s| s.name == name))
}

/// Range of the name token for the Rust `symbol` item (supports `Type::method`) for
/// symbol-based rename operations (T-2.7). `None` if the item is not found.
pub fn definition_name_range(source: &str, symbol: &str) -> Result<Option<Range>, AstError> {
    definition_name_range_in(source, symbol, AstLanguage::Rust)
}

/// Range of the name token for `symbol` in `lang` (supports `Type::method`).
pub fn definition_name_range_in(
    source: &str,
    symbol: &str,
    lang: AstLanguage,
) -> Result<Option<Range>, AstError> {
    let tree = parse_in(source, lang)?;
    let Some(item) = find_item_node_in(tree.root_node(), source, symbol, lang) else {
        return Ok(None);
    };
    Ok(extract_name_node(item, source, lang).map(range_of))
}

fn extract_name_node<'t>(node: Node<'t>, source: &str, lang: AstLanguage) -> Option<Node<'t>> {
    match lang {
        AstLanguage::Rust => node.child_by_field_name("name"),
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            let decl = if node.kind() == "export_statement" {
                node.child_by_field_name("declaration")?
            } else {
                node
            };
            if decl.kind() == "lexical_declaration" {
                let mut cursor = decl.walk();
                for d in decl.named_children(&mut cursor) {
                    if d.kind() == "variable_declarator" {
                        return d.child_by_field_name("name");
                    }
                }
                None
            } else {
                decl.child_by_field_name("name")
            }
        }
        AstLanguage::Python => {
            let decl = if node.kind() == "decorated_definition" {
                node.child_by_field_name("definition")?
            } else {
                node
            };
            decl.child_by_field_name("name")
        }
        AstLanguage::Go => {
            if node.kind() == "type_declaration" {
                let mut cursor = node.walk();
                let spec = node
                    .named_children(&mut cursor)
                    .find(|c| matches!(c.kind(), "type_spec" | "type_alias"))?;
                spec.child_by_field_name("name")
            } else {
                node.child_by_field_name("name")
            }
        }
        AstLanguage::GdScript => {
            if let Some(n) = node.child_by_field_name("name") {
                return Some(n);
            }
            if node.kind() == "constructor_definition" {
                let mut cursor = node.walk();
                for c in node.children(&mut cursor) {
                    if node_text(c, source) == "_init" {
                        return Some(c);
                    }
                }
            }
            None
        }
    }
}

/// Find the item node for `name` (supports `Type::method`) in `lang`.
pub(crate) fn find_item_node_in<'t>(
    root: Node<'t>,
    source: &str,
    name: &str,
    lang: AstLanguage,
) -> Option<Node<'t>> {
    match lang {
        AstLanguage::Rust => find_rust_item_node(root, source, name),
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            find_ts_js_item_node(root, source, name)
        }
        AstLanguage::Python => find_py_item_node(root, source, name),
        AstLanguage::Go => find_go_item_node(root, source, name),
        AstLanguage::GdScript => find_gd_item_node(root, source, name),
    }
}

fn find_rust_item_node<'t>(root: Node<'t>, source: &str, name: &str) -> Option<Node<'t>> {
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
                if rust_name_and_kind(child, source).map(|(n, _)| n).as_deref() == Some(name) {
                    return Some(child);
                }
            }
        }
    }
    None
}

fn find_ts_js_item_node<'t>(root: Node<'t>, source: &str, name: &str) -> Option<Node<'t>> {
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        let decl = if child.kind() == "export_statement" {
            match child.child_by_field_name("declaration") {
                Some(d) => d,
                None => continue,
            }
        } else {
            child
        };
        match decl.kind() {
            "function_declaration"
            | "generator_function_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "type_alias_declaration"
            | "internal_module" => {
                if node_text_opt(decl, source, "name").as_deref() == Some(name) {
                    return Some(child);
                }
            }
            "class_declaration" | "abstract_class_declaration" => {
                let Some(cname) = node_text_opt(decl, source, "name") else {
                    continue;
                };
                if cname == name {
                    return Some(child);
                }
                if let Some(body) = decl.child_by_field_name("body") {
                    let mut bc = body.walk();
                    for member in body.named_children(&mut bc) {
                        if matches!(
                            member.kind(),
                            "method_definition" | "method_signature" | "abstract_method_signature"
                        ) && let Some(mname) = node_text_opt(member, source, "name")
                            && format!("{cname}::{mname}") == name
                        {
                            return Some(member);
                        }
                    }
                }
            }
            "lexical_declaration" => {
                let mut dc = decl.walk();
                for d in decl.named_children(&mut dc) {
                    if d.kind() != "variable_declarator" {
                        continue;
                    }
                    let Some(val) = d.child_by_field_name("value") else {
                        continue;
                    };
                    if matches!(
                        val.kind(),
                        "arrow_function" | "function_expression" | "generator_function"
                    ) && node_text_opt(d, source, "name").as_deref() == Some(name)
                    {
                        return Some(child);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn find_py_item_node<'t>(root: Node<'t>, source: &str, name: &str) -> Option<Node<'t>> {
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        let decl = if child.kind() == "decorated_definition" {
            match child.child_by_field_name("definition") {
                Some(d) => d,
                None => continue,
            }
        } else {
            child
        };
        match decl.kind() {
            "function_definition" => {
                if node_text_opt(decl, source, "name").as_deref() == Some(name) {
                    return Some(child);
                }
            }
            "class_definition" => {
                let Some(cname) = node_text_opt(decl, source, "name") else {
                    continue;
                };
                if cname == name {
                    return Some(child);
                }
                if let Some(body) = decl.child_by_field_name("body") {
                    let mut bc = body.walk();
                    for m_outer in body.named_children(&mut bc) {
                        let m_decl = if m_outer.kind() == "decorated_definition" {
                            match m_outer.child_by_field_name("definition") {
                                Some(d) => d,
                                None => continue,
                            }
                        } else {
                            m_outer
                        };
                        if m_decl.kind() == "function_definition"
                            && let Some(mname) = node_text_opt(m_decl, source, "name")
                            && format!("{cname}::{mname}") == name
                        {
                            return Some(m_outer);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn find_go_item_node<'t>(root: Node<'t>, source: &str, name: &str) -> Option<Node<'t>> {
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "function_declaration" => {
                if node_text_opt(child, source, "name").as_deref() == Some(name) {
                    return Some(child);
                }
            }
            "method_declaration" => {
                if let Some(mname) = node_text_opt(child, source, "name") {
                    let full = match go_receiver_type(child, source) {
                        Some(r) => format!("{r}::{mname}"),
                        None => mname,
                    };
                    if full == name {
                        return Some(child);
                    }
                }
            }
            "type_declaration" => {
                let mut tc = child.walk();
                for spec in child
                    .named_children(&mut tc)
                    .filter(|c| matches!(c.kind(), "type_spec" | "type_alias"))
                {
                    if node_text_opt(spec, source, "name").as_deref() == Some(name) {
                        return Some(spec);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn find_gd_item_node<'t>(root: Node<'t>, source: &str, name: &str) -> Option<Node<'t>> {
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "class_name_statement" | "function_definition" | "enum_definition" => {
                if node_text_opt(child, source, "name").as_deref() == Some(name) {
                    return Some(child);
                }
            }
            "constructor_definition" if name == "_init" => return Some(child),
            "class_definition" => {
                let Some(cname) = node_text_opt(child, source, "name") else {
                    continue;
                };
                if cname == name {
                    return Some(child);
                }
                if let Some(body) = child.child_by_field_name("body") {
                    let mut bc = body.walk();
                    for member in body.named_children(&mut bc) {
                        match member.kind() {
                            "function_definition" => {
                                if let Some(mname) = node_text_opt(member, source, "name")
                                    && format!("{cname}::{mname}") == name
                                {
                                    return Some(member);
                                }
                            }
                            "constructor_definition" if format!("{cname}::_init") == name => {
                                return Some(member);
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn item_is_public_in(node: Node<'_>, source: &str, lang: AstLanguage) -> bool {
    match lang {
        AstLanguage::Rust => rust_has_visibility(node),
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            if node.kind() == "export_statement" {
                return true;
            }
            if matches!(
                node.kind(),
                "method_definition" | "method_signature" | "abstract_method_signature"
            ) {
                if ts_member_is_private(node, source) {
                    return false;
                }
                // Check whether the enclosing class is exported
                let mut cur = node.parent();
                while let Some(p) = cur {
                    if matches!(p.kind(), "class_declaration" | "abstract_class_declaration") {
                        return p.parent().is_some_and(|gp| gp.kind() == "export_statement");
                    }
                    cur = p.parent();
                }
            }
            false
        }
        AstLanguage::Python => {
            let decl = if node.kind() == "decorated_definition" {
                match node.child_by_field_name("definition") {
                    Some(d) => d,
                    None => return false,
                }
            } else {
                node
            };
            let Some(name) = node_text_opt(decl, source, "name") else {
                return false;
            };
            if name.starts_with('_') {
                return false;
            }
            // If method inside class, parent class must also be public
            let mut cur = node.parent();
            while let Some(p) = cur {
                if p.kind() == "class_definition" {
                    return node_text_opt(p, source, "name").is_some_and(|cn| !cn.starts_with('_'));
                }
                cur = p.parent();
            }
            true
        }
        AstLanguage::Go => {
            if node.kind() == "method_declaration" {
                let m_pub = node_text_opt(node, source, "name").is_some_and(|n| go_is_exported(&n));
                let r_pub = go_receiver_type(node, source)
                    .map(|r| go_is_exported(&r))
                    .unwrap_or(true);
                return m_pub && r_pub;
            }
            node_text_opt(node, source, "name").is_some_and(|n| go_is_exported(&n))
        }
        AstLanguage::GdScript => {
            if node.kind() == "constructor_definition" {
                return false;
            }
            let Some(name) = node_text_opt(node, source, "name") else {
                return false;
            };
            if name.starts_with('_') {
                return false;
            }
            let mut cur = node.parent();
            while let Some(p) = cur {
                if p.kind() == "class_definition" {
                    return node_text_opt(p, source, "name").is_some_and(|cn| !cn.starts_with('_'));
                }
                cur = p.parent();
            }
            true
        }
    }
}

pub(crate) fn node_text_opt(node: Node<'_>, source: &str, field: &str) -> Option<String> {
    node.child_by_field_name(field)
        .map(|n| node_text(n, source).to_string())
}

fn is_identifier_in(kind: &str, lang: AstLanguage) -> bool {
    match lang {
        AstLanguage::Rust => matches!(kind, "identifier" | "type_identifier" | "field_identifier"),
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => matches!(
            kind,
            "identifier"
                | "type_identifier"
                | "property_identifier"
                | "private_property_identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ),
        AstLanguage::Python => kind == "identifier",
        AstLanguage::Go => matches!(
            kind,
            "identifier" | "type_identifier" | "field_identifier" | "package_identifier"
        ),
        AstLanguage::GdScript => matches!(kind, "identifier" | "name"),
    }
}

/// True if the node is the `name` node of an item declaration — not a reference.
fn is_definition_name_in(node: Node<'_>, lang: AstLanguage) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    match lang {
        AstLanguage::Rust => {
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
            item && parent
                .child_by_field_name("name")
                .is_some_and(|n| n.id() == node.id())
        }
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            let by_name = matches!(
                parent.kind(),
                "function_declaration"
                    | "generator_function_declaration"
                    | "class_declaration"
                    | "abstract_class_declaration"
                    | "interface_declaration"
                    | "enum_declaration"
                    | "type_alias_declaration"
                    | "internal_module"
                    | "method_definition"
                    | "method_signature"
                    | "abstract_method_signature"
                    | "public_field_definition"
                    | "variable_declarator"
                    | "enum_assignment"
            ) && parent
                .child_by_field_name("name")
                .is_some_and(|n| n.id() == node.id());
            let by_prop = parent.kind() == "field_definition"
                && parent
                    .child_by_field_name("property")
                    .is_some_and(|n| n.id() == node.id());
            by_name || by_prop
        }
        AstLanguage::Python => {
            matches!(parent.kind(), "function_definition" | "class_definition")
                && parent
                    .child_by_field_name("name")
                    .is_some_and(|n| n.id() == node.id())
        }
        AstLanguage::Go => {
            matches!(
                parent.kind(),
                "function_declaration"
                    | "method_declaration"
                    | "type_spec"
                    | "type_alias"
                    | "field_declaration"
                    | "method_elem"
            ) && parent
                .child_by_field_name("name")
                .is_some_and(|n| n.id() == node.id())
        }
        AstLanguage::GdScript => {
            let by_name = matches!(
                parent.kind(),
                "function_definition"
                    | "class_definition"
                    | "class_name_statement"
                    | "enum_definition"
                    | "variable_statement"
                    | "const_statement"
                    | "signal_statement"
            ) && parent
                .child_by_field_name("name")
                .is_some_and(|n| n.id() == node.id());
            let by_enum = parent.kind() == "enumerator"
                && parent
                    .child_by_field_name("left")
                    .is_some_and(|n| n.id() == node.id());
            by_name || by_enum
        }
    }
}

fn collect_references_in(
    node: Node<'_>,
    source: &str,
    name: &str,
    lang: AstLanguage,
    out: &mut Vec<Reference>,
) {
    if is_identifier_in(node.kind(), lang)
        && node_text(node, source) == name
        && !is_definition_name_in(node, lang)
    {
        out.push(Reference {
            name: name.to_string(),
            range: range_of(node),
        });
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_references_in(child, source, name, lang, out);
    }
}

pub fn find_references(source: &str, name: &str) -> Result<Vec<Reference>, AstError> {
    find_references_in(source, name, AstLanguage::Rust)
}

pub fn find_references_in(
    source: &str,
    name: &str,
    lang: AstLanguage,
) -> Result<Vec<Reference>, AstError> {
    let tree = parse_in(source, lang)?;
    let mut out = Vec::new();
    collect_references_in(tree.root_node(), source, name, lang, &mut out);
    Ok(out)
}

fn collect_all_references_in(
    node: Node<'_>,
    source: &str,
    lang: AstLanguage,
    out: &mut Vec<Reference>,
) {
    if is_identifier_in(node.kind(), lang) && !is_definition_name_in(node, lang) {
        let ident = node_text(node, source);
        if !ident.is_empty() && ident != "_" {
            out.push(Reference {
                name: ident.to_string(),
                range: range_of(node),
            });
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_all_references_in(child, source, lang, out);
    }
}

/// Single-pass extraction of all symbol definitions (with optional public contract
/// hashes) and all non-definition identifier references in `source` (`T-15.2`).
#[allow(clippy::type_complexity)]
pub fn extract_file_index(
    source: &str,
    lang: AstLanguage,
) -> Result<(Vec<(Symbol, Option<String>)>, Vec<Reference>), AstError> {
    let tree = parse_in(source, lang)?;
    let root = tree.root_node();
    let symbols = collect_symbols_in(root, source, lang);
    let mut indexed_symbols = Vec::with_capacity(symbols.len());
    for sym in symbols {
        let contract_hash = if sym.is_public {
            find_item_node_in(root, source, &sym.name, lang)
                .and_then(|n| canonical_signature_in(n, source, lang))
                .map(|sig| crate::contract::hash_signature(&sig))
        } else {
            None
        };
        indexed_symbols.push((sym, contract_hash));
    }
    let mut refs = Vec::new();
    collect_all_references_in(root, source, lang, &mut refs);
    Ok((indexed_symbols, refs))
}

pub fn enclosing_symbol(source: &str, offset: usize) -> Result<Option<Symbol>, AstError> {
    enclosing_symbol_in(source, offset, AstLanguage::Rust)
}

pub fn enclosing_symbol_in(
    source: &str,
    offset: usize,
    lang: AstLanguage,
) -> Result<Option<Symbol>, AstError> {
    let mut best: Option<Symbol> = None;
    for symbol in list_symbols_in(source, lang)? {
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
    ast_boundaries_in(source, AstLanguage::Rust)
}

pub fn ast_boundaries_in(source: &str, lang: AstLanguage) -> Result<Vec<Range>, AstError> {
    let tree = parse_in(source, lang)?;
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
    check_syntax_in(source, AstLanguage::Rust)
}

/// Resolved `tree-sitter-go` crate version embedded at build time (`I2-B.1`).
pub const TREE_SITTER_GO_VERSION: &str = env!("MCP_STUDIO_TREE_SITTER_GO_VERSION");

/// Human-readable `tree-sitter-go` crate and ABI version descriptor (`I2-B.1`).
pub fn go_grammar_info() -> String {
    let lang = ts_language(AstLanguage::Go);
    format!(
        "tree-sitter-go v{} (ABI v{})",
        TREE_SITTER_GO_VERSION,
        lang.abi_version()
    )
}

/// Parse and check syntax for `lang`, returning the parsed [`Tree`] when free of
/// `ERROR`/`MISSING` nodes so callers can reuse the AST without reparsing.
pub fn parse_and_check_syntax_in(source: &str, lang: AstLanguage) -> Result<Tree, SyntaxError> {
    let tree = parse_in(source, lang).map_err(|e| SyntaxError {
        message: if lang == AstLanguage::Go {
            format!("{e} [{}]", go_grammar_info())
        } else {
            e.to_string()
        },
        start_byte: 0,
        end_byte: 0,
    })?;
    match first_syntax_error(tree.root_node()) {
        Some(mut e) => {
            if lang == AstLanguage::Go {
                e.message = format!("{} [{}]", e.message, go_grammar_info());
            }
            Err(e)
        }
        None => Ok(tree),
    }
}

/// Check syntax for `lang`: `Err(SyntaxError)` when the AST contains an `ERROR`/`MISSING` node.
pub fn check_syntax_in(source: &str, lang: AstLanguage) -> Result<(), SyntaxError> {
    parse_and_check_syntax_in(source, lang).map(|_| ())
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

// ------------------------------------------------ Declarative AST transform (`AUD-16`)

/// Single planned replacement produced by [`ast_transform_in`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstTransformMatch {
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_line: usize,
    pub end_line: usize,
    pub original: String,
    pub replacement: String,
    pub captures: BTreeMap<String, String>,
}

/// Render a replacement template substituting `@capture` and `@{capture}` from `captures`.
/// Use `@@` for a literal `@`. Unknown `@tokens` (e.g. decorators) are preserved verbatim.
pub fn render_capture_template(template: &str, captures: &BTreeMap<String, String>) -> String {
    let bytes = template.as_bytes();
    let mut out = String::with_capacity(template.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'@' {
                out.push('@');
                i += 2;
                continue;
            }
            if i + 1 < bytes.len()
                && bytes[i + 1] == b'{'
                && let Some(rel_end) = template[i + 2..].find('}')
            {
                let name = &template[i + 2..i + 2 + rel_end];
                if let Some(val) = captures.get(name) {
                    out.push_str(val);
                } else {
                    out.push_str(&template[i..i + 3 + rel_end]);
                }
                i += 3 + rel_end;
                continue;
            }
            let start = i + 1;
            let mut end = start;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'.')
            {
                end += 1;
            }
            if end > start {
                let name = &template[start..end];
                if let Some(val) = captures.get(name) {
                    out.push_str(val);
                    i = end;
                    continue;
                }
            }
        }
        if let Some(ch) = template[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Run a tree-sitter S-expression `query_src` against `source` in `lang` and plan
/// non-overlapping replacements rendered from `replacement_template`.
///
/// - `target_capture`: capture name (with or without leading `@`) whose span is replaced.
///   When `None`, prefers `@target`, then a single capture, otherwise the outermost span of
///   all captures in each match.
/// - `predicate`: filter callback receiving the captured name->text map for each match.
/// - `max_matches`: upper bound on returned matches (`0` means unbounded).
pub fn ast_transform_in<F>(
    source: &str,
    query_src: &str,
    replacement_template: &str,
    target_capture: Option<&str>,
    mut predicate: F,
    max_matches: usize,
    lang: AstLanguage,
) -> Result<Vec<AstTransformMatch>, AstError>
where
    F: FnMut(&BTreeMap<String, String>) -> bool,
{
    let ts_lang = ts_language(lang);
    let query = Query::new(&ts_lang, query_src).map_err(|e| AstError::Query(e.to_string()))?;
    let capture_names = query.capture_names();

    let explicit_target_idx: Option<u32> = if let Some(raw_name) = target_capture {
        let clean = raw_name.trim().trim_start_matches('@');
        if clean.is_empty() {
            None
        } else {
            let idx = query.capture_index_for_name(clean).ok_or_else(|| {
                AstError::Query(format!("target_capture '@{clean}' is not present in query"))
            })?;
            Some(idx)
        }
    } else if let Some(idx) = query.capture_index_for_name("target") {
        Some(idx)
    } else if capture_names.len() == 1 {
        Some(0)
    } else {
        None
    };

    let tree = parse_in(source, lang)?;
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(&query, tree.root_node(), source.as_bytes());
    let mut candidates: Vec<AstTransformMatch> = Vec::new();

    while let Some(m) = matches.next() {
        if m.captures().is_empty() {
            continue;
        }
        let mut cap_map: BTreeMap<String, String> = BTreeMap::new();
        let mut target_node: Option<Node<'_>> = None;
        let mut span_start = usize::MAX;
        let mut span_end = 0usize;
        let mut span_start_row = usize::MAX;
        let mut span_end_row = 0usize;

        for cap in m.captures() {
            let Some(cname) = capture_names.get(cap.index as usize) else {
                continue;
            };
            let node = cap.node;
            let text = node_text(node, source).to_string();
            cap_map.entry((*cname).to_string()).or_insert(text);

            if explicit_target_idx == Some(cap.index) && target_node.is_none() {
                target_node = Some(node);
            }
            if node.start_byte() < span_start {
                span_start = node.start_byte();
                span_start_row = node.start_position().row;
            }
            if node.end_byte() > span_end {
                span_end = node.end_byte();
                span_end_row = node.end_position().row;
            }
        }

        let (start_byte, end_byte, start_line, end_line) = if let Some(node) = target_node {
            (
                node.start_byte(),
                node.end_byte(),
                node.start_position().row + 1,
                node.end_position().row + 1,
            )
        } else if explicit_target_idx.is_some() {
            continue;
        } else if span_start <= span_end && span_start < usize::MAX {
            (span_start, span_end, span_start_row + 1, span_end_row + 1)
        } else {
            continue;
        };

        if !predicate(&cap_map) {
            continue;
        }

        let original = source.get(start_byte..end_byte).unwrap_or("").to_string();
        let replacement = render_capture_template(replacement_template, &cap_map);
        candidates.push(AstTransformMatch {
            start_byte,
            end_byte,
            start_line,
            end_line,
            original,
            replacement,
            captures: cap_map,
        });
    }

    // Deterministic non-overlapping selection: prefer earlier start, then wider outer span.
    candidates.sort_by(|a, b| {
        a.start_byte
            .cmp(&b.start_byte)
            .then_with(|| b.end_byte.cmp(&a.end_byte))
    });
    let mut selected: Vec<AstTransformMatch> = Vec::with_capacity(candidates.len());
    let mut last_end = 0usize;
    for cand in candidates {
        if !selected.is_empty() && cand.start_byte < last_end {
            continue;
        }
        last_end = cand.end_byte;
        selected.push(cand);
        if max_matches > 0 && selected.len() >= max_matches {
            break;
        }
    }
    Ok(selected)
}

/// Public contract hash for a single Rust symbol (D24 #3), distinguishing
/// public/private/not-found.
pub fn public_contract_hash_detail(source: &str, symbol: &str) -> Result<ContractHash, AstError> {
    public_contract_hash_detail_in(source, symbol, AstLanguage::Rust)
}

/// Public contract hash for a single symbol in `lang` (`D24 #3`, `D37`),
/// distinguishing public/private/not-found.
pub fn public_contract_hash_detail_in(
    source: &str,
    symbol: &str,
    lang: AstLanguage,
) -> Result<ContractHash, AstError> {
    let tree = parse_in(source, lang)?;
    let Some(node) = find_item_node_in(tree.root_node(), source, symbol, lang) else {
        return Ok(ContractHash::NotFound);
    };
    if !item_is_public_in(node, source, lang) {
        return Ok(ContractHash::NonPublic);
    }
    match canonical_signature_in(node, source, lang) {
        Some(canonical) => Ok(ContractHash::Public(crate::contract::hash_signature(
            &canonical,
        ))),
        None => Ok(ContractHash::NotFound),
    }
}

/// Shorthand version (Rust): `Some(hash)` only when a public symbol exists.
pub fn public_contract_hash(source: &str, symbol: &str) -> Result<Option<String>, AstError> {
    public_contract_hash_in(source, symbol, AstLanguage::Rust)
}

/// Shorthand version in `lang`: `Some(hash)` only when a public symbol exists.
pub fn public_contract_hash_in(
    source: &str,
    symbol: &str,
    lang: AstLanguage,
) -> Result<Option<String>, AstError> {
    Ok(
        match public_contract_hash_detail_in(source, symbol, lang)? {
            ContractHash::Public(h) => Some(h),
            ContractHash::NonPublic | ContractHash::NotFound => None,
        },
    )
}

// ------------------------------------------------------------------ imports & re-exports (F20: T-20.3)

/// Classification of a top-level import or re-export declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImportDeclKind {
    Import,
    ReExport,
}

/// Top-level import / re-export declaration extracted by tree-sitter (`T-20.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportDecl {
    pub kind: ImportDeclKind,
    pub range: Range,
    pub raw: String,
    /// Normalized semantic item entries (e.g. `std::collections::HashMap`,
    /// `./mod::Foo`, `os.path`, `"fmt"`, `res://scenes/player.gd`).
    pub items: Vec<String>,
}

/// List top-level import and re-export declarations in `source` for `lang` (`F20: T-20.3`).
pub fn list_imports_in(source: &str, lang: AstLanguage) -> Result<Vec<ImportDecl>, AstError> {
    let tree = parse_in(source, lang)?;
    Ok(list_imports_from_root(tree.root_node(), source, lang))
}

pub(crate) fn list_imports_from_root(
    root: Node<'_>,
    source: &str,
    lang: AstLanguage,
) -> Vec<ImportDecl> {
    let mut out = Vec::new();
    let mut cursor = root.walk();

    for child in root.named_children(&mut cursor) {
        let raw = node_text(child, source).trim();
        if raw.is_empty() {
            continue;
        }
        match lang {
            AstLanguage::Rust => {
                if child.kind() == "use_declaration" {
                    let kind = if rust_has_visibility(child) {
                        ImportDeclKind::ReExport
                    } else {
                        ImportDeclKind::Import
                    };
                    let items = extract_rust_use_items(raw);
                    out.push(ImportDecl {
                        kind,
                        range: range_of(child),
                        raw: raw.to_string(),
                        items,
                    });
                }
            }
            AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
                if child.kind() == "import_statement" {
                    let items = extract_js_ts_import_items(raw);
                    out.push(ImportDecl {
                        kind: ImportDeclKind::Import,
                        range: range_of(child),
                        raw: raw.to_string(),
                        items,
                    });
                } else if child.kind() == "export_statement" && is_js_ts_reexport(child, raw) {
                    let items = extract_js_ts_reexport_items(raw);
                    out.push(ImportDecl {
                        kind: ImportDeclKind::ReExport,
                        range: range_of(child),
                        raw: raw.to_string(),
                        items,
                    });
                }
            }
            AstLanguage::Python => {
                if child.kind() == "import_statement" || child.kind() == "import_from_statement" {
                    let items = extract_python_import_items(raw);
                    out.push(ImportDecl {
                        kind: ImportDeclKind::Import,
                        range: range_of(child),
                        raw: raw.to_string(),
                        items,
                    });
                } else if child.kind() == "expression_statement"
                    && raw.starts_with("__all__")
                    && raw.contains('=')
                {
                    let items = extract_python_dunder_all_items(raw);
                    out.push(ImportDecl {
                        kind: ImportDeclKind::ReExport,
                        range: range_of(child),
                        raw: raw.to_string(),
                        items,
                    });
                }
            }
            AstLanguage::Go => {
                if child.kind() == "import_declaration" {
                    let items = extract_go_import_items(child, source);
                    out.push(ImportDecl {
                        kind: ImportDeclKind::Import,
                        range: range_of(child),
                        raw: raw.to_string(),
                        items,
                    });
                }
            }
            AstLanguage::GdScript => {
                if child.kind() == "extends_statement"
                    || (child.kind() == "const_statement"
                        && (raw.contains("preload(") || raw.contains("load(")))
                {
                    let items = extract_gdscript_import_items(raw);
                    out.push(ImportDecl {
                        kind: ImportDeclKind::Import,
                        range: range_of(child),
                        raw: raw.to_string(),
                        items,
                    });
                }
            }
        }
    }

    out
}

fn is_js_ts_reexport(node: Node<'_>, raw: &str) -> bool {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "export_clause" || child.kind() == "namespace_export" {
            return true;
        }
    }
    raw.starts_with("export *") || raw.starts_with("export {") || raw.starts_with("export type {")
}

fn extract_rust_use_items(raw: &str) -> Vec<String> {
    let body = raw.trim_end_matches(';').trim();
    let body = if let Some(idx) = body.find("use ") {
        body[idx + 4..].trim()
    } else {
        body
    };
    if let (Some(open), Some(close)) = (body.find('{'), body.rfind('}'))
        && open < close
    {
        let prefix = body[..open].trim().trim_end_matches("::");
        let inner = &body[open + 1..close];
        let mut items = Vec::new();
        for part in inner.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if prefix.is_empty() {
                items.push(p.to_string());
            } else {
                items.push(format!("{prefix}::{p}"));
            }
        }
        if !items.is_empty() {
            return items;
        }
    }
    vec![body.to_string()]
}

fn extract_js_ts_import_items(raw: &str) -> Vec<String> {
    let trimmed = raw.trim().trim_end_matches(';').trim();
    let module = trimmed
        .rsplit_once("from")
        .map(|(_, m)| m.trim().trim_matches(|c| c == '\'' || c == '"'))
        .unwrap_or("");
    if let (Some(open), Some(close)) = (trimmed.find('{'), trimmed.find('}'))
        && open < close
    {
        let inner = &trimmed[open + 1..close];
        let mut items = Vec::new();
        for part in inner.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if module.is_empty() {
                items.push(p.to_string());
            } else {
                items.push(format!("{module}::{p}"));
            }
        }
        if !items.is_empty() {
            return items;
        }
    }
    vec![trimmed.to_string()]
}

fn extract_js_ts_reexport_items(raw: &str) -> Vec<String> {
    let trimmed = raw.trim().trim_end_matches(';').trim();
    let module = trimmed
        .rsplit_once("from")
        .map(|(_, m)| m.trim().trim_matches(|c| c == '\'' || c == '"'))
        .unwrap_or("");
    if let (Some(open), Some(close)) = (trimmed.find('{'), trimmed.find('}'))
        && open < close
    {
        let inner = &trimmed[open + 1..close];
        let mut items = Vec::new();
        for part in inner.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if module.is_empty() {
                items.push(p.to_string());
            } else {
                items.push(format!("{module}::{p}"));
            }
        }
        if !items.is_empty() {
            return items;
        }
    }
    vec![trimmed.to_string()]
}

fn extract_python_import_items(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("from ")
        && let Some((module_part, names_part)) = rest.split_once(" import ")
    {
        let module = module_part.trim();
        let cleaned = names_part
            .trim()
            .trim_start_matches('(')
            .trim_end_matches(')');
        let mut items = Vec::new();
        for part in cleaned.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            items.push(format!("{module}::{p}"));
        }
        if !items.is_empty() {
            return items;
        }
    }
    if let Some(rest) = trimmed.strip_prefix("import ") {
        let mut items = Vec::new();
        for part in rest.split(',') {
            let p = part.trim();
            if !p.is_empty() {
                items.push(p.to_string());
            }
        }
        if !items.is_empty() {
            return items;
        }
    }
    vec![trimmed.to_string()]
}

fn extract_python_dunder_all_items(raw: &str) -> Vec<String> {
    if let (Some(open), Some(close)) = (raw.find('['), raw.rfind(']'))
        && open < close
    {
        let inner = &raw[open + 1..close];
        let items: Vec<String> = inner
            .split(',')
            .map(|s| s.trim().trim_matches(|c| c == '\'' || c == '"').to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !items.is_empty() {
            return items;
        }
    }
    vec![raw.trim().to_string()]
}

fn extract_go_import_items(node: Node<'_>, source: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        if cur.kind() == "import_spec" {
            let text = node_text(cur, source).trim();
            if !text.is_empty() {
                items.push(text.to_string());
            }
            continue;
        }
        let mut cursor = cur.walk();
        let children: Vec<Node<'_>> = cur.named_children(&mut cursor).collect();
        for ch in children.into_iter().rev() {
            stack.push(ch);
        }
    }
    if items.is_empty() {
        items.push(node_text(node, source).trim().to_string());
    }
    items
}

fn extract_gdscript_import_items(raw: &str) -> Vec<String> {
    vec![raw.trim().to_string()]
}

// ------------------------------------------------------------------ skeleton / outline mode

/// Render a Rust file skeleton: preserves imports, structs, enums, traits, impl headers,
/// doc comments, and function signatures while pruning function bodies to `{ /* ... */ }`.
pub fn render_skeleton(source: &str) -> Result<String, AstError> {
    render_skeleton_in(source, AstLanguage::Rust)
}

/// Render a source file skeleton in `lang` (`Rust`, `TypeScript`, `Tsx`, `JavaScript`,
/// `Python`, `Go`, `GdScript`) to cut ~70–85% of tokens during codebase exploration.
pub fn render_skeleton_in(source: &str, lang: AstLanguage) -> Result<String, AstError> {
    let tree = parse_in(source, lang)?;
    let mut ranges: Vec<(usize, usize, &'static str)> = Vec::new();
    collect_skeleton_body_ranges(tree.root_node(), lang, &mut ranges);
    ranges.sort_by_key(|r| r.0);

    // Merge overlapping/nested ranges (e.g. closures or inner helpers inside a pruned body).
    let mut merged: Vec<(usize, usize, &'static str)> = Vec::with_capacity(ranges.len());
    for (start, end, stub) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
            continue;
        }
        merged.push((start, end, stub));
    }

    let mut out = String::with_capacity(source.len() / 2 + 64);
    let mut cursor = 0usize;
    for (start, end, stub) in merged {
        if start >= cursor && end <= source.len() {
            if let Some(slice) = source.get(cursor..start) {
                out.push_str(slice);
            }
            if let Some(body_slice) = source.get(start..end)
                && body_slice.starts_with('\n')
            {
                let indent_end = body_slice
                    .find(|c: char| c != '\n' && c != '\r' && c != ' ' && c != '\t')
                    .unwrap_or(body_slice.len());
                out.push_str(&body_slice[..indent_end]);
            }
            out.push_str(stub);
            cursor = end;
        }
    }
    if let Some(tail) = source.get(cursor..) {
        out.push_str(tail);
    }
    Ok(out)
}

fn collect_skeleton_body_ranges(
    node: Node<'_>,
    lang: AstLanguage,
    out: &mut Vec<(usize, usize, &'static str)>,
) {
    let stub_opt = match lang {
        AstLanguage::Rust if node.kind() == "function_item" => node
            .child_by_field_name("body")
            .map(|b| (b, "{ /* ... */ }")),
        AstLanguage::Go if matches!(node.kind(), "function_declaration" | "method_declaration") => {
            node.child_by_field_name("body")
                .map(|b| (b, "{ /* ... */ }"))
        }
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript
            if matches!(
                node.kind(),
                "function_declaration"
                    | "generator_function_declaration"
                    | "method_definition"
                    | "arrow_function"
                    | "function_expression"
                    | "generator_function"
            ) =>
        {
            node.child_by_field_name("body")
                .filter(|b| b.kind() == "statement_block")
                .map(|b| (b, "{ /* ... */ }"))
        }
        AstLanguage::Python if node.kind() == "function_definition" => {
            node.child_by_field_name("body").map(|b| (b, "..."))
        }
        AstLanguage::GdScript
            if matches!(
                node.kind(),
                "function_definition" | "constructor_definition"
            ) =>
        {
            node.child_by_field_name("body").map(|b| (b, "pass"))
        }
        _ => None,
    };

    if let Some((body, stub)) = stub_opt {
        out.push((body.start_byte(), body.end_byte(), stub));
        return;
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_skeleton_body_ranges(child, lang, out);
    }
}

#[cfg(test)]
mod skeleton_tests {
    use super::*;

    #[test]
    fn renders_rust_skeleton_preserving_signatures_and_types() {
        let src = r#"use std::collections::HashMap;

/// Doc comment preserved.
pub struct Service {
    pub count: usize,
}

impl Service {
    pub fn compute(&self, x: i32) -> i32 {
        let mut acc = x * 2;
        for i in 0..10 {
            acc += i;
        }
        acc
    }
}
"#;
        let skel = render_skeleton_in(src, AstLanguage::Rust).unwrap();
        assert!(skel.contains("use std::collections::HashMap;"));
        assert!(skel.contains("/// Doc comment preserved."));
        assert!(skel.contains("pub struct Service"));
        assert!(skel.contains("pub fn compute(&self, x: i32) -> i32 { /* ... */ }"));
        assert!(!skel.contains("let mut acc"));
    }

    #[test]
    fn renders_ts_go_python_and_gdscript_skeletons() {
        let ts = "export class Api {
  async fetch(id: string): Promise<number> {
    return id.length;
  }
}
";
        let ts_skel = render_skeleton_in(ts, AstLanguage::TypeScript).unwrap();
        assert!(ts_skel.contains("async fetch(id: string): Promise<number> { /* ... */ }"));
        assert!(!ts_skel.contains("return id.length"));

        let go = "package main

func Add(a, b int) int {
	return a + b
}
";
        let go_skel = render_skeleton_in(go, AstLanguage::Go).unwrap();
        assert!(go_skel.contains("func Add(a, b int) int { /* ... */ }"));
        assert!(!go_skel.contains("return a + b"));

        let py = "class Worker:
    def run(self, x: int) -> int:
        y = x + 1
        return y
";
        let py_skel = render_skeleton_in(py, AstLanguage::Python).unwrap();
        assert!(py_skel.contains(
            "def run(self, x: int) -> int:
        ..."
        ));
        assert!(!py_skel.contains("y = x + 1"));

        let gd = "class_name Player

func _ready() -> void:
	print('hi')
";
        let gd_skel = render_skeleton_in(gd, AstLanguage::GdScript).unwrap();
        assert!(gd_skel.contains(
            "func _ready() -> void:
	pass"
        ));
        assert!(!gd_skel.contains("print('hi')"));
    }
}
