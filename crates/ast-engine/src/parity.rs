//! Pure, deterministic AST & JSON parity surface extractor (`F44` / `T-44.1`).
//!
//! Extracts symbol surfaces (`name`, `kind`, `is_public`, `visibility`,
//! `public_contract_hash`, `signature_hash`), re-exports (`pub use`, TS/JS
//! barrel exports, Python relative/`__all__` re-exports), Go package names,
//! and JSON/JSON-Schema narrowing diffs without performing any I/O.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use tree_sitter::{Node, Tree};

use crate::contract::{canonical_signature_in, hash_signature};
use crate::symbol::{AstError, AstLanguage, SymbolKind};
use crate::treesitter::{
    ImportDecl, ImportDeclKind, collect_symbols_in, find_item_node_in, list_imports_from_root,
    node_text, parse_in, rust_visibility_text,
};

/// Visibility tier of a symbol or re-export declaration.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SymbolVisibility {
    Private,
    Restricted(String),
    Public,
}

impl SymbolVisibility {
    /// True for any non-private visibility (`Public` or `Restricted`).
    pub fn is_public(&self) -> bool {
        !matches!(self, Self::Private)
    }

    /// True only for unrestricted public exports (`pub`, TS `export`, Go uppercase, etc.).
    pub fn is_unrestricted_public(&self) -> bool {
        matches!(self, Self::Public)
    }

    /// Canonical string label for diagnostics and deterministic ordering.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Private => "private",
            Self::Restricted(scope) => scope.as_str(),
            Self::Public => "public",
        }
    }

    /// Returns `true` when `self` (after) is strictly narrower than `before`.
    pub fn is_narrowed_from(&self, before: &Self) -> bool {
        match (before, self) {
            (Self::Public, Self::Public) => false,
            (Self::Public, Self::Restricted(_) | Self::Private) => true,
            (Self::Restricted(_), Self::Public) => false,
            (Self::Restricted(_), Self::Private) => true,
            (Self::Restricted(b), Self::Restricted(a)) => rust_scope_rank(a) < rust_scope_rank(b),
            (Self::Private, _) => false,
        }
    }
}

fn rust_scope_rank(scope: &str) -> u8 {
    let norm = scope.trim();
    if norm == "pub" {
        return 4;
    }
    if norm.starts_with("pub(crate)") || norm.starts_with("pub(in crate") {
        return 3;
    }
    if norm.starts_with("pub(super)") || norm.starts_with("pub(in super") {
        return 2;
    }
    if norm.starts_with("pub(self)") || norm.starts_with("pub(in self") {
        return 1;
    }
    2
}

fn parse_rust_visibility(raw: Option<String>) -> SymbolVisibility {
    match raw {
        None => SymbolVisibility::Private,
        Some(s) if s == "pub" => SymbolVisibility::Public,
        Some(s) => SymbolVisibility::Restricted(s),
    }
}

/// Deterministic representation of a single AST symbol in a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParitySymbol {
    pub name: String,
    pub kind: SymbolKind,
    pub is_public: bool,
    pub visibility: SymbolVisibility,
    pub public_contract_hash: Option<String>,
    pub signature_hash: Option<String>,
}

/// Normalized re-export entry extracted from `pub use`, TS/JS `export`, or Python `__init__`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReExportEntry {
    pub source_module: String,
    pub source_symbol: String,
    pub exported_name: String,
    pub is_wildcard: bool,
    pub visibility: SymbolVisibility,
}

/// Pure AST parity surface extracted from one source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileParitySurface {
    pub language: AstLanguage,
    pub package_name: Option<String>,
    pub symbols: Vec<ParitySymbol>,
    pub re_exports: Vec<ReExportEntry>,
    pub imports: Vec<ImportDecl>,
}

/// Extract a pure, deterministic [`FileParitySurface`] for `source` in `lang`.
pub fn extract_file_parity_surface(
    source: &str,
    lang: AstLanguage,
) -> Result<FileParitySurface, AstError> {
    let tree = parse_in(source, lang)?;
    Ok(extract_file_parity_surface_from_tree(source, &tree, lang))
}

/// Extract a [`FileParitySurface`] reusing an already-parsed tree-sitter [`Tree`].
pub fn extract_file_parity_surface_from_tree(
    source: &str,
    tree: &Tree,
    lang: AstLanguage,
) -> FileParitySurface {
    let root = tree.root_node();
    let package_name = if lang == AstLanguage::Go {
        extract_go_package_name(root, source)
    } else {
        None
    };

    let imports = list_imports_from_root(root, source, lang);
    let re_exports = extract_re_exports_from_root(root, source, lang, &imports);

    let local_ts_exports: BTreeSet<String> = if matches!(
        lang,
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript
    ) {
        re_exports
            .iter()
            .filter(|r| r.source_module.is_empty() && !r.is_wildcard)
            .map(|r| r.source_symbol.clone())
            .collect()
    } else {
        BTreeSet::new()
    };

    let raw_symbols = collect_symbols_in(root, source, lang);
    let mut symbols = Vec::with_capacity(raw_symbols.len());

    for sym in raw_symbols {
        let item_node = find_item_node_in(root, source, &sym.name, lang);
        let sig_hash = item_node
            .and_then(|n| canonical_signature_in(n, source, lang))
            .map(|sig| hash_signature(&sig));

        let (is_public, visibility) = match lang {
            AstLanguage::Rust => {
                let vis = item_node
                    .map(|n| parse_rust_visibility(rust_visibility_text(n, source)))
                    .unwrap_or_else(|| {
                        if sym.is_public {
                            SymbolVisibility::Public
                        } else {
                            SymbolVisibility::Private
                        }
                    });
                (vis.is_public(), vis)
            }
            AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
                let promoted = sym.is_public || local_ts_exports.contains(&sym.name);
                let vis = if promoted {
                    SymbolVisibility::Public
                } else {
                    SymbolVisibility::Private
                };
                (promoted, vis)
            }
            _ => {
                let vis = if sym.is_public {
                    SymbolVisibility::Public
                } else {
                    SymbolVisibility::Private
                };
                (sym.is_public, vis)
            }
        };

        let public_contract_hash = if is_public { sig_hash.clone() } else { None };
        symbols.push(ParitySymbol {
            name: sym.name,
            kind: sym.kind,
            is_public,
            visibility,
            public_contract_hash,
            signature_hash: sig_hash,
        });
    }

    symbols.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.kind.as_str().cmp(b.kind.as_str()))
            .then_with(|| a.visibility.cmp(&b.visibility))
            .then_with(|| a.public_contract_hash.cmp(&b.public_contract_hash))
            .then_with(|| a.signature_hash.cmp(&b.signature_hash))
    });

    FileParitySurface {
        language: lang,
        package_name,
        symbols,
        re_exports,
        imports,
    }
}

fn extract_go_package_name(root: Node<'_>, source: &str) -> Option<String> {
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        if child.kind() == "package_clause" {
            let mut pc = child.walk();
            for sub in child.named_children(&mut pc) {
                if sub.kind() == "package_identifier" {
                    let name = node_text(sub, source).trim();
                    if !name.is_empty() {
                        return Some(name.to_string());
                    }
                }
            }
        }
    }
    None
}

fn extract_re_exports_from_root(
    root: Node<'_>,
    source: &str,
    lang: AstLanguage,
    imports: &[ImportDecl],
) -> Vec<ReExportEntry> {
    let mut set = BTreeSet::new();
    match lang {
        AstLanguage::Rust => {
            let mut cursor = root.walk();
            for child in root.named_children(&mut cursor) {
                if child.kind() != "use_declaration" {
                    continue;
                }
                let vis = parse_rust_visibility(rust_visibility_text(child, source));
                if !vis.is_public() {
                    continue;
                }
                let raw = node_text(child, source).trim();
                for entry in parse_rust_pub_use(raw, &vis) {
                    set.insert(entry);
                }
            }
        }
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            for decl in imports {
                if decl.kind != ImportDeclKind::ReExport {
                    continue;
                }
                for entry in parse_js_ts_reexport(&decl.raw) {
                    set.insert(entry);
                }
            }
        }
        AstLanguage::Python => {
            let mut dunder_all: BTreeSet<String> = BTreeSet::new();
            for decl in imports {
                if decl.kind == ImportDeclKind::ReExport {
                    for item in &decl.items {
                        let cleaned = item.trim();
                        if !cleaned.is_empty() && !cleaned.starts_with("__all__") {
                            dunder_all.insert(cleaned.to_string());
                        }
                    }
                }
            }
            for decl in imports {
                if decl.kind != ImportDeclKind::Import {
                    continue;
                }
                for entry in parse_python_reexport(&decl.raw, &dunder_all) {
                    set.insert(entry);
                }
            }
        }
        AstLanguage::Go | AstLanguage::GdScript => {}
    }
    set.into_iter().collect()
}

fn split_top_level_commas(input: &str) -> Vec<&str> {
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

fn expand_rust_use_tree(
    tree: &str,
    prefix: &str,
    vis: &SymbolVisibility,
    out: &mut Vec<ReExportEntry>,
) {
    let trimmed = tree.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return;
    }
    for item in split_top_level_commas(trimmed) {
        if let Some(open) = item.find('{')
            && item.ends_with('}')
        {
            let head = item[..open].trim().trim_end_matches(':').trim();
            let inner = &item[open + 1..item.len() - 1];
            let next_prefix = match (prefix.is_empty(), head.is_empty()) {
                (true, true) => String::new(),
                (true, false) => head.to_string(),
                (false, true) => prefix.to_string(),
                (false, false) => format!("{prefix}::{head}"),
            };
            expand_rust_use_tree(inner, &next_prefix, vis, out);
            continue;
        }
        let (path_part, alias_opt) = match item.rsplit_once(" as ") {
            Some((lhs, rhs)) => (lhs.trim(), Some(rhs.trim())),
            None => (item, None),
        };
        if alias_opt == Some("_") {
            continue;
        }
        let full = if prefix.is_empty() {
            path_part.to_string()
        } else if path_part == "self" {
            prefix.to_string()
        } else {
            format!("{prefix}::{path_part}")
        };
        let segs: Vec<&str> = full
            .split("::")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if segs.is_empty() {
            continue;
        }
        if segs.last() == Some(&"*") {
            let source_module = segs[..segs.len() - 1].join("::");
            out.push(ReExportEntry {
                source_module,
                source_symbol: "*".to_string(),
                exported_name: "*".to_string(),
                is_wildcard: true,
                visibility: vis.clone(),
            });
            continue;
        }
        let Some(&leaf) = segs.last() else {
            continue;
        };
        let source_module = if segs.len() > 1 {
            segs[..segs.len() - 1].join("::")
        } else {
            String::new()
        };
        let exported_name = alias_opt.unwrap_or(leaf).to_string();
        out.push(ReExportEntry {
            source_module,
            source_symbol: leaf.to_string(),
            exported_name,
            is_wildcard: false,
            visibility: vis.clone(),
        });
    }
}

fn parse_rust_pub_use(raw: &str, vis: &SymbolVisibility) -> Vec<ReExportEntry> {
    let body = raw.trim().trim_end_matches(';').trim();
    let Some(idx) = body.find("use ") else {
        return Vec::new();
    };
    let tree = body[idx + 4..].trim();
    let mut out = Vec::new();
    expand_rust_use_tree(tree, "", vis, &mut out);
    out
}

fn strip_quotes(raw: &str) -> String {
    raw.trim()
        .trim_matches(|c| c == '\'' || c == '"')
        .trim()
        .to_string()
}

fn parse_js_ts_reexport(raw: &str) -> Vec<ReExportEntry> {
    let trimmed = raw.trim().trim_end_matches(';').trim();
    let mut out = Vec::new();

    if let Some(after_star) = trimmed.strip_prefix("export *") {
        let rest = after_star.trim();
        if let Some((before_from, module_part)) = rest.rsplit_once("from") {
            let source_module = strip_quotes(module_part);
            let before_from = before_from.trim();
            if let Some(ns) = before_from.strip_prefix("as ") {
                let exported_name = ns.trim().to_string();
                if !exported_name.is_empty() {
                    out.push(ReExportEntry {
                        source_module,
                        source_symbol: "*".to_string(),
                        exported_name,
                        is_wildcard: false,
                        visibility: SymbolVisibility::Public,
                    });
                }
            } else {
                out.push(ReExportEntry {
                    source_module,
                    source_symbol: "*".to_string(),
                    exported_name: "*".to_string(),
                    is_wildcard: true,
                    visibility: SymbolVisibility::Public,
                });
            }
        }
        return out;
    }

    if let (Some(open), Some(close)) = (trimmed.find('{'), trimmed.find('}'))
        && open < close
    {
        let inner = &trimmed[open + 1..close];
        let after_brace = trimmed[close + 1..].trim();
        let source_module = after_brace
            .strip_prefix("from")
            .map(strip_quotes)
            .unwrap_or_default();

        for part in split_top_level_commas(inner) {
            let cleaned = part.strip_prefix("type ").unwrap_or(part).trim();
            if cleaned.is_empty() {
                continue;
            }
            let (src, exp) = match cleaned.rsplit_once(" as ") {
                Some((lhs, rhs)) => (lhs.trim(), rhs.trim()),
                None => (cleaned, cleaned),
            };
            if src.is_empty() || exp.is_empty() {
                continue;
            }
            out.push(ReExportEntry {
                source_module: source_module.clone(),
                source_symbol: src.to_string(),
                exported_name: exp.to_string(),
                is_wildcard: false,
                visibility: SymbolVisibility::Public,
            });
        }
    }
    out
}

fn parse_python_reexport(raw: &str, dunder_all: &BTreeSet<String>) -> Vec<ReExportEntry> {
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix("from ") else {
        return Vec::new();
    };
    let Some((module_part, names_part)) = rest.split_once(" import ") else {
        return Vec::new();
    };
    let module = module_part.trim();
    let is_relative = module.starts_with('.');
    let cleaned_names = names_part
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .trim();

    let mut out = Vec::new();
    for part in split_top_level_commas(cleaned_names) {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if p == "*" {
            if is_relative {
                out.push(ReExportEntry {
                    source_module: module.to_string(),
                    source_symbol: "*".to_string(),
                    exported_name: "*".to_string(),
                    is_wildcard: true,
                    visibility: SymbolVisibility::Public,
                });
            }
            continue;
        }
        let (src, exp) = match p.rsplit_once(" as ") {
            Some((lhs, rhs)) => (lhs.trim(), rhs.trim()),
            None => (p, p),
        };
        if src.is_empty() || exp.is_empty() || exp.starts_with('_') {
            continue;
        }
        if is_relative || dunder_all.contains(exp) {
            out.push(ReExportEntry {
                source_module: module.to_string(),
                source_symbol: src.to_string(),
                exported_name: exp.to_string(),
                is_wildcard: false,
                visibility: SymbolVisibility::Public,
            });
        }
    }
    out
}

// ------------------------------------------------------------------ JSON parity diff

/// Category of capability or schema narrowing detected between two JSON values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum JsonParityKind {
    MissingKey,
    TypeNarrowed,
    EnumNarrowed,
    RequiredAdded,
    ConstraintTightened,
}

impl JsonParityKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MissingKey => "missing_key",
            Self::TypeNarrowed => "type_narrowed",
            Self::EnumNarrowed => "enum_narrowed",
            Self::RequiredAdded => "required_added",
            Self::ConstraintTightened => "constraint_tightened",
        }
    }
}

/// Single deterministic JSON parity regression issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonParityIssue {
    pub path: String,
    pub kind: JsonParityKind,
    pub detail: String,
}

/// Result of comparing two JSON documents/schemas for capability & contract parity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JsonParityDiff {
    pub issues: Vec<JsonParityIssue>,
    pub before_key_count: usize,
    pub after_key_count: usize,
}

impl JsonParityDiff {
    pub fn is_clean(&self) -> bool {
        self.issues.is_empty()
    }
}

/// Parse two JSON strings and compare them for key, enum, type, or schema narrowing.
pub fn compare_json_str_parity(before: &str, after: &str) -> Result<JsonParityDiff, String> {
    let b_val: Value =
        serde_json::from_str(before).map_err(|e| format!("invalid before JSON: {e}"))?;
    let a_val: Value =
        serde_json::from_str(after).map_err(|e| format!("invalid after JSON: {e}"))?;
    Ok(compare_json_parity(&b_val, &a_val))
}

/// Compare two JSON values (plain config JSON or JSON Schema) for key removal,
/// type narrowing, enum narrowing, newly added `required` fields, or tightened
/// validation constraints.
pub fn compare_json_parity(before: &Value, after: &Value) -> JsonParityDiff {
    let before_key_count = count_json_keys(before);
    let after_key_count = count_json_keys(after);
    let mut issues = Vec::new();
    diff_json_value("$", before, after, &mut issues);
    issues.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.detail.cmp(&b.detail))
    });
    JsonParityDiff {
        issues,
        before_key_count,
        after_key_count,
    }
}

fn count_json_keys(val: &Value) -> usize {
    match val {
        Value::Object(map) => {
            let mut total = map.len();
            for v in map.values() {
                total = total.saturating_add(count_json_keys(v));
            }
            total
        }
        Value::Array(arr) => arr.iter().map(count_json_keys).sum(),
        _ => 0,
    }
}

fn json_value_kind(val: &Value) -> &'static str {
    match val {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                "integer"
            } else {
                "number"
            }
        }
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn json_types_compatible(before_kind: &str, after_kind: &str) -> bool {
    before_kind == after_kind || (before_kind == "integer" && after_kind == "number")
}

fn extract_schema_types(val: &Value) -> Option<BTreeSet<String>> {
    match val {
        Value::String(s) => {
            let mut set = BTreeSet::new();
            set.insert(s.clone());
            Some(set)
        }
        Value::Array(arr) => {
            let mut set = BTreeSet::new();
            for item in arr {
                let s = item.as_str()?;
                set.insert(s.to_string());
            }
            Some(set)
        }
        _ => None,
    }
}

fn schema_type_covered(before_ty: &str, after_types: &BTreeSet<String>) -> bool {
    if after_types.contains(before_ty) {
        return true;
    }
    before_ty == "integer" && after_types.contains("number")
}

fn is_schema_like_object(map: &serde_json::Map<String, Value>) -> bool {
    const SCHEMA_KEYS: &[&str] = &[
        "properties",
        "required",
        "enum",
        "const",
        "additionalProperties",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "minProperties",
        "maxProperties",
        "pattern",
        "$defs",
        "definitions",
        "anyOf",
        "oneOf",
        "allOf",
        "items",
        "prefixItems",
    ];
    SCHEMA_KEYS.iter().any(|k| map.contains_key(*k))
        || map
            .get("type")
            .and_then(extract_schema_types)
            .is_some_and(|ts| {
                !ts.is_empty()
                    && ts.iter().all(|t| {
                        matches!(
                            t.as_str(),
                            "string"
                                | "number"
                                | "integer"
                                | "boolean"
                                | "object"
                                | "array"
                                | "null"
                        )
                    })
            })
}

fn canonical_json(val: &Value) -> String {
    match val {
        Value::Object(map) => {
            let ordered: BTreeMap<&String, String> =
                map.iter().map(|(k, v)| (k, canonical_json(v))).collect();
            let pairs: Vec<String> = ordered
                .into_iter()
                .map(|(k, v)| format!("{k:?}:{v}"))
                .collect();
            format!("{{{}}}", pairs.join(","))
        }
        Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(canonical_json).collect();
            format!("[{}]", items.join(","))
        }
        other => other.to_string(),
    }
}

fn diff_schema_keywords(
    path: &str,
    b_map: &serde_json::Map<String, Value>,
    a_map: &serde_json::Map<String, Value>,
    issues: &mut Vec<JsonParityIssue>,
) {
    // 1. JSON Schema `type` narrowing
    if let Some(b_types) = b_map.get("type").and_then(extract_schema_types)
        && let Some(a_types) = a_map.get("type").and_then(extract_schema_types)
    {
        for b_ty in &b_types {
            if !schema_type_covered(b_ty, &a_types) {
                issues.push(JsonParityIssue {
                    path: format!("{path}.type"),
                    kind: JsonParityKind::TypeNarrowed,
                    detail: format!(
                        "schema type '{b_ty}' removed or narrowed (after: {:?})",
                        a_types
                    ),
                });
            }
        }
    }

    // 2. JSON Schema `enum` / `const` narrowing
    if let Some(Value::Array(b_enum)) = b_map.get("enum") {
        let b_set: BTreeSet<String> = b_enum.iter().map(canonical_json).collect();
        if let Some(Value::Array(a_enum)) = a_map.get("enum") {
            let a_set: BTreeSet<String> = a_enum.iter().map(canonical_json).collect();
            for item in b_set.difference(&a_set) {
                issues.push(JsonParityIssue {
                    path: format!("{path}.enum"),
                    kind: JsonParityKind::EnumNarrowed,
                    detail: format!("enum value {item} removed"),
                });
            }
        } else if let Some(a_const) = a_map.get("const") {
            let c_str = canonical_json(a_const);
            for item in &b_set {
                if item != &c_str {
                    issues.push(JsonParityIssue {
                        path: format!("{path}.enum"),
                        kind: JsonParityKind::EnumNarrowed,
                        detail: format!("enum narrowed to const {c_str}, dropping {item}"),
                    });
                }
            }
        }
    }
    if let Some(b_const) = b_map.get("const")
        && let Some(a_const) = a_map.get("const")
        && canonical_json(b_const) != canonical_json(a_const)
    {
        issues.push(JsonParityIssue {
            path: format!("{path}.const"),
            kind: JsonParityKind::EnumNarrowed,
            detail: format!(
                "const changed from {} to {}",
                canonical_json(b_const),
                canonical_json(a_const)
            ),
        });
    }

    // 3. Newly added `required` fields
    if let Some(Value::Array(a_req)) = a_map.get("required") {
        let b_req: BTreeSet<&str> = b_map
            .get("required")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        for item in a_req.iter().filter_map(|v| v.as_str()) {
            if !b_req.contains(item) {
                issues.push(JsonParityIssue {
                    path: format!("{path}.required.{item}"),
                    kind: JsonParityKind::RequiredAdded,
                    detail: format!("newly required field '{item}' added"),
                });
            }
        }
    }

    // 4. `additionalProperties` tightened (`true`/omitted -> `false` or schema object)
    let b_ap = b_map.get("additionalProperties");
    if let Some(a_ap) = a_map.get("additionalProperties") {
        let was_open = matches!(b_ap, None | Some(Value::Bool(true)));
        let now_closed = matches!(a_ap, Value::Bool(false) | Value::Object(_));
        if was_open && now_closed {
            issues.push(JsonParityIssue {
                path: format!("{path}.additionalProperties"),
                kind: JsonParityKind::ConstraintTightened,
                detail: "additionalProperties tightened from open to restricted".to_string(),
            });
        }
    }

    // 5. Numeric lower/upper bounds tightened
    for lower_key in [
        "minimum",
        "exclusiveMinimum",
        "minLength",
        "minItems",
        "minProperties",
    ] {
        if let Some(a_num) = a_map.get(lower_key).and_then(|v| v.as_f64()) {
            match b_map.get(lower_key).and_then(|v| v.as_f64()) {
                Some(b_num) if a_num > b_num => {
                    issues.push(JsonParityIssue {
                        path: format!("{path}.{lower_key}"),
                        kind: JsonParityKind::ConstraintTightened,
                        detail: format!("{lower_key} tightened from {b_num} to {a_num}"),
                    });
                }
                None => {
                    issues.push(JsonParityIssue {
                        path: format!("{path}.{lower_key}"),
                        kind: JsonParityKind::ConstraintTightened,
                        detail: format!("new lower bound {lower_key}={a_num} added"),
                    });
                }
                _ => {}
            }
        }
    }
    for upper_key in [
        "maximum",
        "exclusiveMaximum",
        "maxLength",
        "maxItems",
        "maxProperties",
    ] {
        if let Some(a_num) = a_map.get(upper_key).and_then(|v| v.as_f64()) {
            match b_map.get(upper_key).and_then(|v| v.as_f64()) {
                Some(b_num) if a_num < b_num => {
                    issues.push(JsonParityIssue {
                        path: format!("{path}.{upper_key}"),
                        kind: JsonParityKind::ConstraintTightened,
                        detail: format!("{upper_key} tightened from {b_num} to {a_num}"),
                    });
                }
                None => {
                    issues.push(JsonParityIssue {
                        path: format!("{path}.{upper_key}"),
                        kind: JsonParityKind::ConstraintTightened,
                        detail: format!("new upper bound {upper_key}={a_num} added"),
                    });
                }
                _ => {}
            }
        }
    }

    // 6. `pattern` added or changed
    if let Some(a_pat) = a_map.get("pattern").and_then(|v| v.as_str()) {
        match b_map.get("pattern").and_then(|v| v.as_str()) {
            None => issues.push(JsonParityIssue {
                path: format!("{path}.pattern"),
                kind: JsonParityKind::ConstraintTightened,
                detail: format!("new regex pattern '{a_pat}' added"),
            }),
            Some(b_pat) if b_pat != a_pat => issues.push(JsonParityIssue {
                path: format!("{path}.pattern"),
                kind: JsonParityKind::ConstraintTightened,
                detail: format!("pattern changed from '{b_pat}' to '{a_pat}'"),
            }),
            _ => {}
        }
    }

    // 7. Union branches (`anyOf` / `oneOf`) and positional tuple schemas (`prefixItems`)
    for union_key in ["anyOf", "oneOf"] {
        if let (Some(Value::Array(b_arr)), Some(Value::Array(a_arr))) =
            (b_map.get(union_key), a_map.get(union_key))
        {
            let a_set: BTreeSet<String> = a_arr.iter().map(canonical_json).collect();
            for (idx, b_branch) in b_arr.iter().enumerate() {
                if !a_set.contains(&canonical_json(b_branch)) {
                    issues.push(JsonParityIssue {
                        path: format!("{path}.{union_key}[{idx}]"),
                        kind: JsonParityKind::TypeNarrowed,
                        detail: format!("{union_key} branch {idx} removed or narrowed"),
                    });
                }
            }
        }
    }
    if let (Some(Value::Array(b_arr)), Some(Value::Array(a_arr))) =
        (b_map.get("prefixItems"), a_map.get("prefixItems"))
    {
        for (idx, b_item) in b_arr.iter().enumerate() {
            match a_arr.get(idx) {
                Some(a_item) => {
                    diff_json_value(
                        &format!("{path}.prefixItems[{idx}]"),
                        b_item,
                        a_item,
                        issues,
                    );
                }
                None => issues.push(JsonParityIssue {
                    path: format!("{path}.prefixItems[{idx}]"),
                    kind: JsonParityKind::MissingKey,
                    detail: format!("prefixItems[{idx}] removed"),
                }),
            }
        }
    }
}

fn diff_json_value(path: &str, before: &Value, after: &Value, issues: &mut Vec<JsonParityIssue>) {
    let b_kind = json_value_kind(before);
    let a_kind = json_value_kind(after);
    if !json_types_compatible(b_kind, a_kind) {
        issues.push(JsonParityIssue {
            path: path.to_string(),
            kind: JsonParityKind::TypeNarrowed,
            detail: format!("JSON value type changed from '{b_kind}' to '{a_kind}'"),
        });
        return;
    }

    if let (Value::Object(b_map), Value::Object(a_map)) = (before, after) {
        let schema_obj = is_schema_like_object(b_map) || is_schema_like_object(a_map);
        if schema_obj {
            diff_schema_keywords(path, b_map, a_map, issues);
        }

        for (key, b_child) in b_map {
            let child_path = format!("{path}.{key}");
            if schema_obj
                && matches!(
                    key.as_str(),
                    "type"
                        | "enum"
                        | "const"
                        | "required"
                        | "additionalProperties"
                        | "minimum"
                        | "maximum"
                        | "exclusiveMinimum"
                        | "exclusiveMaximum"
                        | "minLength"
                        | "maxLength"
                        | "minItems"
                        | "maxItems"
                        | "minProperties"
                        | "maxProperties"
                        | "pattern"
                        | "anyOf"
                        | "oneOf"
                        | "prefixItems"
                        | "description"
                        | "title"
                        | "default"
                        | "examples"
                )
            {
                continue;
            }
            match a_map.get(key) {
                None => issues.push(JsonParityIssue {
                    path: child_path,
                    kind: JsonParityKind::MissingKey,
                    detail: format!("key '{key}' removed"),
                }),
                Some(a_child) => diff_json_value(&child_path, b_child, a_child, issues),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_rust_symbols_visibility_and_nested_pub_use() {
        let src = r#"
pub use self::sub::{alpha, beta as beta_alias, nested::{gamma, *}};
pub(crate) use crate::internal::helper;

pub fn exposed(x: i32) -> i32 { x + 1 }
pub(crate) fn internal_api(x: i32) -> i32 { x }
fn private_fn(x: i32) -> i32 { x - 1 }
"#;
        let surface = extract_file_parity_surface(src, AstLanguage::Rust).unwrap();
        assert_eq!(surface.symbols.len(), 3);

        let exposed = surface
            .symbols
            .iter()
            .find(|s| s.name == "exposed")
            .unwrap();
        assert!(exposed.is_public);
        assert_eq!(exposed.visibility, SymbolVisibility::Public);
        assert!(exposed.public_contract_hash.is_some());

        let internal = surface
            .symbols
            .iter()
            .find(|s| s.name == "internal_api")
            .unwrap();
        assert!(internal.is_public);
        assert_eq!(
            internal.visibility,
            SymbolVisibility::Restricted("pub(crate)".to_string())
        );
        assert!(
            internal
                .visibility
                .is_narrowed_from(&SymbolVisibility::Public)
        );

        let priv_fn = surface
            .symbols
            .iter()
            .find(|s| s.name == "private_fn")
            .unwrap();
        assert!(!priv_fn.is_public);
        assert_eq!(priv_fn.visibility, SymbolVisibility::Private);
        assert!(priv_fn.public_contract_hash.is_none());
        assert!(priv_fn.signature_hash.is_some());

        assert!(surface.re_exports.iter().any(|r| {
            r.source_module == "self::sub"
                && r.source_symbol == "alpha"
                && r.exported_name == "alpha"
        }));
        assert!(surface.re_exports.iter().any(|r| {
            r.source_module == "self::sub"
                && r.source_symbol == "beta"
                && r.exported_name == "beta_alias"
        }));
        assert!(
            surface
                .re_exports
                .iter()
                .any(|r| { r.source_module == "self::sub::nested" && r.is_wildcard })
        );
        assert!(surface.re_exports.iter().any(|r| {
            r.source_module == "crate::internal"
                && r.exported_name == "helper"
                && r.visibility == SymbolVisibility::Restricted("pub(crate)".to_string())
        }));
    }

    #[test]
    fn extracts_ts_js_python_go_and_gdscript_surfaces() {
        let ts = r#"
export { foo, bar as baz } from './sub';
export * from './wild';
function localExported(x: number): number { return x; }
export { localExported };
"#;
        let ts_surf = extract_file_parity_surface(ts, AstLanguage::TypeScript).unwrap();
        let local = ts_surf
            .symbols
            .iter()
            .find(|s| s.name == "localExported")
            .unwrap();
        assert!(local.is_public);
        assert!(local.public_contract_hash.is_some());
        assert!(ts_surf.re_exports.iter().any(|r| {
            r.source_module == "./sub" && r.source_symbol == "bar" && r.exported_name == "baz"
        }));
        assert!(
            ts_surf
                .re_exports
                .iter()
                .any(|r| r.source_module == "./wild" && r.is_wildcard)
        );

        let py = r#"
from .worker import run_job, parse_cfg as load_cfg
__all__ = ["run_job", "load_cfg"]
def public_entry(x: int) -> int:
    return x
"#;
        let py_surf = extract_file_parity_surface(py, AstLanguage::Python).unwrap();
        assert!(py_surf.re_exports.iter().any(|r| {
            r.source_module == ".worker"
                && r.source_symbol == "parse_cfg"
                && r.exported_name == "load_cfg"
        }));

        let go = r#"
package scheduler

func Dispatch(id string) error { return nil }
func helper() {}
"#;
        let go_surf = extract_file_parity_surface(go, AstLanguage::Go).unwrap();
        assert_eq!(go_surf.package_name.as_deref(), Some("scheduler"));
        assert_eq!(go_surf.symbols.len(), 2);

        let gd = r#"
class_name Inventory
func add_item(id: int) -> void:
	pass
func _internal() -> void:
	pass
"#;
        let gd_surf = extract_file_parity_surface(gd, AstLanguage::GdScript).unwrap();
        assert!(
            gd_surf
                .symbols
                .iter()
                .any(|s| s.name == "add_item" && s.is_public)
        );
        assert!(
            gd_surf
                .symbols
                .iter()
                .any(|s| s.name == "_internal" && !s.is_public)
        );
    }

    #[test]
    fn detects_json_key_enum_type_required_and_constraint_narrowing() {
        let before = r#"{
            "type": "object",
            "additionalProperties": true,
            "required": ["id"],
            "properties": {
                "id": { "type": "string", "minLength": 1 },
                "mode": { "type": ["string", "null"], "enum": ["fast", "safe", "strict"] },
                "count": { "type": "integer", "maximum": 100 },
                "legacy": { "type": "boolean" }
            }
        }"#;
        let after = r#"{
            "type": "object",
            "additionalProperties": false,
            "required": ["id", "mode"],
            "properties": {
                "id": { "type": "string", "minLength": 5 },
                "mode": { "type": "string", "enum": ["fast", "safe"] },
                "count": { "type": "number", "maximum": 50 }
            }
        }"#;
        let diff = compare_json_str_parity(before, after).unwrap();
        assert!(!diff.is_clean());
        assert!(
            diff.issues
                .iter()
                .any(|i| i.kind == JsonParityKind::MissingKey && i.path == "$.properties.legacy")
        );
        assert!(
            diff.issues
                .iter()
                .any(|i| i.kind == JsonParityKind::TypeNarrowed
                    && i.path == "$.properties.mode.type")
        );
        assert!(
            diff.issues
                .iter()
                .any(|i| i.kind == JsonParityKind::EnumNarrowed
                    && i.path == "$.properties.mode.enum")
        );
        assert!(
            diff.issues
                .iter()
                .any(|i| i.kind == JsonParityKind::RequiredAdded && i.path == "$.required.mode")
        );
        assert!(diff.issues.iter().any(|i| {
            i.kind == JsonParityKind::ConstraintTightened && i.path == "$.additionalProperties"
        }));
        assert!(diff.issues.iter().any(|i| {
            i.kind == JsonParityKind::ConstraintTightened && i.path == "$.properties.id.minLength"
        }));
        assert!(diff.issues.iter().any(|i| {
            i.kind == JsonParityKind::ConstraintTightened && i.path == "$.properties.count.maximum"
        }));
        // Compatible widening integer -> number must NOT be flagged as TypeNarrowed!
        assert!(!diff.issues.iter().any(|i| {
            i.kind == JsonParityKind::TypeNarrowed && i.path == "$.properties.count.type"
        }));
    }
}
