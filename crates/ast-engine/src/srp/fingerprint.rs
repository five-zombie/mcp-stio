//! AST normalization and 128-bit SimHash near-duplicate fingerprinting.

use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};
use tree_sitter::Node;

use crate::symbol::AstLanguage;
use crate::treesitter::node_text;

use super::loc::{is_comment_kind, is_python_docstring};
use super::metrics::{collect_pattern_idents, is_nested_fn_decl};

pub(super) fn collect_local_bindings(
    node: Node<'_>,
    source: &str,
    lang: AstLanguage,
    locals: &mut HashSet<String>,
) {
    let kind = node.kind();
    if is_comment_kind(kind) || is_nested_fn_decl(kind) {
        return;
    }
    match (lang, kind) {
        (AstLanguage::Rust, "let_declaration" | "for_expression") => {
            if let Some(p) = node.child_by_field_name("pattern") {
                collect_pattern_idents(p, source, locals);
            }
        }
        (AstLanguage::Rust, "closure_expression") => {
            if let Some(ps) = node.child_by_field_name("parameters") {
                collect_pattern_idents(ps, source, locals);
            }
        }
        (
            AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript,
            "variable_declarator",
        ) => {
            if let Some(n) = node.child_by_field_name("name") {
                collect_pattern_idents(n, source, locals);
            }
        }
        (
            AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript,
            "for_in_statement",
        ) => {
            if let Some(l) = node.child_by_field_name("left") {
                collect_pattern_idents(l, source, locals);
            }
        }
        (AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript, "catch_clause") => {
            if let Some(p) = node.child_by_field_name("parameter") {
                collect_pattern_idents(p, source, locals);
            }
        }
        (AstLanguage::Python, "assignment" | "for_statement") => {
            if let Some(left) = node.child_by_field_name("left")
                && matches!(left.kind(), "identifier" | "pattern_list" | "tuple_pattern")
            {
                collect_pattern_idents(left, source, locals);
            }
        }
        (AstLanguage::Go, "short_var_declaration" | "range_clause") => {
            if let Some(l) = node.child_by_field_name("left") {
                collect_pattern_idents(l, source, locals);
            }
        }
        (AstLanguage::Go, "var_spec") => {
            let mut nc = node.walk();
            for n in node.children_by_field_name("name", &mut nc) {
                let txt = node_text(n, source).trim();
                if !txt.is_empty() && txt != "_" {
                    locals.insert(txt.to_string());
                }
            }
        }
        (AstLanguage::GdScript, "variable_statement") => {
            if let Some(n) = node.child_by_field_name("name") {
                locals.insert(node_text(n, source).trim().to_string());
            }
        }
        (AstLanguage::GdScript, "for_statement") => {
            if let Some(l) = node.child_by_field_name("left") {
                collect_pattern_idents(l, source, locals);
            }
        }
        _ => {}
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_local_bindings(child, source, lang, locals);
    }
}

fn is_preserved_ident(node: Node<'_>, lang: AstLanguage) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let is_field = |field: &str| {
        parent
            .child_by_field_name(field)
            .is_some_and(|n| n.id() == node.id())
    };
    if ["function", "field", "property", "attribute", "macro"]
        .into_iter()
        .any(is_field)
    {
        return true;
    }
    match lang {
        AstLanguage::Rust => {
            matches!(
                parent.kind(),
                "scoped_identifier" | "type_identifier" | "macro_invocation"
            )
        }
        AstLanguage::Go => matches!(parent.kind(), "qualified_type" | "field_identifier"),
        _ => false,
    }
}

pub(super) fn normalize_tokens<'t>(
    node: Node<'t>,
    source: &str,
    lang: AstLanguage,
    locals: &HashSet<String>,
    norm_map: &mut HashMap<String, String>,
    out: &mut Vec<(&'t str, String)>,
) {
    let kind = node.kind();
    if is_comment_kind(kind) {
        return;
    }
    if matches!(
        kind,
        "string_literal"
            | "raw_string_literal"
            | "char_literal"
            | "byte_string_literal"
            | "string"
            | "template_string"
            | "interpreted_string_literal"
            | "rune_literal"
    ) {
        out.push((kind, "$STR".to_string()));
        return;
    }
    if matches!(
        kind,
        "integer_literal"
            | "float_literal"
            | "number"
            | "integer"
            | "float"
            | "int_literal"
            | "imaginary_literal"
    ) {
        out.push((kind, "$NUM".to_string()));
        return;
    }
    if node.child_count() == 0 {
        let txt = node_text(node, source).trim();
        if txt.is_empty() || matches!(txt, "(" | ")" | "{" | "}" | "[" | "]" | "," | ";") {
            return;
        }
        let is_gd_local_name = lang == AstLanguage::GdScript
            && kind == "name"
            && node.parent().is_some_and(|p| {
                p.kind() == "variable_statement"
                    && p.child_by_field_name("name")
                        .is_some_and(|n| n.id() == node.id())
            });
        if (kind == "identifier" || is_gd_local_name)
            && !is_preserved_ident(node, lang)
            && locals.contains(txt)
        {
            let next_id = norm_map.len();
            let sym = norm_map
                .entry(txt.to_string())
                .or_insert_with(|| format!("$v{next_id}"))
                .clone();
            out.push((kind, sym));
            return;
        }
        out.push((kind, txt.to_string()));
        return;
    }
    if lang == AstLanguage::Python && matches!(kind, "module" | "block") {
        let mut cursor = node.walk();
        let mut seen_first = false;
        for child in node.children(&mut cursor) {
            if is_comment_kind(child.kind()) {
                continue;
            }
            if child.is_named() {
                let skip_doc = is_python_docstring(child, kind, !seen_first);
                seen_first = true;
                if skip_doc {
                    continue;
                }
            }
            normalize_tokens(child, source, lang, locals, norm_map, out);
        }
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        normalize_tokens(child, source, lang, locals, norm_map, out);
    }
}

pub(super) fn compute_simhash_128(tokens: &[(&str, String)], ngram_size: usize) -> [u8; 16] {
    let mut shingles = HashSet::new();
    let push_shingle = |win: &[(&str, String)], set: &mut HashSet<String>| {
        let s = win
            .iter()
            .map(|(k, t)| format!("{k}:{t}"))
            .collect::<Vec<_>>()
            .join("\x1f");
        set.insert(s);
    };
    if tokens.len() < ngram_size {
        push_shingle(tokens, &mut shingles);
    } else {
        for win in tokens.windows(ngram_size) {
            push_shingle(win, &mut shingles);
        }
    }

    let mut acc = [0i32; 128];
    for shingle in shingles {
        let digest = Sha256::digest(shingle.as_bytes());
        for (byte_idx, &byte) in digest.iter().take(16).enumerate() {
            for bit in 0..8 {
                let idx = byte_idx * 8 + bit;
                acc[idx] += if ((byte >> bit) & 1) == 1 { 1 } else { -1 };
            }
        }
    }

    let mut out = [0u8; 16];
    for (idx, &sum) in acc.iter().enumerate() {
        if sum >= 0 {
            out[idx / 8] |= 1u8 << (idx % 8);
        }
    }
    out
}
