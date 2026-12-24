//! Structural SRP metrics (params, statements, cyclomatic complexity, nesting, wrapper check).

use std::collections::HashSet;

use tree_sitter::Node;

use crate::symbol::AstLanguage;
use crate::treesitter::node_text;

use super::loc::{is_comment_kind, is_python_docstring};

fn is_bool_type_text(raw: &str, lang: AstLanguage) -> bool {
    let cleaned = raw.trim().trim_start_matches(':').trim();
    match lang {
        AstLanguage::TypeScript | AstLanguage::Tsx => {
            cleaned.split('|').any(|p| p.trim() == "boolean")
        }
        AstLanguage::JavaScript => false,
        AstLanguage::Python => cleaned.split('|').any(|p| p.trim() == "bool"),
        AstLanguage::Rust | AstLanguage::Go | AstLanguage::GdScript => cleaned == "bool",
    }
}

pub(super) fn collect_pattern_idents(node: Node<'_>, source: &str, out: &mut HashSet<String>) {
    match node.kind() {
        "identifier" => {
            let txt = node_text(node, source).trim();
            if !txt.is_empty() && txt != "_" {
                out.insert(txt.to_string());
            }
        }
        "field_identifier" | "type_identifier" | "scoped_identifier" => {}
        _ => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if !is_comment_kind(child.kind()) {
                    collect_pattern_idents(child, source, out);
                }
            }
        }
    }
}

fn has_bool_type(node: Node<'_>, source: &str, lang: AstLanguage) -> bool {
    node.child_by_field_name("type")
        .is_some_and(|t| is_bool_type_text(node_text(t, source), lang))
}

pub(super) fn extract_params(
    param_node: Option<Node<'_>>,
    single_param: Option<Node<'_>>,
    source: &str,
    lang: AstLanguage,
) -> (usize, usize, HashSet<String>) {
    let (mut count, mut bool_count, mut names) = (0usize, 0usize, HashSet::new());
    if let Some(sp) = single_param {
        let txt = node_text(sp, source).trim();
        if !txt.is_empty() && txt != "_" {
            names.insert(txt.to_string());
        }
        return (1, 0, names);
    }
    let Some(plist) = param_node else {
        return (0, 0, names);
    };
    let mut cursor = plist.walk();
    for p in plist.named_children(&mut cursor) {
        if is_comment_kind(p.kind()) {
            continue;
        }
        match lang {
            AstLanguage::Rust if p.kind() == "parameter" => {
                count += 1;
                if let Some(pat) = p.child_by_field_name("pattern") {
                    collect_pattern_idents(pat, source, &mut names);
                }
                bool_count += usize::from(has_bool_type(p, source, lang));
            }
            AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript
                if matches!(
                    p.kind(),
                    "required_parameter"
                        | "optional_parameter"
                        | "identifier"
                        | "assignment_pattern"
                        | "rest_pattern"
                        | "object_pattern"
                        | "array_pattern"
                ) =>
            {
                count += 1;
                let target = p
                    .child_by_field_name("pattern")
                    .or_else(|| p.child_by_field_name("left"))
                    .unwrap_or(p);
                collect_pattern_idents(target, source, &mut names);
                bool_count += usize::from(has_bool_type(p, source, lang));
            }
            AstLanguage::Python => {
                if p.kind() == "identifier" {
                    let txt = node_text(p, source).trim();
                    if !matches!(txt, "self" | "cls") {
                        count += 1;
                        names.insert(txt.to_string());
                    }
                } else if matches!(
                    p.kind(),
                    "typed_parameter"
                        | "default_parameter"
                        | "typed_default_parameter"
                        | "list_splat_pattern"
                        | "dictionary_splat_pattern"
                ) {
                    count += 1;
                    if let Some(nm) = p.child_by_field_name("name") {
                        collect_pattern_idents(nm, source, &mut names);
                    } else if let Some(first) = p.named_child(0)
                        && first.kind() == "identifier"
                    {
                        names.insert(node_text(first, source).trim().to_string());
                    }
                    bool_count += usize::from(has_bool_type(p, source, lang));
                }
            }
            AstLanguage::Go
                if matches!(
                    p.kind(),
                    "parameter_declaration" | "variadic_parameter_declaration"
                ) =>
            {
                let mut nc = p.walk();
                let pnames: Vec<String> = p
                    .children_by_field_name("name", &mut nc)
                    .map(|n| node_text(n, source).trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                let n = pnames.len().max(1);
                count += n;
                for pn in pnames {
                    if pn != "_" {
                        names.insert(pn);
                    }
                }
                if has_bool_type(p, source, lang) {
                    bool_count += n;
                }
            }
            AstLanguage::GdScript
                if matches!(
                    p.kind(),
                    "identifier"
                        | "typed_parameter"
                        | "default_parameter"
                        | "typed_default_parameter"
                ) =>
            {
                count += 1;
                if p.kind() == "identifier" {
                    names.insert(node_text(p, source).trim().to_string());
                } else if let Some(first) = p.named_child(0)
                    && first.kind() == "identifier"
                {
                    names.insert(node_text(first, source).trim().to_string());
                }
                bool_count += usize::from(has_bool_type(p, source, lang));
            }
            _ => {}
        }
    }
    (count, bool_count, names)
}

pub(super) fn is_nested_fn_decl(kind: &str) -> bool {
    matches!(
        kind,
        "function_item"
            | "function_declaration"
            | "generator_function_declaration"
            | "function_definition"
            | "class_definition"
            | "class_declaration"
            | "impl_item"
    )
}

fn is_block_kind(kind: &str) -> bool {
    matches!(
        kind,
        "block" | "statement_block" | "statement_list" | "body"
    )
}

pub(super) fn count_statements(body: Node<'_>, lang: AstLanguage) -> usize {
    if !is_block_kind(body.kind()) {
        return usize::from(!is_comment_kind(body.kind()));
    }
    let mut total = 0usize;
    count_statements_inner(body, lang, &mut total);
    total
}

fn count_statements_inner(block: Node<'_>, lang: AstLanguage, total: &mut usize) {
    let mut cursor = block.walk();
    let mut seen_first = false;
    for child in block.named_children(&mut cursor) {
        let kind = child.kind();
        if is_comment_kind(kind) || is_nested_fn_decl(kind) {
            continue;
        }
        if lang == AstLanguage::Python && is_python_docstring(child, block.kind(), !seen_first) {
            seen_first = true;
            continue;
        }
        seen_first = true;
        if matches!(kind, "block" | "statement_block" | "statement_list") {
            count_statements_inner(child, lang, total);
            continue;
        }
        *total += 1;
        let mut sc = child.walk();
        for sub in child.named_children(&mut sc) {
            if is_block_kind(sub.kind()) {
                count_statements_inner(sub, lang, total);
            } else if matches!(
                sub.kind(),
                "else_clause"
                    | "elif_clause"
                    | "elif_statement"
                    | "except_clause"
                    | "finally_clause"
                    | "catch_clause"
                    | "switch_case"
                    | "switch_default"
                    | "expression_case"
                    | "type_case"
                    | "default_case"
                    | "match_arm"
            ) {
                let mut ec = sub.walk();
                for inner in sub.named_children(&mut ec) {
                    if is_block_kind(inner.kind()) {
                        count_statements_inner(inner, lang, total);
                    }
                }
            }
        }
    }
}

fn is_short_circuit_op(node: Node<'_>, source: &str) -> bool {
    if let Some(op) = node.child_by_field_name("operator") {
        return matches!(
            node_text(op, source).trim(),
            "&&" | "||" | "??" | "and" | "or"
        );
    }
    let mut cursor = node.walk();
    node.children(&mut cursor).any(|c| {
        !c.is_named()
            && matches!(
                node_text(c, source).trim(),
                "&&" | "||" | "??" | "and" | "or"
            )
    })
}

pub(super) fn collect_complexity(
    node: Node<'_>,
    source: &str,
    lang: AstLanguage,
    depth: usize,
    cyclomatic: &mut usize,
    max_nesting: &mut usize,
) {
    let kind = node.kind();
    if is_comment_kind(kind) || is_nested_fn_decl(kind) {
        return;
    }
    let (is_decision, is_nesting) = match lang {
        AstLanguage::Rust => (
            matches!(
                kind,
                "if_expression"
                    | "while_expression"
                    | "for_expression"
                    | "loop_expression"
                    | "match_arm"
            ) || (kind == "binary_expression" && is_short_circuit_op(node, source)),
            matches!(
                kind,
                "if_expression"
                    | "while_expression"
                    | "for_expression"
                    | "loop_expression"
                    | "match_expression"
            ),
        ),
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => (
            matches!(
                kind,
                "if_statement"
                    | "for_statement"
                    | "for_in_statement"
                    | "while_statement"
                    | "do_statement"
                    | "switch_case"
                    | "catch_clause"
                    | "ternary_expression"
            ) || (kind == "binary_expression" && is_short_circuit_op(node, source)),
            matches!(
                kind,
                "if_statement"
                    | "for_statement"
                    | "for_in_statement"
                    | "while_statement"
                    | "do_statement"
                    | "switch_statement"
                    | "try_statement"
            ),
        ),
        AstLanguage::Python => (
            matches!(
                kind,
                "if_statement"
                    | "elif_clause"
                    | "for_statement"
                    | "while_statement"
                    | "except_clause"
                    | "conditional_expression"
                    | "if_clause"
                    | "for_in_clause"
                    | "case_clause"
                    | "boolean_operator"
            ),
            matches!(
                kind,
                "if_statement"
                    | "for_statement"
                    | "while_statement"
                    | "with_statement"
                    | "try_statement"
                    | "match_statement"
            ),
        ),
        AstLanguage::Go => (
            matches!(
                kind,
                "if_statement"
                    | "for_statement"
                    | "expression_case"
                    | "type_case"
                    | "communication_case"
            ) || (kind == "binary_expression" && is_short_circuit_op(node, source)),
            matches!(
                kind,
                "if_statement"
                    | "for_statement"
                    | "expression_switch_statement"
                    | "type_switch_statement"
                    | "select_statement"
            ),
        ),
        AstLanguage::GdScript => (
            matches!(
                kind,
                "if_statement"
                    | "elif_clause"
                    | "elif_statement"
                    | "for_statement"
                    | "while_statement"
                    | "pattern_section"
                    | "conditional_expression"
            ) || (kind == "binary_operator" && is_short_circuit_op(node, source)),
            matches!(
                kind,
                "if_statement" | "for_statement" | "while_statement" | "match_statement"
            ),
        ),
    };
    if is_decision {
        *cyclomatic += 1;
    }
    let is_else_if = matches!(kind, "if_expression" | "if_statement")
        && node
            .parent()
            .is_some_and(|p| matches!(p.kind(), "else_clause" | "if_statement"));
    let next_depth = if is_nesting && !is_else_if {
        let d = depth + 1;
        *max_nesting = (*max_nesting).max(d);
        d
    } else {
        depth
    };
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_complexity(child, source, lang, next_depth, cyclomatic, max_nesting);
    }
}

fn is_pure_callee_chain(node: Node<'_>, lang: AstLanguage) -> bool {
    match node.kind() {
        "identifier" | "self" | "this" | "super" | "scoped_identifier" => true,
        "field_expression" if lang == AstLanguage::Rust => node
            .child_by_field_name("value")
            .is_some_and(|v| is_pure_callee_chain(v, lang)),
        "member_expression"
            if matches!(
                lang,
                AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript
            ) =>
        {
            node.child_by_field_name("object")
                .is_some_and(|o| is_pure_callee_chain(o, lang))
        }
        "attribute" if lang == AstLanguage::Python => node
            .child_by_field_name("object")
            .is_some_and(|o| is_pure_callee_chain(o, lang)),
        "selector_expression" if lang == AstLanguage::Go => node
            .child_by_field_name("operand")
            .is_some_and(|o| is_pure_callee_chain(o, lang)),
        _ => false,
    }
}

fn unwrap_single_expr<'t>(mut stmt: Node<'t>) -> Node<'t> {
    while matches!(
        stmt.kind(),
        "expression_statement" | "return_statement" | "return_expression" | "expression_list"
    ) {
        let mut c = stmt.walk();
        let inner: Vec<Node<'t>> = stmt
            .named_children(&mut c)
            .filter(|n| !is_comment_kind(n.kind()))
            .collect();
        if inner.len() == 1 {
            stmt = inner[0];
        } else {
            break;
        }
    }
    stmt
}

fn check_call_args(
    args_node: Option<Node<'_>>,
    source: &str,
    params: &HashSet<String>,
    is_method: bool,
) -> bool {
    let Some(args) = args_node else {
        return params.is_empty();
    };
    let mut cursor = args.walk();
    let items: Vec<Node<'_>> = args
        .named_children(&mut cursor)
        .filter(|n| !is_comment_kind(n.kind()))
        .collect();
    if items.len() != params.len() {
        return false;
    }
    items.into_iter().all(|arg| {
        if arg.kind() != "identifier" {
            return false;
        }
        let name = node_text(arg, source).trim();
        params.contains(name) || (is_method && matches!(name, "self" | "this"))
    })
}

pub(super) fn detect_pass_through_wrapper(
    body: Node<'_>,
    source: &str,
    lang: AstLanguage,
    params: &HashSet<String>,
    is_method: bool,
) -> bool {
    let mut single_stmt = body;
    while is_block_kind(single_stmt.kind()) {
        let mut cursor = single_stmt.walk();
        let mut stmts = Vec::new();
        let mut seen_first = false;
        for child in single_stmt.named_children(&mut cursor) {
            if is_comment_kind(child.kind()) {
                continue;
            }
            let skip_doc = lang == AstLanguage::Python
                && is_python_docstring(child, single_stmt.kind(), !seen_first);
            seen_first = true;
            if !skip_doc {
                stmts.push(child);
            }
        }
        if stmts.len() != 1 {
            return false;
        }
        single_stmt = stmts[0];
    }

    let expr = unwrap_single_expr(single_stmt);
    if lang == AstLanguage::GdScript && expr.kind() == "attribute" {
        let mut c = expr.walk();
        let children: Vec<Node<'_>> = expr
            .named_children(&mut c)
            .filter(|n| !is_comment_kind(n.kind()))
            .collect();
        return children.last().is_some_and(|last| {
            last.kind() == "attribute_call"
                && children[..children.len() - 1]
                    .iter()
                    .all(|n| matches!(n.kind(), "identifier" | "self"))
                && check_call_args(
                    last.child_by_field_name("arguments"),
                    source,
                    params,
                    is_method,
                )
        });
    }
    if !matches!(expr.kind(), "call_expression" | "call") {
        return false;
    }
    let func_opt = expr.child_by_field_name("function").or_else(|| {
        if lang == AstLanguage::GdScript && expr.kind() == "call" {
            expr.named_child(0)
        } else {
            None
        }
    });
    let Some(func) = func_opt else {
        return false;
    };
    if !is_pure_callee_chain(func, lang) {
        return false;
    }
    if is_zero_arg_default_or_conversion(func, source, lang, params) {
        return false;
    }
    let args_node = expr
        .child_by_field_name("arguments")
        .or_else(|| expr.child_by_field_name("args"));
    check_call_args(args_node, source, params, is_method)
}

fn is_zero_arg_default_or_conversion(
    func: Node<'_>,
    source: &str,
    lang: AstLanguage,
    params: &HashSet<String>,
) -> bool {
    if !params.is_empty() || lang != AstLanguage::Rust {
        return false;
    }
    if func.kind() == "scoped_identifier" {
        let compact: String = node_text(func, source)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        return compact == "Self::default";
    }
    if func.kind() == "field_expression" {
        let is_conv = func.child_by_field_name("field").is_some_and(|f| {
            matches!(
                node_text(f, source).trim(),
                "into" | "to_string" | "to_owned"
            )
        });
        let is_const_or_path = func
            .child_by_field_name("value")
            .is_some_and(|v| matches!(v.kind(), "identifier" | "scoped_identifier"));
        return is_conv && is_const_or_path;
    }
    false
}
