//! Multi-language function and method candidate collection for SRP analysis.

use tree_sitter::Node;

use crate::symbol::{AstLanguage, Range};
use crate::treesitter::{
    go_is_exported, go_receiver_type, node_text, node_text_opt, range_of, rust_has_visibility,
    ts_member_is_private,
};

use super::loc::{is_comment_kind, is_rust_test_attr};

const PYTHON_IGNORED_DUNDERS: &[&str] = &[
    "__repr__",
    "__str__",
    "__eq__",
    "__ne__",
    "__lt__",
    "__le__",
    "__gt__",
    "__ge__",
    "__hash__",
    "__len__",
    "__bool__",
    "__format__",
    "__sizeof__",
    "__fspath__",
];

pub(super) struct FnCandidate<'t> {
    pub(super) outer_range: Range,
    pub(super) name: String,
    pub(super) is_method: bool,
    pub(super) is_public: bool,
    pub(super) param_node: Option<Node<'t>>,
    pub(super) single_param: Option<Node<'t>>,
    pub(super) body: Option<Node<'t>>,
}

impl<'t> FnCandidate<'t> {
    fn from_node(
        node: Node<'t>,
        outer_range: Range,
        name: String,
        is_method: bool,
        is_public: bool,
    ) -> Self {
        Self {
            outer_range,
            name,
            is_method,
            is_public,
            param_node: node.child_by_field_name("parameters"),
            single_param: node.child_by_field_name("parameter"),
            body: node.child_by_field_name("body"),
        }
    }
}

pub(super) fn collect_fn_candidates<'t>(
    root: Node<'t>,
    source: &str,
    lang: AstLanguage,
    out: &mut Vec<FnCandidate<'t>>,
) {
    match lang {
        AstLanguage::Rust => collect_rust_fns(root, source, out),
        AstLanguage::TypeScript | AstLanguage::Tsx | AstLanguage::JavaScript => {
            collect_ts_js_fns(root, source, out);
        }
        AstLanguage::Python => collect_py_fns(root, source, out),
        AstLanguage::Go => collect_go_fns(root, source, out),
        AstLanguage::GdScript => collect_gd_fns(root, source, out),
    }
}

fn visit_rust_items<'t, F>(container: Node<'t>, source: &str, mut f: F)
where
    F: FnMut(Node<'t>),
{
    let mut pending_test = false;
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        if is_comment_kind(child.kind()) {
            continue;
        }
        if child.kind() == "attribute_item" {
            pending_test |= is_rust_test_attr(node_text(child, source));
            continue;
        }
        let skip = pending_test;
        pending_test = false;
        if !skip {
            f(child);
        }
    }
}

fn collect_rust_fns<'t>(container: Node<'t>, source: &str, out: &mut Vec<FnCandidate<'t>>) {
    visit_rust_items(container, source, |child| match child.kind() {
        "function_item" => {
            if let Some(name) = node_text_opt(child, source, "name") {
                out.push(FnCandidate::from_node(
                    child,
                    range_of(child),
                    name,
                    false,
                    rust_has_visibility(child),
                ));
            }
        }
        "impl_item" if child.child_by_field_name("trait").is_none() => {
            let qualifier = node_text_opt(child, source, "type");
            if let Some(body) = child.child_by_field_name("body") {
                visit_rust_items(body, source, |item| {
                    if item.kind() == "function_item"
                        && let Some(mname) = node_text_opt(item, source, "name")
                    {
                        let name = match &qualifier {
                            Some(q) => format!("{q}::{mname}"),
                            None => mname,
                        };
                        out.push(FnCandidate::from_node(
                            item,
                            range_of(item),
                            name,
                            true,
                            rust_has_visibility(item),
                        ));
                    }
                });
            }
        }
        "mod_item" => {
            if let Some(body) = child.child_by_field_name("body") {
                collect_rust_fns(body, source, out);
            }
        }
        _ => {}
    });
}

fn collect_ts_js_fns<'t>(root: Node<'t>, source: &str, out: &mut Vec<FnCandidate<'t>>) {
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
                    out.push(FnCandidate::from_node(
                        decl,
                        outer_range,
                        name,
                        false,
                        exported,
                    ));
                }
            }
            "class_declaration" | "abstract_class_declaration" => {
                let Some(cname) = node_text_opt(decl, source, "name") else {
                    continue;
                };
                if let Some(body) = decl.child_by_field_name("body") {
                    let mut bc = body.walk();
                    for m in body.named_children(&mut bc) {
                        if m.kind() == "method_definition"
                            && let Some(mname) = node_text_opt(m, source, "name")
                        {
                            out.push(FnCandidate::from_node(
                                m,
                                range_of(m),
                                format!("{cname}::{mname}"),
                                true,
                                exported && !ts_member_is_private(m, source),
                            ));
                        }
                    }
                }
            }
            "lexical_declaration" | "variable_declaration" => {
                let mut dc = decl.walk();
                let decls: Vec<Node<'t>> = decl
                    .named_children(&mut dc)
                    .filter(|c| c.kind() == "variable_declarator")
                    .collect();
                let single = decls.len() == 1;
                for d in decls {
                    let Some(val) = d.child_by_field_name("value") else {
                        continue;
                    };
                    if matches!(
                        val.kind(),
                        "arrow_function" | "function_expression" | "generator_function"
                    ) && let Some(name) = node_text_opt(d, source, "name")
                    {
                        let r = if single { outer_range } else { range_of(d) };
                        out.push(FnCandidate::from_node(val, r, name, false, exported));
                    }
                }
            }
            _ => {}
        }
    }
}

fn unwrap_py_decorated<'t>(node: Node<'t>) -> Option<Node<'t>> {
    if node.kind() == "decorated_definition" {
        node.child_by_field_name("definition")
    } else {
        Some(node)
    }
}

fn collect_py_fns<'t>(root: Node<'t>, source: &str, out: &mut Vec<FnCandidate<'t>>) {
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        let Some(decl) = unwrap_py_decorated(child) else {
            continue;
        };
        match decl.kind() {
            "function_definition" => {
                if let Some(name) = node_text_opt(decl, source, "name") {
                    let is_pub = !name.starts_with('_');
                    out.push(FnCandidate::from_node(
                        decl,
                        range_of(child),
                        name,
                        false,
                        is_pub,
                    ));
                }
            }
            "class_definition" => {
                let Some(cname) = node_text_opt(decl, source, "name") else {
                    continue;
                };
                let c_pub = !cname.starts_with('_');
                if let Some(body) = decl.child_by_field_name("body") {
                    let mut bc = body.walk();
                    for m_outer in body.named_children(&mut bc) {
                        let Some(m) = unwrap_py_decorated(m_outer) else {
                            continue;
                        };
                        if m.kind() != "function_definition" {
                            continue;
                        }
                        let Some(mname) = node_text_opt(m, source, "name") else {
                            continue;
                        };
                        if !PYTHON_IGNORED_DUNDERS.contains(&mname.as_str()) {
                            out.push(FnCandidate::from_node(
                                m,
                                range_of(m_outer),
                                format!("{cname}::{mname}"),
                                true,
                                c_pub && !mname.starts_with('_'),
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_go_fns<'t>(root: Node<'t>, source: &str, out: &mut Vec<FnCandidate<'t>>) {
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "function_declaration" => {
                if let Some(name) = node_text_opt(child, source, "name") {
                    let is_pub = go_is_exported(&name);
                    out.push(FnCandidate::from_node(
                        child,
                        range_of(child),
                        name,
                        false,
                        is_pub,
                    ));
                }
            }
            "method_declaration" => {
                if let Some(mname) = node_text_opt(child, source, "name") {
                    let recv = go_receiver_type(child, source);
                    let recv_pub = recv.as_deref().is_none_or(go_is_exported);
                    let name = recv
                        .as_ref()
                        .map_or_else(|| mname.clone(), |r| format!("{r}::{mname}"));
                    out.push(FnCandidate::from_node(
                        child,
                        range_of(child),
                        name,
                        true,
                        recv_pub && go_is_exported(&mname),
                    ));
                }
            }
            _ => {}
        }
    }
}

fn collect_gd_fns<'t>(root: Node<'t>, source: &str, out: &mut Vec<FnCandidate<'t>>) {
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "function_definition" => {
                if let Some(name) = node_text_opt(child, source, "name") {
                    let is_pub = !name.starts_with('_');
                    out.push(FnCandidate::from_node(
                        child,
                        range_of(child),
                        name,
                        false,
                        is_pub,
                    ));
                }
            }
            "constructor_definition" => {
                out.push(FnCandidate::from_node(
                    child,
                    range_of(child),
                    "_init".to_string(),
                    false,
                    false,
                ));
            }
            "class_definition" => {
                let Some(cname) = node_text_opt(child, source, "name") else {
                    continue;
                };
                let c_pub = !cname.starts_with('_');
                if let Some(body) = child.child_by_field_name("body") {
                    let mut bc = body.walk();
                    for m in body.named_children(&mut bc) {
                        if m.kind() == "function_definition"
                            && let Some(mname) = node_text_opt(m, source, "name")
                        {
                            out.push(FnCandidate::from_node(
                                m,
                                range_of(m),
                                format!("{cname}::{mname}"),
                                true,
                                c_pub && !mname.starts_with('_'),
                            ));
                        } else if m.kind() == "constructor_definition" {
                            out.push(FnCandidate::from_node(
                                m,
                                range_of(m),
                                format!("{cname}::_init"),
                                true,
                                false,
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
    }
}
