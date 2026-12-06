//! Public signature canonicalization + hashing (D24 #3).
//!
//! The canonical form intentionally includes **only** the public surface:
//! `pub` visibility, name, parameters (types only — parameter names are
//! ignored), return type, generics, and `pub` fields of structs / enum
//! variants / trait methods. Function bodies and private fields are excluded,
//! so internal refactors do not affect the hash.

use sha2::{Digest, Sha256};
use tree_sitter::Node;

use crate::symbol::AstLanguage;

/// Hex-encoded SHA-256 hash of a canonical string.
pub fn hash_signature(canonical: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    hex::encode(hasher.finalize())
}

fn norm(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn text_of(node: Node<'_>, source: &str) -> String {
    source.get(node.byte_range()).map(norm).unwrap_or_default()
}

fn name_of(node: Node<'_>, source: &str) -> String {
    node.child_by_field_name("name")
        .map(|n| text_of(n, source))
        .unwrap_or_default()
}

fn generics_of(node: Node<'_>, source: &str) -> String {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .find(|c| c.kind() == "type_parameters")
        .map(|c| format!(" {}", text_of(c, source)))
        .unwrap_or_default()
}

fn params_of(node: Node<'_>, source: &str) -> String {
    let Some(params) = node.child_by_field_name("parameters") else {
        return String::new();
    };
    let mut parts = Vec::new();
    let mut cursor = params.walk();
    for p in params.named_children(&mut cursor) {
        match p.kind() {
            "self_parameter" => parts.push(text_of(p, source)),
            "parameter" => {
                if let Some(t) = p.child_by_field_name("type") {
                    parts.push(text_of(t, source));
                }
            }
            _ => parts.push(text_of(p, source)),
        }
    }
    parts.join(", ")
}

fn return_of(node: Node<'_>, source: &str) -> String {
    node.child_by_field_name("return_type")
        .map(|n| text_of(n, source))
        .unwrap_or_else(|| "()".to_string())
}

fn fn_signature(node: Node<'_>, source: &str) -> String {
    format!(
        "fn {}{}({}) -> {}",
        name_of(node, source),
        generics_of(node, source),
        params_of(node, source),
        return_of(node, source)
    )
}

fn type_of(node: Node<'_>, source: &str) -> String {
    node.child_by_field_name("type")
        .map(|t| text_of(t, source))
        .unwrap_or_default()
}

fn struct_signature(node: Node<'_>, source: &str) -> String {
    let mut fields = Vec::new();
    if let Some(body) = node.child_by_field_name("body") {
        let mut cursor = body.walk();
        match body.kind() {
            // Tuple struct: `struct S(pub i32, bool)`. The grammar does not wrap
            // each field in a node; `visibility_modifier` and `type` are adjacent
            // siblings, so a `pub` marker "sticks" to the type that follows it.
            "ordered_field_declaration_list" => {
                let mut is_public = false;
                for child in body.named_children(&mut cursor) {
                    match child.kind() {
                        "visibility_modifier" => is_public = true,
                        "attribute_item" => {}
                        _ => {
                            if is_public {
                                fields.push(text_of(child, source));
                            }
                            is_public = false;
                        }
                    }
                }
            }
            // Named struct: only `pub` fields are part of the public contract.
            _ => {
                for field in body.named_children(&mut cursor) {
                    if field.kind() == "field_declaration" && has_visibility(field) {
                        fields.push(format!(
                            "{}: {}",
                            name_of(field, source),
                            type_of(field, source)
                        ));
                    }
                }
            }
        }
    }
    format!(
        "struct {}{} {{ {} }}",
        name_of(node, source),
        generics_of(node, source),
        fields.join(", ")
    )
}

fn enum_signature(node: Node<'_>, source: &str) -> String {
    let mut variants = Vec::new();
    if let Some(body) = node.child_by_field_name("body") {
        let mut cursor = body.walk();
        for variant in body.named_children(&mut cursor) {
            if variant.kind() != "enum_variant" {
                continue;
            }
            let mut payload = String::new();
            let mut vc = variant.walk();
            if let Some(list) = variant
                .children(&mut vc)
                .find(|c| c.kind().ends_with("field_declaration_list"))
            {
                payload = format!("({})", text_of(list, source));
            }
            variants.push(format!("{}{}", name_of(variant, source), payload));
        }
    }
    format!(
        "enum {}{} {{ {} }}",
        name_of(node, source),
        generics_of(node, source),
        variants.join(", ")
    )
}

fn trait_signature(node: Node<'_>, source: &str) -> String {
    let mut methods = Vec::new();
    if let Some(body) = node.child_by_field_name("body") {
        let mut cursor = body.walk();
        for item in body.named_children(&mut cursor) {
            if matches!(item.kind(), "function_signature_item" | "function_item") {
                methods.push(fn_signature(item, source));
            }
        }
    }
    format!(
        "trait {}{} {{ {} }}",
        name_of(node, source),
        generics_of(node, source),
        methods.join("; ")
    )
}

fn has_visibility(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|c| c.kind() == "visibility_modifier")
}

/// Canonical public surface for a Rust item node, or `None` when the kind has no
/// contract (e.g. `const_item`).
#[allow(dead_code)]
pub(crate) fn canonical_signature(node: Node<'_>, source: &str) -> Option<String> {
    canonical_signature_in(node, source, AstLanguage::Rust)
}

/// Canonical public surface for an item node in `lang`, or `None` when the kind
/// has no public contract.
pub(crate) fn canonical_signature_in(
    node: Node<'_>,
    source: &str,
    lang: AstLanguage,
) -> Option<String> {
    match lang {
        AstLanguage::Rust => rust_canonical_signature(node, source),
        AstLanguage::TypeScript | AstLanguage::Tsx => ts_canonical_signature(node, source),
        AstLanguage::JavaScript => js_canonical_signature(node, source),
        AstLanguage::Python => py_canonical_signature(node, source),
        AstLanguage::Go => go_canonical_signature(node, source),
        AstLanguage::GdScript => gd_canonical_signature(node, source),
    }
}

fn rust_canonical_signature(node: Node<'_>, source: &str) -> Option<String> {
    let canonical = match node.kind() {
        "function_item" => fn_signature(node, source),
        "struct_item" | "union_item" => struct_signature(node, source),
        "enum_item" => enum_signature(node, source),
        "trait_item" => trait_signature(node, source),
        "mod_item" => format!("mod {}", name_of(node, source)),
        _ => return None,
    };
    Some(canonical)
}

// ------------------------------------------------------------ TypeScript / TSX

fn strip_leading_colon(s: &str) -> String {
    let trimmed = s.trim();
    norm(trimmed.strip_prefix(':').unwrap_or(trimmed))
}

fn ts_fn_signature(node: Node<'_>, source: &str, explicit_name: Option<&str>) -> String {
    let name = explicit_name
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| name_of(node, source));
    let generics = generics_of(node, source);
    let mut params = Vec::new();
    if let Some(plist) = node.child_by_field_name("parameters") {
        let mut cursor = plist.walk();
        for p in plist.named_children(&mut cursor) {
            match p.kind() {
                "required_parameter" => {
                    let ty = p
                        .child_by_field_name("type")
                        .map(|t| strip_leading_colon(&text_of(t, source)))
                        .unwrap_or_else(|| "any".to_string());
                    params.push(ty);
                }
                "optional_parameter" => {
                    let ty = p
                        .child_by_field_name("type")
                        .map(|t| strip_leading_colon(&text_of(t, source)))
                        .unwrap_or_else(|| "any".to_string());
                    params.push(format!("{ty}?"));
                }
                _ => {}
            }
        }
    }
    let ret = node
        .child_by_field_name("return_type")
        .map(|r| strip_leading_colon(&text_of(r, source)))
        .unwrap_or_else(|| "void".to_string());
    format!("fn {name}{generics}({}) -> {ret}", params.join(", "))
}

fn ts_member_is_private(node: Node<'_>, source: &str) -> bool {
    let name = name_of(node, source);
    if name.starts_with('#') {
        return true;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "accessibility_modifier" {
            let mod_txt = text_of(child, source);
            if matches!(mod_txt.as_str(), "private" | "protected") {
                return true;
            }
        }
    }
    false
}

fn ts_class_signature(node: Node<'_>, source: &str) -> String {
    let mut members = Vec::new();
    if let Some(body) = node.child_by_field_name("body") {
        let mut cursor = body.walk();
        for child in body.named_children(&mut cursor) {
            if ts_member_is_private(child, source) {
                continue;
            }
            match child.kind() {
                "public_field_definition" => {
                    let ty = child
                        .child_by_field_name("type")
                        .map(|t| strip_leading_colon(&text_of(t, source)))
                        .unwrap_or_else(|| "any".to_string());
                    members.push(format!("{}: {ty}", name_of(child, source)));
                }
                "method_definition" | "method_signature" | "abstract_method_signature" => {
                    members.push(ts_fn_signature(child, source, None));
                }
                _ => {}
            }
        }
    }
    format!(
        "struct {}{} {{ {} }}",
        name_of(node, source),
        generics_of(node, source),
        members.join("; ")
    )
}

fn ts_interface_signature(node: Node<'_>, source: &str) -> String {
    let mut members = Vec::new();
    if let Some(body) = node.child_by_field_name("body") {
        let mut cursor = body.walk();
        for child in body.named_children(&mut cursor) {
            match child.kind() {
                "method_signature" => {
                    members.push(ts_fn_signature(child, source, None));
                }
                "property_signature" => {
                    let ty = child
                        .child_by_field_name("type")
                        .map(|t| strip_leading_colon(&text_of(t, source)))
                        .unwrap_or_else(|| "any".to_string());
                    members.push(format!("{}: {ty}", name_of(child, source)));
                }
                _ => {}
            }
        }
    }
    format!(
        "trait {}{} {{ {} }}",
        name_of(node, source),
        generics_of(node, source),
        members.join("; ")
    )
}

fn ts_enum_signature(node: Node<'_>, source: &str) -> String {
    let mut members = Vec::new();
    if let Some(body) = node.child_by_field_name("body") {
        let mut cursor = body.walk();
        for child in body.named_children(&mut cursor) {
            match child.kind() {
                "property_identifier" => members.push(text_of(child, source)),
                "enum_assignment" => {
                    let k = name_of(child, source);
                    let val = child
                        .child_by_field_name("value")
                        .map(|v| format!("={}", text_of(v, source)))
                        .unwrap_or_default();
                    members.push(format!("{k}{val}"));
                }
                _ => {}
            }
        }
    }
    format!(
        "enum {} {{ {} }}",
        name_of(node, source),
        members.join(", ")
    )
}

fn ts_canonical_signature(node: Node<'_>, source: &str) -> Option<String> {
    let decl = if node.kind() == "export_statement" {
        node.child_by_field_name("declaration")?
    } else {
        node
    };
    let canonical = match decl.kind() {
        "function_declaration"
        | "generator_function_declaration"
        | "method_definition"
        | "method_signature"
        | "abstract_method_signature" => ts_fn_signature(decl, source, None),
        "lexical_declaration" => {
            let mut cursor = decl.walk();
            let declarator = decl
                .named_children(&mut cursor)
                .find(|c| c.kind() == "variable_declarator")?;
            let val = declarator.child_by_field_name("value")?;
            if !matches!(
                val.kind(),
                "arrow_function" | "function_expression" | "generator_function"
            ) {
                return None;
            }
            let fn_name = name_of(declarator, source);
            ts_fn_signature(val, source, Some(&fn_name))
        }
        "class_declaration" | "abstract_class_declaration" => ts_class_signature(decl, source),
        "interface_declaration" => ts_interface_signature(decl, source),
        "enum_declaration" => ts_enum_signature(decl, source),
        "type_alias_declaration" => {
            let val = decl
                .child_by_field_name("value")
                .map(|v| text_of(v, source))
                .unwrap_or_default();
            format!(
                "type {}{} = {val}",
                name_of(decl, source),
                generics_of(decl, source)
            )
        }
        "internal_module" => format!("mod {}", name_of(decl, source)),
        _ => return None,
    };
    Some(canonical)
}

// ------------------------------------------------------------------ JavaScript

fn js_params_shape(node: Node<'_>, source: &str) -> String {
    let Some(plist) = node.child_by_field_name("parameters") else {
        return "0".to_string();
    };
    let mut parts = Vec::new();
    let mut cursor = plist.walk();
    for p in plist.named_children(&mut cursor) {
        match p.kind() {
            "comment" => {}
            "rest_pattern" => parts.push("...".to_string()),
            "assignment_pattern" => parts.push("_=?".to_string()),
            _ => parts.push("_".to_string()),
        }
    }
    let _ = source;
    parts.join(", ")
}

fn js_fn_signature(node: Node<'_>, source: &str, explicit_name: Option<&str>) -> String {
    let name = explicit_name
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| name_of(node, source));
    format!("fn {name}({})", js_params_shape(node, source))
}

fn js_class_signature(node: Node<'_>, source: &str) -> String {
    let mut members = Vec::new();
    if let Some(body) = node.child_by_field_name("body") {
        let mut cursor = body.walk();
        for child in body.named_children(&mut cursor) {
            match child.kind() {
                "field_definition" => {
                    if let Some(prop) = child.child_by_field_name("property") {
                        let pname = text_of(prop, source);
                        if !pname.starts_with('#') {
                            members.push(pname);
                        }
                    }
                }
                "method_definition" => {
                    let mname = name_of(child, source);
                    if !mname.starts_with('#') {
                        members.push(js_fn_signature(child, source, None));
                    }
                }
                _ => {}
            }
        }
    }
    format!(
        "struct {} {{ {} }}",
        name_of(node, source),
        members.join("; ")
    )
}

fn js_canonical_signature(node: Node<'_>, source: &str) -> Option<String> {
    let decl = if node.kind() == "export_statement" {
        node.child_by_field_name("declaration")?
    } else {
        node
    };
    let canonical = match decl.kind() {
        "function_declaration" | "generator_function_declaration" | "method_definition" => {
            js_fn_signature(decl, source, None)
        }
        "lexical_declaration" => {
            let mut cursor = decl.walk();
            let declarator = decl
                .named_children(&mut cursor)
                .find(|c| c.kind() == "variable_declarator")?;
            let val = declarator.child_by_field_name("value")?;
            if !matches!(
                val.kind(),
                "arrow_function" | "function_expression" | "generator_function"
            ) {
                return None;
            }
            let fn_name = name_of(declarator, source);
            js_fn_signature(val, source, Some(&fn_name))
        }
        "class_declaration" => js_class_signature(decl, source),
        _ => return None,
    };
    Some(canonical)
}

// ---------------------------------------------------------------------- Python

fn py_fn_signature(node: Node<'_>, source: &str) -> String {
    let mut params = Vec::new();
    if let Some(plist) = node.child_by_field_name("parameters") {
        let mut cursor = plist.walk();
        for p in plist.named_children(&mut cursor) {
            match p.kind() {
                "identifier" => {
                    let txt = text_of(p, source);
                    if matches!(txt.as_str(), "self" | "cls") {
                        params.push(txt);
                    } else {
                        params.push("_".to_string());
                    }
                }
                "typed_parameter" => {
                    let ty = p
                        .child_by_field_name("type")
                        .map(|t| text_of(t, source))
                        .unwrap_or_else(|| "Any".to_string());
                    params.push(ty);
                }
                "default_parameter" => params.push("_=?".to_string()),
                "typed_default_parameter" => {
                    let ty = p
                        .child_by_field_name("type")
                        .map(|t| text_of(t, source))
                        .unwrap_or_else(|| "Any".to_string());
                    params.push(format!("{ty}=?"));
                }
                "list_splat_pattern" => params.push("*".to_string()),
                "dictionary_splat_pattern" => params.push("**".to_string()),
                _ => {}
            }
        }
    }
    let ret = node
        .child_by_field_name("return_type")
        .map(|r| text_of(r, source))
        .unwrap_or_else(|| "Any".to_string());
    format!(
        "fn {}{}({}) -> {ret}",
        name_of(node, source),
        generics_of(node, source),
        params.join(", ")
    )
}

fn py_class_signature(node: Node<'_>, source: &str) -> String {
    let mut methods = Vec::new();
    if let Some(body) = node.child_by_field_name("body") {
        let mut cursor = body.walk();
        for child in body.named_children(&mut cursor) {
            let item = if child.kind() == "decorated_definition" {
                match child.child_by_field_name("definition") {
                    Some(d) => d,
                    None => continue,
                }
            } else {
                child
            };
            if item.kind() == "function_definition" {
                let mname = name_of(item, source);
                if !mname.starts_with('_') || mname == "__init__" {
                    methods.push(py_fn_signature(item, source));
                }
            }
        }
    }
    format!(
        "struct {}{} {{ {} }}",
        name_of(node, source),
        generics_of(node, source),
        methods.join("; ")
    )
}

fn py_canonical_signature(node: Node<'_>, source: &str) -> Option<String> {
    let decl = if node.kind() == "decorated_definition" {
        node.child_by_field_name("definition")?
    } else {
        node
    };
    let canonical = match decl.kind() {
        "function_definition" => py_fn_signature(decl, source),
        "class_definition" => py_class_signature(decl, source),
        _ => return None,
    };
    Some(canonical)
}

// -------------------------------------------------------------------------- Go

fn go_is_exported(name: &str) -> bool {
    name.chars().next().is_some_and(|c| c.is_ascii_uppercase())
}

fn go_params_of(node: Node<'_>, source: &str) -> String {
    let Some(plist) = node.child_by_field_name("parameters") else {
        return String::new();
    };
    let mut parts = Vec::new();
    let mut cursor = plist.walk();
    for p in plist.named_children(&mut cursor) {
        if !matches!(
            p.kind(),
            "parameter_declaration" | "variadic_parameter_declaration"
        ) {
            continue;
        }
        let ty = p
            .child_by_field_name("type")
            .map(|t| {
                let raw = text_of(t, source);
                if p.kind() == "variadic_parameter_declaration" {
                    format!("...{raw}")
                } else {
                    raw
                }
            })
            .unwrap_or_default();
        let mut pcursor = p.walk();
        let name_count = p
            .children_by_field_name("name", &mut pcursor)
            .count()
            .max(1);
        for _ in 0..name_count {
            parts.push(ty.clone());
        }
    }
    parts.join(", ")
}

fn go_fn_signature(node: Node<'_>, source: &str) -> String {
    let ret = node
        .child_by_field_name("result")
        .map(|r| text_of(r, source))
        .unwrap_or_else(|| "()".to_string());
    format!(
        "fn {}{}({}) -> {ret}",
        name_of(node, source),
        generics_of(node, source),
        go_params_of(node, source)
    )
}

fn go_struct_signature(spec: Node<'_>, struct_node: Node<'_>, source: &str) -> String {
    let mut fields = Vec::new();
    let mut cursor = struct_node.walk();
    if let Some(list) = struct_node
        .named_children(&mut cursor)
        .find(|c| c.kind() == "field_declaration_list")
    {
        let mut fcursor = list.walk();
        for field in list.named_children(&mut fcursor) {
            if field.kind() != "field_declaration" {
                continue;
            }
            let ty = field
                .child_by_field_name("type")
                .map(|t| text_of(t, source))
                .unwrap_or_default();
            let mut ncursor = field.walk();
            let names: Vec<String> = field
                .children_by_field_name("name", &mut ncursor)
                .map(|n| text_of(n, source))
                .collect();
            if names.is_empty() {
                // Embedded field (e.g. `*Base` or `io.Reader`)
                let base = ty.trim_start_matches('*');
                let ident = base.rsplit('.').next().unwrap_or(base);
                if go_is_exported(ident) {
                    fields.push(ty);
                }
            } else {
                for fname in names {
                    if go_is_exported(&fname) {
                        fields.push(format!("{fname}: {ty}"));
                    }
                }
            }
        }
    }
    format!(
        "struct {}{} {{ {} }}",
        name_of(spec, source),
        generics_of(spec, source),
        fields.join(", ")
    )
}

fn go_interface_signature(spec: Node<'_>, iface_node: Node<'_>, source: &str) -> String {
    let mut members = Vec::new();
    let mut cursor = iface_node.walk();
    for child in iface_node.named_children(&mut cursor) {
        match child.kind() {
            "method_elem" => {
                let ret = child
                    .child_by_field_name("result")
                    .map(|r| text_of(r, source))
                    .unwrap_or_else(|| "()".to_string());
                members.push(format!(
                    "fn {}({}) -> {ret}",
                    name_of(child, source),
                    go_params_of(child, source)
                ));
            }
            "type_elem" => members.push(text_of(child, source)),
            _ => {}
        }
    }
    format!(
        "trait {}{} {{ {} }}",
        name_of(spec, source),
        generics_of(spec, source),
        members.join("; ")
    )
}

fn go_canonical_signature(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "function_declaration" | "method_declaration" => Some(go_fn_signature(node, source)),
        "type_declaration" => {
            let mut cursor = node.walk();
            let spec = node
                .named_children(&mut cursor)
                .find(|c| matches!(c.kind(), "type_spec" | "type_alias"))?;
            go_canonical_signature(spec, source)
        }
        "type_spec" | "type_alias" => {
            let ty = node.child_by_field_name("type")?;
            let sig = match ty.kind() {
                "struct_type" => go_struct_signature(node, ty, source),
                "interface_type" => go_interface_signature(node, ty, source),
                _ => format!(
                    "type {}{} = {}",
                    name_of(node, source),
                    generics_of(node, source),
                    text_of(ty, source)
                ),
            };
            Some(sig)
        }
        _ => None,
    }
}

// -------------------------------------------------------------------- GDScript

fn gd_params_of(node: Node<'_>, source: &str) -> String {
    let Some(plist) = node.child_by_field_name("parameters") else {
        return String::new();
    };
    let mut parts = Vec::new();
    let mut cursor = plist.walk();
    for p in plist.named_children(&mut cursor) {
        match p.kind() {
            "identifier" => parts.push("_".to_string()),
            "typed_parameter" => {
                let ty = p
                    .child_by_field_name("type")
                    .map(|t| text_of(t, source))
                    .unwrap_or_else(|| "Variant".to_string());
                parts.push(ty);
            }
            "default_parameter" => parts.push("_=?".to_string()),
            "typed_default_parameter" => {
                let ty = p
                    .child_by_field_name("type")
                    .map(|t| text_of(t, source))
                    .unwrap_or_else(|| "Variant".to_string());
                parts.push(format!("{ty}=?"));
            }
            _ => {}
        }
    }
    parts.join(", ")
}

fn gd_fn_signature(node: Node<'_>, source: &str) -> String {
    let ret = node
        .child_by_field_name("return_type")
        .map(|r| text_of(r, source))
        .unwrap_or_else(|| "Variant".to_string());
    format!(
        "fn {}({}) -> {ret}",
        name_of(node, source),
        gd_params_of(node, source)
    )
}

fn gd_class_signature(node: Node<'_>, source: &str) -> String {
    let mut members = Vec::new();
    if let Some(body) = node.child_by_field_name("body") {
        let mut cursor = body.walk();
        for child in body.named_children(&mut cursor) {
            match child.kind() {
                "variable_statement" => {
                    let vname = name_of(child, source);
                    if !vname.starts_with('_') {
                        let ty = child
                            .child_by_field_name("type")
                            .map(|t| text_of(t, source))
                            .unwrap_or_else(|| "Variant".to_string());
                        members.push(format!("var {vname}: {ty}"));
                    }
                }
                "signal_statement" => {
                    let sname = name_of(child, source);
                    if !sname.starts_with('_') {
                        members.push(format!("signal {sname}({})", gd_params_of(child, source)));
                    }
                }
                "function_definition" => {
                    let fname = name_of(child, source);
                    if !fname.starts_with('_') {
                        members.push(gd_fn_signature(child, source));
                    }
                }
                _ => {}
            }
        }
    }
    format!(
        "struct {} {{ {} }}",
        name_of(node, source),
        members.join("; ")
    )
}

fn gd_enum_signature(node: Node<'_>, source: &str) -> String {
    let mut variants = Vec::new();
    if let Some(body) = node.child_by_field_name("body") {
        let mut cursor = body.walk();
        for child in body.named_children(&mut cursor) {
            if child.kind() == "enumerator"
                && let Some(left) = child.child_by_field_name("left")
            {
                variants.push(text_of(left, source));
            }
        }
    }
    format!(
        "enum {} {{ {} }}",
        name_of(node, source),
        variants.join(", ")
    )
}

fn gd_canonical_signature(node: Node<'_>, source: &str) -> Option<String> {
    let canonical = match node.kind() {
        "function_definition" => gd_fn_signature(node, source),
        "class_name_statement" => {
            let ext = node
                .child_by_field_name("extends")
                .map(|e| format!("extends={}", text_of(e, source)))
                .unwrap_or_default();
            format!("struct {} {{ {ext} }}", name_of(node, source))
        }
        "class_definition" => gd_class_signature(node, source),
        "enum_definition" => gd_enum_signature(node, source),
        _ => return None,
    };
    Some(canonical)
}
