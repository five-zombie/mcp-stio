//! Public signature canonicalization + hashing (D24 #3).
//!
//! The canonical form intentionally includes **only** the public surface:
//! `pub` visibility, name, parameters (types only — parameter names are
//! ignored), return type, generics, and `pub` fields of structs / enum
//! variants / trait methods. Function bodies and private fields are excluded,
//! so internal refactors do not affect the hash.

use sha2::{Digest, Sha256};
use tree_sitter::Node;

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

/// Canonical public surface for an item node, or `None` when the kind has no
/// contract (e.g. `const_item`).
pub(crate) fn canonical_signature(node: Node<'_>, source: &str) -> Option<String> {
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
