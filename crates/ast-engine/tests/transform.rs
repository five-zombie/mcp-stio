use std::collections::BTreeMap;

use mcp_studio_ast_engine::{
    AstError, AstLanguage, ast_transform_in, check_syntax_in, render_capture_template,
};

fn apply_matches(src: &str, matches: &[mcp_studio_ast_engine::AstTransformMatch]) -> String {
    let mut out = src.to_string();
    let mut rev = matches.to_vec();
    rev.sort_by_key(|m| std::cmp::Reverse(m.start_byte));
    for m in rev {
        out.replace_range(m.start_byte..m.end_byte, &m.replacement);
    }
    out
}

#[test]
fn render_capture_template_handles_braces_escape_and_unknown_decorators() {
    let mut caps = BTreeMap::new();
    caps.insert("name".into(), "compute".into());
    caps.insert("target".into(), "pub fn compute() {}".into());
    let rendered = render_capture_template(
        "#[inline]
// @@owner @unknown_decorator
@{name}_v2 :: @target",
        &caps,
    );
    assert_eq!(
        rendered,
        "#[inline]
// @owner @unknown_decorator
compute_v2 :: pub fn compute() {}"
    );
}

#[test]
fn rust_query_transform_filters_captures_and_produces_valid_syntax() {
    let src = "pub fn api_get() -> i32 { 1 }
fn internal_helper() -> i32 { 2 }
pub fn api_post() -> i32 { 3 }
";
    let query = "(function_item (visibility_modifier) name: (identifier) @name) @target";
    let matches = ast_transform_in(
        src,
        query,
        "#[inline]
@target",
        Some("target"),
        |caps| caps.get("name").is_some_and(|n| n.starts_with("api_")),
        0,
        AstLanguage::Rust,
    )
    .unwrap();
    assert_eq!(matches.len(), 2);
    let transformed = apply_matches(src, &matches);
    assert!(transformed.contains(
        "#[inline]
pub fn api_get()"
    ));
    assert!(transformed.contains(
        "#[inline]
pub fn api_post()"
    ));
    assert!(!transformed.contains(
        "#[inline]
fn internal_helper()"
    ));
    check_syntax_in(&transformed, AstLanguage::Rust).unwrap();
}

#[test]
fn typescript_query_transform_and_invalid_query_errors() {
    let src = "export function oldA(x: number) { return x; }
export function keepB(y: number) { return y; }
";
    let query = "(function_declaration name: (identifier) @fn_name)";
    let matches = ast_transform_in(
        src,
        query,
        "@{fn_name}V2",
        Some("@fn_name"),
        |caps| caps.get("fn_name").is_some_and(|n| n.starts_with("old")),
        0,
        AstLanguage::TypeScript,
    )
    .unwrap();
    assert_eq!(matches.len(), 1);
    let transformed = apply_matches(src, &matches);
    assert!(transformed.contains("export function oldAV2(x: number)"));
    assert!(transformed.contains("export function keepB(y: number)"));
    check_syntax_in(&transformed, AstLanguage::TypeScript).unwrap();

    let err = ast_transform_in(
        src,
        "(invalid_node_kind_xyz) @target",
        "x",
        None,
        |_| true,
        0,
        AstLanguage::TypeScript,
    )
    .unwrap_err();
    assert!(matches!(err, AstError::Query(_)));

    let missing_cap = ast_transform_in(
        src,
        "(function_declaration name: (identifier) @fn_name)",
        "x",
        Some("does_not_exist"),
        |_| true,
        0,
        AstLanguage::TypeScript,
    )
    .unwrap_err();
    assert!(matches!(missing_cap, AstError::Query(_)));
}
