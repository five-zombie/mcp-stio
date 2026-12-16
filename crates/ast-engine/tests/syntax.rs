//! Syntax preflight (T-2.4) + definition name range (T-2.7).

use mcp_studio_ast_engine::{
    AstLanguage, TREE_SITTER_GO_VERSION, check_syntax, check_syntax_in, definition_name_range,
    go_grammar_info,
};

#[test]
fn valid_rust_passes() {
    assert!(check_syntax("pub fn add(a: i32, b: i32) -> i32 { a + b }\n").is_ok());
    assert!(check_syntax("").is_ok());
    assert!(check_syntax("struct S { pub x: i32 }\n").is_ok());
}

#[test]
fn corrupt_syntax_rejected_with_position() {
    let err = check_syntax("fn f() {\n    let x = ;\n}\n").unwrap_err();
    assert!(err.start_byte <= err.end_byte, "error range is valid");
    assert!(err.to_string().contains("invalid syntax"));
}

#[test]
fn missing_token_rejected() {
    assert!(check_syntax("fn f(").is_err());
}

#[test]
fn definition_name_range_points_to_name_token() {
    let src = "pub fn add(a: i32) -> i32 { a }\n";
    let r = definition_name_range(src, "add")
        .expect("parse")
        .expect("found");
    assert_eq!(&src[r.start_byte..r.end_byte], "add");

    // Symbol does not exist → None.
    assert!(
        definition_name_range(src, "missing")
            .expect("parse")
            .is_none()
    );
}

#[test]
fn i2_b1_go_syntax_error_includes_tree_sitter_go_version() {
    assert!(!TREE_SITTER_GO_VERSION.is_empty());
    assert_ne!(TREE_SITTER_GO_VERSION, "unknown");
    let info = go_grammar_info();
    assert!(info.contains("tree-sitter-go v"), "info={info}");
    assert!(info.contains("ABI v"), "info={info}");

    let err = check_syntax_in("package main\nfunc Broken( {\n", AstLanguage::Go).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("tree-sitter-go v"), "msg={msg}");
    assert!(msg.contains(TREE_SITTER_GO_VERSION), "msg={msg}");
}
