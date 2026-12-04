//! Preflight sintaks (T-2.4) + rentang nama definisi (T-2.7).

use mcp_studio_ast_engine::{check_syntax, definition_name_range};

#[test]
fn rust_valid_lolos() {
    assert!(check_syntax("pub fn add(a: i32, b: i32) -> i32 { a + b }\n").is_ok());
    assert!(check_syntax("").is_ok());
    assert!(check_syntax("struct S { pub x: i32 }\n").is_ok());
}

#[test]
fn sintaks_rusak_ditolak_dengan_posisi() {
    let err = check_syntax("fn f() {\n    let x = ;\n}\n").unwrap_err();
    assert!(err.start_byte <= err.end_byte, "rentang error valid");
    assert!(err.to_string().contains("sintaks"));
}

#[test]
fn token_hilang_ditolak() {
    assert!(check_syntax("fn f(").is_err());
}

#[test]
fn definition_name_range_menunjuk_token_nama() {
    let src = "pub fn add(a: i32) -> i32 { a }\n";
    let r = definition_name_range(src, "add")
        .expect("parse")
        .expect("ada");
    assert_eq!(&src[r.start_byte..r.end_byte], "add");

    // Simbol tak ada → None.
    assert!(
        definition_name_range(src, "missing")
            .expect("parse")
            .is_none()
    );
}
