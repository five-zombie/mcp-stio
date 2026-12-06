//! Preflight before commit (T-2.4, F2d).
//!
//! MVP: reject clearly broken code via a Rust syntax check (`ast-engine`).
//! A full compile check (e.g. `cargo check`) is not run — expensive and requires
//! a target workspace; the F2d boundary is "invalid code does not enter trunk".

use mcp_studio_ast_engine::{AstLanguage, check_syntax_in};

/// `Ok(())` if `bytes` are valid UTF-8 with valid Rust syntax; otherwise an
/// error message explaining why (for the commit pipeline to reject).
pub fn syntax_preflight(bytes: &[u8]) -> Result<(), String> {
    syntax_preflight_in(bytes, AstLanguage::Rust)
}

/// `Ok(())` if `bytes` are valid UTF-8 with valid syntax in `lang`.
pub fn syntax_preflight_in(bytes: &[u8], lang: AstLanguage) -> Result<(), String> {
    let source =
        std::str::from_utf8(bytes).map_err(|_| "file contents are not valid UTF-8".to_string())?;
    check_syntax_in(source, lang).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_code_passes() {
        assert!(syntax_preflight(b"pub fn add(a: i32) -> i32 { a }\n").is_ok());
    }

    #[test]
    fn broken_code_rejected() {
        assert!(syntax_preflight(b"fn f() { let x = ; }\n").is_err());
    }

    #[test]
    fn non_utf8_rejected() {
        assert!(syntax_preflight(&[0xff, 0xfe, 0x00]).is_err());
    }
}
