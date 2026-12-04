//! Preflight sebelum commit (T-2.4, F2d).
//!
//! MVP: tolak kode yang jelas rusak via cek sintaks Rust (`ast-engine`).
//! Compile-check penuh (mis. `cargo check`) belum dijalankan — mahal dan butuh
//! target workspace; batas F2d adalah "kode invalid tidak masuk trunk".

use mcp_studio_ast_engine::check_syntax;

/// `Ok(())` bila `bytes` adalah UTF-8 dengan sintaks Rust valid; selain itu
/// pesan error yang menjelaskan sebab (untuk ditolak commit pipeline).
pub fn syntax_preflight(bytes: &[u8]) -> Result<(), String> {
    let source =
        std::str::from_utf8(bytes).map_err(|_| "isi berkas bukan UTF-8 valid".to_string())?;
    check_syntax(source).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kode_valid_lolos() {
        assert!(syntax_preflight(b"pub fn add(a: i32) -> i32 { a }\n").is_ok());
    }

    #[test]
    fn kode_rusak_ditolak() {
        assert!(syntax_preflight(b"fn f() { let x = ; }\n").is_err());
    }

    #[test]
    fn non_utf8_ditolak() {
        assert!(syntax_preflight(&[0xff, 0xfe, 0x00]).is_err());
    }
}
