//! AST engine: slicing AST (unit fungsi/struct/modul), `public_contract_hash`,
//! preflight — T-1.6 / Fase 2, via binding resmi tree-sitter.
//!
//! Placeholder Fase 0: crate ada supaya boundary workspace terbentuk sejak awal;
//! tidak ada fungsi publik selain penanda ini. Jangan tambahkan logika sebelum
//! T-1.6 tiba (YAGNI).

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

/// Penanda versi crate; dihapus saat T-1.6 diimplementasi.
pub const PLACEHOLDER: &str = "ast-engine: menunggu T-1.6 (tree-sitter)";

#[cfg(test)]
mod tests {
    #[test]
    fn placeholder() {
        assert!(super::PLACEHOLDER.contains("tree-sitter"));
    }
}
