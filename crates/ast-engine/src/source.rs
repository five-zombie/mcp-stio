//! Antarmuka `SymbolSource` (T-1.6).
//!
//! Satu kontrak, dua implementasi yang direncanakan: `external` (best-effort)
//! dan `treesitter` (fallback wajib). F2a hanya mengimplementasikan `treesitter`;
//! trait tetap dipisah agar sumber eksternal bisa ditambah tanpa mengubah
//! pemanggil (features/symbol-integration.md).

use crate::symbol::{AstError, Range, Reference, Symbol};

/// Query simbol untuk **satu berkas sumber**. Pengindeksan lintas berkas
/// belum ada di Fase 2 (project-wide index masuk backlog), jadi setiap
/// operasi menerima teks sumber secara eksplisit.
pub trait SymbolSource {
    /// Semua definisi simbol yang dikenal di berkas (top-level + method impl).
    fn list_symbols(&self, source: &str) -> Result<Vec<Symbol>, AstError>;

    /// Cari definisi berdasarkan nama sederhana atau berkualifikasi
    /// (`Point::init`). Nama ambigu → `Err` tidak dipakai di sini; pemanggil
    /// yang menentukan kandidat lewat `list_symbols`.
    fn find_definition(&self, source: &str, name: &str) -> Result<Option<Symbol>, AstError>;

    /// Semua kemunculan referensi `name` (bukan definisi) di berkas.
    fn find_references(&self, source: &str, name: &str) -> Result<Vec<Reference>, AstError>;

    /// Simbol terdalam yang memuat `offset` byte, bila ada.
    fn enclosing_symbol(&self, source: &str, offset: usize) -> Result<Option<Symbol>, AstError>;

    /// Batas AST tingkat atas (rentang tiap item) — untuk slicing.
    fn ast_boundaries(&self, source: &str) -> Result<Vec<Range>, AstError>;
}
