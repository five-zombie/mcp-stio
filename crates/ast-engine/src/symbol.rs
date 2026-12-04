//! Tipe dasar simbol: `SymbolKind`, `Symbol`, `Range`, dan error bertipe.
//!
//! Modul ini tidak menyentuh grammar; ia adalah kosakata yang dipakai
//! implementasi `SymbolSource` dan perhitungan `public_contract_hash`.

/// Jenis unit AST yang dipakai kontrak tiket.
///
/// Set sengaja disamakan dengan `ticket_contracts.kind` (data-model.md):
/// `function`, `struct`, `enum`, `trait`, `module`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolKind {
    Function,
    Struct,
    Enum,
    Trait,
    Module,
}

impl SymbolKind {
    /// Representasi kanonik (samakan dengan CHECK constraint `ticket_contracts`).
    pub fn as_str(self) -> &'static str {
        match self {
            SymbolKind::Function => "function",
            SymbolKind::Struct => "struct",
            SymbolKind::Enum => "enum",
            SymbolKind::Trait => "trait",
            SymbolKind::Module => "module",
        }
    }

    /// Parse dari string `ticket_contracts.kind`.
    pub fn parse(s: &str) -> Option<SymbolKind> {
        match s {
            "function" => Some(SymbolKind::Function),
            "struct" => Some(SymbolKind::Struct),
            "enum" => Some(SymbolKind::Enum),
            "trait" => Some(SymbolKind::Trait),
            "module" => Some(SymbolKind::Module),
            _ => None,
        }
    }
}

/// Posisi 0-based (baris, kolom) — konvensi tree-sitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub row: usize,
    pub column: usize,
}

/// Rentang byte + posisi simbol di dalam satu file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub start_byte: usize,
    pub end_byte: usize,
    pub start: Position,
    pub end: Position,
}

/// Satu definisi simbol.
///
/// `name` memakai nama sederhana untuk item top-level (`add`, `Point`) dan
/// nama berkualifikasi untuk method (`Point::init`) agar dua impl pada tipe
/// berbeda tidak bentrok.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub kind: SymbolKind,
    pub is_public: bool,
    pub range: Range,
}

/// Satu kemunculan referensi (pemakaian nama) di suatu rentang.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub name: String,
    pub range: Range,
}

/// Hasil pencarian hash kontrak publik sebuah simbol — membedakan simbol
/// publik, simbol privat, dan simbol yang tidak ditemukan agar pemanggil bisa
/// memberi error eksplisit alih-alih degradasi diam-diam.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractHash {
    /// Simbol publik ditemukan; berisi hash permukaan publik.
    Public(String),
    /// Simbol ada tetapi tidak `pub` → tidak ada kontrak publik yang dijaga.
    NonPublic,
    /// Simbol tidak ditemukan di AST (atau kind tanpa kontrak).
    NotFound,
}

/// Error bertipe modul (tanpa `anyhow`; gaya crate lain di workspace).
#[derive(Debug)]
pub enum AstError {
    /// Grammar tidak bisa dipasang ke parser (binding tidak kompatibel).
    Language(String),
    /// Parser mengembalikan `None` (biasanya OOM, bukan syntax error — syntax
    /// error tetap menghasilkan tree dengan node `ERROR`).
    ParseFailed,
}

impl std::fmt::Display for AstError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AstError::Language(m) => write!(f, "gagal memasang grammar: {m}"),
            AstError::ParseFailed => write!(f, "parser gagal menghasilkan AST"),
        }
    }
}

impl std::error::Error for AstError {}

/// Kesalahan sintaks: posisi node `ERROR`/`MISSING` pertama dari hasil parse
/// (tree-sitter memulihkan diri, jadi sintaks rusak tampak sebagai node, bukan
/// `Err`). Dipakai preflight commit (F2d) agar kode invalid tak masuk trunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxError {
    pub message: String,
    pub start_byte: usize,
    pub end_byte: usize,
}

impl std::fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sintaks tidak valid pada [{}..{}]: {}",
            self.start_byte, self.end_byte, self.message
        )
    }
}

impl std::error::Error for SyntaxError {}
