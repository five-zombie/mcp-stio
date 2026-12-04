# Integrasi Simbol

- **Status:** Draft
- **PRD:** FR-4
- **Fase:** 1 (tree-sitter), 2 (editing), 3+ (opsional eksternal)

Sumber informasi simbol untuk pemahaman kode dan AST-aware slicing, tanpa menjadikan tool eksternal sebagai dependency wajib.

## Prinsip

- **Tidak meng-embed** knowledge base/graph eksternal dan tidak memelihara fiturnya.
- Integrasi eksternal bersifat **best-effort**: jika tersedia dipakai, jika tidak, fallback tetap berjalan.
- Satu antarmuka internal `symbolSource`, dua implementasi: `external` dan `treesitter`.
- Tidak ada runtime Node.js, binary wajib, atau skema database baru untuk simbol.

## Perilaku

- Deteksi ketersediaan sumber eksternal saat startup atau on-demand.
- Jika tersedia: delegasikan query dan konsumsi output terstruktur.
- Jika tidak tersedia atau hasil tidak lengkap: fallback tree-sitter untuk simbol yang belum ter-cover.
- Grammar Rust menjadi prioritas (D20/D25); bahasa lain dimuat on-demand.
- Output hanya untuk kebutuhan sesi: definisi, posisi/rentang, batas AST.

## Antarmuka internal (indikatif)

```
SymbolSource
  listSymbols(file) -> []Symbol
  findDefinition(name, scope) -> ?Symbol
  findReferences(symbol) -> []Reference
  enclosingSymbol(file, offset) -> ?Symbol
  astBoundaries(file) -> []Range
```

Implementasi wajib mematuhi kontrak yang sama agar tool MCP tidak tahu sumbernya.

## Aturan & edge case

- Kegagalan sumber eksternal tidak boleh menggagalkan request; fallback digunakan.
- Hasil parsial diizinkan, tetapi harus ditandai agar pemanggil tahu cakupannya.
- Simbol ambigu (nama sama di banyak tempat) tidak ditebak; kembalikan kandidat atau error jelas.
- Validasi kontrak dari `source`: simbol tak ditemukan → error eksplisit `symbol_not_found` (bukan diam-diam tanpa hash); simbol privat → tanpa `public_hash` (tidak punya kontrak publik).
- File yang di-ignore tidak di-scan.
- Output dibatasi `symbol_info_budget`.

## Acceptance criteria

- [x] Server berjalan penuh tanpa sumber eksternal.
- [x] Fallback tree-sitter mengekstrak simbol Rust dengan benar (F2a: fungsi, struct, enum, trait, modul, method).
- [ ] Sumber eksternal yang gagal tidak menjatuhkan request. _(implementasi `external` belum ada; masuk fase lanjut)_
- [ ] Kontrak `symbolSource` sama untuk kedua implementasi. _(menunggu implementasi `external`)_
- [x] Query referensi tidak menghasilkan tebakan yang salah (definisi tidak dihitung sebagai referensi; hanya satu berkas).

## Telemetri

- Sumber yang dipakai per query (eksternal/fallback).
- Tingkat fallback dan simbol yang tidak ter-cover.
- Latensi query dan ukuran output.
