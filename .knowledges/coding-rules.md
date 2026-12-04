# Coding Rules

Aturan ini mengikat seluruh implementasi MCP Studio.

## Prinsip

- **SRP:** satu modul/tipe/fungsi punya satu alasan jelas untuk berubah. Transport, scheduling, policy, persistence, dan presentasi tidak bercampur.
- **KISS:** pilih desain paling sederhana yang memenuhi kebutuhan. Hindari abstraksi spekulatif dan kode "clever".
- **YAGNI:** jangan bangun fitur, konfigurasi, atau extension point sebelum ada kebutuhan nyata atau test yang gagal.
- **Perubahan terkecil:** utamakan patch kecil yang menyelesaikan masalah dan meninggalkan codebase lebih mudah diubah.

## Bahasa & Toolchain

- Bahasa inti: **Rust** (D20; versi dipin via `rust-toolchain.toml`, edition stabil).
- Format wajib: `cargo fmt --check`; lint `cargo clippy -- -D warnings`; build/test lewat `cargo build` / `cargo test`.
- Dependensi dipin via `Cargo.lock` (commit); SQLite via `rusqlite` feature `bundled`; catat dan audit lisensi setiap crate.
- Kode Zig Fase 0 di `archive/zig-phase0/` adalah referensi desain, bukan kode hidup — tidak ikut build/test.

## Memori & Concurrency

- Manajemen memori ditangani compiler (ownership/borrow); tidak ada `unsafe` di Fase 0-6 tanpa keputusan tertulis + test.
- Gunakan arena/pooling hanya di hot path yang terbukti lewat benchmark; tidak ada micro-optimization spekulatif.
- Hindari alokasi di hot path queue; prioritaskan buffer reuse dengan batas ukuran yang jelas.

## Zero unwrap()/expect() di kode produksi (ditegakkan compiler)

- **Aturan:** `unwrap()`/`expect()` hanya boleh ada di dalam `#[cfg(test)]`.
- **Penegakan:** tiap crate root memuat
  `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]` —
  `cargo clippy` otomatis gagal bila unwrap baru muncul di kode produksi.
  CI (`clippy --all-targets -D warnings`) menjalankan ini di setiap PR.
- **Pola pengganti:**
  - Mutex poison → pulihkan dengan `mcp_studio_core::lock(&mutex)` (`into_inner`);
    invariant lanjutan dijaga transaksi SQLite + state machine eksplisit.
  - Operasi yang "tidak mungkin gagal" tetap kembalikan `Result`
    (contoh: `secrets::encrypt` → `Result<Vec<u8>, CryptoError>`).
  - Startup (runtime, bind) → `match` + log + `exit(2)`, bukan `expect`.
  - Konversi yang bisa gagal → `ok_or_else`/`unwrap_or` dengan nilai aman.
- **Pengecualian:** `#[cfg(test)]` bebas unwrap; `unwrap_or`/`unwrap_or_else`/`unwrap_or_default` tidak terkena lint (bukan unwrapping).

## Error & Ketahanan

- Gunakan `thiserror` untuk error bertipe per modul; jangan `let _ =` yang menelan kegagalan.
- Tidak ada panic di request path. Gunakan `Result` dan cleanup eksplisit; batas ukuran/loop diberi guard.
- Setiap pemanggilan eksternal punya timeout dan batas retry.
- Setiap request berakhir pada `succeeded`, `failed`, `timed_out`, `cancelled`, atau `expired`—tidak boleh hilang diam-diam.

## Konkurensi

- Shared state dilindungi `Arc<Mutex<_>>`/channel dengan ownership yang jelas; utamakan message-passing antar worker.
- Mutasi file hanya lewat satu jalur commit.
- Cek cancellation pada titik aman (sebelum dan sesudah operasi panjang); gunakan `CancellationToken`/`select!`.
- Hindari lock bersarang; jika terpaksa, dokumentasikan urutannya.

## I/O & Batas

- Semua input eksternal divalidasi di boundary (ukuran, tipe, encoding, path).
- Buffer baca/tulis dibatasi; tolak payload melebihi batas dengan error eksplisit.
- Path traversal dan symlink diperiksa sebelum akses di luar root proyek.
- Output tool dipotong sesuai `default_max_tool_answer_chars` dan `symbol_info_budget`.

## Keamanan

- Deny by default untuk tool, path, dan upstream yang tidak terdaftar.
- Verifikasi token sebelum request masuk ke core.
- Secret tidak pernah masuk log, telemetri, atau pesan error.
- Operasi mutasi hanya untuk `trusted_dir_projects`.

## Testing

- **Build Quality Gate** — tiga perintah wajib lulus sebelum commit:
  `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace`. CI menjalankan gate yang sama.
- Unit test untuk logika murni; integration test untuk alur queue, tiket, dan commit.
- Sertakan test isolasi workspace/listener dan test konflik edit.
- Test queue harus deterministik: seed tetap, tanpa ketergantungan timing longgar.
- Benchmark untuk hot path queue, dispatch, dan commit.

## Lisensi & Provenance

- Implementasi ditulis orisinal; kode, template, prompt, dan teks pihak lain tidak disalin.
- Catat lisensi setiap dependensi pihak ketiga.
- Ide yang diadaptasi dicatat sebagai kebutuhan internal, bukan salinan dokumentasi eksternal.

## Dokumentasi

- Perubahan perilaku wajib memperbarui dokumen terkait di `.knowledges`.
- Komentar kode menjelaskan **mengapa**, bukan mengulang **apa**.
