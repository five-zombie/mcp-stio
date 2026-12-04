# Zig Phase 0 — arsip referensi

Implementasi Fase 0 pertama MCP Studio dalam **Zig** (45/45 test hijau di Zig 0.17.1),
diarsipkan sesuai keputusan **D20** (`.knowledges/docs/decisions.md`) setelah proyek
berpindah ke Rust.

Isi:
- `src/` — config loader (4 lapis), logging JSON, error model, HTTP/1.1 server minimal,
  MCP handshake (`initialize` + sesi), SQLite + migration runner + backup, secret service
  (master key 0600 + XChaCha20-Poly1305).
- `build.zig` / `build.zig.zon` — build script Zig.
- `third_party/sqlite/` — amalgamation 3.54.1.0 (public domain).

Status: **tidak dikembangkan lagi, tidak ikut build/test.** Disimpan sebagai referensi
desain — keputusan perilaku (state machine, precedence config, format log, urutan
migrasi) tetap menjadi acuan implementasi Rust di `crates/`.

Catatan teknis berharga dari periode Zig (masih relevan untuk Rust):
- Propagasi plan-hidup (D23) dan anti-livelock (D24) dirancang di docs, belum diimplementasi.
- Pragma SQLite: WAL, foreign_keys ON, busy_timeout 5000, synchronous NORMAL.
- Secret blob: `v1 || nonce(24) || ct||tag(16)`, AAD `owner_type:owner_id:name`.
