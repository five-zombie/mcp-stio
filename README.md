# MCP Studio

MCP server native **Rust** untuk kolaborasi banyak agen AI pada satu proyek:
task board terdistribusi, virtual editor berbasis AST yang zero-conflict,
tool call queue, observability, proxy/gateway, serta multi-port multi-project.

Transport: **HTTP/streamable dan HTTP+SSE** (stdio tidak didukung).
Dashboard web sebagai **control plane single-user**.

Dokumentasi produk lengkap: [`.knowledges/`](./.knowledges/README.md).

## Status

Fase 0–8 selesai (siap rilis 1.0) — lihat [`.knowledges/roadmap/roadmap.md`](./.knowledges/roadmap/roadmap.md) dan panduan operator [`docs/operator-guide.md`](./docs/operator-guide.md).

**Keputusan bahasa (D20):** inti MCP Studio ditulis dalam **Rust** (tokio/axum,
rusqlite bundled, SDK resmi MCP `rmcp`, binding resmi tree-sitter). Prototipe
Fase 0 sebelumnya ditulis dalam Zig (`archive/zig-phase0/`, dibuat saat scaffold
Rust dimulai) dan dipertahankan sebagai referensi desain, bukan kode hidup.

## Build (setelah scaffold Rust)

Toolchain: **Rust stable** (dipin via `rust-toolchain.toml`).

```sh
cargo build             # binary: target/release/mcp-studio
cargo test              # unit + integration test
cargo fmt --check && cargo clippy -- -D warnings
```

## Struktur

```
.knowledges/     dokumen produk: PRD, arsitektur, data model, keputusan (D1–D20),
                 threat model, testing strategy, roadmap
src/             implementasi Rust (Fase 0 sedang discaffold)
```

## Konvensi

- Aturan coding: [`.knowledges/coding-rules.md`](./.knowledges/coding-rules.md)
- Data model: [`.knowledges/docs/data-model.md`](./.knowledges/docs/data-model.md)
- Keputusan arsitektur: [`.knowledges/docs/decisions.md`](./.knowledges/docs/decisions.md)
- Threat model: [`.knowledges/docs/threat-model.md`](./.knowledges/docs/threat-model.md)
