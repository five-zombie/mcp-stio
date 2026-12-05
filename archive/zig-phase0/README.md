# Zig Phase 0 — reference archive

The first Phase 0 implementation of MCP Studio in **Zig** (45/45 tests passing on Zig 0.17.1),
archived per decision **D20** (`.knowledges/docs/decisions.md`) after the project
moved to Rust.

Contents:
- `src/` — config loader (4 layers), JSON logging, error model, minimal HTTP/1.1 server,
  MCP handshake (`initialize` + session), SQLite + migration runner + backup, secret service
  (0600 master key + XChaCha20-Poly1305).
- `build.zig` / `build.zig.zon` — Zig build script.
- `third_party/sqlite/` — amalgamation 3.54.1.0 (public domain).

Status: **no longer maintained, not included in build/test.** Kept as a design
reference — behavioral decisions (state machine, config precedence, log format, migration
order) remain the reference for the Rust implementation in `crates/`.

Valuable technical notes from the Zig period (still relevant for Rust):
- Live-plan propagation (D23) and anti-livelock (D24) were designed in docs, not yet implemented.
- SQLite pragmas: WAL, foreign_keys ON, busy_timeout 5000, synchronous NORMAL.
- Secret blob: `v1 || nonce(24) || ct||tag(16)`, AAD `owner_type:owner_id:name`.
