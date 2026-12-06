# MCP Studio

MCP Studio is a native **Rust** MCP server (single binary, no Node.js runtime, no CDN, with bundled SQLite) for multi-agent AI collaboration on one or more projects:

- **Guided Workflow & Sprint/Milestone Plans (D32):** `workflow.status` 4-stage orientation (`bootstrap_knowledge` → `planning` → `execution` → `review_and_sync`), 3-tier `.knowledges/` scaffolding (`knowledge.scaffold`), and multi-ticket `Plan` creation, cross-ticket readiness validation, operator approval gate, and atomic batch promotion (`plan.create` → `plan.validate` → `plan.promote`).
- **Intent-Driven Task Board & Manifests (D23, D24, D27, D31):** declarative `ticket_type` (`feature` | `refactor` | `bugfix` | `cleanup`) and `files` manifest (`create` | `update` | `delete` + optional AST `symbol`), eager atomic locking on `ticket.claim`, dependency DAG, live symbol contracts, ping-pong detection, operator early-action notes, and automatic `.knowledges/` sync on deletion.
- **Zero-Conflict Virtual Editor (AST, D28, D30, D31):** multi-file `(ticket_id, path)` virtual sessions, Copy-on-Write (`CoW`) branches (`buffer.branch*`), `knl-view`-first optional symbol resolution with built-in `tree-sitter` fallback, Rust syntax preflight, atomic stitcher, and `QuiesceGate`-guarded atomic file deletion.
- **Tool Call Queue, Batch Composition & Background Jobs (A9, D30):** worker pool with explicit backpressure, `batch.exec` multi-step execution, output budgeting (`symbol_info_budget`, `default_max_tool_answer_chars`), `line_ending` normalization, and background jobs (`job.start`, `job.status`, `job.wait`, `job.cancel`, `job.list`) with heartbeat and completion notices.
- **Guarded Git & GitHub Actions Scopes (D33):** explicit `git:read`, `git:write`, `gh:read`, and `gh:write` scopes powering `git.*` (`status`, `diff`, `log`, `branch_list`, `add`, `commit`, `branch_create`, `checkout`, `push`) and `gh.*` (`actions_list`, `actions_view`, `actions_logs`, `pr_list`, `pr_view`, `actions_rerun`, `pr_create`, `pr_comment`) with safety guardrails and audit logging.
- **Single-User Control Plane Dashboard & OAuth 2.1 + DCR (D29):** one-time setup token, cookie session + CSRF, multi-port workspace lifecycle, Bearer + built-in OAuth 2.1 / PKCE / RFC 7591 DCR, per-session `session_id` UUID tracking & `knowledge.write` delegation, headers/CORS, request inspector, and live SSE + headless TUI (`--status`).
- **Public Access & Optional Tunnel / Proxy Gateway:** tunnel supervisor (`cloudflare`, `generic`, `external`), DNS verification, trusted proxy CIDRs, and upstream MCP aggregation (`<upstream>.<tool>`) with SSRF guard, circuit breaker, and failover.

Transport: **HTTP/streamable and HTTP+SSE** (`stdio` is not supported).

---

## Cara Menjalankan (How to Run)

### Opsi A — Menjalankan dari Versi Rilis (Prebuilt Release Binary)

Unduh arsip rilis sesuai platform dari halaman **GitHub Releases** (`five-zombie/mcp-stio`), verifikasi checksum SHA-256, ekstrak, lalu jalankan binary `mcp-studio`:

| Platform / Target | Arsip Rilis | Binary |
| --- | --- | --- |
| Linux (`x86_64`) | `mcp-studio-x86_64-unknown-linux-gnu.tar.gz` | `mcp-studio` |
| macOS Apple Silicon (`arm64`) | `mcp-studio-aarch64-apple-darwin.tar.gz` | `mcp-studio` |
| macOS Intel (`x86_64`) | `mcp-studio-x86_64-apple-darwin.tar.gz` | `mcp-studio` |
| Windows (`x86_64`) | `mcp-studio-x86_64-pc-windows-msvc.zip` | `mcp-studio.exe` |

```sh
# 1. Verifikasi checksum & ekstrak (Linux / macOS)
sha256sum -c SHA256SUMS.txt
tar -xzf mcp-studio-x86_64-unknown-linux-gnu.tar.gz

# 2. Jalankan binary rilis
./mcp-studio --trusted-dir /path/to/your/projects
```

### Opsi B — Build & Jalankan Release dari Source

Membutuhkan toolchain **Rust stable** (terkunci di `rust-toolchain.toml`):

```sh
# Build release teroptimasi (LTO + strip)
cargo build --release --locked

# Jalankan binary hasil build release
./target/release/mcp-studio \
  --data-dir ./data \
  --host 127.0.0.1 --port 8787 \
  --trusted-dir /path/to/your/projects \
  --log-level info
```

### Opsi C — Mode Debug / Development dari Source

Cocok saat mengembangkan fitur atau melakukan debugging dengan log level `debug`:

```sh
# Jalankan langsung via Cargo (debug build)
cargo run --bin mcp-studio -- \
  --data-dir ./.dev-data \
  --host 127.0.0.1 --port 8787 \
  --trusted-dir /path/to/your/projects \
  --log-level debug

# Atau build binary debug terlebih dahulu lalu jalankan
cargo build --bin mcp-studio
./target/debug/mcp-studio --data-dir ./.dev-data --trusted-dir /path/to/your/projects --log-level debug
```

> Catatan: Direktori `.dev-data/` sudah diabaikan di `.gitignore` agar state lokal pengujian tidak ikut ter-commit ke repositori.

### Mode Headless (Tanpa Control Plane Dashboard)

Cocok untuk server/VPS/SSH di mana workspace dengan `auto_start` tetap melayani MCP tanpa menjalankan UI dashboard:

```sh
./target/release/mcp-studio --no-control-plane --data-dir ./data --trusted-dir /path/to/your/projects
```

---

## Setup Awal & Konfigurasi Klien MCP

1. **First-Run Setup:** Saat pertama kali dijalankan (belum ada akun), server mencetak **setup token** sekali pakai (berlaku 15 menit) ke log console. Buka Dashboard di `127.0.0.1:8787` (HTTP lokal), masukkan setup token, dan buat akun operator (password minimal 12 karakter). Setelah akun dibuat, endpoint `/api/v1/setup` ditutup permanen.
2. **Buat Workspace:** Dari Dashboard, buat workspace baru yang menunjuk ke folder proyek (di dalam `--trusted-dir`), pilih `auth_mode` (`bearer` / `oauth` / `none` untuk loopback), lalu jalankan listener workspace.
3. **Hubungkan Klien MCP:** Salin snippet dari tab **Client snippet** di Dashboard (ganti `<mcp-port>` dan `<workspace-token>` sesuai konfigurasi workspace):

```json
{
  "mcpServers": {
    "mcp-studio": {
      "url": "http://<host>:<mcp-port>/mcp",
      "transport": "streamable-http",
      "headers": {
        "Authorization": "Bearer <workspace-token>"
      }
    }
  }
}
```

> **Integrasi `knl-view` (Opsional / First Option):** MCP Studio bekerja mandiri dengan parser `tree-sitter` Rust bawaan. Jika CLI `knl-view` terpasang di `PATH`, workspace dengan `symbol_source = "auto"` otomatis memprioritaskan `knl-view` terlebih dahulu untuk penelusuran graf simbol dan sinkronisasi `.knowledges/`.

---

## CLI Options & Environment Variables

Urutan prioritas konfigurasi (kanan menimpa kiri):
`default → JSON file (--config) → environment variable → CLI flag`

| CLI Option | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `--config <path>` | — | — | File konfigurasi JSON |
| `--host <ip>` | `MCP_STUDIO_CONTROL_PLANE_HOST` | `127.0.0.1` | Host Control Plane Dashboard |
| `--port <n>` | `MCP_STUDIO_CONTROL_PLANE_PORT` | `8787` | Port Control Plane Dashboard |
| `--no-control-plane` | `MCP_STUDIO_CONTROL_PLANE_ENABLED=false` | `true` | Nonaktifkan Control Plane (mode headless) |
| `--data-dir <path>` | `MCP_STUDIO_DATA_DIR` | `~/.local/share/mcp-studio` | Direktori SQLite DB, pre-migration backups, buffer journal, `master.key`, dan `logs/<workspace_id>.jsonl` |
| `--trusted-dir <path>` | — | `[]` | Direktori proyek tepercaya untuk mutasi (dapat diulang; *deny by default*) |
| `--log-level <level>` | `MCP_STUDIO_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `err` |
| `--symbol-info-budget <n>` | — | `8192` | Batas maksimum ukuran payload query simbol (byte) |
| `--max-tool-answer-chars <n>` | — | `32768` | Batas maksimum karakter respons per pemanggilan tool |
| `--line-ending <mode>` | — | `native` | Konvensi akhir baris saat menulis file ke disk (`native`, `lf`, `crlf`) |
| — | `MCP_STUDIO_MCP_TIMEOUT_MS` | `60000` | Timeout eksekusi tool MCP (ms) |
| — | `MCP_STUDIO_MAX_BODY_BYTES` | `1048576` | Batas maksimum ukuran body HTTP masuk (byte) |
| — | `MCP_STUDIO_MASTER_KEY` | `<data-dir>/master.key` | AEAD master key (64 karakter hex / 32 byte) |

---

## CLI Maintenance & Monitoring Commands

```sh
# Ringkasan status seluruh workspace (headless / SSH TUI)
mcp-studio --data-dir ./data --status

# Reset password akun operator (mencabut seluruh sesi aktif + mencatat audit)
mcp-studio --data-dir ./data --reset-password <username>

# Rotasi AEAD master key (mengenkripsi ulang seluruh tabel secrets secara atomik)
mcp-studio --data-dir ./data --rotate-master-key

# Hapus seluruh secret yang tidak terbaca dan buat master key baru
mcp-studio --data-dir ./data --reset-secrets
```

---

## Development & Build Quality Gate

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Seluruh **247 test** (`ast-engine`, `core`, `storage`, `server`: unit, integration, concurrency, security, fuzz/property, benchmark, dan load test) berjalan deterministik tanpa akses jaringan eksternal.

---

## Project Structure

```text
crates/
  ast-engine/    parser & semantic contract hash berbasis tree-sitter (Rust) + adapter knl-view-first opsional
  core/          queue, sessions, tickets, plans, virtual editor, policy, CORS, proxy, background jobs
  storage/       bundled SQLite, migrasi 0001–0016, AEAD secrets, accounts, workspaces, plans, tickets, mcp_sessions, tunnels, upstreams
  server/        binary `mcp-studio`: CLI, HTTP/MCP listener, OAuth 2.1 + DCR, control plane API, git/gh ops, embedded dashboard assets
docs/
  operator-guide.md   panduan instalasi, backup/restore, upgrade, dan troubleshooting
.knowledges/          basis pengetahuan lengkap (PRD, arsitektur, data model, threat model, decisions D1–D33, features, roadmap)
```

---

## Further Documentation

- Operator & production guide: [`docs/operator-guide.md`](./docs/operator-guide.md)
- Full knowledge base: [`.knowledges/README.md`](./.knowledges/README.md)
- Roadmap & pre-release audit: [`.knowledges/roadmap/roadmap.md`](./.knowledges/roadmap/roadmap.md), [`.knowledges/roadmap/audit-roadmap.md`](./.knowledges/roadmap/audit-roadmap.md)
- Coding rules & audit: [`.knowledges/coding-rules.md`](./.knowledges/coding-rules.md), [`audit.md`](./audit.md)
