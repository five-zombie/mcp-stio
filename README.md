# MCP Studio

MCP server native **Rust** (single binary, tanpa runtime Node.js, tanpa CDN, SQLite bundled) untuk kolaborasi banyak agen AI pada satu atau banyak proyek:

- **Task Board Terdistribusi:** klaim tiket atomik, dependency graph, kontrak simbol hidup (D23/D24), deteksi ping-pong, dan piggyback notices.
- **Virtual Editor Zero-Conflict (AST):** copy-on-write buffer per tiket, preflight sintaks Rust (`tree-sitter`), dan atomic stitcher.
- **Tool Call Queue & Background Jobs (A9):** worker pool dengan backpressure eksplisit, timeout, serta background job (`job.start`, `job.status`, `job.wait`, `job.cancel`, `job.list`) dengan heartbeat dan completion notice.
- **Dashboard Control Plane Single-User:** setup token sekali pakai, sesi cookie + CSRF, manajemen workspace, token Bearer/OAuth2 + PKCE, header/CORS, diagnostik, serta observability live (SSE + polling fallback + TUI headless `--status`).
- **Public Access & Tunnel Opsional:** supervisor tunnel (`cloudflare`, `generic`, `external`), DNS verify, CORS engine, dan trusted proxy CIDR.
- **Proxy / Gateway & Multi-Port:** agregasi banyak upstream MCP bernamespace `<upstream>.<tool>` dengan SSRF guard, circuit breaker, failover, cache read-only, serta banyak listener multi-proyek dalam satu proses.

Transport: **HTTP/streamable dan HTTP+SSE** (`stdio` tidak didukung).

---

## Prasyarat & Build

Toolchain: **Rust stable** (dipin via `rust-toolchain.toml`).

```sh
# Build binary release (single binary)
cargo build --release --locked

# Cek bantuan CLI
./target/release/mcp-studio --help
```

Binary hasil build berada di `target/release/mcp-studio` (~6.4 MB).

---

## Cara Menjalankan (Quick Start)

### 1. Jalankan server (mode default: Control Plane + MCP Listener)

```sh
./target/release/mcp-studio --trusted-dir /path/ke/folder-proyek
```

Default endpoint lokal:
- **Dashboard Control Plane:** `127.0.0.1:8787` (buka di browser, skema HTTP lokal)
- **MCP Listener default:** `127.0.0.1:9845` (endpoint `POST /mcp`, health `GET /health`)
- **Data directory:** `~/.local/share/mcp-studio` (SQLite DB, backup pra-migrasi, buffer journal, `master.key`)

Pada **first-run** (belum ada akun), server mencetak **setup token** sekali pakai (berlaku 15 menit) di log console. Buka dashboard pada `127.0.0.1:8787`, masukkan setup token, dan buat akun operator (password minimal 12 karakter). Setelah akun dibuat, endpoint setup tertutup permanen.

### 2. Jalankan dengan port & data-dir kustom

```sh
./target/release/mcp-studio \
  --data-dir ./data \
  --host 127.0.0.1 --port 8787 \
  --mcp-host 127.0.0.1 --mcp-port 9845 \
  --trusted-dir /home/user/projects \
  --log-level info
```

### 3. Mode Headless (tanpa Dashboard Control Plane)

Cocok untuk server/SSH ketika hanya listener MCP yang dibutuhkan:

```sh
./target/release/mcp-studio --no-control-plane --mcp-host 127.0.0.1 --mcp-port 9845
```

### 4. Contoh Konfigurasi Klien MCP

Gunakan snippet klien yang tersedia langsung di dashboard (tab **Snippet klien**), atau konfigurasi manual pada klien MCP Anda:

```json
{
  "mcpServers": {
    "mcp-studio": {
      "url": "http://<host>:<mcp-port>/mcp",
      "transport": "streamable-http",
      "headers": {
        "Authorization": "Bearer <token-workspace>"
      }
    }
  }
}
```

> Catatan: pada workspace `dev` loopback bawaan (`auth_mode = none`), header `Authorization` bersifat opsional. Untuk akses publik / tunnel, aktifkan `bearer` atau `oauth` terlebih dahulu.

---

## Opsi CLI & Environment Variable

Urutan precedence konfigurasi (kanan menimpa kiri):
`default → file JSON (--config) → environment variable → CLI flag`

| Opsi CLI | Environment Variable | Default | Keterangan |
| --- | --- | --- | --- |
| `--config <path>` | — | — | File konfigurasi JSON |
| `--host <ip>` | `MCP_STUDIO_CONTROL_PLANE_HOST` | `127.0.0.1` | Host Dashboard Control Plane |
| `--port <n>` | `MCP_STUDIO_CONTROL_PLANE_PORT` | `8787` | Port Dashboard Control Plane |
| `--no-control-plane` | `MCP_STUDIO_CONTROL_PLANE_ENABLED=false` | `true` | Matikan control plane (mode headless) |
| `--mcp-host <ip>` | `MCP_STUDIO_MCP_HOST` | `127.0.0.1` | Host MCP listener default |
| `--mcp-port <n>` | `MCP_STUDIO_MCP_PORT` | `9845` | Port MCP listener default |
| `--data-dir <path>` | `MCP_STUDIO_DATA_DIR` | `~/.local/share/mcp-studio` | Direktori SQLite, backup, journal, master key |
| `--trusted-dir <path>` | — | `[]` | Direktori proyek tepercaya untuk mutasi (dapat diulang; deny by default) |
| `--log-level <level>` | `MCP_STUDIO_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `err` |
| — | `MCP_STUDIO_MCP_TIMEOUT_MS` | `60000` | Timeout eksekusi tool MCP (ms) |
| — | `MCP_STUDIO_MAX_BODY_BYTES` | `1048576` | Batas ukuran body HTTP masuk (byte) |
| — | `MCP_STUDIO_MASTER_KEY` | `<data-dir>/master.key` | Master key AEAD (hex 64 karakter / 32 byte) |

---

## Perintah Maintenance & Monitoring CLI

```sh
# Tampilkan ringkasan status seluruh workspace (TUI headless/SSH)
./target/release/mcp-studio --data-dir ./data --status

# Reset password akun operator (mencabut semua sesi aktif + menulis audit)
./target/release/mcp-studio --data-dir ./data --reset-password <username>

# Rotasi master key AEAD (re-enkripsi atomik seluruh tabel secrets)
./target/release/mcp-studio --data-dir ./data --rotate-master-key

# Hapus seluruh secret tak terbaca & buat master key baru
./target/release/mcp-studio --data-dir ./data --reset-secrets
```

---

## Pengembangan & Quality Gate

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Seluruh 215 test (unit, integration, concurrency, keamanan, fuzz/property, benchmark, load test) berjalan deterministik tanpa jaringan eksternal.

---

## Struktur Proyek

```text
crates/
  ast-engine/    parser & semantic contract hash berbasis tree-sitter (Rust)
  core/          queue, sessions, tickets, virtual editor, policy, CORS, proxy, background jobs
  storage/       SQLite bundled, migrasi 0001–0009, AEAD secrets, accounts, workspaces, tunnels, upstreams
  server/        binary `mcp-studio`: CLI, HTTP/MCP listener, control plane API, embedded dashboard assets
docs/
  operator-guide.md   panduan instalasi, backup/restore, upgrade & troubleshooting
.knowledges/          dokumentasi produk lengkap (PRD, arsitektur, data model, threat model, roadmap, audit)
```

---

## Dokumentasi Lanjutan

- Panduan operator & produksi: [`docs/operator-guide.md`](./docs/operator-guide.md)
- Basis pengetahuan lengkap: [`.knowledges/README.md`](./.knowledges/README.md)
- Roadmap & audit pra-rilis: [`.knowledges/roadmap/roadmap.md`](./.knowledges/roadmap/roadmap.md), [`.knowledges/roadmap/audit-roadmap.md`](./.knowledges/roadmap/audit-roadmap.md)
- Aturan coding & audit: [`.knowledges/coding-rules.md`](./.knowledges/coding-rules.md), [`audit.md`](./audit.md)
