# Panduan Operator MCP Studio

Panduan instalasi, konfigurasi, operasional, upgrade, dan troubleshooting untuk menjalankan **MCP Studio** di luar lingkungan pengembangan.

## 1. Instalasi & Build

MCP Studio dikompilasi sebagai **single binary** native Rust tanpa runtime Node.js, tanpa CDN, dan dengan SQLite ter-embed (`rusqlite` bundled).

```sh
cargo build --release --locked
# Binary hasil kompilasi:
./target/release/mcp-studio --help
```

Untuk rilis terpaket (`.tar.gz` / `.zip`), verifikasi integritas dengan `sha256sum -c SHA256SUMS.txt` sebelum dijalankan.

## 2. Urutan Precedence Konfigurasi

Instance config memuat lapisan secara berurutan (kanan menimpa kiri):

```
default → file JSON (--config) → environment variable → CLI flag
```

| Opsi | Env | Default | Keterangan |
| --- | --- | --- | --- |
| `--host` / `--port` | `MCP_STUDIO_CONTROL_PLANE_HOST` / `MCP_STUDIO_CONTROL_PLANE_PORT` | `127.0.0.1:8787` | Dashboard & Control Plane |
| `--mcp-host` / `--mcp-port` | `MCP_STUDIO_MCP_HOST` / `MCP_STUDIO_MCP_PORT` | `127.0.0.1:9845` | Listener MCP default |
| `--no-control-plane` | `MCP_STUDIO_CONTROL_PLANE_ENABLED=false` | `true` | Mode headless (control plane mati, MCP tetap hidup) |
| `--data-dir` | `MCP_STUDIO_DATA_DIR` | `~/.local/share/mcp-studio` | Lokasi SQLite, backup, buffer journal, dan master key |
| `--trusted-dir` | — | `[]` | Direktori root proyek yang diizinkan untuk mutasi (dapat diulang; deny by default) |
| `--log-level` | `MCP_STUDIO_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `err` |

## 3. First-Run Setup & Akun Operator

1. Jalankan `mcp-studio`. Pada first-run (belum ada akun), server mencetak **setup token** sekali pakai (TTL 15 menit) ke log console.
2. Buka dashboard control plane pada alamat loopback `127.0.0.1:8787` lewat browser, masukkan setup token, buat satu akun operator (sandi minimal 12 karakter, non-umum).
3. Setelah akun dibuat, endpoint `/api/v1/setup` tertutup permanen.

### Perintah CLI Maintenance

```sh
# Reset password akun operator (mencabut seluruh sesi aktif & menulis audit)
mcp-studio --reset-password <username>

# Rotasi master key AEAD (re-enkripsi atomik seluruh tabel secrets + bump key_version)
mcp-studio --rotate-master-key

# Hapus seluruh secret bila master key hilang (operator mengisi ulang token/secret)
mcp-studio --reset-secrets

# Snapshot status TUI headless (cocok untuk SSH/monitoring)
mcp-studio --status
```

## 4. Keamanan Master Key & Backup SQLite

- **Master Key:** dibaca dari env `MCP_STUDIO_MASTER_KEY` (hex 64 karakter / 32 byte) atau otomatis dibuat di `<data_dir>/master.key` dengan permission `0600`. Master key **tidak pernah** disimpan di SQLite atau backup DB.
- **Backup Pra-Migrasi:** setiap kali versi binary baru membawa migrasi skema baru, SQLite backup API otomatis membuat salinan konsisten di `<data_dir>/backups/` sebelum migrasi diterapkan.
- **Restore:** hentikan proses `mcp-studio`, ganti file `.db` dengan file backup yang diinginkan, pastikan `master.key` sesuai, lalu jalankan ulang.

## 5. Multi-Workspace, Tunnel & Reverse Proxy

- **Multi-Port:** tambah workspace melalui dashboard (`Multi-Listener & Workspaces`) atau `POST /api/v1/workspaces`. Setiap listener memiliki port, identitas (`/` dan `/health`), token, tiket, dan kebijakan CORS independen.
- **Public Access & Tunnel:** workspace dengan `auth_mode = none` **selalu ditolak** untuk start tunnel (`422 public_requires_auth`). Aktifkan `bearer` atau `oauth` terlebih dahulu.
- **Trusted Proxy CIDR:** isi `trusted_proxy_cidrs` hanya dengan CIDR reverse proxy/tunnel internal. Header `X-Forwarded-*` dari IP di luar CIDR selalu diabaikan.
- **Upstream Proxy & SSRF Guard:** URL upstream hanya menerima `http`/`https` publik; alamat loopback, privat, link-local, dan metadata cloud (`169.254.169.254`, `metadata.google.internal`, `fe80::/10`, `fd00:ec2::254`) diblokir (`422 unsafe_upstream`).

## 6. Upgrade & Troubleshooting

### Prosedur Upgrade
1. Hentikan proses `mcp-studio` lama secara graceful (`SIGINT` / `SIGTERM`).
2. Ganti binary dengan versi baru.
3. Jalankan binary baru — migration runner bersifat forward-only & idempoten dan otomatis membuat backup pra-migrasi.
4. Periksa `mcp-studio --status` dan `/healthz`.

### Masalah Umum
- **`permission file master key terlalu longgar`:** jalankan `chmod 600 <data_dir>/master.key`.
- **`port_in_use` saat start workspace:** aktifkan `port_fallback: true` atau ubah `preferred_port` lewat dashboard.
- **`public_requires_auth` saat start tunnel:** ubah `auth_mode` workspace dari `none` ke `bearer` atau `oauth`.
- **`unsafe_upstream` saat menambah upstream:** pastikan URL tidak mengarah ke alamat internal/metadata/link-local.
