# Control Plane API

- **Status:** Draft
- **Dokumen terkait:** `architecture.md`, `data-model.md`, `mcp-protocol.md`, `../features/dashboard-control-plane.md`, `../features/accounts-auth.md`
- **Base URL:** `http://127.0.0.1:8787/api/v1`
- **Fase:** 4 (control plane), 5 (tunnel/CORS), 6 (upstream)

Dokumen ini mengunci kontrak antara dashboard, CLI, dan core. Dashboard bukan satu-satunya klien: semua aksi yang tersedia di UI harus tersedia lewat API yang sama.

## 1. Prinsip

- **Satu API, dua klien:** browser dan CLI memakai endpoint yang sama.
- **Control plane tidak mengeksekusi tool MCP.**
- **Setup tertutup permanen** setelah akun tunggal dibuat.
- **Mutasi selalu terautentikasi dan tercatat di audit.**
- **Error selalu eksplisit:** kode stabil, pesan manusiawi, `request_id`.
- **Deny by default:** route, origin, dan header yang tidak dikenal ditolak.
- **Secret write-only:** tidak ada endpoint yang mengembalikan nilai secret.
- **Instance settings read-only:** `trusted_dir_projects`, timeout default, dan `secret.*` berasal dari file/env; API hanya menampilkan nilai yang sudah diredaksi.
- **Operasi panjang asinkron:** start/stop/tunnel mengembalikan `operation_id`.

## 2. Transport & format

| Aspek | Aturan |
| --- | --- |
| Protokol | HTTP/1.1 di loopback; TLS opsional (`control_plane.tls.mode`). |
| Content-Type | `application/json; charset=utf-8` untuk request/response. |
| Batas body | 1 MB; lebih besar → `413`. |
| Encoding | UTF-8; angka waktu ISO-8601 UTC di JSON. |
| ID | UUIDv7/ULID di JSON. |
| Response sukses | `{ "data": ..., "meta": ... }` |
| Response list | `{ "data": [...], "meta": { "next_cursor": "..." } }` |
| Response error | `{ "error": { "code", "message", "details", "request_id" } }` |
| Cache | `Cache-Control: no-store` untuk semua API. |
| Kompresi | Tidak wajib; boleh `gzip` untuk respons besar. |

Contoh error:

```json
{
  "error": {
    "code": "workspace_busy",
    "message": "Workspace sedang menjalankan operasi lain.",
    "details": { "operation_id": "01J..." },
    "request_id": "01J..."
  }
}
```

## 3. Mode setup

Saat `users` kosong, **hanya** route berikut yang dapat diakses:

- `GET /healthz`
- `GET /version`
- `GET /api/v1/setup/status`
- `POST /api/v1/setup`

Route lain → `403 setup_required`.

Aturan setup:

- Hanya menerima koneksi loopback.
- Wajib header `X-Setup-Token` yang dicetak ke console saat first-run.
- Token sekali pakai, 128-bit, kedaluwarsa 15 menit.
- Body: `username`, `display_name`, `password`.
- Setelah sukses, setup ditutup permanen dan sesi login dibuat.
- Tidak ada endpoint HTTP untuk membuka setup kembali.

```http
POST /api/v1/setup
X-Setup-Token: <token>
Content-Type: application/json

{ "username": "operator", "display_name": "Operator", "password": "..." }
```

```json
{
  "data": {
    "user": { "id": 1, "username": "operator", "display_name": "Operator" },
    "csrf_token": "..."
  }
}
```

## 4. Autentikasi

### 4.1 Sesi dashboard

- `POST /api/v1/auth/login` → set cookie `mcp_studio_session`.
- Cookie: `HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` bila TLS.
- Body: `username`, `password`, opsional `remember`.
- Response memuat `user` dan `csrf_token`.
- `POST /api/v1/auth/logout` mencabut sesi aktif.
- `POST /api/v1/auth/logout-all` mencabut semua sesi.
- `GET /api/v1/auth/me` mengembalikan user + CSRF token baru bila diperlukan.

### 4.2 CSRF

- Semua `POST`/`PUT`/`PATCH`/`DELETE` dari browser wajib `X-CSRF-Token`.
- Pengecualian: `POST /auth/login` dan `POST /setup` (memakai kredensial/setup token).
- Token CSRF terikat ke sesi; rotasi saat login.
- Token salah/hilang → `403 csrf_invalid`, bukan `401`.

### 4.3 OAuth dashboard

- `POST /api/v1/account/oauth/link/start` → `{ "authorization_url": "..." }`.
- Callback **hanya** di `GET /api/v1/auth/oauth/callback` pada control plane.
- OAuth tidak pernah membuat akun; `(issuer, subject)` harus sudah tertaut.
- `DELETE /api/v1/account/oauth/link` melepas tautan.
- `GET/PUT /api/v1/account/oauth` mengatur issuer/client/scopes (secret write-only).

### 4.4 CLI / headless

- CLI memakai **Unix domain socket** `$XDG_RUNTIME_DIR/mcp-studio/control.sock` (fallback `/run/user/<uid>/...`), permission `0600`.
- Di Windows, CLI memakai **named pipe** `\\.\pipe\mcp-studio-control` dengan ACL user saat ini; perilaku dan payload sama.
- Protokol sama (HTTP/1.1 + JSON) agar router tidak diduplikasi.
- Autentikasi memakai peer credentials (`SO_PEERCRED` di Unix, token pipe/ACL di Windows), bukan cookie/CSRF.
- Jika socket/pipe tidak tersedia, CLI dapat memakai loopback HTTP dengan **admin token sekali pakai** yang dicetak ke console; token tidak disimpan di shell history.
- CLI tidak pernah mengirim secret lewat argumen command line; gunakan prompt/stdin.

## 5. Endpoint

### 5.1 Sistem

| Method | Path | Fungsi |
| --- | --- | --- |
| GET | `/healthz` | Liveness; tanpa auth. |
| GET | `/readyz` | Kesiapan DB/config; tanpa auth. |
| GET | `/version` | Versi app, skema, protokol MCP; tanpa auth. |
| GET | `/api/v1/system/info` | OS, arsitektur, uptime, versi, mode TLS. |
| GET | `/api/v1/system/settings` | Instance settings **read-only** dari file/env (nilai sensitif diredaksi). |
| GET | `/api/v1/system/diagnostics` | Cek disk, DB, port, key, tunnel binary. |

### 5.2 Setup & akun

| Method | Path | Fungsi |
| --- | --- | --- |
| GET | `/api/v1/setup/status` | `{ setup_required, setup_closed }`. |
| POST | `/api/v1/setup` | Buat akun tunggal. |
| GET | `/api/v1/account` | Profil akun. |
| PATCH | `/api/v1/account` | Ubah `display_name`. |
| POST | `/api/v1/account/password` | Ubah password; wajib password lama; mencabut sesi lain. |
| GET | `/api/v1/account/oauth` | Konfigurasi OAuth dashboard (tanpa secret). |
| PUT | `/api/v1/account/oauth` | Simpan issuer/client/scopes/redirect. |
| POST | `/api/v1/account/oauth/link/start` | Mulai penautan identitas. |
| DELETE | `/api/v1/account/oauth/link` | Lepas identitas OAuth. |
| GET | `/api/v1/sessions` | Daftar sesi aktif. |
| DELETE | `/api/v1/sessions/:id` | Cabut satu sesi. |

### 5.3 Workspace

| Method | Path | Fungsi |
| --- | --- | --- |
| GET | `/api/v1/workspaces` | List + status ringkas; filter `status`, `q`. |
| POST | `/api/v1/workspaces` | Buat workspace. |
| GET | `/api/v1/workspaces/:id` | Detail config + runtime. |
| PATCH | `/api/v1/workspaces/:id` | Ubah config yang aman. |
| DELETE | `/api/v1/workspaces/:id` | Hentikan lalu hapus; body wajib `{ "confirm_slug": "<slug>" }`. |
| POST | `/api/v1/workspaces/:id/clone` | Duplikasi config dengan slug/port baru; token/secret tidak ikut. |
| POST | `/api/v1/workspaces/:id/actions/start` | Mulai listener. |
| POST | `/api/v1/workspaces/:id/actions/stop` | Drain lalu stop. |
| POST | `/api/v1/workspaces/:id/actions/restart` | Stop + start. |
| POST | `/api/v1/workspaces/:id/actions/reload` | Terapkan config aman. |
| GET | `/api/v1/workspaces/:id/status` | Status runtime ringkas. |
| POST | `/api/v1/workspaces/:id/port/check` | Cek port bebas/bentrok. |
| POST | `/api/v1/workspaces/:id/diagnostics` | Jalankan preflight + self-test. |
| GET | `/api/v1/workspaces/:id/export` | Export config tanpa secret. |
| POST | `/api/v1/workspaces/import` | Import config; slug baru bila bentrok. |

Contoh create:

```json
{
  "slug": "mcp-studio",
  "title": "MCP Studio",
  "project_dir": "/home/user/projects/mcp-studio",
  "host": "127.0.0.1",
  "preferred_port": 9101,
  "mcp_name": "mcp-studio",
  "mcp_version": "0.1.0",
  "auth_mode": "bearer",
  "auto_start": false
}
```

Response `201`:

```json
{
  "data": {
    "id": "01J...",
    "slug": "mcp-studio",
    "status": "stopped",
    "preferred_port": 9101,
    "actual_port": null
  }
}
```

Aksi lifecycle mengembalikan `202`:

```json
{ "data": { "operation_id": "01J...", "state": "queued" } }
```

Clone mengembalikan `201` dengan workspace baru berstatus `stopped`. `slug`/`preferred_port` boleh diberikan; bila kosong, server memilih yang bebas. Clone tidak menyalin token, client secret, header sensitif, atau isi direktori proyek.

```json
{ "data": { "id": "01J...", "slug": "mcp-studio-copy", "status": "stopped" } }
```

Delete tanpa body atau `confirm_slug` yang tidak cocok → `422 invalid_config`; workspace tidak dihapus.

### 5.4 Header, CORS, limit

| Method | Path | Fungsi |
| --- | --- | --- |
| GET | `/api/v1/workspaces/:id/headers` | Response/required header (secret dimasker). |
| PUT | `/api/v1/workspaces/:id/headers` | Ganti response/required header. |
| GET | `/api/v1/workspaces/:id/cors` | Konfigurasi CORS. |
| PUT | `/api/v1/workspaces/:id/cors` | Simpan CORS. |
| GET | `/api/v1/workspaces/:id/limits` | Queue/timeout/body limit. |
| PUT | `/api/v1/workspaces/:id/limits` | Simpan limit. |

Aturan:

- Header terlarang (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, hop-by-hop) → `422 invalid_header`.
- Nilai dengan CR/LF → `422 invalid_header`.
- `require_headers` tidak boleh memuat header auth (`Authorization`, `Cookie`).
- `cors.allow_credentials=true` + origin `*` → `422 invalid_cors`.

### 5.5 Token & OAuth workspace

| Method | Path | Fungsi |
| --- | --- | --- |
| GET | `/api/v1/workspaces/:id/tokens` | Daftar token (prefix, scope, expiry, last used). |
| POST | `/api/v1/workspaces/:id/tokens` | Buat token; plaintext hanya di response ini. |
| POST | `/api/v1/tokens/:id/rotate` | Rotasi; plaintext baru hanya sekali. |
| DELETE | `/api/v1/tokens/:id` | Cabut token. |
| GET | `/api/v1/workspaces/:id/oauth` | Konfigurasi OAuth workspace (tanpa secret). |
| PUT | `/api/v1/workspaces/:id/oauth` | Simpan issuer, audience/resource, scopes, PKCE. |

Contoh create token:

```json
{ "name": "ci-agent", "scopes": ["tools:read", "tickets:write"], "expires_in_days": 90 }
```

```json
{
  "data": {
    "id": "01J...",
    "prefix": "mcs_ab12",
    "token": "mcs_ab12_...",
    "scopes": ["tools:read", "tickets:write"],
    "expires_at": "2027-03-04T00:00:00Z"
  }
}
```

`token` tidak pernah dikembalikan lagi setelah response ini.

### 5.6 Upstream connection

| Method | Path | Fungsi |
| --- | --- | --- |
| GET | `/api/v1/workspaces/:id/connections` | List connection profile. |
| POST | `/api/v1/workspaces/:id/connections` | Buat connection. |
| GET | `/api/v1/connections/:id` | Detail; secret dimasker. |
| PATCH | `/api/v1/connections/:id` | Ubah URL/header/timeout. |
| DELETE | `/api/v1/connections/:id` | Hapus connection. |
| POST | `/api/v1/connections/:id/test` | `initialize` + `tools/list` ke upstream. |

Connection profile terikat ke satu `workspace_id`. Untuk memakai ulang, clone workspace atau export/import profile tanpa secret.

Contoh:

```json
{
  "name": "contoh-upstream",
  "url": "https://mcp.example.com/mcp",
  "transport": "streamable",
  "auth_mode": "header",
  "headers": { "X-API-Key": "<secret>" },
  "timeout_ms": 60000
}
```

- Header bernilai secret ditulis sekali; response hanya `{ "X-API-Key": "••••" }`.
- `test` mengembalikan latensi, versi protokol, jumlah tool, dan error yang dapat ditindaklanjuti.
- URL link-local/metadata → `422 unsafe_upstream`.

### 5.7 Tunnel & domain

| Method | Path | Fungsi |
| --- | --- | --- |
| GET | `/api/v1/workspaces/:id/tunnel` | Config + runtime + DNS status. |
| PUT | `/api/v1/workspaces/:id/tunnel` | Simpan provider/hostname/CIDR. |
| POST | `/api/v1/workspaces/:id/tunnel/actions/start` | Mulai tunnel. |
| POST | `/api/v1/workspaces/:id/tunnel/actions/stop` | Stop tunnel. |
| POST | `/api/v1/workspaces/:id/tunnel/actions/restart` | Restart tunnel. |
| POST | `/api/v1/workspaces/:id/tunnel/verify` | Cek DNS + health publik. |

- Workspace `auth_mode='none'` → start tunnel ditolak `422 public_requires_auth`.
- `provider='none'` menghapus hostname/public URL.
- Satu domain aktif per workspace: `hostname`/`public_url` bentrok → `422 invalid_config`.
- Token tunnel write-only; response hanya `has_token: true`.

### 5.8 Operasi & observability

| Method | Path | Fungsi |
| --- | --- | --- |
| GET | `/api/v1/operations/:id` | Status operasi asinkron. |
| DELETE | `/api/v1/operations/:id` | Batalkan bila masih `queued`. |
| GET | `/api/v1/workspaces/:id/queue` | Snapshot queue + queue wait. |
| GET | `/api/v1/workspaces/:id/tools` | Tool yang terlihat oleh token/workspace. |
| GET | `/api/v1/workspaces/:id/metrics?range=1h` | Metrik agregat. |
| GET | `/api/v1/workspaces/:id/logs?level=warn&limit=200` | Log terfilter. |
| GET | `/api/v1/audit?action=&workspace_id=&cursor=` | Audit paginasi. |
| GET | `/api/v1/events` | SSE untuk status live dashboard. |

`/events` memakai format SSE yang sama dengan `mcp-protocol.md` (event `status`, `queue`, `metric`, `log`, heartbeat), tetapi **bukan** endpoint MCP dan tidak menerima `Mcp-Session-Id`. WebSocket tidak disediakan pada MVP.

## 6. Operasi asinkron

- `start`, `stop`, `restart`, `reload`, `tunnel.*`, `diagnostics`, dan `connection.test` membuat `operations`.
- Hanya satu operasi aktif per workspace; kedua → `409 workspace_busy`.
- State: `queued` → `running` → `succeeded`/`failed`/`cancelled`.
- `stop` melakukan drain dengan deadline; timeout → `failed` dengan `drain_timeout`.
- Operasi selesai disimpan minimal 24 jam untuk polling UI/CLI.
- `DELETE /operations/:id` hanya membatalkan yang masih `queued`.

## 7. Idempotency

- Header `Idempotency-Key` didukung pada semua `POST` mutasi.
- Kunci disimpan 24 jam bersama hash body + response.
- Key sama + body sama → response lama dikembalikan.
- Key sama + body berbeda → `409 idempotency_conflict`.
- Tanpa key, request tetap diproses; aksi lifecycle pada state yang salah → `409 invalid_state`.

## 8. Pagination, filter, sorting

- Cursor opaque: `?limit=50&cursor=...`.
- `limit` default 50, maksimum 200.
- Response: `meta.next_cursor` (`null` bila habis).
- Filter umum: `status`, `q`, `created_after`, `created_before`.
- Sorting default `created_at desc`; kolom yang diizinkan didokumentasikan per endpoint.
- Cursor tidak boleh membocorkan offset internal atau isi tabel.

## 9. Status code

| Code | Penggunaan |
| --- | --- |
| `200` | Sukses baca/ubah. |
| `201` | Resource dibuat. |
| `202` | Operasi asinkron diterima. |
| `204` | Sukses tanpa body (delete/logout). |
| `400` | JSON/parameter tidak valid. |
| `401` | Belum login / sesi kedaluwarsa. |
| `403` | CSRF salah, setup required, atau akses ditolak. |
| `404` | Resource tidak ditemukan. |
| `409` | Konflik state, operasi aktif, idempotency conflict. |
| `412` | Precondition gagal (mis. versi config). |
| `413` | Body terlalu besar. |
| `415` | Content-Type salah. |
| `422` | Validasi domain/config gagal. |
| `429` | Rate limit; sertakan `Retry-After`. |
| `500` | Error internal tanpa stack trace. |
| `503` | DB/key/tunnel tidak siap. |

## 10. Kode error stabil

| Code | Arti |
| --- | --- |
| `setup_required` | Belum ada akun; hanya setup yang tersedia. |
| `setup_closed` | Setup sudah selesai. |
| `setup_token_invalid` | Token setup salah/kedaluwarsa. |
| `invalid_credentials` | Login gagal (tanpa membedakan user/password). |
| `session_expired` | Sesi dashboard tidak valid. |
| `csrf_invalid` | CSRF hilang/salah. |
| `oauth_account_missing` | Identitas OAuth tidak tertaut ke akun. |
| `workspace_not_found` | Workspace tidak ada. |
| `workspace_busy` | Operasi lain sedang berjalan. |
| `invalid_state` | Aksi tidak sah untuk state saat ini. |
| `port_in_use` | Port tidak tersedia. |
| `invalid_config` | Config gagal validasi. |
| `invalid_header` | Nama/nilai header tidak sah. |
| `invalid_cors` | Kombinasi CORS tidak aman. |
| `public_requires_auth` | `auth: none` tidak boleh publik. |
| `unsafe_upstream` | URL upstream terlarang (SSRF). |
| `upstream_unreachable` | Connection test gagal. |
| `secret_missing` | Secret diperlukan tetapi belum diisi. |
| `tunnel_unavailable` | Provider/binary/token tunnel tidak siap. |
| `idempotency_conflict` | Key sama, body berbeda. |
| `rate_limited` | Terlalu banyak request. |
| `internal_error` | Error tak terduga. |

Kode tidak pernah berubah makna; kode baru ditambahkan, bukan mengganti yang lama.

## 11. Rate limit

| Aksi | Default |
| --- | --- |
| Login | 5/menit per IP + backoff |
| Setup | 3/menit per IP |
| Mutasi control plane | 60/menit per sesi |
| Baca control plane | 300/menit per sesi |
| Connection test | 10/menit per workspace |
| Tunnel verify | 10/menit per workspace |

- `429` menyertakan `Retry-After`.
- Rate limit tidak boleh membocorkan keberadaan username/workspace.

## 12. Keamanan HTTP

- Bind default `127.0.0.1`; tidak ada CORS untuk API dashboard.
- Validasi `Host` terhadap host:port yang dikonfigurasi (anti DNS rebinding).
- Tolak `Origin` asing; `Origin: null` ditolak.
- Header respons:
  - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: no-referrer`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=()`
  - `Cache-Control: no-store`
  - `Strict-Transport-Security` hanya saat TLS.
- Tidak ada inline script/style; aset di-embed dan dilayani dari origin sendiri.
- Stack trace tidak pernah dikirim ke klien; hanya `request_id` untuk korelasi log.

## 13. Audit

Setiap mutasi menulis audit dengan:

- `actor_type`: `user`, `cli`, `system`, atau `oauth`
- `action`: mis. `workspace.start`, `token.create`, `tunnel.verify`
- `workspace_id`/`target_id`
- `ip` (tanpa forwarded header dari sumber tak tepercaya)
- `metadata_json` yang sudah diredaksi

Aksi baca sensitif (mis. melihat daftar token) tidak menulis audit penuh, tetapi dicatat di log debug tanpa secret.

## 14. CLI parity

| Command | Endpoint |
| --- | --- |
| `mcp-studio status` | `GET /system/info` + `GET /workspaces` |
| `mcp-studio setup` | `POST /setup` |
| `mcp-studio workspace list` | `GET /workspaces` |
| `mcp-studio workspace create` | `POST /workspaces` |
| `mcp-studio workspace start <slug>` | `POST /workspaces/:id/actions/start` |
| `mcp-studio workspace stop <slug>` | `POST /workspaces/:id/actions/stop` |
| `mcp-studio workspace clone <slug>` | `POST /workspaces/:id/clone` |
| `mcp-studio workspace port <slug> <port>` | `PATCH /workspaces/:id` |
| `mcp-studio token create <slug>` | `POST /workspaces/:id/tokens` |
| `mcp-studio token revoke <id>` | `DELETE /tokens/:id` |
| `mcp-studio tunnel verify <slug>` | `POST /workspaces/:id/tunnel/verify` |
| `mcp-studio admin reset-password` | operasi lokal via socket/DB terkunci |
| `mcp-studio audit` | `GET /audit` |

Exit code CLI:

| Code | Arti |
| --- | --- |
| `0` | Sukses |
| `1` | Error umum |
| `2` | Penggunaan/argumen salah |
| `3` | Resource tidak ditemukan |
| `4` | Konflik state |
| `5` | Auth/izin gagal |
| `6` | Control plane tidak tersedia |
| `7` | Validasi/config gagal |

## 15. Acceptance criteria

- [ ] Setup hanya tersedia saat belum ada akun dan menutup permanen setelah sukses.
- [ ] Browser memakai cookie + CSRF; CLI memakai Unix socket tanpa CSRF.
- [ ] Semua aksi dashboard punya endpoint API yang setara.
- [ ] Start/stop/restart/reload mengembalikan operasi dan mencegah operasi ganda.
- [ ] Set port/title/header/auth/connection/tunnel dapat diubah lewat API.
- [ ] Secret write-only; response tidak pernah memuat plaintext.
- [ ] Status code dan kode error konsisten serta diuji.
- [ ] Idempotency key mencegah duplikasi mutasi.
- [ ] Pagination cursor stabil dan tidak membocorkan offset.
- [ ] Rate limit dan `Retry-After` bekerja.
- [ ] Host/Origin validation aktif; API tidak mengirim CORS.
- [ ] Header keamanan dashboard terpasang.
- [ ] Audit mencatat aktor, aksi, target, dan hasil tanpa secret.
- [ ] Control plane dapat dimatikan tanpa menghentikan listener MCP.
