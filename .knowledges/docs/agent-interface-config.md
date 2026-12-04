# Agent Interface & Konfigurasi

- **Status:** Draft
- **Dokumen terkait:** `prd.md` (FR-3, FR-5, FR-11–FR-14), `../features/tool-call-queue.md`, `../features/workspaces.md`, `../features/accounts-auth.md`, `../features/tunnel-domain.md`

Kunci konfigurasi di bawah menjadi input langsung bagi **Tool Call Queue**, **control plane**, dan **telemetri**. Nilai default harus aman dan dapat diubah per workspace/listener.

## 1. Antarmuka agen

| Key | Default | Fungsi |
| --- | --- | --- |
| `agent_interface` | `REPL` | Mode interaksi agen; `REPL` sebagai default interaktif. |
| `agent_logs` | aktif | Mencatat aktivitas agen dan pemanggilan tool untuk audit/debug. |

**REPL/batch** memungkinkan beberapa operasi dieksekusi dalam satu permintaan; hanya hasil akhir yang masuk konteks agen. Ini mengurangi jumlah tool call dan beban queue.

## 2. Batas output & konteks

| Key | Default | Fungsi |
| --- | --- | --- |
| `symbol_info_budget` | batas | Maksimum informasi simbol yang dikirim per query. |
| `default_max_tool_answer_chars` | batas | Batas default panjang jawaban tool. |
| `mcp_timeout` | durasi | Timeout default pemanggilan MCP sebelum dianggap `timed_out`. |

Pemotongan dilakukan **di hulu**, sebelum output masuk ke queue dan telemetri, agar konteks agen tetap ramping.

## 3. Path & kepercayaan

| Key | Default | Fungsi |
| --- | --- | --- |
| `trusted_dir_projects` | daftar | Direktori proyek yang dipercaya untuk operasi tulis/eksekusi. |
| `ignored_paths` | daftar | Path yang dikecualikan dari scanning, indexing, dan tracing simbol. |
| `line_ending` | `native` | Konvensi akhir baris saat menulis: `lf`, `crlf`, atau `native`. |
| `trace_lsp_communication` | `false` | Tracing lalu lintas LSP; opt-in karena mahal dan berisik. |

- Hanya `trusted_dir_projects` yang boleh menerima operasi mutasi.
- `ignored_paths` berlaku konsisten untuk editing, simbol, dan observability.
- `line_ending: native` mengikuti konvensi file yang sudah ada; fallback ke LF untuk file baru.

## 4. Tool eksternal & upstream

| Key | Default | Fungsi |
| --- | --- | --- |
| `registered_external_tool` | daftar | Tool eksternal yang terdaftar dan boleh dipanggil scheduler. |
| `upstreams` | daftar | Server MCP yang menjadi tujuan proxy/gateway. |
| `upstream.connection.name` | — | Nama connection profile yang dipakai proxy. |
| `upstream.connection.url` | — | URL upstream; hanya `http`/`https`. |
| `upstream.connection.transport` | `streamable` | `streamable` atau `sse`; stdio tidak didukung. |
| `upstream.connection.auth_mode` | `none` | `none`, `bearer`, atau `header`. |
| `upstream.connection.headers` | `{}` | Header koneksi, termasuk `Authorization: Bearer ...`; disimpan terenkripsi. |
| `upstream.connection.timeout_ms` | `60000` | Timeout request ke upstream. |
| `upstream.connection.health_path` | `/health` | Path health check upstream. |

Tool atau upstream yang tidak terdaftar ditolak sebelum masuk queue (deny by default). Connection profile bersifat **per workspace** pada MVP; pemakaian ulang dilakukan lewat clone workspace atau export/import tanpa secret. Header sensitif disimpan terenkripsi, dimasker di UI, dan diuji lewat **Test connection** sebelum dipakai.

## 5. Akun & sesi dashboard

| Key | Default | Fungsi |
| --- | --- | --- |
| `account.mode` | `first-run` | Mode setup akun pertama; tertutup permanen setelah akun ada. |
| `account.password_hash` | `argon2id` | Algoritma hash password. |
| `account.password_min_length` | `12` | Panjang minimum password. |
| `session.idle_timeout` | `30m` | Sesi tidak aktif sebelum dianggap kedaluwarsa. |
| `session.absolute_timeout` | `12h` | Batas usia sesi. |
| `session.cookie_secure` | `auto` | `auto` mengikuti TLS; `true` memaksa Secure. |
| `session.cookie_same_site` | `lax` | `lax` atau `strict`. |
| `login.rate_limit` | `5/menit` | Batas percobaan login per IP/username. |
| `setup.bind` | `127.0.0.1` | Bind setup awal; tidak boleh publik. |
| `control_plane.host` | `127.0.0.1` | Host dashboard. |
| `control_plane.port` | `8787` | Port dashboard, terpisah dari listener MCP. |
| `account.oauth.enabled` | `false` | Aktifkan login OAuth untuk dashboard. |
| `account.oauth.issuer` | — | URL issuer OIDC dashboard. |
| `account.oauth.client_id` | — | Client ID untuk login dashboard. |
| `account.oauth.client_secret` | — | Secret client; disimpan terenkripsi. |
| `account.oauth.scopes` | `openid profile email` | Scope login dashboard. |
| `account.oauth.redirect_uri` | — | Harus mengarah ke control plane, bukan port workspace. |
| `account.oauth.require_existing_account` | `true` | Wajib akun lokal; tidak dapat dimatikan. |
| `account.oauth.allow_email_link` | `false` | Izinkan penautan via email terverifikasi, hanya jika akun sudah ada. |
| `account.oauth.allowed_domains` | `[]` | Batas domain email untuk login OAuth (opsional). |
| `control_plane.tls.mode` | `off` | `off`, `file`, atau `behind_proxy`; HTTPS langsung atau reverse proxy tepercaya. |
| `control_plane.tls.cert_file` | — | Sertifikat TLS untuk mode `file`. |
| `control_plane.tls.key_file` | — | Private key TLS untuk mode `file`. |

Dashboard adalah **single-user**: maksimal satu baris `users`, tanpa role/RBAC, dan tanpa route pembuatan akun kedua. Login OAuth dashboard **tidak pernah membuat akun**. Identitas dicocokkan ke `(issuer, subject)` yang sudah ditautkan ke akun lokal; jika tidak ada, login ditolak. Callback OAuth hanya dilayani control plane.

### Secret & master key

| Key | Default | Fungsi |
| --- | --- | --- |
| `secret.master_key_source` | `auto` | `auto`, `keyring`, `file`, atau `env`. |
| `secret.master_key_file` | `~/.local/share/mcp-studio/master.key` | Lokasi key file; permission `0600` wajib. |
| `secret.master_key_env` | `MCP_STUDIO_MASTER_KEY` | Nama env untuk container/headless. |
| `secret.cipher` | `xchacha20-poly1305` | AEAD untuk secret; alternatif `aes-256-gcm`. |
| `secret.key_version` | `1` | Versi key aktif; dipakai untuk rotasi. |

Master key tidak disimpan di SQLite. Secret menyimpan `nonce`, `ciphertext`, dan `key_version`; AAD berisi `owner_type:owner_id:name`. Jika key hilang, secret harus diisi ulang.

## 6. Auth workspace

| Key | Default | Fungsi |
| --- | --- | --- |
| `auth.mode` | `bearer` | `bearer`, `oauth`, atau `none` (hanya loopback). |
| `auth.bearer.token_ttl` | `90d` | Umur token bearer. |
| `auth.bearer.allow_multiple` | `true` | Izinkan beberapa token per workspace. |
| `auth.oauth.issuer` | — | URL issuer OIDC. |
| `auth.oauth.client_id` | — | Client ID untuk authorization code/PKCE. |
| `auth.oauth.client_secret` | — | Secret client; disimpan terenkripsi. |
| `auth.oauth.scopes` | daftar | Scope yang diminta/diterima. |
| `auth.oauth.audience` | — | Audience yang wajib ada di token. |
| `auth.oauth.resource` | — | Resource indicator (RFC 8707) untuk endpoint workspace. |
| `auth.oauth.pkce` | `required` | `required` untuk klien publik; hanya S256. |
| `auth.oauth.protected_resource_metadata` | `true` | Publikasikan `/.well-known/oauth-protected-resource`. |
| `auth.oauth.jwks_cache_ttl` | `10m` | TTL cache JWKS. |
| `auth.oauth.introspection` | `false` | Aktifkan introspection untuk token opaque. |

Token bearer ditampilkan sekali saat dibuat; yang disimpan hanya hash (SHA-256 + pepper) dan prefix. OAuth memakai provider eksternal—mcp-studio adalah **resource server**, bukan identity provider. Klien MCP memakai authorization code + PKCE (S256), dan token harus memiliki audience/resource yang benar.

## 7. Workspace & listener

| Key | Default | Fungsi |
| --- | --- | --- |
| `workspace.slug` | — | Identitas unik workspace. |
| `workspace.title` | — | Nama tampilan di dashboard dan `initialize`. |
| `workspace.description` | — | Deskripsi singkat. |
| `workspace.project_dir` | — | Direktori proyek absolut; harus di `trusted_dir_projects`. |
| `workspace.host` | `127.0.0.1` | Host listener MCP. |
| `workspace.port` | — | Preferred port listener MCP. |
| `workspace.port_fallback` | `true` | Cari port bebas bila port utama bentrok. |
| `workspace.mcp_name` | slug | Nama server pada `initialize`. |
| `workspace.mcp_version` | versi app | Versi server pada `initialize`. |
| `workspace.mcp_instructions` | — | Instruksi server untuk klien. |
| `workspace.auto_start` | `false` | Start otomatis saat aplikasi berjalan. |
| `workspace.response_headers` | `{}` | Header tambahan pada respons. |
| `workspace.require_headers` | `[]` | Header wajib pada request masuk. |
| `workspace.cors` | `auto` | `off`, `auto`, atau `custom`; `auto` efektif `off` sampai `public_url` ada. |
| `editor.buffer.ram_budget_mb` | `256` | Anggaran RAM buffer per workspace; kelebihan meng-evict buffer idle (LRU). |
| `editor.buffer.idle_evict_after` | `10m` | Buffer tanpa aktivitas selama ini di-evict dari RAM; dimuat ulang dari journal saat dibutuhkan. |
| `ticket.max_contract_mutations` | `2` | Budget revisi kontrak publik per tiket; habis → Frozen, wajib escalate (D24). |
| `ticket.ping_pong.window_ms` | `180000` | Jendela deteksi ping-pong mutasi kontrak dua arah. |
| `ticket.ping_pong.threshold` | `3` | Batas mutasi dalam jendela sebelum kedua tiket dibekukan. |
| `workspace.symbol_source` | `auto` | `auto`, `treesitter`, atau `external`. |

Header terlarang seperti `Host`, `Content-Length`, `Transfer-Encoding`, dan `Connection` tidak dapat di-override. Nilai sensitif dimasker di UI dan diredaksi di log. Tidak ada `workspace.upstream_headers`; seluruh header upstream berada di connection profile agar hanya ada satu sumber kebenaran.

## 8. Tunnel & CORS

| Key | Default | Fungsi |
| --- | --- | --- |
| `tunnel.enabled` | `false` | Aktifkan public ingress untuk workspace/proxy. |
| `tunnel.provider` | `none` | `cloudflare`, `generic`, `external`, atau `none`. |
| `tunnel.hostname` | — | Hostname publik, mis. `mcp.example.com`. |
| `tunnel.public_url` | — | URL publik lengkap, mis. `https://mcp.example.com`. |
| `tunnel.token` | — | Token tunnel; disimpan terenkripsi dan tidak pernah dilog. |
| `tunnel.command` | — | Template perintah untuk provider `generic`. |
| `tunnel.auto_start` | `false` | Start tunnel bersama workspace; opt-in agar publik tidak aktif tak sengaja. |
| `tunnel.health_path` | `/health` | Path health check lokal. |
| `tunnel.trusted_proxy_cidrs` | `[]` | CIDR yang boleh mengirim `X-Forwarded-*`. |
| `tunnel.verify_public_url` | `false` | Cek URL publik setelah start. |
| `cors.mode` | `auto` | `off`, `auto`, atau `custom`. |
| `cors.allowed_origins` | `[]` | Origin eksplisit untuk mode `custom`. |
| `cors.allow_public_url` | `true` | Mode `auto` mengizinkan `tunnel.public_url`. |
| `cors.allow_subdomain_wildcard` | `false` | Izinkan `https://*.example.com` (opt-in). |
| `cors.allowed_methods` | `GET, POST, DELETE, OPTIONS` | Method yang diizinkan. |
| `cors.allowed_headers` | daftar MCP | Header yang diizinkan pada preflight. |
| `cors.expose_headers` | `Mcp-Session-Id, MCP-Protocol-Version` | Header yang boleh dibaca klien browser. |
| `cors.allow_credentials` | `false` | Hanya boleh `true` dengan origin eksplisit, bukan `*`. |
| `cors.max_age` | `600` | Cache preflight dalam detik. |

Tunnel bersifat opsional; tanpa tunnel server tetap berjalan lokal. Workspace dengan `auth.mode: none` tidak boleh diekspos publik. CORS mengatur browser, bukan identitas—bearer/OAuth tetap wajib. Preflight `OPTIONS` dijawab tanpa auth, request sebenarnya tetap melewati auth. Mode `cors.mode: auto` hanya mengizinkan `tunnel.public_url`; bila `public_url` kosong, CORS efektif `off`.

## 9. Precedence & validasi

Config dibagi dua lapisan agar env/CLI tidak menimpa keinginan operator yang tersimpan di dashboard.

**Instance config** (`trusted_dir_projects`, `control_plane.*`, `mcp_timeout` default, `secret.*`, batas global):

1. Default bawaan.
2. File konfigurasi (global → project → local override).
3. Environment.
4. Flag CLI.

**Workspace config** (`workspace.*`, `auth.*`, `cors.*`, `tunnel.*`, connection profile):

1. Default bawaan.
2. File konfigurasi workspace (bila ada).
3. Database workspace (hasil edit dashboard).

Environment dan CLI **tidak** menimpa workspace config. Instance settings tidak disimpan di SQLite pada MVP dan hanya ditampilkan read-only di dashboard.

Validasi dilakukan saat startup dan saat aksi dashboard; konfigurasi tidak valid menggagalkan start dengan pesan jelas. Perubahan yang aman dapat di-reload per listener; perubahan struktural (mis. port, domain tunnel) memerlukan restart workspace/tunnel.

## 10. Interaksi dengan queue

- `mcp_timeout` menjadi deadline default; tool dapat menetapkan deadline lebih ketat.
- `default_max_tool_answer_chars` dan `symbol_info_budget` menentukan ukuran respons, bukan ukuran antrean.
- `registered_external_tool` menentukan admission; tool tak terdaftar tidak pernah masuk worker.
- `agent_interface: REPL` mendorong komposisi operasi sehingga satu request menghasilkan satu entri queue.
- `agent_logs` mengisi audit trail; secret tetap diredaksi.

## 11. Contoh konfigurasi workspace (indikatif)

```json
{
  "slug": "mcp-studio",
  "title": "MCP Studio",
  "project_dir": "/home/user/projects/mcp-studio",
  "host": "127.0.0.1",
  "port": 9101,
  "port_fallback": true,
  "mcp_name": "mcp-studio",
  "mcp_version": "0.1.0",
  "mcp_instructions": "Gunakan tiket dan commit virtual buffer.",
  "auth": {
    "mode": "bearer"
  },
  "response_headers": {
    "X-MCP-Workspace": "mcp-studio"
  },
  "require_headers": [],
  "upstream_connections": [
    {
      "name": "contoh-upstream",
      "url": "https://mcp.example.com/mcp",
      "transport": "streamable",
      "auth_mode": "header",
      "headers": { "Authorization": "Bearer <secret>" },
      "timeout_ms": 60000
    }
  ],
  "tunnel": {
    "enabled": false,
    "provider": "none"
  },
  "cors": {
    "mode": "auto",
    "allow_public_url": true
  },
  "ignored_paths": ["node_modules", "dist", ".git"],
  "symbol_source": "auto"
}
```

Nilai di atas adalah contoh, bukan kontrak final. Angka final ditetapkan lewat benchmark dan pengalaman operasional.
