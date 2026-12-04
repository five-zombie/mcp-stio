# Arsitektur

- **Status:** Draft
- **Dokumen terkait:** `prd.md`, `mcp-protocol.md`, `data-model.md`, `control-plane-api.md`, `agent-interface-config.md`, `../features/`

Dokumen ini menjelaskan cetak biru teknis MCP Studio. Modul dan path di bawah adalah rencana, bukan kode yang sudah ada.

## 1. Prinsip arsitektur

- **Native Rust, binary tunggal:** tanpa runtime tambahan; aset dashboard di-embed.
- **Zero external proxy dependency:** auth, routing, antrean, dan tiket ada di core.
- **Control plane terpisah dari data plane:** dashboard mengelola workspace lewat API internal; listener MCP melayani agen.
- **Adapter untuk yang opsional:** integrasi simbol eksternal dan upstream MCP berada di balik antarmuka.
- **Satu jalur commit:** semua mutasi file melewati stitcher dan commit tunggal.
- **Isolasi per workspace:** state tidak dibagi antar proyek/workspace. Tenant tidak dimodelkan terpisah; `workspace_id` adalah batas isolasi.
- **Deny by default:** tool, path, upstream, dan header harus tervalidasi.

## 2. Gambaran komponen

```
Browser (dashboard)
      │  cookie sesi + CSRF
┌─────▼──────────────────────────────┐
│ Control Plane API                  │
│ akun · sesi · workspace · lifecycle│
└─────┬──────────────────────────────┘
      │ baca/tulis konfigurasi & state
┌─────▼──────────────────────────────┐
│ SQLite (WAL)                       │
│ user · sessions · workspaces ·     │
│ tokens · connections · audit       │
└─────┬──────────────────────────────┘
      │ supervisi
┌─────▼──────────────────────────────┐
│ Tunnel / Reverse Proxy (opsional)  │
│ Cloudflare · generic · external    │
└─────┬──────────────────────────────┘
      │ 127.0.0.1:<port>
┌─────▼──────────────────────────────┐
│ Listener per workspace             │
│ CORS → transport → auth → policy   │
└─────┬──────────────────────────────┘
      │
┌─────▼────────┐   ┌─────────────────┐
│ Tool Registry│──▶│ Tool Call Queue │
└──────────────┘   └───────┬─────────┘
                           │
                   ┌───────▼────────┐
                   │ Worker Pool    │
                   └───────┬────────┘
                           │
   ┌───────────────┬───────┴───────┬────────────────┐
   │ Ticket Service│ Virtual Editor│ Symbol Service │
   └───────┬───────┴───────┬───────┴────────┬───────┘
           │               │                │
   ┌───────▼───────────────▼────────────────▼───────┐
   │ State: memori (queue/buffer/sesi) + SQLite     │
   └───────────────────────┬─────────────────────────┘
                           │
   ┌───────────────────────▼────────────────────────┐
   │ Metrics · Audit · Dashboard · Upstream Manager │
   └────────────────────────────────────────────────┘
```

## 3. Komponen inti

| Komponen | Tanggung jawab |
| --- | --- |
| **Control Plane API** | Endpoint dashboard: akun, sesi, workspace, lifecycle, konfigurasi, audit. |
| **Account & session** | First-run setup, hash password, sesi, CSRF, rate limit, reset CLI. |
| **Workspace manager** | CRUD workspace, validasi direktori/port, isolasi, export/import. |
| **Listener supervisor** | Start/stop/restart listener per workspace, drain, port fallback. |
| **Tunnel supervisor** | Provider opsional (`cloudflare`/`generic`/`external`), domain, health, reconnect. |
| **CORS & public ingress** | Preflight, origin policy, header MCP, trusted proxy header. |
| **MCP protocol** | JSON-RPC 2.0, `initialize`, capabilities, tools/resources/prompts, error model. |
| **Transport & session** | HTTP/streamable + HTTP+SSE; session ID, resumability, heartbeat, backpressure. |
| **Auth & policy** | Bearer/OAuth 2.1 + PKCE, scope, allowlist tool, trusted path. |
| **Tool registry** | Definisi tool, schema, namespace, dan batas output. |
| **Tool Call Queue** | Admission, prioritas, fairness, backpressure, deadline, cancel. |
| **Worker pool** | Eksekusi tool dengan batas paralel global/per-agen. |
| **Ticket service** | State machine tiket, klaim atomik + lease, dependency, scope lock, enforcement, janitor expired, kontrak simbol + referensi antar tiket, propagasi perubahan kontrak (notice/`unfinished`, D23), anti-livelock (budget, `base_versions`, public-hash gate, ping-pong breaker, D24). |
| **Virtual editor** | Buffer per tiket, AST slicing, stitcher, CoW branch, preflight, quiesce saat commit. |
| **Symbol service** | Antarmuka `symbolSource`; eksternal opsional, tree-sitter fallback. |
| **Upstream manager** | Connection profile per workspace (URL, header, auth), health check, failover, cache. |
| **Metrics & audit** | Agregasi metrik, log, dan jejak audit tanpa secret. |
| **Dashboard** | Aset web ter-embed, control plane, API metrik, SSE (WebSocket ditunda). |

## 4. Alur request

### 4.1 Request MCP (data plane)

1. Request publik (jika ada) masuk lewat tunnel/reverse proxy; `X-Forwarded-*` hanya dipercaya dari CIDR yang dikonfigurasi.
2. Preflight `OPTIONS` dijawab tanpa auth dengan header CORS yang benar; `Host`/`Origin` divalidasi.
3. Klien membuka HTTP/streamable atau HTTP+SSE ke listener workspace dan melakukan `initialize`.
4. Auth memverifikasi bearer/OAuth + PKCE; listener menentukan workspace dan sesi.
5. `Mcp-Session-Id` dibuat/divalidasi; capability dan versi protokol dinegosiasikan.
6. Request dipetakan ke method/tool; policy memeriksa izin dan scope.
7. Request masuk queue dengan idempotency key dan deadline.
8. Scheduler memilih worker sesuai prioritas dan fairness.
9. Worker mengeksekusi; untuk mutasi, perubahan masuk buffer virtual — admission menolak mutasi tanpa tiket valid yang diklaim agen.
10. Preflight kode berjalan; stitcher menggabungkan atau menolak konflik.
11. Commit memasuki quiesce: edit/read pada file terdampak ditahan, lalu commit tunggal menulis ke disk secara atomik; metrik dan audit dicatat; hold dilepas setelah publish.
12. Respons dikirim lewat JSON atau event SSE; status akhir selalu eksplisit.

### 4.2 Aksi dashboard (control plane)

1. Browser mengirim request dengan cookie sesi dan CSRF token.
2. Control Plane API memverifikasi sesi single-user dan CSRF.
3. Aksi divalidasi (nama workspace, path, port, header, auth, connection).
4. Perubahan disimpan ke SQLite dalam transaksi.
5. Listener supervisor menerapkan start/stop/restart bila diperlukan.
6. Audit log mencatat aktor, aksi, workspace, dan hasil.
7. Dashboard menerima status/progres lewat SSE; polling sebagai fallback.

## 5. Rencana modul (crate Rust)

```
src/
  main.rs
  config/
    loader.rs        # default → file → env → CLI (serde + clap)
    validate.rs
  control/
    api.rs           # axum router /api/v1
    routes.rs
    csrf.rs
  accounts/
    users.rs         # argon2 (RustCrypto)
    sessions.rs
    password.rs
  workspaces/
    model.rs
    manager.rs
    lifecycle.rs
    port.rs
  auth/
    verify.rs
    policy.rs
    bearer.rs
    oauth.rs         # PKCE S256, audience/resource
    oauth_metadata.rs
  protocol/
    jsonrpc.rs
    methods.rs
    capabilities.rs
    errors.rs
  transport/
    http.rs          # rmcp / axum: streamable HTTP
    streamable.rs
    sse.rs
    session.rs
    cors.rs
  listener/
    registry.rs
    supervisor.rs
  tunnel/
    manager.rs
    cloudflare.rs
    generic.rs
    external.rs
    health.rs
  tools/
    registry.rs
    schema.rs
  queue/
    scheduler.rs
    admission.rs
    worker.rs
  tickets/
    state.rs
    claim.rs
    scope.rs
  editor/
    buffer.rs        # journal delta SSD (D18)
    ast.rs
    stitcher.rs
    preflight.rs
  symbols/           # di crate `ast-engine` (F2a)
    source.rs        # trait `SymbolSource`
    treesitter.rs    # binding resmi tree-sitter (grammar Rust)
    external.rs      # best-effort, belum diimplementasikan
  upstream/
    manager.rs
    connection.rs
    headers.rs
    bridge.rs
  metrics/
    counters.rs
    latency.rs
    audit.rs
  dashboard/
    server.rs
    assets/          # rust-embed / include_bytes
  storage/
    sqlite.rs        # rusqlite (bundled)
    memory.rs
```

Batas modul mengikuti SRP: transport tidak mengetahui storage; scheduler tidak mengetahui detail tool; editor tidak mengetahui transport; control plane tidak mengeksekusi tool.

Diatur sebagai **Cargo workspace**: mulai dari empat crate — `server` (bin: wiring/config/axum), `core` (tiket, queue, editor state machines, anti-livelock), `ast-engine` (tree-sitter: slicing, `public_contract_hash`, preflight), `storage` (rusqlite bundled, migrasi, secret service). Crate baru (mis. `mcp-server` adapter rmcp) dipisah saat boundary terbukti, bukan spekulasi.

## 6. Storage & state

- **SQLite (WAL):** satu file cukup untuk akun, sesi, workspace, token, connection, tunnel, CORS, audit, tiket, dan agregat metrik.
- **Memori:** antrean, buffer virtual, sesi MCP aktif, buffer replay SSE, cache read-only. Buffer virtual aktif di RAM dengan journal delta di SSD; buffer idle di-evict dan dimuat ulang dari journal (D18).
- **Isolasi:** setiap query menyertakan `workspace_id`; tidak ada akses lintas workspace dan tidak ada entitas tenant terpisah.
- **Transaksi:** klaim tiket, perubahan workspace, dan commit file memakai transaksi atomik.
- **Retensi:** metrik mentah dipangkas berkala; agregat dan audit disimpan lebih lama.

### 6.1 Skema SQLite (indikatif)

| Tabel | Isi |
| --- | --- |
| `users` | `id`, `username` unik, `display_name`, `password_hash`, `created_at`; single-user, maksimal satu baris. |
| `sessions` | `id_hash`, `user_id`, `created_at`, `last_seen`, `expires_at`, `ip`, `user_agent`. |
| `mcp_sessions` | `id_hash`, `workspace_id`, `agent_id`, `protocol_version`, `created_at`, `last_seen`, `expires_at`. |
| `workspaces` | `id`, `slug`, `title`, `description`, `project_dir`, `host`, `preferred_port`, `mcp_name`, `mcp_version`, `mcp_instructions`, `auth_mode`, `enabled`, `auto_start`, `maintenance`, `ignored_paths_json`, `response_headers_json`, `require_headers_json`, `cors_json`, `created_at`, `updated_at`. |
| `workspace_runtime` | `workspace_id`, `status`, `actual_port`, `pid`, `started_at`, `last_error`, `updated_at`. |
| `operations` | `id`, `workspace_id`, `kind`, `state`, `error_code`, `error_message`, `created_at`, `updated_at`, `finished_at`. |
| `api_tokens` | `id`, `workspace_id`, `token_hash`, `prefix`, `scopes_json`, `expires_at`, `last_used_at`, `revoked_at`. |
| `dashboard_oauth_config` | `id`, `enabled`, `issuer`, `client_id`, `scopes_json`, `redirect_uri`, `allow_email_link`, `allowed_domains_json`. |
| `workspace_oauth_config` | `workspace_id`, `issuer`, `client_id`, `scopes_json`, `audience`, `resource`, `pkce_required`, `jwks_cache_ttl_ms`, `introspection`. |
| `oauth_identities` | `id`, `user_id`, `issuer`, `subject`, `email`, `linked_at`, `last_login_at`; unik pada `(issuer, subject)`. |
| `upstream_connections` | `id`, `workspace_id`, `name`, `url`, `transport`, `auth_mode`, `headers_json`, `timeout_ms`, `health_path`, `enabled`, `created_at`, `updated_at`. |
| `upstream_runtime` | `connection_id`, `status`, `latency_ms`, `last_checked_at`, `last_error`, `updated_at`. |
| `tunnel_config` | `workspace_id`, `provider`, `hostname`, `public_url`, `command`, `auto_start`, `health_path`, `trusted_proxy_cidrs_json`, `verify_public_url`. |
| `tunnel_runtime` | `workspace_id`, `runtime_status`, `dns_status`, `last_checked_at`, `last_error`, `updated_at`. |
| `secrets` | `id`, `owner_type`, `owner_id`, `name`, `nonce`, `ciphertext`, `key_version`, `created_at`, `updated_at`. |
| `audit_log` | `id`, `actor_type`, `actor_id`, `action`, `workspace_id`, `target_type`, `target_id`, `ip`, `metadata_json`, `created_at`. |
| `tickets` | `id`, `workspace_id`, `title`, `state` (`open`/`claimed`/`in_progress`/`review`/`blocked`/`done`/`cancelled`/`unfinished`), `owner_agent`, `scope_json`, `claim_expires_at`, `expires_at`, `created_at`, `updated_at`; unik pada `(workspace_id, id)`. |
| `ticket_dependencies` | `workspace_id`, `ticket_id`, `depends_on_id`; FK komposit memastikan dependency tidak lintas workspace. |
| `ticket_locks` | `workspace_id`, `ticket_id`, `path`, `symbol` (NOT NULL, default `''`); unik per `(workspace_id, path, symbol)`. |
| `ticket_contracts` | `workspace_id`, `ticket_id`, `symbol`, `kind`, `signature_json`, `public_hash` (hash permukaan publik dari AST, D24 #3); rencana kontrak simbol tiket. |
| `ticket_refs` | `workspace_id`, `ticket_id`, `ref_ticket_id`, `symbol`, `note`; pemakaian simbol dari tiket lain, dipakai propagasi perubahan (D23). |
| `tool_calls` | `id`, `workspace_id`, `ticket_id`, `agent_id`, `tool_name`, `state`, `idempotency_key`, `deadline_at`, `created_at`, `started_at`, `finished_at`, `error_code`. |
| `metrics_rollup` | `bucket_start`, `bucket_size`, `workspace_id`, `metric`, `value`. |

State eksekusi tool call yang dipakai konsisten: `queued`, `running`, `succeeded`, `failed`, `timed_out`, `cancelled`, `expired`. Queue in-memory; riwayat dan idempotensi disimpan di `tool_calls`. State antrean di dashboard adalah tampilan turunan, bukan enum terpisah.

Secret (client secret, token/header upstream, token tunnel) disimpan di tabel `secrets` dengan ciphertext + `key_version`, bukan plaintext dan bukan kolom `*_enc` tersebar. Master key tidak disimpan di SQLite: default OS keyring, fallback file `0600` atau env untuk container. Rotasi dilakukan dengan re-enkripsi. SQLCipher dapat ditambahkan nanti tanpa mengubah tabel. Detail kolom, index, constraint, dan migrasi ada di `data-model.md`.

## 7. Model konkurensi

- Worker pool dengan batas global dan kuota per agen/workspace.
- Arena allocator per request/tiket; dibebaskan setelah selesai.
- Satu jalur commit untuk mutasi file, sehingga tidak ada balapan tulis.
- Deadline dan cancellation token diperiksa pada titik aman.
- Backpressure eksplisit saat antrean penuh; tidak ada drop diam-diam.
- Start/stop workspace diserialisasi per workspace agar tidak ada dua transisi bersamaan.

## 8. Keamanan

- Password: Argon2id dengan parameter yang dipin; rehash saat parameter berubah.
- Sesi: cookie HttpOnly, SameSite, Secure saat TLS; idle + absolute timeout.
- CSRF: token per sesi untuk semua aksi mutasi dari dashboard.
- Rate limit login per IP/username dengan backoff.
- First-run: hanya loopback, memerlukan setup token dari console.
- Bearer token: disimpan sebagai hash, prefix untuk identifikasi, scope, expiry, revoke.
- OAuth: validasi issuer, audience/resource, expiry, dan scope; JWKS di-cache dengan TTL.
- OAuth MCP: authorization code + PKCE (S256), protected resource metadata, resource indicator, `401` challenge.
- `trusted_dir_projects` membatasi mutasi dan eksekusi.
- `ignored_paths` mengecualikan scanning/indexing/tracing.
- Symlink dan path traversal diperiksa sebelum akses.
- Header divalidasi; hop-by-hop dan header terlarang tidak boleh di-override.
- `Host` dan `Origin` divalidasi pada listener loopback untuk mencegah DNS rebinding.
- Secret diredaksi dari log, metrik, error, dan dashboard.
- Upstream connection: validasi URL (http/https), blokir alamat link-local/metadata, batasi redirect, dan jangan teruskan kredensial lintas host.
- Master key: tidak disimpan di SQLite; default OS keyring, fallback file `0600`/env; rotasi dengan `key_version`.
- SSE: batas event/koneksi, replay buffer, heartbeat, dan penolakan slow consumer secara eksplisit.

## 9. Protokol & kompatibilitas

- Dukungan HTTP/streamable dan HTTP+SSE; **stdio tidak didukung**.
- JSON-RPC 2.0, `initialize`, capability negotiation, session, resumability, dan error model sesuai `mcp-protocol.md`.
- Namespace tool mencegah bentrok antar upstream.
- Normalisasi schema dan error model agar klien melihat kontrak konsisten.
- Versi protokol dinegosiasikan saat handshake; fitur tak dikenal ditolak dengan jelas.
- Header respons dapat dikustomisasi per workspace, tetapi tidak boleh melanggar aturan protokol.

## 10. Control plane vs data plane

- **Control plane:** dashboard dan API-nya, berjalan pada port sendiri (default loopback), mengelola akun dan workspace.
- **Data plane:** listener MCP per workspace, melayani agen dan mengeksekusi tool.
- Pemisahan ini mengurangi permukaan serangan: kredensial dashboard tidak pernah dikirim ke listener MCP.
- Callback OAuth dashboard hanya berada di control plane; port workspace tidak menangani login manusia.
- Control plane boleh dimatikan tanpa menghentikan listener yang sudah berjalan (mode headless).
- Semua aksi control plane tercatat di audit log.

## 11. Alur auth

### Bearer

1. Dashboard membuat token dengan scope dan expiry.
2. Token ditampilkan sekali; yang disimpan hanya hash dan prefix.
3. Klien mengirim `Authorization: Bearer <token>`.
4. Server mencocokkan hash, memeriksa expiry/scope/revoke, lalu memetakan ke `agent_id`.

### OAuth / OIDC

1. Workspace dikonfigurasi dengan issuer, audience/resource, dan scope.
2. Server mempublikasikan protected resource metadata dan `401` challenge.
3. Klien melakukan authorization code + PKCE (S256) ke provider eksternal.
4. Server memvalidasi signature via JWKS, issuer, audience, expiry, dan scope.
5. Untuk token opaque, server memakai introspection dengan cache TTL.
6. Klaim dipetakan ke `agent_id`, workspace, dan scope tool.
7. Kompatibilitas target: klien MCP yang mendukung OAuth 2.1 + PKCE, termasuk Gemini.

### Dashboard

- Login akun lokal (username/password) selalu tersedia.
- OAuth/OIDC dashboard opsional, tetapi **hanya untuk akun yang sudah ada**. Tidak ada auto-provisioning.
- Identitas OAuth dicocokkan lewat `(issuer, subject)` di `oauth_identities`; tanpa pasangan, login ditolak.
- Dashboard adalah **single-user**: hanya satu akun; tidak ada akun tambahan, role, atau RBAC.
- Callback dan sesi OAuth dashboard hanya dilayani control plane, bukan listener MCP.
- Sesi dashboard terpisah dari token MCP; logout dashboard tidak mencabut token MCP.

## 12. Workspace lifecycle

```
created → stopped → starting → running → stopping → stopped
                       │                     │
                       └── error ◀───────────┘
```

- **Create:** validasi slug unik, direktori ada dan dapat ditulis, port tersedia.
- **Start:** supervisor membuka listener; bila port bentrok, fallback ke port bebas sesuai kebijakan.
- **Stop:** berhenti menerima koneksi baru, drain request aktif, lalu tutup listener.
- **Restart:** stop graceful + start; konfigurasi baru diterapkan.
- **Reload:** terapkan konfigurasi yang aman tanpa memutus koneksi (bila memungkinkan).
- **Delete:** hentikan listener, hapus baris workspace dan konfigurasinya; direktori proyek tidak disentuh.

## 13. Header policy

- **Response headers:** ditambahkan ke respons MCP (mis. `X-MCP-Workspace`, security headers).
- **Required inbound headers:** permintaan tanpa header wajib ditolak (401/403) sebelum queue.
- **CORS:** origin/method/header yang diizinkan; default `auto`, yang efektif mati sampai `public_url` tersedia.
- **Upstream headers:** dilampirkan dari connection profile saat proxy ke upstream; nilai sensitif disimpan terenkripsi dan dimasker di UI.
- **Connection headers:** `Authorization: Bearer ...`, `X-API-Key`, dan header kustom per connection; dapat diuji dari dashboard.
- Header terlarang (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, dan hop-by-hop lain) tidak boleh di-override.
- Nama header divalidasi sesuai token RFC; nilai tanpa CR/LF untuk mencegah injection.
- Header sensitif (`Authorization`, `Cookie`, header kustom bertanda secret) diredaksi di log.
- `Vary: Origin` selalu dikirim pada respons yang memakai CORS.
- `Host` dan `Origin` divalidasi untuk mencegah DNS rebinding; nilai di luar allowlist ditolak.
- Preflight `OPTIONS` dijawab sebelum auth; request sebenarnya tetap melalui auth dan policy.

## 14. Tunnel & public ingress

- **Provider:** `none` (default), `cloudflare` (supervisi `cloudflared`), `generic` (template perintah reverse proxy/tunnel), `external` (ingress sudah ada; server hanya menyimpan `public_url`).
- **Domain:** satu domain aktif per workspace dipetakan ke satu listener/port. Multi-domain dan riwayat domain masuk backlog.
- **Lifecycle:** `stopped → starting → running → degraded → error`; reconnect dengan backoff; health lokal dan publik dipisah.
- **Trusted proxy:** `X-Forwarded-*` hanya diterima dari `tunnel.trusted_proxy_cidrs`; sumber lain diabaikan.
- **CORS:** mode `off`/`auto`/`custom`; `auto` mengizinkan `public_url`; wildcard subdomain opt-in; `allow_credentials` tidak boleh dipakai dengan `*`.
- **Header MCP:** `Mcp-Session-Id`, `MCP-Protocol-Version`, dan `Last-Event-ID` diizinkan pada preflight dan diekspos bila perlu.
- **Keamanan:** workspace dengan auth `none` tidak boleh masuk mode publik; token tunnel disimpan terenkripsi dan tidak pernah dilog.
- **Isolasi:** control plane tidak ikut diekspos ke tunnel workspace kecuali diaktifkan eksplisit dengan domain dan auth terpisah.
- **DNS:** status `pending`/`active`/`mismatch`/`error`; perubahan domain me-restart tunnel, bukan listener.

## 15. Deployment

- Distribusi sebagai binary tunggal per platform.
- Konfigurasi instance berlapis: default → file → environment → CLI. Konfigurasi workspace: default → file → DB dashboard; env/CLI tidak menimpa workspace.
- Instance settings (`trusted_dir_projects`, timeout default, dsb.) bersifat file/env-only pada MVP; dashboard menampilkan read-only.
- Dashboard dan aset statis ter-embed; tidak ada CDN.
- Health/readiness per listener; log terstruktur.
- Mode default satu listener; multi-port/multi-workspace opt-in.
- Bind default loopback; akses jaringan harus diaktifkan eksplisit.
- Tunnel opsional; tanpa tunnel server tetap berjalan lokal sepenuhnya.
- Reverse proxy eksternal yang sudah ada dapat dipakai lewat provider `external`.
