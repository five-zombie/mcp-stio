# Akun & Auth

- **Status:** Draft
- **PRD:** FR-5, FR-12
- **Fase:** 3

Autentikasi terdiri dari dua lapisan: **akun dashboard** (manusia/operator) dan **auth workspace** untuk klien MCP (bearer atau OAuth). Dashboard bersifat **single-user**: hanya ada satu akun lokal, tanpa role/RBAC dan tanpa akun tambahan pada MVP.

## Akun dashboard

### First-run

- Saat aplikasi pertama kali berjalan dan tabel `users` kosong, dashboard masuk mode setup.
- Hanya halaman setup yang dapat diakses; route lain diarahkan ke setup.
- Setup hanya menerima koneksi loopback dan memerlukan **setup token** yang dicetak ke console.
- Form membuat akun pertama: username, display name, password.
- Setelah akun pertama dibuat, mode setup **ditutup permanen**. Tidak ada pembuatan akun kedua lewat setup.

### Password & sesi

- Password di-hash dengan **Argon2id**; password mentah tidak pernah disimpan atau dilog.
- Panjang minimum 12 karakter; tolak password umum/lemah.
- Login membuat sesi dengan cookie `HttpOnly`, `SameSite=Lax/Strict`, dan `Secure` bila TLS.
- Sesi dashboard memakai token **opaque**; database hanya menyimpan hash, bukan JWT/PASETO.
- Idle timeout default 30 menit; absolute timeout default 12 jam.
- Logout semua sesi mencabut seluruh sesi pengguna.
- Perubahan password mencabut sesi lain.

### Proteksi

- CSRF token per sesi untuk semua aksi mutasi.
- Rate limit login per IP/username dengan backoff.
- Pesan error login tidak membedakan "user tidak ada" vs "password salah".
- Pemulihan akun lewat CLI lokal: `mcp-studio admin reset-password`.
- Tidak ada endpoint reset via email pada MVP.

### Login OAuth pihak ketiga (dashboard)

- OAuth/OIDC untuk dashboard bersifat **opsional**, dan **wajib terhubung ke akun yang sudah ada**.
- **Tidak ada auto-provisioning:** login OAuth yang tidak cocok dengan akun lokal ditolak; tidak ada akun baru yang dibuat dari OAuth.
- Hanya ada satu akun lokal; akun dibuat sekali saat first-run dan tidak ada pembuatan akun tambahan.
- Identitas OAuth disimpan di tabel `oauth_identities`: `(issuer, subject)` → `user_id`.
- Alur:
  1. Akun tunggal dibuat saat first-run.
  2. Akun dihubungkan ke identitas OAuth setelah login lokal, atau lewat halaman pengaturan.
  3. Login berikutnya mencocokkan `(issuer, subject)`; jika tidak ada pasangan, akses ditolak.
- Opsional: pencocokan sekali via **email terverifikasi** hanya jika akun sudah ada dan belum terhubung; kebijakan `account.oauth.allow_email_link` default `false`.
- `account.oauth.require_existing_account` selalu `true` dan tidak dapat dimatikan.
- Callback OAuth **hanya dilayani control plane**, tidak pernah oleh listener MCP workspace.
- Redirect URI yang terdaftar harus mengarah ke port control plane, bukan port workspace.

## Auth workspace

### Bearer

- Dashboard membuat token per workspace; ditampilkan **sekali**.
- Disimpan sebagai hash + prefix untuk pencarian; token mentah tidak dapat ditampilkan lagi.
- Atribut: scope, expiry, `last_used_at`, status revoke.
- Format indikatif: `mcs_<workspace>_<random>`.
- Scope contoh: `tools:read`, `tools:write`, `tickets:read`, `tickets:write`, `queue:read`, `metrics:read`.
- Tidak ada scope `admin` pada token workspace; administrasi hanya lewat control plane/sesi dashboard.
- Klien mengirim `Authorization: Bearer <token>`.

### OAuth / OIDC

- Workspace dikonfigurasi dengan issuer, client ID, **audience/resource**, dan scope.
- Server MCP adalah **resource server**, bukan identity provider: mempublikasikan `/.well-known/oauth-protected-resource` dan `401` challenge dengan `resource_metadata`.
- Klien MCP memakai **authorization code + PKCE (S256)**; klien publik tidak memakai client secret (`token_endpoint_auth_method: none`).
- Klien MCP mengirim access token; server memvalidasi signature via JWKS, issuer, audience/resource, expiry, dan scope.
- Resource indicator (RFC 8707) didukung agar token terikat ke endpoint workspace yang benar.
- Token opaque didukung lewat introspection dengan cache TTL (opsional).
- Client secret (bila provider mewajibkannya) disimpan terenkripsi; ditampilkan termasker.
- Kompatibilitas target: klien MCP yang mendukung OAuth 2.1 + PKCE, termasuk Gemini.

### None

- Hanya diizinkan bila listener terikat loopback dan diaktifkan eksplisit.
- Dimaksudkan untuk pengembangan lokal, bukan default produksi.

## Pemisahan sesi

- Sesi dashboard dan token MCP adalah dua hal berbeda.
- Logout dashboard tidak mencabut token MCP.
- Mencabut token MCP tidak mengeluarkan operator dari dashboard.
- OAuth untuk dashboard (SSO) hanya mengubah cara login manusia; tidak mengubah auth workspace.
- Callback dan sesi OAuth dashboard hanya berada di control plane; listener MCP tidak menangani login manusia.
- Port control plane dan port workspace tidak pernah digabung.

## Skema SQLite

| Tabel | Kolom penting |
| --- | --- |
| `users` | `id`, `username` unik, `display_name`, `password_hash`, `created_at`; maksimal satu baris (single-user). |
| `sessions` | `id_hash`, `user_id`, `expires_at`, `last_seen`, `ip`, `user_agent`. |
| `mcp_sessions` | `id_hash`, `workspace_id`, `agent_id`, `protocol_version`, `created_at`, `last_seen`, `expires_at`. |
| `api_tokens` | `id`, `workspace_id`, `token_hash`, `prefix`, `scopes_json`, `expires_at`, `last_used_at`, `revoked_at`. |
| `dashboard_oauth_config` | `id`, `enabled`, `issuer`, `client_id`, `scopes_json`, `redirect_uri`, `allow_email_link`, `allowed_domains_json`. |
| `workspace_oauth_config` | `workspace_id`, `issuer`, `client_id`, `scopes_json`, `audience`, `resource`, `pkce_required`, `jwks_cache_ttl_ms`. |
| `oauth_identities` | `id`, `user_id`, `issuer`, `subject`, `email`, `linked_at`, `last_login_at`; unik pada `(issuer, subject)`. |
| `secrets` | `id`, `owner_type`, `owner_id`, `name`, `nonce`, `ciphertext`, `key_version`, `created_at`, `updated_at`. |
| `audit_log` | `id`, `actor_type`, `actor_id`, `action`, `workspace_id`, `target_id`, `ip`, `metadata_json`, `created_at`. |

### Master key & secret

- Master key 32 byte acak tidak disimpan di SQLite.
- Sumber key (berurutan): OS keyring → file `0600` (`~/.local/share/mcp-studio/master.key`) → env `MCP_STUDIO_MASTER_KEY` untuk container/headless.
- Secret dienkripsi dengan AEAD (XChaCha20-Poly1305 atau AES-256-GCM); nonce unik per secret dan AAD berisi `owner_type:owner_id:name`.
- `key_version` disimpan bersama ciphertext agar rotasi dapat dilakukan dengan dekripsi key lama lalu enkripsi key baru.
- Backup database tidak menyertakan key; key dibackup terpisah. Jika key hilang, secret harus diisi ulang.
- Key tidak pernah diturunkan dari password akun dan tidak pernah muncul di log, export, atau error.

## Aturan & edge case

- Setup yang sudah selesai tidak dapat dibuka ulang lewat HTTP; hanya reset database/CLI.
- Token kedaluwarsa/revoked → 401 dengan pesan yang jelas.
- Scope kurang → 403, bukan 500.
- OAuth issuer tidak dikenal → tolak token.
- JWKS tidak tersedia → gunakan cache; jika cache kosong, tolak dengan error sementara.
- Jangan pernah menulis token/password ke log, metrik, atau pesan error.
- Token bearer di-hash dengan SHA-256 + pepper dan dibandingkan constant-time; token mentah tidak disimpan.
- Rate limit tidak boleh membocorkan apakah username ada.
- OAuth dashboard tanpa akun lokal → tolak, tanpa membuat akun.
- Identitas OAuth yang sudah terhubung ke akun lain → tolak.
- Email sama tetapi belum terhubung → tidak otomatis membuat atau menautkan akun (kecuali kebijakan email-link diaktifkan dan akun sudah ada).
- OAuth MCP tanpa PKCE (S256) pada klien publik → tolak.
- Token OAuth dengan audience/resource yang salah → tolak meski signature valid.
- Callback OAuth di port workspace → tolak; hanya control plane yang melayani.

## Acceptance criteria

- [ ] First-run membuat akun sekali; setelah itu setup tertutup permanen.
- [ ] Hanya ada satu akun; tidak ada route pembuatan akun kedua, role, atau RBAC.
- [ ] Password tersimpan sebagai Argon2id.
- [ ] Login, logout, dan logout semua sesi bekerja.
- [ ] CSRF dan rate limit aktif.
- [ ] Bearer token dibuat, dipakai, dirotasi, dan dicabut; hanya hash + prefix yang tersimpan.
- [ ] OAuth workspace memvalidasi issuer/audience/resource/scope.
- [ ] Klien MCP OAuth memakai PKCE S256; klien publik tanpa secret berfungsi.
- [ ] Protected resource metadata dan `401` challenge tersedia.
- [ ] OAuth dashboard hanya untuk akun yang sudah ada.
- [ ] Tidak ada akun baru yang dibuat dari OAuth.
- [ ] Callback OAuth hanya dilayani control plane.
- [ ] Sesi dashboard dan token MCP terpisah.
- [ ] Master key tidak ada di SQLite; secret terenkripsi dan dapat dirotasi.
- [ ] Tidak ada secret di log/error.

## Telemetri

- Login sukses/gagal dan rate-limit hits.
- Login OAuth ditolak karena tidak ada akun terdaftar.
- Jumlah sesi aktif.
- Token dibuat/dicabut per workspace.
- Validasi OAuth sukses/gagal dan alasan.
