# Tunnel & Domain

- **Status:** Draft
- **PRD:** FR-14
- **Fase:** 5 (provider + CORS), 7 (multi-workspace)
- **Terkait:** `proxy-gateway.md`, `multi-port-gui.md`, `security-routing.md`

Menghubungkan listener MCP atau proxy ke domain publik lewat tunnel/reverse proxy opsional, sehingga klien browser tidak terblokir CORS. Tunnel bukan dependency core: tanpa tunnel, server tetap berjalan lokal.

## Prinsip

- **Opsional:** core berjalan penuh tanpa tunnel. Tunnel adalah public ingress tambahan.
- **Tidak mem-vendor provider:** `cloudflared` atau reverse proxy eksternal diinstal pengguna; mcp-studio hanya mengelola konfigurasi dan prosesnya bila diminta.
- **Auth wajib saat publik:** workspace dengan auth `none` tidak boleh diekspos ke publik.
- **Control plane tidak ikut terekspos** kecuali diaktifkan eksplisit dengan domain dan auth terpisah.
- **CORS bukan pengganti auth:** CORS mengatur browser, bukan identitas. Bearer/OAuth tetap wajib.
- **Satu domain aktif per workspace:** domain publik dipetakan ke satu listener/port. Multi-domain dan riwayat domain masuk backlog.

## Provider

| Provider | Cara kerja | Catatan |
| --- | --- | --- |
| `cloudflare` | Supervisi `cloudflared tunnel run` dengan token; hostname diarahkan ke `http://127.0.0.1:<port>`. | Provider utama. Token disimpan terenkripsi. |
| `generic` | Menjalankan perintah tunnel/reverse proxy dari template (mis. ngrok, SSH remote forward). | Untuk lingkungan non-Cloudflare. |
| `external` | Tunnel/reverse proxy sudah berjalan di luar; mcp-studio hanya menyimpan `public_url`, CORS, dan mempercayai forwarded header dari CIDR tertentu. | Paling sederhana untuk deployment yang sudah punya ingress. |
| `none` | Tidak ada public ingress. | Default. |

## Konfigurasi

| Key | Default | Fungsi |
| --- | --- | --- |
| `tunnel.enabled` | `false` | Aktifkan public ingress untuk workspace/proxy. |
| `tunnel.provider` | `none` | `cloudflare`, `generic`, `external`, atau `none`. |
| `tunnel.hostname` | — | Hostname publik, mis. `mcp.example.com`. |
| `tunnel.public_url` | — | URL publik lengkap, mis. `https://mcp.example.com`. |
| `tunnel.token` | — | Token tunnel; disimpan terenkripsi, tidak pernah dilog. |
| `tunnel.command` | — | Template perintah untuk provider `generic`. |
| `tunnel.auto_start` | `false` | Start tunnel bersama workspace; opt-in. |
| `tunnel.health_path` | `/health` | Path health check lokal. |
| `tunnel.trusted_proxy_cidrs` | `[]` | CIDR yang boleh mengirim `X-Forwarded-*`. |
| `tunnel.verify_public_url` | `false` | Cek URL publik setelah start. |

## Lifecycle

```
stopped → starting → running → stopping → stopped
              │                     │
              └── error ◀───────────┘
```

- Tunnel dapat hidup bersama workspace (bila `auto_start` diaktifkan) atau dikelola manual.
- Start: validasi hostname, token/CIDR, lalu jalankan provider.
- Stop: hentikan provider, lepas domain, catat audit.
- Restart: diperlukan saat port target berubah.
- Status: `stopped`, `starting`, `running`, `degraded`, `error`.
- Reconnect dengan backoff bila koneksi provider terputus.
- Bila listener lokal mati, tunnel tetap hidup tetapi health melaporkan `degraded`.

## Domain & DNS

- Dashboard menampilkan instruksi DNS (CNAME/A record) sesuai provider.
- Status domain: `pending`, `active`, `mismatch`, `error`.
- Tombol **Verify domain** memeriksa DNS dan konektivitas publik.
- Perubahan domain memerlukan restart tunnel, bukan restart listener.
- Hanya satu domain aktif per workspace; mengganti domain menimpa konfigurasi aktif. Riwayat domain ditunda ke backlog.

## CORS

CORS diatur per workspace/proxy agar klien browser bisa memakai domain publik.

| Key | Default | Fungsi |
| --- | --- | --- |
| `cors.mode` | `auto` | `off`, `auto`, atau `custom`. |
| `cors.allowed_origins` | `[]` | Origin eksplisit untuk mode `custom`. |
| `cors.allow_public_url` | `true` | Otomatis izinkan `tunnel.public_url` pada mode `auto`. |
| `cors.allow_subdomain_wildcard` | `false` | Izinkan `https://*.example.com` (opt-in). |
| `cors.allowed_methods` | `GET, POST, DELETE, OPTIONS` | Method yang diizinkan. |
| `cors.allowed_headers` | daftar MCP | Header yang diizinkan pada preflight. |
| `cors.expose_headers` | `Mcp-Session-Id, MCP-Protocol-Version` | Header yang boleh dibaca klien browser. |
| `cors.allow_credentials` | `false` | Hanya boleh `true` dengan origin eksplisit. |
| `cors.max_age` | `600` | Cache preflight dalam detik. |

Default `cors.allowed_headers` mencakup header MCP: `Authorization`, `Content-Type`, `Accept`, `Mcp-Session-Id`, `MCP-Protocol-Version`, `Last-Event-ID`, dan header wajib workspace. Mode `auto` efektif `off` bila `public_url` kosong; CORS tidak pernah menjadi pengganti auth.

### Perilaku

- Preflight `OPTIONS` dijawab **tanpa auth**, dengan header CORS yang sesuai.
- Request sebenarnya tetap melewati auth dan policy.
- Origin yang tidak diizinkan tidak mendapat header CORS dan ditolak.
- Origin `null` ditolak.
- `Access-Control-Allow-Origin: *` tidak dipakai bila `allow_credentials` aktif.
- Selalu kirim `Vary: Origin`.
- SSE didukung; heartbeat menjaga koneksi melewati idle timeout tunnel. WebSocket tidak dipakai pada MVP.
- CORS tidak membatasi klien non-browser; auth tetap berlaku untuk semua.

## Trusted proxy header

- `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, dan `Forwarded` hanya dipercaya dari `tunnel.trusted_proxy_cidrs`.
- Header forwarded dari sumber lain diabaikan, bukan dipakai untuk menentukan IP/scheme.
- `public_url` menentukan scheme/host untuk redirect OAuth dan origin CORS.
- Spoofing header tidak boleh mengubah identitas, IP rate limit, atau origin yang diizinkan.

## Keamanan

- Workspace publik wajib memakai `bearer` atau `oauth`; `none` ditolak saat `tunnel.enabled`.
- Rate limit dan allowlist tetap berlaku di belakang tunnel.
- Token tunnel, client secret, dan header sensitif disimpan terenkripsi dan dimasker.
- Control plane tidak diekspos ke tunnel yang sama dengan workspace.
- Cloudflare Access atau WAF dapat ditambahkan sebagai lapisan ekstra, tetapi bukan pengganti auth mcp-studio.
- Dashboard menampilkan peringatan bila CORS terlalu terbuka atau auth `none`.

## Dashboard

- Panel **Public Access** per workspace: provider, hostname, public URL, status, DNS, CORS.
- Kontrol start/stop/restart tunnel.
- Tombol **Verify domain** dan **Test public endpoint**.
- Pratinjau preflight CORS: origin, method, header yang diminta vs diizinkan.
- Peringatan bila `cors.mode: custom` tetapi `public_url` tidak ada di `allowed_origins`.
- Salin public URL dan snippet klien.

## Aturan & edge case

- DNS belum propagasi → status `pending`, bukan error keras.
- Tunnel hidup tetapi listener mati → `degraded`; request publik gagal dengan pesan jelas.
- Port listener berubah → tunnel wajib restart; dashboard menawarkan restart.
- Domain kedua untuk workspace yang sama → ditolak pada MVP; satu domain aktif per workspace.
- Reconnect provider gagal berulang → backoff + status `error`, tidak spam log.
- SSE melewati batas idle tunnel → heartbeat dan konfigurasi timeout.
- Preflight ke origin tak dikenal → tanpa header CORS; bukan 500.
- Header terlalu besar / tidak valid → tolak dengan 400.

## Acceptance criteria

- [ ] Workspace dapat dihubungkan ke domain publik lewat Cloudflare atau provider generic.
- [ ] Public URL dan status tunnel tampil di dashboard.
- [ ] Start/stop/restart tunnel bekerja tanpa menghentikan listener.
- [ ] CORS `auto` mengizinkan `public_url`; preflight `OPTIONS` benar.
- [ ] Header MCP (`Mcp-Session-Id`, `MCP-Protocol-Version`) diizinkan dan diekspos.
- [ ] Request sebenarnya tetap memerlukan auth.
- [ ] Workspace `auth: none` tidak dapat diekspos publik.
- [ ] Forwarded header hanya dipercaya dari CIDR yang dikonfigurasi.
- [ ] Token tunnel dan secret tidak muncul di log/UI.
- [ ] SSE melewati tunnel dengan heartbeat.

## Telemetri

- Status tunnel per workspace dan jumlah reconnect.
- Latensi/health public endpoint.
- Preflight CORS: jumlah allow/deny per origin.
- Request publik yang ditolak auth/CORS.
- Error DNS/domain dan tunnel.
