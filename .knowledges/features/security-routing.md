# Auth & Routing

- **Status:** Draft
- **PRD:** FR-5, FR-13, FR-14
- **Fase:** 3 (auth), 5 (public ingress)
- **Terkait:** `accounts-auth.md`, `workspaces.md`, `tunnel-domain.md`

Verifikasi identitas dan pembatasan akses sebelum request menyentuh core. Dokumen ini fokus pada sisi permintaan MCP; detail akun dashboard ada di `accounts-auth.md`.

## Perilaku

- Workspace memilih mode auth: `bearer`, `oauth`, atau `none` (loopback saja).
- Bearer token diverifikasi sebelum `initialize` dan sebelum setiap request HTTP/streamable atau HTTP+SSE; hanya hash + prefix yang disimpan.
- OAuth memvalidasi access token terhadap issuer, audience/resource, expiry, dan scope.
- Klien MCP OAuth memakai authorization code + PKCE (S256); server mempublikasikan protected resource metadata dan `401` challenge.
- Klaim token dipetakan ke `agent_id`, workspace, tiket, dan scope tool. Tidak ada entitas tenant terpisah.
- Satu agen satu workspace untuk menulis; akses lintas workspace hanya read-only file tertentu (grep/simbol/preview) dengan flag `cross_workspace_read` dan audit (D21).
- Session MCP (`Mcp-Session-Id`) terikat ke workspace, identitas token, dan versi protokol.
- Tool di luar allowlist ditolak sebelum queue.
- Workspace terisolasi pada storage, metrik, buffer, dan cache.
- Hanya `trusted_dir_projects` yang boleh menerima mutasi.
- `ignored_paths` mengecualikan area sensitif dari scanning dan editing.
- Header wajib (`require_headers`) diperiksa sebelum request masuk queue.
- Akses publik hanya lewat tunnel/reverse proxy dengan auth `bearer`/`oauth`; `none` ditolak.
- Preflight CORS dijawab tanpa auth, tetapi tidak melewati auth untuk request sebenarnya.
- `Host` dan `Origin` divalidasi pada listener loopback untuk mencegah DNS rebinding; `Origin: null` ditolak.
- `X-Forwarded-*` hanya dipercaya dari CIDR yang dikonfigurasi; sumber lain diabaikan.
- CORS tidak menggantikan auth dan tidak memperluas scope tool.
- URL upstream dibatasi ke `http`/`https`; alamat link-local/metadata diblokir, redirect dibatasi, dan kredensial tidak diteruskan lintas host.

## Aturan & edge case

- Token kedaluwarsa/tidak valid → handshake ditolak.
- Token valid tetapi scope kurang → error otorisasi, bukan error internal.
- OAuth issuer/audience/resource tidak cocok → token ditolak.
- Token OAuth tanpa PKCE pada klien publik → ditolak.
- Klaim tiket oleh agen tanpa scope tiket ditolak.
- Path di luar root proyek atau melewati symlink ditolak.
- Perpindahan workspace tidak pernah mengubah state lain.
- Tulis lintas workspace selalu ditolak; baca lintas hanya lewat tool read-only terbatas (grep/simbol/preview) dan teraudit (D21).
- Session MCP tidak dapat dipakai lintas workspace atau lintas token.
- Secret dan header sensitif tidak muncul di pesan error/log.
- Header terlarang tidak dapat di-override; nilai tanpa CR/LF.
- Workspace `auth: none` yang diaktifkan publik → start ditolak, bukan diperingatkan saja.
- Origin tak dikenal → tanpa header CORS dan ditolak; bukan 500.
- `Host` di luar allowlist pada listener loopback → ditolak (DNS rebinding).
- Forwarded header dari sumber tak tepercaya tidak mengubah IP rate limit atau origin.
- Upstream yang mengarah ke alamat metadata/link-local → koneksi ditolak.
- Token tunnel bocor/tidak valid → tunnel gagal start dengan pesan jelas.
- Master key hilang → secret tidak dapat didekripsi; dashboard menampilkan status dan meminta input ulang, bukan menebak key.

## Acceptance criteria

- [ ] Request tanpa token/scope ditolak sebelum core.
- [ ] Scope tool dan path ditegakkan.
- [ ] Workspace A tidak dapat menulis state B; baca lintas hanya via tool read-only teraudit (D21).
- [ ] Mutasi di path tidak tepercaya ditolak.
- [ ] Bearer dan OAuth sama-sama berfungsi.
- [ ] OAuth + PKCE S256 bekerja untuk klien MCP; token audience/resource salah ditolak.
- [ ] Session MCP terisolasi per workspace dan token.
- [ ] Test isolasi dan eskalasi hak akses lulus.
- [ ] Workspace publik wajib auth; `none` + tunnel ditolak.
- [ ] CORS tidak membuka akses tanpa token.
- [ ] Host/Origin spoofing dan DNS rebinding ditolak.
- [ ] Upstream ke alamat metadata/link-local ditolak.
- [ ] Forwarded header hanya dipercaya dari CIDR yang dikonfigurasi.
- [ ] Tidak ada secret di log/error.

## Telemetri

- Tingkat keberhasilan/gagal autentikasi per mode.
- Penolakan otorisasi per tool/path/workspace.
- Latensi verifikasi token dan JWKS.
- Request publik yang ditolak auth/CORS dan alasan.
- Preflight CORS allow/deny per origin.
