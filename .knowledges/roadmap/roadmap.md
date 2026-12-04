# Roadmap

- **Status:** Draft
- **Dokumen terkait:** `../docs/prd.md`, `../docs/architecture.md`, `../docs/data-model.md`, `../docs/control-plane-api.md`, `../docs/mcp-protocol.md`, `../docs/testing-strategy.md`, `../docs/threat-model.md`, `../features/`

Roadmap ini berorientasi fase yang dapat dikirim (shippable). Setiap fase punya deliverable dan exit criteria yang jelas. Urutan dapat berubah bila ada temuan teknis, tetapi dependensi antar fase dijaga.

## Prinsip

- **MVP dulu:** satu alur dua agen paralel harus terbukti sebelum fitur lanjutan.
- **Setiap fase menghasilkan:** tidak ada fase yang hanya "infrastruktur tanpa nilai".
- **Sub-fase kecil:** fase besar dipecah menjadi sub-fase shippable (≈ satu sesi kerja) dengan gate kecil — hasil retrospektif Fase 1.
- **Exit criteria terukur:** bukan daftar niat.
- **YAGNI:** fitur tanpa kebutuhan nyata tetap di backlog.

## Fase 0 — Fondasi

**Tujuan:** kerangka proyek dan server MCP minimal berjalan.

**Deliverable**
- Struktur repo, `Cargo.toml` (workspace), `rust-toolchain.toml`, CI lint/test.
- Config loader berlapis + validasi startup: instance (`default → file → env → CLI`) dan workspace (`default → file → DB`).
- Logging terstruktur dan error model.
- SQLite foundation: WAL, `schema_migrations`, migration runner, backup pra-migrasi, dan secret service.
- MCP handshake JSON-RPC 2.0 dan transport HTTP/streamable dasar.
- Health endpoint dasar.

**Exit criteria**
- Server start, menjawab `initialize`, dan menolak config tidak valid.
- Migrasi SQLite berjalan dari nol dan menghasilkan backup sebelum perubahan.
- `cargo test` lulus di CI (fmt + clippy bersih).

## Fase 1 — MVP single-project

**Tujuan:** satu proyek, dua agen, tanpa konflik.

**Deliverable**
- Tool call queue: admission, worker pool, timeout, cancel, idempotency.
- Task board SQLite: klaim atomik, dependency, scope lock.
- Tool registry + schema dasar.
- Ekstraksi simbol tree-sitter Rust (tanpa integrasi eksternal).
- Metrik dasar queue/tool.
- Transport HTTP dasar.
- Enforcement tiket: mutasi wajib membawa tiket valid; lease klaim; janitor tiket expired (D16).
- Plan hidup: kontrak simbol + `plan_version`, read-edge, notice piggyback/SSE, commit stale check, status `unfinished` (D23).
- Anti-livelock: budget kontrak, optimistic locking `base_versions`, `public_contract_hash` gate, ping-pong breaker (D24).

**Exit criteria**
- Dua agen mengambil tiket berbeda dan bekerja paralel.
- Klaim ganda tiket yang sama ditolak.
- Mutasi tanpa tiket valid ditolak.
- Perubahan plan memicu notice ke pemakai saat masih menulis; commit stale ditolak dengan pesan versi.
- Queue tidak kehilangan request; semua berakhir pada status eksplisit.
- Test integrasi dua agen lulus.

## Fase 2 — Virtual Editor & Zero-Conflict (dipecah 4 sub-fase)

**Tujuan:** mencegah konflik sebelum commit. Fase besar dipecah menjadi sub-fase
yang masing-masing bisa di-commit dan diuji mandiri (konvensi: satu sub-fase ≈
satu sesi kerja; gate kecil di akhir tiap sub-fase).

### F2a — Slicing AST + kontrak per-simbol (T-1.6 + T-2.1)

**Deliverable**
- Binding tree-sitter + grammar **Rust** (D20/D25); antarmuka `symbolSource`.
- AST slicing: unit fungsi/struct/modul untuk Rust.
- `public_contract_hash` (D24 #3): hash dari visibility pub, nama, params, return, field pub.
- Integrasi: `ticket_contracts.public_hash` kini divalidasi terhadap AST (semantic gate); preflight per-simbol kena buffer di F2b.

**Exit criteria**
- Simbol Rust terekstrak benar dari file uji (fungsi, struct, modul).
- Refactor internal (hash sama) tidak menaikkan versi kontrak; ubah signature → naik.
- Stale check commit kini per-simbol (bukan per-tiket).

### F2b — Buffer virtual + journal SSD (T-2.2, D18)

**Deliverable**
- Buffer terisolasi per tiket (arena RAM).
- Journal delta append-only ke SSD (`data_dir/buffers/<ws>/<ticket>.journal`), fsync per checkpoint.
- Evict buffer idle (LRU) sesuai anggaran RAM; rekonstruksi trunk + journal.

**Exit criteria**
- Restart di tengah kerja: buffer di-rekonstruksi; tidak ada edit hilang.
- Buffer idle di-evict dan dimuat ulang tanpa mengubah isi.
- Commit sukses → journal tiket dibuang tanpa sisa file.

### F2c — Commit pipeline: stitcher + quiesce (T-2.3, D17)

**Deliverable**
- Stitcher: gabung blok berbeda di file yang sama, tolak blok sama (first-committer-wins + delta rebase).
- Quiesce per file terdampak: hold edit/read berdeadline → preflight → stitch → publish atomik (rename) → resume.
- Propagasi kontrak kini otomatis dari hash commit (D23/D24 utuh).

**Exit criteria**
- Dua edit simbol berbeda di file sama tergabung benar.
- Edit simbol sama ditolak dengan pesan rebase berbasis delta.
- Tidak ada yang melihat trunk setengah jadi; hold berdeadline; commit file lain tidak tertahan.

### F2d — Preflight, CoW, symbol editing, reference safety (T-2.4–T-2.7)

**Deliverable**
- Preflight syntax/compile sebelum commit; gagal → commit batal, hold lepas.
- CoW virtual branch + drop tanpa residu.
- Editing berbasis simbol: ganti isi, sisip sebelum/sesudah.
- Reference-aware safety: rename memperbarui referensi; delete ditolak bila masih dipakai (kecuali force + audit).

**Exit criteria**
- Preflight mencegah kode tidak valid masuk trunk.
- Branch gagal dibuang tanpa sisa file.
- Rename/hapus aman terhadap referensi; test konflik deterministik lulus.

## Fase 3 — Akun, Auth & Workspace

**Tujuan:** aman untuk dipakai bersama, dengan identitas dan workspace yang jelas.

**Deliverable**
- Setup akun pertama (sekali) dengan Argon2id, sesi, CSRF, dan rate limit login.
- Reset password lewat CLI lokal.
- Auth workspace: bearer token (hash, scope, expiry, revoke).
- Auth workspace: OAuth/OIDC (issuer, audience/resource, JWKS, scope).
- OAuth MCP: authorization code + PKCE (S256), protected resource metadata, resource indicator, dan `401` challenge.
- Uji kompatibilitas Gemini; putuskan apakah dynamic client registration diperlukan sebelum menambah implementasi.
- Login OAuth dashboard opsional, hanya untuk akun tunggal yang sudah ada (tanpa auto-provision).
- Penautan identitas OAuth ke akun lewat `(issuer, subject)`; callback hanya di control plane.
- Master key di luar SQLite (keyring/file `0600`/env) dan enkripsi secret dengan `key_version`.
- Model workspace di SQLite: slug, title, project dir, host, port, MCP identity, auth, config.
- Pemetaan klaim ke `agent_id`, workspace, tiket, dan scope tool.
- Allowlist/denylist tool sebelum queue.
- Penegakan `trusted_dir_projects` dan `ignored_paths`.
- Isolasi storage/metrik/buffer per workspace.

**Exit criteria**
- First-run hanya membuat satu akun; setelah itu setup tertutup permanen.
- Request tanpa token/scope ditolak sebelum core.
- Bearer dan OAuth workspace sama-sama berfungsi.
- Klien MCP OAuth memakai PKCE S256 dan protected resource metadata berfungsi.
- Login OAuth dashboard tanpa akun terdaftar ditolak; tidak ada akun baru dari OAuth dan tidak ada akun kedua.
- Workspace dapat dibuat dengan direktori, title, port, dan auth.
- Workspace A tidak dapat membaca atau menulis state workspace B.
- Mutasi di path tidak tepercaya ditolak.
- Test isolasi lulus.

## Fase 4 — Dashboard Control Plane & Observability

**Tujuan:** operator dapat membuat workspace, mengontrol listener, dan mendiagnosis sistem dari dashboard.

**Deliverable**
- Control Plane API: akun, sesi, workspace, lifecycle, config, audit.
- Halaman setup first-run, login, overview, workspace detail, settings.
- Wizard create workspace: direktori, title, port, auth, header.
- Kontrol start/stop/restart/reload dan set port dari dashboard.
- Editor header: response, required inbound, CORS, upstream per connection.
- Koneksi upstream: connection profile dengan URL, header/Bearer, dan test connection.
- Auth UI: pilih bearer/oauth, buat/rotasi/cabut token.
- Diagnostik preflight dan self-test `initialize`.
- Snippet konfigurasi klien HTTP/streamable dan HTTP+SSE.
- Telemetri lengkap: tool usage, queue, latensi, konflik, failure breakdown, control plane.
- Audit trail tanpa secret.
- Web dashboard ter-embed dengan live update SSE + polling fallback.
- TUI opsional untuk headless.

**Exit criteria**
- Dashboard dapat membuat, men-start, men-stop, dan me-restart workspace.
- Port, title MCP, header, dan auth dapat diubah dari dashboard.
- First-run membuat akun, lalu wizard workspace berjalan end-to-end.
- Dashboard menampilkan queue, tool, konflik, dan workspace secara live.
- Metrik akurat dibanding log sumber; aksi control plane tercatat di audit.
- Tidak ada secret di log, metrik, atau UI.
- Control plane dapat dimatikan tanpa menghentikan listener yang sudah berjalan.

## Fase 5 — Tunnel, Domain & CORS

**Tujuan:** workspace/proxy dapat diakses lewat domain publik tanpa terblokir CORS, tetap dengan auth.

**Deliverable**
- Tunnel supervisor: provider `cloudflare`, `generic`, `external`, dan `none`.
- Konfigurasi domain per workspace/proxy: hostname, public URL, status DNS.
- Start/stop/restart tunnel dengan health, reconnect, dan audit.
- CORS per workspace: mode `off`/`auto`/`custom`, origin, method, header, expose, credentials, max-age.
- Preflight `OPTIONS` tanpa auth; request sebenarnya tetap melewati auth/policy.
- Trusted proxy CIDR untuk `X-Forwarded-*`.
- Larangan ekspos publik untuk workspace `auth: none`.
- Panel public access dan verifikasi domain di dashboard.

**Exit criteria**
- Workspace dapat dihubungkan ke domain publik dan klien browser tidak kena CORS.
- Preflight `OPTIONS` benar; header MCP diizinkan dan diekspos.
- Request sebenarnya tanpa token tetap ditolak meski CORS mengizinkan origin.
- Workspace `auth: none` tidak dapat diekspos publik.
- Forwarded header dari sumber tak tepercaya diabaikan.
- Tunnel restart tidak memutus listener lokal.

## Fase 6 — Proxy / Gateway

**Tujuan:** satu endpoint untuk banyak upstream MCP.

**Deliverable**
- Upstream manager: connection profile, health check, namespace.
- Connection profile: URL, transport, auth mode, header/Bearer, timeout, dan test connection.
- Agregasi dan routing berdasarkan agen/workspace/tiket/scope.
- Policy di edge: auth, allowlist, redaksi secret, proteksi SSRF.
- Resiliensi: timeout, retry terbatas, circuit breaker, failover.
- Bridge HTTP/streamable dan HTTP+SSE; normalisasi schema.
- Cache read-only dan idempotensi.

**Exit criteria**
- Klien memakai satu endpoint untuk dua upstream atau lebih.
- Upstream mati tidak menjatuhkan gateway; failover bekerja.
- Tool dari upstream berbeda tidak bentrok namespace.

## Fase 7 — Multi-Port & Multi-Project

**Tujuan:** satu proses melayani beberapa proyek.

**Deliverable**
- Listener registry dengan konfigurasi per listener.
- Isolasi state per listener.
- Start/stop/reload per listener.
- Deteksi port bentrok dan fallback ke port bebas.
- Dashboard multi-listener.
- Domain publik per workspace dengan CORS independen.

**Exit criteria**
- Dua proyek pada dua port berjalan dengan state terisolasi.
- Satu listener gagal tanpa menjatuhkan listener lain.
- Health/root menampilkan title dan proyek yang benar.
- Dua workspace dapat memakai domain berbeda dengan CORS masing-masing.

## Fase 8 — Hardening & Rilis

**Tujuan:** siap dipakai di luar lingkungan pengembangan.

**Deliverable**
- Fuzz/property test untuk parser input dan path.
- Benchmark queue, dispatch, dan commit.
- Load test multi-agen.
- Dokumentasi operator dan panduan upgrade.
- Paket rilis per platform.

**Exit criteria**
- Target NFR utama terpenuhi atau didokumentasikan deviasinya.
- Tidak ada bug kritis terbuka.
- Rilis dapat diinstal dan dijalankan dari binary tunggal.

## Backlog (belum dijadwalkan)

- Dukungan bahasa tambahan untuk tree-sitter.
- Policy DSL untuk aturan routing/scope.
- Analitik token dan biaya per agen.
- Desktop wrapper berbasis webview.
- Replikasi/backup state lintas mesin.
- Strategi merge semantik yang lebih kaya per bahasa.
- Kuota dan billing per workspace.
- TOTP MFA untuk akun tunggal.
- Template workspace dan clone lintas mesin.
- Memori proyek (FR-10).
- Multi-domain per workspace dan riwayat domain.
- WebSocket untuk live update.
- Durable queue/replay.
- Backup/restore database dan konfigurasi.
- Export metrik ke Prometheus dan webhook notifikasi.
- TLS/ACME atau panduan reverse proxy.
- Integrasi Cloudflare Access/WAF dan provider tunnel tambahan.
- Deteksi otomatis bahasa/package manager saat memilih direktori.
- Sinkronisasi config-as-code dengan repo.

## Ketergantungan antar fase

```
F0 → F1 → F2 → F3 → F4 → F5 → F6 → F7 → F8
```

F4 dapat berjalan paralel dengan F3, tetapi dashboard final membutuhkan metrik dari F1–F3. F5 (tunnel/CORS) bergantung pada workspace dan auth dari F3 serta control plane dari F4. F6 (proxy) bergantung pada queue dan policy dari F1/F3, dan dapat memakai tunnel dari F5. F7 (multi-port) membutuhkan F4–F6.
