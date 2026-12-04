# PRD — MCP Studio

- **Status:** Draft
- **Versi:** 0.1.0
- **Terakhir diperbarui:** 2026-12-04
- **Dokumen terkait:** `architecture.md`, `mcp-protocol.md`, `data-model.md`, `control-plane-api.md`, `../roadmap/roadmap.md`, `../features/`

## 1. Ringkasan

MCP Studio adalah server MCP native Rust yang menjadi satu endpoint untuk banyak agen AI yang bekerja paralel pada proyek yang sama. Server menyediakan task board terdistribusi, virtual editor berbasis AST, tool call queue, observability, kemampuan proxy/gateway, serta multi-port multi-project. Transport yang didukung adalah **HTTP/streamable dan HTTP+SSE**; stdio tidak diimplementasikan karena sudah ditangani klien/launcher MCP lain. Dashboard web berfungsi sebagai **control plane** dengan **satu akun lokal**: membuat akun sekali di awal, membuat workspace per proyek, lalu mengatur start/stop, port, header, auth, koneksi upstream, dan konfigurasi tanpa menyentuh file. Tujuannya sederhana: agen boleh bekerja bersamaan tanpa saling menimpa, dengan konsumsi token dan resource yang terkendali.

## 2. Latar belakang & masalah

1. Agen AI yang bekerja pada satu proyek cenderung sekuensial atau berebut file utuh, sehingga mudah saling menimpa.
2. Konteks LLM boros karena file besar dikirim penuh, bukan potongan simbol yang relevan.
3. Autentikasi, routing, dan pembatasan biasanya bergantung pada proxy pihak ketiga.
4. Banyak server MCP membuat klien harus tahu topologi di belakangnya.
5. Tidak ada visibilitas terhadap antrean, latensi, dan pola kegagalan tool.
6. Konflik edit baru terdeteksi setelah terjadi, bukan dicegah di hulu.
7. Menjalankan beberapa proyek MCP biasanya berarti mengedit file konfigurasi manual, mengatur port satu per satu, dan mengulang setup di setiap mesin.

## 3. Tujuan

- Menyediakan **satu server** untuk koordinasi banyak agen pada satu proyek.
- Mencegah konflik lewat isolasi buffer dan commit berbasis AST.
- Menghemat token dengan mengirim hanya potongan simbol yang relevan.
- Menyediakan auth, routing, dan kebijakan di dalam core tanpa proxy eksternal.
- Memberi observability real-time atas queue, tool, konflik, dan upstream.
- Menjadi gateway opsional untuk beberapa server MCP sekaligus.
- Menjalankan beberapa listener/proyek dalam satu proses tanpa saling bocor.
- Menyediakan dashboard yang memungkinkan pembuatan **satu akun** sekali, pembuatan workspace, serta kontrol operasional (start/stop, port, header, auth, koneksi upstream) tanpa edit file manual.
- Menghubungkan workspace/proxy ke domain publik lewat tunnel opsional, dengan CORS yang benar agar klien browser tidak terblokir.
- Menyediakan protokol MCP yang patuh untuk HTTP/streamable dan HTTP+SSE, termasuk session, resumability, error, dan auth OAuth + PKCE.

## 4. Non-goals

- Tidak meng-embed atau memelihara knowledge base/graph eksternal; integrasi bersifat opsional.
- Bukan IDE penuh atau editor GUI untuk menulis kode manusia.
- Tidak menyediakan model LLM atau inference.
- Tidak menggantikan Git; histori versi tetap domain Git.
- Tidak menjamin merge semantik untuk semua bahasa pada MVP.
- Tidak menargetkan multi-region/cluster pada versi awal.
- Tidak menjadi identity provider penuh; OAuth/OIDC memakai provider eksternal.
- Tidak menyediakan infrastruktur tunnel sendiri; integrasi memakai provider/reverse proxy eksternal yang opsional.
- Tidak mendukung transport stdio; fokus pada HTTP/streamable dan HTTP+SSE.
- Tidak mendukung multi-user/RBAC pada MVP; dashboard memakai satu akun lokal.

## 5. Persona

| Persona | Kebutuhan utama |
| --- | --- |
| **Indie developer** | Menjalankan beberapa agen sekaligus di laptop tanpa konflik. |
| **Satu operator, banyak agen** | Menjalankan beberapa agen paralel dengan pembagian tiket dan scope di bawah satu akun. |
| **Platform engineer** | Mengoperasikan listener, memantau queue, mengatur kebijakan. |
| **Operator workspace** | Isolasi data dan kuota per workspace/agen. |
| **Agen/LLM client** | Tool yang jelas, output ringkas, error yang bisa ditindaklanjuti. |

## 6. Use case utama

1. Dua agen mengedit fungsi berbeda pada file yang sama; hasil akhir tergabung tanpa konflik.
2. Dua agen mencoba mengedit simbol yang sama; satu ditolak dan diminta rebase.
3. Agen mengambil tiket secara atomik sehingga tidak ada pekerjaan ganda.
4. Operator melihat antrean, latensi, dan tingkat kegagalan per tool secara live.
5. Klien terhubung ke satu endpoint dan memakai beberapa upstream MCP di belakangnya.
6. Dua proyek berjalan pada dua port berbeda dengan state terisolasi.
7. Agen memakai catatan proyek agar tidak mengulang onboarding setiap sesi.
8. Pertama kali membuka dashboard: membuat akun, lalu membuat workspace, memilih direktori proyek, dan langsung start.
9. Operator menghentikan satu workspace, mengganti port, menambah header, lalu menyalakannya lagi—tanpa mengedit file.
10. Klien MCP terhubung memakai bearer token atau OAuth, sesuai pengaturan workspace.
11. Operator mengaktifkan login OAuth untuk dashboard; hanya akun yang sudah dibuat yang dapat masuk, tanpa pembuatan akun otomatis.
12. Operator menghubungkan workspace ke domain publik lewat tunnel; klien browser mengakses endpoint tanpa error CORS.
13. Operator mengekspos proxy/gateway ke domain sendiri, dengan CORS dan auth yang tetap berlaku.
14. Operator membuat koneksi upstream/proxy di dashboard, mengisi URL dan header (mis. `Authorization: Bearer ...`), lalu menguji koneksi sebelum dipakai.
15. Klien MCP memakai OAuth authorization code + PKCE untuk mendapatkan token, lalu terhubung lewat HTTP/streamable atau HTTP+SSE.
16. Klien SSE lama terhubung, terputus, lalu melanjutkan stream dengan `Last-Event-ID` tanpa kehilangan respons.

## 7. Kebutuhan fungsional

### FR-1 Task Board

- **FR-1.1** Klaim tiket bersifat atomik; satu tiket hanya dipegang satu agen.
- **FR-1.2** Tiket punya dependency dan scope file/modul; agen di luar scope ditolak.
- **FR-1.3** Tiket memiliki state machine eksplisit dan transisi yang tervalidasi.
- **FR-1.4** Riwayat perubahan tiket tercatat untuk audit.
- **FR-1.5** Enforcement tiket: mutasi file tanpa tiket valid yang diklaim agen ditolak; klaim punya lease (`claim_expires_at`); tiket expired dapat dilepas, dan tiket yang lewat TTL dapat dihapus studio dengan audit.
- **FR-1.6** Tiket membawa rencana teknis hidup: kontrak simbol (nama fungsi, parameter/variabel, return value, aturan) dengan `plan_version` per tiket dan `version` per kontrak, serta referensi pemakaian ke tiket lain.
- **FR-1.7** Plan hidup & reaktif (D23): agen dapat mengubah plan tiketnya di tengah kerja ("plan berubah dari A ke B") — studio naikkan versi, cari pemakai lewat refs deklaratif + read-edge dinamis, dan notice mereka saat masih menulis (piggyback + SSE + `ticket.check`); commit dengan referensi stale ditolak dengan pesan versi; tiket pemakai yang sudah commit berubah status menjadi `unfinished` dengan alasan tercatat.
- **FR-1.8** Gate planning-first: klaim paralel oleh lebih dari satu agen hanya aktif setelah artefak planning (plan/roadmap + tiket berkontrak) ditulis di `.knowledges` workspace; jika knl-view tersedia, agen diarahkan memakainya (D22).
- **FR-1.9** Anti-livelock (D24): budget mutasi kontrak per tiket (`Frozen` + `ERR_CONTRACT_FROZEN` + `escalate_to_architect`), optimistic locking `base_versions` pada tool mutasi dengan structured diff di error, `public_contract_hash` gate agar refactor internal tidak mengganggu tetangga, dan ping-pong breaker untuk siklus mutasi antar tiket.

### FR-2 Virtual Editor & Zero-Conflict

- **FR-2.1** File dipecah berdasarkan unit AST (fungsi, struct, modul), bukan baris mentah.
- **FR-2.2** Edit terjadi di buffer RAM terisolasi per tiket, bukan langsung ke disk.
- **FR-2.3** Perubahan pada blok AST berbeda digabung otomatis secara atomik.
- **FR-2.4** Bentrok pada blok yang sama ditolak; agen diminta rebase berbasis delta.
- **FR-2.5** Virtual branch copy-on-write dapat dibuat dan dibuang tanpa menyisakan sampah.
- **FR-2.6** Pre-flight check (syntax/compile) berjalan pada buffer sebelum commit.
- **FR-2.7** Commit memasuki state quiesce: semua edit/read pada file terdampak ditahan hingga commit selesai dieksekusi, lalu ditahan-tahan itu dilanjutkan. Hold terbatas per file dan berdeadline, bukan beku global.
- **FR-2.8** Buffer didukung journal delta di SSD: pekerjaan berjalan selamat dari restart, buffer idle di-evict dari RAM sesuai anggaran per workspace, dan dimuat ulang otomatis saat dibutuhkan.

### FR-3 Tool Call Queue & Scheduler

- **FR-3.1** Semua pemanggilan tool masuk satu antrean sebelum dieksekusi.
- **FR-3.2** Ada batas paralel global dan per-agen dengan penjadwalan adil.
- **FR-3.3** Operasi kritis diprioritaskan; antrean penuh menghasilkan backpressure eksplisit.
- **FR-3.4** Status siklus hidup: `queued → running → succeeded | failed | timed_out | cancelled`; `expired` dipakai bila deadline lewat sebelum sempat `running`.
- **FR-3.5** Setiap panggilan membawa idempotency key; mutasi dijalankan berurutan lewat satu jalur commit.
- **FR-3.6** Kegagalan satu tool tidak menggagalkan antrean; retry terbatas dan circuit breaker per tool.
- **FR-3.7** Pembatalan dan deadline didukung end-to-end.

### FR-4 Integrasi Simbol & Editing Berbasis Simbol

- **FR-4.1** Satu antarmuka internal `symbolSource` dengan implementasi eksternal opsional dan tree-sitter.
- **FR-4.2** Fallback tree-sitter selalu tersedia; grammar Rust menjadi prioritas pertama (core proyek ini Rust, D20/D25); bahasa lain on-demand.
- **FR-4.3** Editing diarahkan ke unit simbol: ganti isi, sisip sebelum/sesudah.
- **FR-4.4** Rename/hapus memeriksa referensi; operasi destruktif ditolak bila simbol masih dipakai.
- **FR-4.5** Output simbol dibatasi `symbol_info_budget`.

### FR-5 Auth Permintaan MCP, Scope & Routing

- **FR-5.1** Workspace mendukung mode auth `bearer`, `oauth`, atau `none` (hanya loopback).
- **FR-5.2** Bearer token diverifikasi saat handshake/request; token disimpan dalam bentuk hash, punya scope, expiry, dan dapat dicabut.
- **FR-5.3** OAuth memvalidasi access token (JWT/JWKS atau introspection) terhadap issuer, audience/resource, dan scope.
- **FR-5.4** Klaim token dipetakan ke `agent_id`, workspace, dan scope tiket/tool.
- **FR-5.5** Tool yang tidak diizinkan ditolak sebelum masuk queue.
- **FR-5.6** Isolasi workspace mencakup state, storage, metrik, dan buffer.
- **FR-5.7** Satu agen satu workspace untuk menulis; akses lintas workspace hanya read-only pada file tertentu lewat tool terbatas (grep, simbol, preview) dengan flag `cross_workspace_read` dan audit; tulis lintas workspace selalu ditolak (D21).
- **FR-5.7** Hanya `trusted_dir_projects` yang boleh menerima mutasi.
- **FR-5.8** Server menyediakan OAuth protected resource metadata dan `401` challenge agar klien MCP dapat menemukan authorization server.
- **FR-5.9** Alur authorization code + PKCE (S256) didukung untuk klien MCP; server bukan identity provider, dan token harus memiliki audience/resource yang benar.
- **FR-5.10** Kompatibilitas target mencakup klien MCP yang mendukung OAuth 2.1 + PKCE, termasuk Gemini.

### FR-6 Observability

- **FR-6.1** Hitung pemakaian tool global dan per `agent_id`.
- **FR-6.2** Pantau state queue, waktu tunggu, throughput, dan saturasi worker.
- **FR-6.3** Catat collision rate dan efisiensi delta/patch.
- **FR-6.4** Rincian kegagalan: `failed`, `timed_out`, `cancelled`, `expired`, dan retry per tool.
- **FR-6.5** Log dan audit trail tidak memuat secret.
- **FR-6.6** Dashboard menampilkan metrik live dengan SSE; polling sebagai fallback. WebSocket tidak dipakai pada MVP.

### FR-7 Proxy / Gateway

- **FR-7.1** Menggabungkan beberapa upstream MCP menjadi satu endpoint.
- **FR-7.2** Routing berdasarkan agen, workspace, tiket, atau scope.
- **FR-7.3** Auth, allowlist/denylist tool, batas scope, dan redaksi secret di edge.
- **FR-7.4** Kontrol trafik memakai queue: rate limit, prioritas, fairness, backpressure, kuota.
- **FR-7.5** Resiliensi: timeout, retry terbatas, circuit breaker, health check, failover.
- **FR-7.6** Menjembatani HTTP/streamable dan HTTP+SSE; schema dan namespace diseragamkan.
- **FR-7.7** Cache aman untuk panggilan read-only dan idempotensi untuk mencegah efek ganda.
- **FR-7.8** Tersedia **connection profile** per upstream: nama, URL, transport, auth mode, header, timeout, dan health check.
- **FR-7.9** Header koneksi upstream (termasuk `Authorization: Bearer ...`) dapat diatur dari dashboard, disimpan terenkripsi, dimasker, dan diuji koneksinya.
- **FR-7.10** Connection profile bersifat per workspace pada MVP; pemakaian ulang dilakukan lewat clone workspace atau export/import tanpa secret (bukan tabel join lintas workspace).

### FR-8 Multi-Port, Multi-Project

- **FR-8.1** Satu proses dapat membuka lebih dari satu listener.
- **FR-8.2** Setiap listener/workspace punya `port`, `host`, `project path`, title, auth, upstream, dan batas queue sendiri.
- **FR-8.3** State per listener terisolasi: antrean, metrik, memori, buffer, trusted dirs.
- **FR-8.4** Endpoint root/health menampilkan title dan proyek aktif.
- **FR-8.5** Start/stop/reload per listener; port bentrok terdeteksi dan dapat fallback ke port bebas.
- **FR-8.6** Dashboard dapat menampilkan seluruh listener beserta statusnya.

### FR-9 GUI & Dashboard

- **FR-9.1** GUI utama berupa web app yang disajikan server; aset di-embed ke binary.
- **FR-9.2** Tanpa runtime Node.js dan tanpa CDN.
- **FR-9.3** Halaman inti: overview workspace, queue & tool calls, telemetry, logs, auth, header, koneksi upstream, konfigurasi, status upstream.
- **FR-9.4** Live update lewat SSE, polling sebagai fallback; WebSocket ditunda ke backlog.
- **FR-9.5** TUI opsional untuk lingkungan headless/SSH.
- **FR-9.6** Dashboard berjalan sebagai control plane pada port terpisah dari listener MCP (default loopback).

### FR-10 Memori Proyek (pasca-MVP)

- **FR-10.1** Catatan Markdown yang dapat dibaca manusia, dengan scope proyek dan global.
- **FR-10.2** Referensi antar-catatan tetap konsisten saat catatan diganti nama.
- **FR-10.3** Onboarding sekali per proyek mencatat struktur, build, dan test.
- **FR-10.4** Pola read-only/ignored dapat mengecualikan catatan tertentu dari penulisan.

FR-10 ditunda ke pasca-MVP agar Fase 0–1 fokus pada queue, tiket, dan simbol. Belum ada desain/API final; jangan implementasikan sebelum ada kebutuhan nyata.

### FR-11 Dashboard Control Plane

- **FR-11.1** Dashboard dapat membuat, mengubah, menghapus, dan mengkloning workspace.
- **FR-11.2** Setiap workspace dapat di-start, di-stop, di-restart, dan di-reload dari dashboard.
- **FR-11.3** Port, host, title MCP, versi, instruksi server, dan header dapat diubah dari dashboard.
- **FR-11.4** Perubahan konfigurasi divalidasi sebelum diterapkan; perubahan yang membutuhkan restart ditandai jelas.
- **FR-11.5** Editor header mendukung response header, required inbound header, CORS, dan header upstream per connection profile. Tidak ada header upstream tingkat workspace.
- **FR-11.6** Dashboard menampilkan status listener, port aktual, health, log, dan metrik per workspace.
- **FR-11.7** Tersedia wizard pembuatan workspace: pilih direktori proyek, title, port, auth, dan opsi awal.
- **FR-11.8** Tersedia diagnostik preflight: port bebas, direktori dapat ditulis, git terdeteksi, grammar tersedia.
- **FR-11.9** Tersedia self-test setelah start: handshake MCP internal dan laporan latensi.
- **FR-11.10** Tersedia snippet konfigurasi klien HTTP/streamable dan HTTP+SSE yang dapat disalin.
- **FR-11.11** Semua aksi dashboard dicatat di audit log (aktor, waktu, workspace, perubahan).

### FR-12 Akun & Sesi

- **FR-12.1** Saat pertama kali dijalankan dan tabel user kosong, dashboard masuk mode setup dan hanya menampilkan halaman pembuatan akun.
- **FR-12.2** Pembuatan akun hanya dapat dilakukan sekali; setelah akun pertama ada, mode setup ditutup permanen.
- **FR-12.3** Password disimpan sebagai hash Argon2id; password mentah tidak pernah disimpan atau dilog.
- **FR-12.4** Login membuat sesi dengan cookie HttpOnly, SameSite, dan Secure bila TLS aktif.
- **FR-12.5** Sesi punya idle timeout dan absolute timeout; pengguna dapat logout dari semua sesi.
- **FR-12.6** Request yang mengubah state memerlukan CSRF token.
- **FR-12.7** Login dibatasi rate limit dan backoff untuk mencegah brute force.
- **FR-12.8** Pemulihan akun dilakukan lewat CLI lokal (reset password), bukan email wajib.
- **FR-12.9** Setup awal hanya dapat diakses dari loopback dan memerlukan setup token yang dicetak ke console.
- **FR-12.10** Login OAuth pihak ketiga untuk dashboard hanya berlaku untuk akun yang **sudah ada**; tidak ada auto-provisioning.
- **FR-12.11** Identitas OAuth dipetakan ke akun lewat `(issuer, subject)`; identitas tanpa akun ditolak.
- **FR-12.12** Dashboard memakai **satu akun lokal** (single-user); tidak ada pembuatan akun tambahan, role, atau RBAC pada MVP.
- **FR-12.13** Callback dan sesi OAuth dashboard hanya dilayani control plane, tidak oleh listener MCP.
- **FR-12.14** OAuth dashboard hanya menautkan identitas ke satu akun yang sudah ada; tidak ada auto-provisioning dan tidak ada akun kedua.

### FR-13 Workspace

- **FR-13.1** Workspace adalah unit proyek + endpoint MCP + konfigurasi, disimpan di SQLite.
- **FR-13.2** Setiap workspace punya `slug`, title, deskripsi, direktori proyek, host, port, dan status.
- **FR-13.3** Setiap workspace punya identitas MCP sendiri: nama server, versi, dan instruksi `initialize`.
- **FR-13.4** Setiap workspace punya konfigurasi auth, header, queue, `ignored_paths`, dan symbol source sendiri.
- **FR-13.5** Workspace dapat di-start/stop secara independen; kegagalan satu workspace tidak menjatuhkan yang lain.
- **FR-13.6** Workspace menyimpan preferred port dan dapat fallback ke port bebas saat bentrok.
- **FR-13.7** Workspace dapat diekspor/diimpor sebagai konfigurasi tanpa menyertakan secret.
- **FR-13.8** Menghapus workspace memerlukan konfirmasi eksplisit dan tidak menghapus direktori proyek.

### FR-14 Tunnel, Domain & CORS

- **FR-14.1** Setiap workspace atau proxy dapat dihubungkan ke tunnel publik opsional (`cloudflare`, `generic`, `external`, atau `none`).
- **FR-14.2** Setiap workspace/proxy dapat memiliki satu domain publik aktif yang dipetakan ke listener/port-nya; multi-domain dan riwayat domain masuk backlog.
- **FR-14.3** Tunnel dapat di-start/stop/restart dari dashboard, dengan status, health, reconnect, dan audit.
- **FR-14.4** CORS dapat diatur per workspace/proxy: mode `off`/`auto`/`custom`, origin, method, header, expose header, credentials, dan max-age.
- **FR-14.5** Mode `auto` otomatis mengizinkan `public_url`/domain workspace; wildcard subdomain bersifat opt-in.
- **FR-14.6** Preflight `OPTIONS` dijawab tanpa auth dengan header CORS yang benar; request sebenarnya tetap memerlukan auth.
- **FR-14.7** Header MCP (`Mcp-Session-Id`, `MCP-Protocol-Version`, `Last-Event-ID`) diizinkan dan diekspos sesuai kebutuhan.
- **FR-14.8** `X-Forwarded-*` hanya dipercaya dari CIDR proxy/tunnel yang dikonfigurasi.
- **FR-14.9** Workspace dengan auth `none` tidak boleh diekspos publik.
- **FR-14.10** Control plane tidak ikut diekspos ke tunnel yang sama dengan workspace kecuali diaktifkan eksplisit.
- **FR-14.11** Token tunnel dan secret disimpan terenkripsi, dimasker di UI, dan diredaksi di log.
- **FR-14.12** Dashboard menampilkan instruksi DNS, status domain, tombol verifikasi, dan pratinjau CORS.
- **FR-14.13** CORS bukan pengganti auth; semua request tetap melewati bearer/OAuth dan policy.

## 8. Kebutuhan non-fungsional

Target awal; angka final ditetapkan setelah benchmark.

| ID | Area | Target |
| --- | --- | --- |
| NFR-1 | Latensi | Overhead queue < 5 ms p95; dispatch < 10 ms di luar eksekusi tool. |
| NFR-2 | Startup & memori | Cold start < 200 ms; idle RSS baseline < 50 MB. |
| NFR-3 | Throughput | ≥ 1.000 operasi queue/detik untuk tool ringan pada 4 vCPU. |
| NFR-4 | Reliabilitas | Tidak ada request hilang; selalu berakhir pada status eksplisit. |
| NFR-5 | Isolasi | Workspace/listener tidak dapat membaca atau menulis state satu sama lain. |
| NFR-6 | Portabilitas | Linux, macOS, Windows pada x86_64 dan arm64. |
| NFR-7 | Observability | Metrik per listener/agen/tool dengan kesegaran < 1 detik. |
| NFR-8 | Maintainability | Batas modul jelas, tanpa dependency cycle. |
| NFR-9 | Keamanan | Deny by default; secret diredaksi; validasi di boundary. |
| NFR-10 | Kompatibilitas | MCP HTTP/streamable dan HTTP+SSE; stdio tidak didukung. |
| NFR-11 | Distribusi | Binary tunggal; aset dashboard ter-embed. |
| NFR-12 | Kontrol | Aksi start/stop/konfigurasi selesai < 500 ms atau memberi progres yang jelas. |
| NFR-13 | Keamanan akun | Password Argon2id; sesi HttpOnly + CSRF; rate limit login. |
| NFR-14 | Public ingress | Tunnel reconnect < 30 detik; status health mencerminkan kondisi nyata. |
| NFR-15 | CORS | Preflight < 20 ms; header benar; tidak ada wildcard dengan credentials. |
| NFR-16 | Conformance | Session, resumability SSE, error JSON-RPC, dan OAuth + PKCE lolos matriks uji protokol. |

## 9. Batasan & asumsi

- Core ditulis **Rust** (keputusan D20): binding resmi untuk SQLite (`rusqlite` bundled), tree-sitter, TLS (`rustls`), dan Argon2 (RustCrypto).
- Storage lokal: SQLite (WAL) untuk data durable, memori untuk queue/buffer/sesi.
- Satu database SQLite cukup untuk akun, sesi, workspace, token, audit, dan tiket.
- Integrasi simbol eksternal bersifat best-effort; tidak ada dependency build.
- Konfigurasi instance berlapis: default → file → environment → CLI, dengan CLI menang. Konfigurasi workspace: default → file → DB (dashboard); environment/CLI tidak menimpa config workspace.
- Tidak ada runtime Node.js, CDN, atau database eksternal wajib.
- OAuth membutuhkan provider OIDC eksternal; mcp-studio bukan identity provider.

## 10. Metrik keberhasilan

- **Zero-conflict rate:** persentase commit bersamaan yang berhasil tanpa intervensi.
- **Conflict detection time:** waktu dari bentrok sampai agen menerima penolakan.
- **Token efficiency:** rata-rata ukuran konteks per tiket dibanding baseline file penuh.
- **Queue health:** p95 wait time, throughput, serta rasio `timed_out`/`expired`.
- **Tool reliability:** error rate dan retry per tool.
- **Isolation proof:** jumlah test isolasi workspace/listener yang lulus.
- **Time-to-first-success:** waktu dari instalasi ke agen pertama yang menyelesaikan tiket.
- **Time-to-first-workspace:** waktu dari pertama membuka dashboard sampai workspace berjalan.
- **Control-plane reliability:** rasio aksi start/stop/konfigurasi yang berhasil pada percobaan pertama.

## 11. Kriteria rilis MVP

- Satu listener berjalan dengan transport HTTP/streamable dan HTTP+SSE.
- Task board atomik dengan dependency dan scope lock.
- Tool call queue dengan fairness, timeout, cancel, dan idempotency.
- Virtual editor untuk Rust: slicing AST, buffer, stitch, dan penolakan konflik.
- Ekstraksi simbol tree-sitter Rust berjalan tanpa integrasi eksternal.
- Dashboard control plane single-user dengan setup akun sekali, login, dan manajemen workspace.
- Workspace dapat dibuat, di-start, di-stop, dan diubah port/header-nya dari dashboard.
- Auth workspace mendukung bearer dan OAuth (OIDC) dengan PKCE untuk klien MCP.
- Login OAuth dashboard hanya untuk akun yang sudah ada; tidak ada auto-provisioning dan tidak ada akun kedua.
- Connection profile upstream dapat dibuat dari dashboard dengan URL dan header (termasuk Bearer), diuji, dan dipakai proxy.
- Tunnel opsional (Cloudflare/generic/external) dan CORS per workspace berfungsi untuk satu domain.
- Session, resumability SSE, error JSON-RPC, dan OAuth + PKCE lolos matriks conformance.
- Akun, sesi, workspace, token, connection, identitas OAuth, dan audit tersimpan di SQLite.
- `trusted_dir_projects` ditegakkan.
- Metrik dasar queue/tool/konflik tersedia lewat endpoint dan CLI.
- Test integrasi dua agen paralel lulus.

## 12. Pertanyaan terbuka

1. Bahasa tree-sitter prioritas setelah Rust?
2. Model kuota: per agen, per workspace, per listener, atau kombinasi?
3. Apakah proxy/gateway menjadi bagian rilis 1.0 atau produk terpisah?
4. Apakah introspection token opaque diperlukan, atau JWKS + PKCE cukup?
5. Daftar final header terlarang untuk mencegah request smuggling?
6. Apakah email-link (`account.oauth.allow_email_link`) diizinkan, atau selalu manual?
7. Provider tunnel pertama: Cloudflare saja, atau generic sejak awal?
8. Apakah integrasi Cloudflare Access/WAF masuk scope atau hanya dokumentasi?
9. Untuk OAuth MCP, apakah dynamic client registration diperlukan oleh Gemini, atau client sudah terdaftar di provider? Wajib diuji di Fase 3 sebelum menambah implementasi.
10. Apakah multi-domain per workspace masuk 1.0? Default: tidak; satu domain aktif per workspace.

**Sudah diputuskan:**
- Single-user, tanpa stdio, OAuth MCP authorization code + PKCE (S256), HTTP+SSE opt-in per workspace.
- Control plane default loopback `127.0.0.1:8787`, wildcard CORS opt-in, master key di luar SQLite.
- **Tenant = workspace.** Tidak ada entitas tenant terpisah pada MVP; isolasi, routing, dan kuota memakai `workspace_id`.
- **Precedence config dipisah:** instance `default → file → env → CLI`; workspace `default → file → DB dashboard`.
- **Connection profile per workspace.** Reuse lewat clone workspace atau export/import tanpa secret.
- **Satu domain aktif per workspace.** Multi-domain dan riwayat domain masuk backlog.
- **Instance settings file/env-only.** Dashboard menampilkan read-only; tidak ada tabel `app_settings` pada MVP.
- **SSE-only** untuk live update dashboard; WebSocket masuk backlog.
- **Queue in-memory + `tool_calls` persisten** untuk audit dan idempotensi; tidak ada durable replay queue pada MVP.
- **Sesi dashboard opaque** (bukan JWT/PASETO); token mentah hanya di cookie, DB menyimpan hash.
- **TLS control plane:** HTTP loopback untuk lokal, reverse proxy untuk publik, TLS file opsional.
- **Memori proyek (FR-10)** ditunda ke pasca-MVP.
