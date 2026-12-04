# Testing Strategy

- **Status:** Draft
- **Dokumen terkait:** `prd.md`, `architecture.md`, `mcp-protocol.md`, `data-model.md`, `control-plane-api.md`, `threat-model.md`, `../roadmap/execution-plan.md`

Dokumen ini menjawab **bagaimana** setiap klaim di PRD dibuktikan. Prinsipnya: setiap NFR dan setiap invariant keamanan harus punya test yang bisa gagal. Test yang tidak pernah gagal bukan bukti.

## 1. Prinsip

- **Deterministik lebih dulu:** test konkurensi memakai seed dan clock yang dikontrol; flaky test diperlakukan sebagai bug.
- **Hermetic:** tidak ada network eksternal, tidak ada waktu nyata yang tidak dimock, tidak ada port tetap yang bertabrakan.
- **Isolasi sebagai default:** setiap test membuat workspace/database sendiri di direktori sementara.
- **Uji perilaku, bukan implementasi:** test memanggil API publik/CLI/protokol, bukan fungsi internal.
- **Regression wajib:** setiap bug yang ditemukan menjadi test yang gagal sebelum fix.

## 2. Piramida uji

| Lapis | Cakupan | Alat | Target waktu |
| --- | --- | --- | --- |
| Unit | Parser, state machine, validasi config, hashing, redaksi | `cargo test` | < 60 detik total |
| Integration | SQLite, migration runner, secret service, queue, listener | `cargo test` + binary sementara | < 5 menit |
| Protocol conformance | HTTP/streamable, HTTP+SSE, JSON-RPC, OAuth + PKCE | harness HTTP buatan sendiri | < 10 menit |
| End-to-end | Dashboard → workspace → agen → tiket → queue | binary + SQLite temp | < 15 menit |
| Non-functional | Load, fuzz, soak, NFR | harness khusus | nightly |

Unit test tidak boleh menyentuh disk/network. Integration test boleh memakai SQLite sementara, tetapi tidak memakai tunnel/upstream nyata—gunakan stub server lokal.

## 3. Test per domain

### 3.1 Config

- Precedence instance: `default → file → env → CLI`; CLI menang.
- Precedence workspace: `default → file → DB`; env/CLI **tidak** menimpa.
- Config tidak valid menggagalkan startup dengan exit code dan pesan yang menyebut kunci bermasalah.
- Nilai sensitif tidak muncul di log/error.
- `cors.mode: auto` efektif `off` bila `public_url` kosong.
- `tunnel.auto_start` default `false`.

### 3.2 Data model & migrasi

- Migration runner idempoten: menjalankan dua kali tidak mengubah skema.
- Backup pra-migrasi dibuat dan dapat direstore.
- FK komposit menolak dependency/lock lintas workspace.
- Unique partial index menolak hostname/public URL ganda.
- `ticket_locks.symbol` default `''` berfungsi sebagai lock tingkat file.
- State yang tidak valid ditolak oleh `CHECK` constraint, bukan hanya oleh aplikasi.
- Secret disimpan sebagai ciphertext; kolom tidak pernah berisi plaintext.
- Master key tidak pernah ditulis ke database/backup.
- Rotasi `key_version` dapat membaca secret lama dan menulis secret baru.

### 3.3 Auth

- Setup hanya tersedia sebelum akun pertama; setelah itu `/setup` selalu gagal.
- Setup token sekali pakai dan tidak dapat dipakai ulang.
- Password di-hash Argon2id dengan salt unik; verifikasi konstan-waktu.
- Login rate limit menghasilkan `429` tanpa membocorkan apakah email ada.
- Sesi opaque: cookie HttpOnly/SameSite; `Secure` saat TLS; idle dan absolute timeout berlaku.
- CSRF token wajib untuk mutasi dashboard; request tanpa token ditolak.
- Bearer token: hanya hash yang disimpan, prefix ditampilkan, revoke langsung berlaku.
- Perbandingan token konstan-waktu.
- Scope bearer tidak memiliki `admin`; aksi admin hanya lewat sesi dashboard.
- OAuth dashboard hanya untuk akun yang sudah ada; tidak ada auto-provisioning.
- OAuth MCP: authorization code + PKCE S256; `code_verifier` salah ditolak.
- `audience`/`resource` yang tidak cocok ditolak.
- Protected resource metadata (RFC 9728) dan `401` challenge sesuai `mcp-protocol.md`.
- Kompatibilitas Gemini diuji pada Fase 3 sebelum menambah dynamic client registration.

### 3.4 Workspace & lifecycle

- Satu akun, banyak workspace; tidak ada jalur multi-user.
- Buat workspace → status `stopped`; start → `running`; stop → `stopped`.
- `preferred_port` bentrok dengan control plane ditolak.
- Dua workspace boleh memakai `project_dir` yang sama, tetapi dashboard menampilkan peringatan konflik tulis.
- Clone menyalin config non-secret dengan slug/port baru; token/secret/isi direktori tidak ikut.
- Delete wajib `confirm_slug` di body; slug salah → `422`, workspace tetap ada.
- Restart proses merekonsiliasi status runtime tanpa menghapus config.

### 3.5 Queue & tool call

- Setiap tool call berakhir pada `succeeded`, `failed`, `timed_out`, `cancelled`, atau `expired`; tidak ada yang hilang.
- `expired` hanya untuk deadline lewat saat `queued`; `timed_out` hanya saat `running`.
- Idempotency key yang sama tidak mengeksekusi tool dua kali.
- Cancel menghentikan pekerjaan dan tercatat.
- Drain saat stop menghormati deadline; timeout menghasilkan `failed` dengan `drain_timeout`.
- Queue view (`pending`, `running`, `waiting_merge`, `completed`, `failed`) konsisten dengan state persisten.
- Restart tidak memutar ulang item `queued` secara diam-diam; item ditandai `expired`/`failed`.

### 3.6 Tiket & locking

- Dua klaim bersamaan: tepat satu berhasil.
- Dependency yang belum selesai memblokir klaim.
- Dependency siklus ditolak.
- Dependency lintas workspace ditolak oleh FK.
- Lock file/simbol mencegah dua tiket menulis area yang sama.
- Transisi state di luar tabel ditolak; `review` adalah state valid.
- Riwayat mencatat agen, waktu, dan alasan.
- Lease klaim habis → klaim dilepas janitor; tiket expired dihapus dengan audit sesuai D16.
- Ubah plan di tengah kerja → `plan_version` naik → notice piggyback/SSE ke pemakai yang sedang bekerja (D23).
- Commit dengan referensi stale ditolak dengan pesan versi; preflight per-simbol menangkap pemakaian simbol dari kontrak versi lama walau tidak dideklarasikan.
- Read-edge tercatat di `ticket_reads`; notice informasional sampai ke reader tanpa deklarasi formal.
- `unfinished` diset sistem dengan alasan di riwayat/audit; freeze plan oleh planner teraudit.
- Budget kontrak habis → Frozen + `ERR_CONTRACT_FROZEN` deterministik; eskalasi ke architect tercatat.
- `base_versions` per-simbol (`ticket::symbol`, F2a) diprioritaskan, fallback ke per-tiket; meleset → commit ditolak dengan structured diff terbaru di error.
- Refactor internal (public hash sama) → tanpa bump versi/tanpa alert; `propose_contract_change` eksplisit selalu bump.
- Ping-pong dua tiket melebihi ambang → keduanya dibekukan + eskalasi ke tiket induk.

### 3.7 Protokol MCP

- `initialize` mengembalikan kapabilitas dan `Mcp-Session-Id`.
- Request tanpa sesi yang valid ditolak sesuai `mcp-protocol.md`.
- `MCP-Protocol-Version` yang tidak didukung ditolak dengan error JSON-RPC yang benar.
- HTTP+SSE: replay `Last-Event-ID`, heartbeat, dan penutupan koneksi bersih.
- Backpressure: klien lambat tidak menumbuhkan buffer tanpa batas.
- Tidak ada endpoint stdio.
- JSON-RPC error code konsisten untuk parse error, invalid request, method not found, invalid params, dan internal error.
- Host/Origin tidak valid ditolak (DNS rebinding).

### 3.8 Tunnel, domain, CORS

- Provider `none` mewajibkan hostname/public URL kosong.
- `auth_mode: none` tidak boleh diekspos publik.
- Domain kedua untuk workspace yang sama ditolak pada MVP.
- Hostname/public URL bentrok ditolak.
- `cors.mode: auto` hanya mengizinkan `public_url`.
- Preflight `OPTIONS` dijawab tanpa auth; request sebenarnya tetap melewati auth.
- Tidak ada wildcard bersama credentials.
- Tunnel reconnect mengembalikan status yang jujur (`running`/`degraded`/`error`).
- Control plane tidak ikut terekspos lewat tunnel workspace.

### 3.9 Editor & buffer storage

- Restart di tengah pekerjaan: buffer di-rekonstruksi dari trunk + journal; tidak ada edit hilang.
- Evict idle → load ulang: hasil edit identik; tidak ada perubahan diam-diam.
- Anggaran RAM terlampaui: evict LRU; buffer yang sedang quiesce tidak pernah di-evict.
- Journal korup/truncated ditolak dengan error jelas; trunk tidak pernah tersentuh.
- Commit sukses → journal tiket dibuang tanpa sisa file.
- Durasi quiesce dan latensi restore dari journal diukur, bukan ditebak.

## 4. Determinisme dua agen

Skenario inti MVP: dua agen mengerjakan satu proyek secara paralel.

- **Scheduler deterministik:** test memakai seed tetap dan antrean yang dikontrol, bukan sleep.
- **Dua agen, satu tiket:** tepat satu klaim berhasil; agen kedua menerima error yang dapat ditindaklanjuti.
- **Dua agen, file berbeda:** keduanya berhasil tanpa saling menimpa.
- **Dua agen, simbol sama:** lock mencegah tulis bersamaan; hasil akhir valid.
- **Commit quiesce:** edit/read pada file terdampak ditahan selama commit dan dilanjutkan setelah publish; tidak ada yang melihat trunk setengah jadi; commit file lain tidak tertahan.
- **Urutan transisi:** hasil tidak bergantung pada urutan thread, hanya pada aturan klaim.
- **Replay:** menjalankan skenario yang sama 100 kali menghasilkan hasil yang sama.
- **Tanpa starvation:** agen kedua tidak menunggu tanpa batas saat agen pertama selesai.

Test ini berjalan di CI pada setiap PR dan menjadi gate Fase 1.

## 5. Isolasi workspace

- Workspace A tidak dapat membaca/menulis state B lewat API, MCP, atau CLI.
- Query tanpa `workspace_id` ditolak.
- Cache, metrik, buffer, dan log dipisah per workspace.
- Token workspace A ditolak di workspace B.
- Path traversal tidak dapat keluar dari `project_dir` workspace.
- Symlink yang menunjuk keluar `project_dir` ditolak atau diperingatkan sesuai kebijakan.
- Dua workspace dengan `project_dir` sama tetap terisolasi secara state, meski ada peringatan konflik tulis.

## 6. Keamanan

Test keamanan mengikuti `threat-model.md`. Minimal:

- **DNS rebinding:** Host/Origin asing ditolak; hanya host yang dikonfigurasi diterima.
- **SSRF:** URL upstream ke `localhost`, link-local, metadata cloud, dan skema non-HTTP ditolak; redirect ke target terlarang tidak diikuti.
- **Secret:** tidak ada secret di log, error, respons API, atau file backup; UI hanya menampilkan masker/`has_token`.
- **Header:** nama header valid; CR/LF ditolak; header terlarang tidak dapat di-override.
- **Auth abuse:** brute force login dibatasi; token salah tidak membocorkan keberadaan akun.
- **Tunnel exposure:** workspace `auth_mode: none` tidak dapat diekspos; control plane tidak terekspos tanpa konfigurasi eksplisit.
- **TLS:** dashboard publik di belakang reverse proxy memakai header tepercaya hanya dari CIDR yang dikonfigurasi.
- **Dependency:** `cargo build --locked` gagal bila `Cargo.lock` tidak sinkron; supply-chain dicek (`cargo audit`) di nightly.

## 7. Fuzz & property test

- **HTTP parser:** input acak tidak boleh menyebabkan crash/panic; error harus JSON-RPC/HTTP yang valid.
- **JSON-RPC:** payload invalid, sangat besar, dan bersarang dalam tidak menyebabkan stack overflow.
- **Config:** nilai acak tidak boleh melewati validasi menjadi config berbahaya.
- **State machine:** transisi acak tidak boleh menghasilkan state di luar enum.
- **Header:** input dengan CR/LF/Unicode aneh tidak boleh menghasilkan request smuggling.
- **Path:** input path acak tidak boleh keluar dari `project_dir`.
- **Idempotency:** property: key sama + payload sama → satu eksekusi.

Fuzz berjalan nightly dengan time budget; kegagalan disimpan sebagai regression test.

## 8. Load & NFR

Setiap NFR di `prd.md` punya cara ukur eksplisit:

| NFR | Metode |
| --- | --- |
| NFR-1 latensi | Benchmark queue/dispatch dengan histogram p50/p95/p99; bukan rata-rata. |
| NFR-2 startup/memori | Ukur cold start dan RSS idle setelah 60 detik. |
| NFR-3 throughput | 4 vCPU, tool ringan, 1.000 operasi/detik; laporkan error rate. |
| NFR-4 reliabilitas | Soak 1 jam; hitung request tanpa status akhir (target 0). |
| NFR-5 isolasi | Suite isolasi workspace; target 100% lulus. |
| NFR-7 observability | Ukur kesegaran metrik < 1 detik. |
| NFR-12 kontrol | Ukur latensi aksi start/stop/config; target < 500 ms atau progres jelas. |
| NFR-14 tunnel | Simulasi putus-sambung; ukur reconnect < 30 detik. |
| NFR-15 CORS | Ukur preflight < 20 ms; verifikasi header. |
| NFR-16 conformance | Matriks protokol lulus 100%. |

Hasil benchmark disimpan sebagai artefak CI dengan commit SHA agar regresi terlihat. Angka final ditetapkan setelah benchmark pertama, bukan ditebak.

## 9. Matriks CI

| Job | OS | Toolchain | Cakupan |
| --- | --- | --- | --- |
| `lint` | Linux | stable | `cargo fmt --check`, `cargo clippy -D warnings` |
| `unit` | Linux | stable | Unit test (`cargo test --lib`) |
| `integration` | Linux | stable | SQLite, migrasi, secret, queue |
| `protocol` | Linux | stable | MCP HTTP/streamable + HTTP+SSE (conformance rmcp) |
| `e2e` | Linux | stable | Dashboard → workspace → agen |
| `cross` | macOS, Windows | stable | Build + unit; integration bila memungkinkan |
| `fuzz` | Linux | stable | Nightly |
| `load` | Linux | stable | Nightly |
| `security` | Linux | stable | Nightly + pada perubahan auth/routing |

- Pull request wajib lulus `lint`, `unit`, `integration`, `protocol`, dan `e2e`.
- `cross` wajib lulus build; test yang tidak dapat berjalan di Windows ditandai eksplisit, bukan dihapus.
- Nightly failure membuat issue otomatis dengan artefak log.

## 10. Fixtures & tooling

- **Temp dir per test:** database, config, dan `project_dir` dibuat di direktori sementara dan dihapus setelah test.
- **Clock:** waktu dimock; tidak ada `sleep` untuk menunggu deadline.
- **Upstream stub:** server HTTP lokal yang dapat diatur untuk sukses, timeout, redirect, dan error.
- **Tunnel stub:** provider palsu yang dapat mensimulasikan `running`, `degraded`, dan `error`.
- **Seed:** semua randomness memakai seed yang dicetak saat gagal agar dapat direproduksi.
- **Port:** port `0` untuk test; port tetap hanya untuk kasus yang memang menguji bentrok.

## 11. Gate per fase

| Gate | Syarat |
| --- | --- |
| G0 | Build, config, logging, migrasi, secret, handshake lulus. |
| G1 | Skenario dua agen deterministik dan isolasi workspace lulus. |
| G2a | Slicing AST + kontrak per-simbol lulus (refactor internal tak menaikkan versi). |
| G2b | Buffer restart-safe: journal → rekonstruksi tanpa kehilangan edit; evict idle benar. |
| G2c | Stitch + quiesce deterministik: simbol beda tergabung, simbol sama ditolak, trunk tidak pernah setengah jadi. |
| G2d | Preflight, CoW, symbol editing, reference safety lulus. |
| G3 | Auth, bearer, OAuth PKCE, sesi, CSRF lulus. |
| G4 | Control plane API, clone, settings read-only lulus. |
| G5 | Tunnel/domain/CORS lulus tanpa membuka control plane. |
| G6 | Proxy/gateway, SSRF guard, header merge lulus. |
| G7 | Multi-port/multi-project dan isolasi lintas workspace lulus. |
| G8 | Fuzz, load, soak, dan audit keamanan selesai. |

## 12. Acceptance criteria

- [ ] Setiap NFR punya test/benchmark yang dapat dijalankan dan angka target.
- [ ] Setiap invariant di `data-model.md` punya test negatif.
- [ ] Setiap ancaman di `threat-model.md` punya kontrol yang diuji.
- [ ] CI PR dan nightly berjalan tanpa langkah manual.
- [ ] Tidak ada test yang bergantung pada network eksternal atau waktu nyata.
- [ ] Kegagalan test mencetak seed, config, dan langkah reproduksi.
