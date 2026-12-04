# Execution Plan

- **Status:** Draft
- **Dokumen terkait:** `roadmap.md`, `../docs/prd.md`, `../docs/architecture.md`, `../docs/data-model.md`, `../docs/control-plane-api.md`, `../docs/mcp-protocol.md`, `../docs/testing-strategy.md`, `../docs/threat-model.md`

Roadmap menjawab **ke mana** arah produk. Execution plan menjawab **apa yang dikerjakan lebih dulu**, dalam urutan apa, dan kapan sebuah task dianggap selesai. Setiap task punya ID `T-<fase>.<nomor>`.

## 1. Critical path

```
F0 → F1 → F2 → F3 → F4 → F5 → F6 → F7 → F8
```

F4 boleh berjalan paralel dengan F3, tetapi dashboard final menunggu metrik dari F1–F3. F5 (tunnel/CORS) membutuhkan workspace dan auth dari F3 serta control plane dari F4. Tidak ada fase yang dimulai sebelum exit criteria fase sebelumnya terpenuhi.

## 2. Work breakdown

### Fase 0 — Fondasi

| ID | Task | Output |
| --- | --- | --- |
| T-0.1 | Repo & build | Workspace Cargo (`Cargo.toml`, `rust-toolchain.toml`), CI lint/test |
| T-0.2 | Config loader | Instance `default → file → env → CLI`; workspace `default → file → DB`; validasi startup |
| T-0.3 | Logging & error model | Log terstruktur, error set bertipe |
| T-0.4 | MCP handshake + HTTP/streamable | `initialize`, HTTP framing, lifecycle session |
| T-0.5 | Health & smoke test | Endpoint dasar + test start |
| T-0.6 | SQLite & migration runner | WAL, `schema_migrations`, backup, secret service |

**DoD fase:** binary start, menjawab `initialize`, menolak config tidak valid, migrasi SQLite berjalan dengan backup, CI hijau.

### Fase 1 — MVP single-project

| ID | Task | Output |
| --- | --- | --- |
| T-1.1 | Tool registry | Schema, namespace, batas output |
| T-1.2 | Queue core | Enqueue, state, deadline, cancel |
| T-1.3 | Worker pool | Batas global/per-agen, fairness |
| T-1.4 | Admission | Idempotency key, backpressure eksplisit |
| T-1.5 | Ticket board | SQLite, klaim atomik + lease, dependency, scope, enforcement, janitor expired |
| T-1.6 | Symbol source | Tree-sitter Rust, antarmuka `symbolSource` |
| T-1.7 | Metrics dasar | Hitungan tool + queue wait |
| T-1.8 | HTTP transport | Endpoint MCP dasar |
| T-1.9 | Plan hidup & notice | `plan_version`, kontrak/referensi/read-edge, notice piggyback+SSE, commit stale check, `unfinished` (D23) |
| T-1.10 | Anti-livelock | Budget kontrak + Frozen, `base_versions` optimistic locking, `public_contract_hash` gate, ping-pong breaker (D24) |

**DoD fase:** dua agen bekerja paralel pada tiket berbeda; klaim ganda ditolak; perubahan plan memicu notice saat pemakai masih menulis; tidak ada request hilang; test integrasi lulus.

### Fase 2 — Virtual Editor & Zero-Conflict (dipecah 4 sub-fase)

Konvensi baru (hasil retrospektif Fase 1): satu sub-fase ≈ satu sesi kerja,
selesai → commit → gate kecil → baru lanjut. Gate G2 dipecah mengikuti ini.

#### F2a — Slicing AST + kontrak per-simbol (T-1.6 + T-2.1)

| ID | Task | Output |
| --- | --- | --- |
| T-1.6 | Symbol source | Binding tree-sitter + grammar Rust, antarmuka `symbolSource` |
| T-2.1 | AST slicing | Unit fungsi/struct/modul untuk Rust + `public_contract_hash` (D24 #3 utuh) |

**DoD:** simbol Rust terekstrak benar; refactor internal tidak menaikkan versi kontrak; stale check per-simbol aktif.

#### F2b — Buffer virtual + journal SSD (T-2.2, D18)

| ID | Task | Output |
| --- | --- | --- |
| T-2.2 | Buffer per tiket | Isolasi per tiket, arena RAM, journal delta SSD, evict idle LRU |

**DoD:** restart tidak menghilangkan edit; evict/load benar; journal dibuang setelah commit.

#### F2c — Commit pipeline: stitcher + quiesce (T-2.3, D17)

| ID | Task | Output |
| --- | --- | --- |
| T-2.3 | Stitcher + quiesce | Gabung blok berbeda, tolak blok sama, quiesce per file berdeadline, publish atomik |

**DoD:** edit simbol berbeda tergabung; simbol sama ditolak dengan delta; tidak ada trunk setengah jadi.

#### F2d — Preflight, CoW, symbol editing, reference safety (T-2.4–T-2.7)

| ID | Task | Output |
| --- | --- | --- |
| T-2.4 | Preflight | Syntax/compile check sebelum commit |
| T-2.5 | CoW branch | Branch ringan + drop tanpa residu |
| T-2.6 | Symbol editing | Ganti isi, sisip sebelum/sesudah |
| T-2.7 | Reference safety | Rename/hapus dengan pemeriksaan referensi |

**DoD:** preflight mencegah kode invalid; branch gagal tanpa sisa; rename/hapus aman; test konflik deterministik lulus.

**Gap audit F2a/F2b (dicatat dengan rencana, bukan setengah jadi):**

- Propagasi kontrak (`apply_propagation`) kini satu transaksi dengan `upsert_contract` lewat `commit_contract_change` (F2c) — kegagalan di antaranya tidak lagi bisa menaikkan versi tanpa notice.
- Metrik buffer (aktif vs evicted, ukuran journal, latensi restore) belum ada → F4 (observability).
- ~~`ticket.contract` dengan `source` untuk simbol tak ditemukan/privat diam-diam tanpa `public_hash`~~ → **selesai di audit F2**: simbol tak ditemukan → error `symbol_not_found`; simbol privat tetap tanpa hash (memang tak punya kontrak publik).
- Benchmark buffer/anggaran RAM (NFR-2) belum dijalankan → F8 (hardening).

**Audit F2 (F2a–F2d) per `audit.md`:**

| # | Aturan | Metode | Hasil |
| --- | --- | --- | --- |
| 1 | Build gate | `fmt` + `clippy -D warnings` + `test` | ✅ (semua hijau, +3 test) |
| 2 | Zero unwrap/expect | scan statik produksi | ✅ |
| 3 | Panic/unsafe/`let _ =` | scan + klasifikasi | ✅ (justifikasi di `CommitPipeline` dilengkapi) |
| 4 | Secret tidak di log/error | grep + review | ✅ |
| 5 | CVE dependensi | `cargo audit` | ✅ (0 advisory) |
| 6 | Skill domain | concurrency, security, data-integrity | ✅ + temuan |

Temuan yang **diperbaiki**: (a) ping-pong breaker mati — audit `ticket.contract_changed` tak pernah memuat `triggered_by`; kini diturunkan dari riwayat mutasi audit (D24 revisi); (b) field `pub` struct tuple tidak ikut `public_contract_hash` (signature berubah tak terdeteksi); (c) urutan durabilitas journal-vs-RAM di `BufferStore::patch`/`begin_file` (kegagalan I/O bisa mendesinkronkan RAM dengan journal); (d) justifikasi `let _ =` pada `editor::commit`.

Gap tersisa (dengan rencana): metrik buffer (aktif/evicted, ukuran journal, latensi restore) → F4; benchmark NFR-2 → F8; guard symlink path proyek → T-3.8; `check_contract_budget` masih memakai waktu sistem (deterministik dirapikan saat F3/F4 menyentuh berkas itu).

### Fase 3 — Akun, Auth & Workspace

| ID | Task | Output |
| --- | --- | --- |
| T-3.1 | First-run account | Setup sekali, Argon2id, setup token console |
| T-3.2 | Session & CSRF | Cookie HttpOnly, idle/absolute timeout, CSRF |
| T-3.3 | Login protection | Rate limit, backoff, reset password via CLI |
| T-3.4 | Bearer tokens | Hash, prefix, scope, expiry, revoke, last-used |
| T-3.5 | OAuth/OIDC | Issuer, audience/resource, JWKS cache, introspection opsional |
| T-3.6 | Workspace model | SQLite: slug, title, dir, host, port, MCP identity |
| T-3.7 | Workspace config | Auth, header, queue, ignored paths per workspace |
| T-3.8 | Scope & path policy | Allowlist tool, trusted dirs, symlink guard |
| T-3.9 | Workspace isolation | Storage, metrik, buffer, token terpisah |
| T-3.10 | OAuth dashboard | Hanya akun tunggal terdaftar, link `(issuer, subject)`, callback control plane, tanpa auto-provision |
| T-3.11 | MCP OAuth | PKCE S256, protected resource metadata, resource indicator, `401` challenge |
| T-3.12 | Master key & secret | Keyring/file `0600`/env, AEAD, `key_version`, rotasi |
| T-3.13 | Gemini OAuth compatibility | Uji PKCE/resource; putuskan DCR sebelum implementasi |

**DoD fase:** first-run hanya sekali dan hanya satu akun; bearer dan OAuth workspace berfungsi; OAuth MCP + PKCE lulus; OAuth dashboard hanya untuk akun terdaftar; workspace dapat dibuat dengan direktori/title/port/auth; workspace A tidak bisa menyentuh workspace B; test isolasi lulus.

### Fase 4 — Dashboard Control Plane & Observability

| ID | Task | Output |
| --- | --- | --- |
| T-4.1 | Control Plane API | Akun, sesi, workspace, lifecycle, config, audit |
| T-4.2 | Setup & login UI | First-run setup, login, logout semua sesi |
| T-4.3 | Workspace wizard | Direktori → title → port → auth → review |
| T-4.4 | Lifecycle controls | Start/stop/restart/reload + progres |
| T-4.5 | Port & identity | Preferred/aktual port, fallback, MCP title/version/instructions |
| T-4.6 | Header editor | Response, required inbound, CORS, upstream header |
| T-4.7 | Auth UI | Pilih bearer/oauth, buat/rotasi/cabut token |
| T-4.8 | Diagnostics | Preflight port/dir/git/grammar + self-test `initialize` |
| T-4.9 | Client snippets | Konfigurasi klien HTTP/streamable dan HTTP+SSE yang dapat disalin |
| T-4.10 | Metrics pipeline | Tool, queue, latency, conflict, failure, control plane |
| T-4.11 | Audit trail | Log audit + redaksi secret |
| T-4.12 | Dashboard live | Aset ter-embed, SSE + polling fallback |
| T-4.13 | TUI opsional | Mode headless/SSH |
| T-4.14 | Clone workspace | Duplikasi config, slug/port baru, tanpa secret |
| T-4.15 | Instance settings | Tampilan read-only dari file/env |

**DoD fase:** dashboard dapat membuat/men-start/men-stop/mere-start workspace; port, title, header, dan auth dapat diubah; metrik akurat; aksi tercatat di audit; tidak ada secret di UI/log; control plane dapat dimatikan tanpa menghentikan listener.

### Fase 5 — Tunnel, Domain & CORS

| ID | Task | Output |
| --- | --- | --- |
| T-5.1 | Tunnel model | Tabel `tunnel_config`, hostname, public URL, status |
| T-5.2 | Cloudflare provider | Supervisi `cloudflared`, token terenkripsi, health |
| T-5.3 | Generic/external provider | Template perintah + ingress eksternal |
| T-5.4 | Tunnel lifecycle | Start/stop/restart, reconnect backoff, status `degraded` |
| T-5.5 | DNS & verify | Instruksi DNS, status `pending`/`active`/`mismatch` |
| T-5.6 | CORS engine | Mode `off`/`auto`/`custom`, origin/method/header/expose |
| T-5.7 | Preflight handling | `OPTIONS` tanpa auth, `Vary: Origin`, header MCP |
| T-5.8 | Trusted proxy | `X-Forwarded-*` hanya dari CIDR tepercaya |
| T-5.9 | Public access UI | Panel domain, CORS, verify domain, test endpoint |

**DoD fase:** workspace dapat diakses lewat domain publik tanpa error CORS; request tanpa token tetap ditolak; `auth: none` tidak bisa publik; forwarded header dari sumber tak tepercaya diabaikan.

### Fase 6 — Proxy / Gateway

| ID | Task | Output |
| --- | --- | --- |
| T-6.1 | Upstream manager | Connection profile, health, namespace |
| T-6.2 | Agregasi & routing | Satu endpoint, routing per agen/workspace |
| T-6.3 | Edge policy | Auth, allowlist, redaksi secret |
| T-6.4 | Resiliensi | Timeout, retry, circuit breaker, failover |
| T-6.5 | Protocol bridge | HTTP/streamable + HTTP+SSE, normalisasi schema |
| T-6.6 | Cache & idempotensi | Read-only cache, anti-efek ganda |
| T-6.7 | Proxy public access | Domain/tunnel per proxy dengan CORS |
| T-6.8 | Connection profile UI/API | URL, header/Bearer, test connection, masking |
| T-6.9 | Upstream SSRF guard | Allowlist scheme/host, blokir metadata/link-local, batas redirect |

**DoD fase:** satu endpoint untuk dua upstream; failover bekerja; namespace tidak bentrok; proxy dapat memakai domain publik dengan CORS.

### Fase 7 — Multi-Port & Multi-Project

| ID | Task | Output |
| --- | --- | --- |
| T-7.1 | Listener registry | `port`, `host`, proyek, title, config |
| T-7.2 | State isolation | Queue, metrik, memori, buffer per listener |
| T-7.3 | Lifecycle | Start/stop/reload, deteksi port bentrok |
| T-7.4 | Dashboard multi-listener | Status seluruh listener |
| T-7.5 | Domain per workspace | Tunnel/CORS independen per listener |

**DoD fase:** dua proyek dua port terisolasi; satu listener gagal tanpa menjatuhkan yang lain; dua workspace dapat memakai domain berbeda.

### Fase 8 — Hardening & Rilis

| ID | Task | Output |
| --- | --- | --- |
| T-8.1 | Fuzz/property test | Parser input, path, config |
| T-8.2 | Benchmark | Queue, dispatch, commit |
| T-8.3 | Load test | Multi-agen, backpressure |
| T-8.4 | Dokumentasi operator | Instalasi, upgrade, troubleshooting |
| T-8.5 | Packaging | Binary per platform |

**DoD fase:** target NFR terpenuhi atau deviasi terdokumentasi; tidak ada bug kritis; rilis dapat dijalankan dari binary tunggal.

## 3. Sprint 0 — Walking skeleton

**Tujuan:** membuktikan fondasi end-to-end, bukan fitur.

- Kerjakan T-0.1 sampai T-0.6 secara berurutan.
- Output: binary yang start, menjawab `initialize`, memuat config tervalidasi, menulis log terstruktur, dan menjalankan migrasi SQLite dengan aman.
- Ukuran: **S** (indikatif 1–2 minggu untuk satu orang).
- Tidak ada pekerjaan queue/editor di sprint ini.

## 4. Decision gates

| Gate | Setelah | Keputusan |
| --- | --- | --- |
| G0 | F0 | Stack Rust (tokio/axum/rusqlite) final? HTTP/streamable cukup sebagai transport awal? |
| G1 | F1 | Model klaim & queue tervalidasi untuk multi-agen? |
| G2a | F2a | Slicing AST Rust benar; `public_contract_hash` stabil terhadap refactor internal? |
| G2b | F2b | Restart-safe buffer terbukti; journal tidak pernah mengubah trunk? |
| G2c | F2c | Stitch + quiesce aman untuk Rust? Dua agen file sama lolos deterministik? |
| G2d | F2d | Preflight/CoW/rename aman? Zero-conflict DoD terpenuhi? |
| G3 | F3 | Model single-user, auth workspace, dan OAuth + PKCE sudah final? |
| G4 | F4 | Stack dashboard final (vanilla/Preact)? Apakah control plane aman dipisah? |
| G5 | F5 | Provider tunnel pertama (Cloudflare vs generic)? CORS `auto` cukup aman? |
| G6 | F6 | Proxy jadi bagian 1.0 atau produk terpisah? |

Gate yang gagal menghentikan fase berikutnya dan memicu revisi desain, bukan menunda tanpa keputusan.

**Status gate:** G2c (F2c) **lulus** — divalidasi `crates/core/tests/two_agent_commit.rs`: simbol berbeda di satu berkas tergabung (urutan commit independen), simbol sama ditolak first-committer-wins dengan delta rebase, replay 100× deterministik, dan quiesce menahan baca berkas yang sama tanpa memblokir commit berkas lain (trunk tidak setengah jadi).

**Status gate:** G2d (F2d) **lulus** — `crates/core/tests/f2d_symbol_commit.rs` (preflight menolak kode rusak tanpa menyentuh trunk; replace/insert/rename commit valid; delete ditolak saat direferensikan) + unit `buffer::branch` (CoW terisolasi, drop tanpa residu) dan `symbol::plan_rename` (referensi diperbarui, ambigu ditolak). Zero-conflict DoD Fase 2 tertutup bersama G2c.

## 5. Risiko utama

| Risiko | Dampak | Mitigasi |
| --- | --- | --- |
| Grammar tree-sitter Rust belum lengkap | Ekstraksi simbol tidak lengkap | Pin versi grammar, fallback lexer sederhana, tandai hasil parsial |
| Stitching AST kompleks | Konflik palsu atau merge salah | Mulai dari Rust saja, merge konservatif, tolak bila ragu |
| Kontensi SQLite | Latensi klaim naik | WAL, satu writer, klaim lewat queue |
| Kebocoran antar workspace | Risiko keamanan | Test isolasi lebih dulu, deny by default, `workspace_id` wajib |
| Bypass auth/CSRF di control plane | Takeover akun/workspace | Test keamanan, CSRF wajib, rate limit, cookie aman |
| Auto-provisioning lewat OAuth | Akun tak sah masuk | Wajib akun lokal, tolak `(issuer, subject)` tak terdaftar, tanpa route registrasi |
| Secret bocor di UI/log/export | Kebocoran kredensial | Hash/encrypt, mask, redaksi, export tanpa secret |
| Master key hilang atau bocor | Secret tidak terbaca / seluruh secret terbuka | Key di luar SQLite, backup terpisah, rotasi `key_version`, panduan recovery |
| SSRF lewat URL upstream | Akses ke metadata/internal service | Allowlist scheme/host, blokir link-local/metadata, batas redirect, tanpa credential lintas host |
| Path escape lewat symlink | Akses di luar proyek | Canonical path + symlink guard + trusted dirs |
| Port bentrok saat start | Workspace gagal hidup | Preflight + fallback + status aktual |
| State drift konfigurasi | Dashboard dan listener tidak sinkron | Satu sumber SQLite, reload/restart eksplisit |
| CORS terlalu terbuka | Data terekspos ke origin asing | Default `auto` hanya `public_url`, wildcard opt-in, tanpa `*` + credentials |
| Forwarded header dipalsukan | IP/origin salah, bypass rate limit | Hanya percaya CIDR tepercaya, abaikan sumber lain |
| Workspace `auth: none` terekspos publik | Akses tanpa autentikasi | Tolak start tunnel, peringatan keras di UI |
| Tunnel reconnect loop | Log banjir dan resource bocor | Backoff, status `error`, batas percobaan |
| Scope creep proxy | Rilis 1.0 mundur | Gate G6, proxy di balik flag |
| Kontaminasi lisensi | Risiko legal | Implementasi orisinal, catat provenance dependensi |

## 6. Definition of Done global

Sebuah task dianggap selesai hanya jika:

- [ ] Kode terformat (`cargo fmt --check`) dan lulus `cargo test` + `cargo clippy`.
- [ ] Ada test untuk perilaku baru dan edge case utama.
- [ ] Dokumentasi terkait di `.knowledges` diperbarui.
- [ ] Tidak ada secret di log, metrik, atau error.
- [ ] Tidak ada kegagalan yang ditelan diam-diam.
- [ ] Hot path punya benchmark bila relevan.
- [ ] Acceptance criteria feature doc tercentang.
- [ ] `knl-view sources sync` dijalankan.

## 7. Estimasi relatif

| Fase | Ukuran | Catatan |
| --- | --- | --- |
| F0 Fondasi | S | Kerangka dan handshake |
| F1 MVP | M | Queue + tiket + simbol dasar |
| F2 Virtual Editor | L | Paling berisiko secara teknis |
| F3 Akun/Auth/Workspace | L | Keamanan, OAuth, model workspace |
| F4 Control Plane | L | Dashboard + lifecycle + metrik |
| F5 Tunnel/CORS | M | Provider eksternal + keamanan ingress |
| F6 Proxy | L | Banyak integrasi eksternal |
| F7 Multi-port | M | Isolasi listener |
| F8 Hardening | M | Test, benchmark, rilis |

Ukuran bersifat relatif, bukan komitmen tanggal. Estimasi konkret dibuat setelah Sprint 0 selesai.

## 8. Langkah berikutnya

1. Jalankan Sprint 0 (T-0.1 → T-0.6).
2. Selesaikan Gate G0.
3. Masuk Fase 1 dengan fokus dua agen paralel pada satu proyek.
