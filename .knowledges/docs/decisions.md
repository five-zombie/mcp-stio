# Catatan Keputusan

- **Status:** Accepted (berlaku untuk MVP)
- **Dokumen terkait:** `prd.md`, `architecture.md`, `data-model.md`, `control-plane-api.md`, `testing-strategy.md`, `threat-model.md`
- **Tanggal:** 2026-12-04

Dokumen ini mencatat keputusan yang sudah dikunci agar tidak dibuka ulang tanpa bukti baru. Keputusan yang sengaja ditunda dicantumkan terpisah di bagian akhir.

## Format

Setiap keputusan berisi **konteks**, **keputusan**, dan **konsekuensi**. Keputusan boleh direvisi hanya bila ada temuan implementasi atau uji yang membuktikan asumsi awalnya salah.

## D1 — Tenant = workspace

**Konteks:** PRD lama memakai istilah `tenant` di routing, isolasi, dan kuota, tetapi tidak ada tabel/entitas tenant.

**Keputusan:** Tidak ada entitas tenant terpisah pada MVP. `workspace_id` adalah batas isolasi, routing, metrik, buffer, dan kuota.

**Konsekuensi:** Semua query operasional wajib membawa `workspace_id`; tidak ada jalur lintas workspace tanpa izin eksplisit. Kuota per tenant di backlog diganti kuota per workspace.

## D2 — Precedence config dipisah

**Konteks:** PRD/execution plan memakai `default → file → env → CLI`, sedangkan config workspace disimpan di DB dashboard.

**Keputusan:**

- **Instance config:** `default → file → env → CLI`.
- **Workspace config:** `default → file → DB dashboard`.

**Konsekuensi:** Env/CLI tidak pernah menimpa config workspace. Perubahan workspace hanya lewat dashboard/API atau file workspace eksplisit.

## D3 — Connection profile per workspace

**Konteks:** PRD menginginkan profile dipakai ulang beberapa workspace, tetapi data model mengikat profile ke satu `workspace_id`.

**Keputusan:** Connection profile milik satu workspace pada MVP. Reuse dilakukan lewat clone workspace atau export/import tanpa secret. Tidak ada tabel join `workspace_connections` pada MVP.

**Konsekuensi:** Tidak ada kebocoran kredensial antar workspace; duplikasi config diterima sebagai biaya kesederhanaan.

## D4 — Satu domain aktif per workspace

**Konteks:** Tunnel doc menyebut beberapa domain dan riwayat domain, sedangkan data model hanya punya satu `hostname`/`public_url`.

**Keputusan:** Satu domain aktif per workspace. `hostname` dan `public_url` unik; domain kedua ditolak. Multi-domain dan riwayat domain masuk backlog.

**Konsekuensi:** Pergantian domain menimpa konfigurasi aktif dan memerlukan restart tunnel. Dashboard menampilkan satu domain per workspace.

## D5 — Instance settings file/env-only

**Konteks:** Dashboard punya halaman Settings, tetapi tidak ada tabel/API untuk setting instance.

**Keputusan:** Instance settings (`trusted_dir_projects`, timeout default, `secret.*`) bersumber dari file/env dan hanya ditampilkan **read-only** di dashboard. Tidak ada tabel `app_settings` pada MVP.

**Konsekuensi:** Operator mengubah setting instance lewat file/env dan restart; dashboard tidak bisa menjadi jalur eskalasi untuk mengubah trusted dirs.

## D6 — SSE-only untuk live update

**Konteks:** Beberapa dokumen menjanjikan SSE/WebSocket, tetapi API hanya mendefinisikan SSE.

**Keputusan:** Dashboard memakai SSE dengan polling fallback. WebSocket masuk backlog dan tidak diimplementasikan pada MVP.

**Konsekuensi:** Satu mekanisme live update untuk control plane dan konsisten dengan transport MCP. Jika SSE terbukti tidak cukup, WebSocket ditambahkan dengan keputusan baru.

## D7 — Queue in-memory, riwayat persisten

**Konteks:** PRD membuka pilihan queue durable vs in-memory.

**Keputusan:** Queue berjalan in-memory. `tool_calls` menyimpan riwayat, idempotency key, deadline, dan hasil akhir. Tidak ada durable replay queue pada MVP.

**Konsekuensi:** Restart proses menghapus item yang belum selesai; item tersebut ditandai `expired`/`failed` saat rekonsiliasi boot, bukan diputar ulang diam-diam.

## D8 — Sesi dashboard opaque

**Konteks:** Format token sesi internal masih terbuka (JWT/PASETO).

**Keputusan:** Sesi dashboard memakai token opaque acak. Database menyimpan hash; token mentah hanya ada di cookie. JWT/PASETO tidak dipakai untuk sesi dashboard.

**Konsekuensi:** Revokasi sederhana dan tidak ada klaim yang bisa dipalsukan. Validasi sesi selalu memerlukan lookup DB.

## D9 — TLS control plane

**Konteks:** TLS control plane masih terbuka.

**Keputusan:** Default HTTP di loopback. Untuk akses publik, gunakan reverse proxy tepercaya. TLS langsung dengan file sertifikat tetap didukung sebagai opsi (`control_plane.tls.mode: file`).

**Konsekuensi:** Tidak ada ACME bawaan pada MVP. Dashboard publik wajib di belakang reverse proxy yang menangani TLS.

## D10 — Memori proyek ditunda

**Konteks:** FR-10 ada di PRD, tetapi belum ada desain/API.

**Keputusan:** Memori proyek ditunda ke pasca-MVP. FR-10 tetap tercatat, tetapi tidak menjadi exit criteria Fase 0–4.

**Konsekuensi:** Fokus MVP pada queue, tiket, editor, auth, dan control plane. Desain memori proyek dibuat sebelum implementasi.

## D11 — Clone workspace, bukan connection global

**Konteks:** PRD FR-11.1 menyebut clone, tetapi API belum punya endpoint.

**Keputusan:** `POST /api/v1/workspaces/:id/clone` menyalin config non-secret dengan slug/port baru. Token, client secret, header sensitif, dan isi direktori proyek tidak ikut.

**Konsekuensi:** Clone menjadi jalur resmi untuk memakai ulang config/connection profile antar workspace.

## D12 — CLI lintas platform

**Konteks:** NFR-6 mewajibkan Windows, tetapi CLI memakai Unix domain socket.

**Keputusan:** Unix memakai Unix domain socket + `SO_PEERCRED`; Windows memakai named pipe dengan ACL user. Fallback loopback HTTP memakai admin token sekali pakai.

**Konsekuensi:** Tidak ada shell-specific secret handling; CLI tidak pernah mengirim secret lewat argumen.

## D13 — State machine final

**Keputusan:**

- **Tiket:** `open`, `claimed`, `in_progress`, `review`, `blocked`, `done`, `cancelled`.
- **Tool call:** `queued`, `running`, `succeeded`, `failed`, `timed_out`, `cancelled`, `expired`.
- **Queue view (turunan):** `pending`, `running`, `waiting_merge`, `completed`, `failed`.

**Konsekuensi:** `done`/`timeout` tidak dipakai sebagai state eksekusi. `expired` berarti deadline lewat sebelum `running`; `timed_out` berarti eksekusi melewati deadline.

## D14 — CORS `auto`

**Keputusan:** Default `cors.mode: auto`. `auto` hanya mengizinkan `tunnel.public_url`; bila `public_url` kosong, CORS efektif `off`. Wildcard subdomain opt-in; `*` tidak boleh digabung dengan credentials.

**Konsekuensi:** Workspace lokal tidak membuka CORS tanpa sengaja. CORS tidak pernah menggantikan auth.

## D15 — Secret polimorfik + master key di luar DB

**Keputusan:** Semua secret (dashboard OAuth, workspace OAuth, header upstream, token tunnel) disimpan di tabel `secrets` dengan AEAD, nonce unik, AAD `owner_type:owner_id:name`, dan `key_version`. Master key tidak ada di SQLite: keyring → file `0600` → env.

**Konsekuensi:** Rotasi dilakukan dengan re-enkripsi. Kehilangan key berarti secret harus diisi ulang; backup DB tanpa key tidak cukup.

## D16 — Enforcement tiket & janitor expired

**Konteks:** Agen bisa mencoba mutasi tanpa tiket, atau tiket menganggur selamanya (klaim kedaluwarsa, tiket open tidak pernah dikerjakan).

**Keputusan:** Studio menegakkan kepatuhan tiket. Setiap mutasi (`buffer.open`, `buffer.patch`, tool mutasi) wajib membawa `ticket_id` yang diklaim agen dan mencakup scope; pelanggaran ditolak dengan `ticket_required`/`ticket_not_owned`/`scope_denied`. Klaim memakai lease (`claim_expires_at`) yang diperpanjang agen saat aktif. Janitor studio melepas lease kedaluwarsa dan **menghapus** tiket expired (`expires_at` lewat) pada state `open`/`blocked`/`cancelled` dengan audit; tiket `claimed`/`in_progress` tidak pernah dihapus otomatis — lease-nya dilepas dulu. Delete tiket hanya oleh studio/janitor, bukan agen.

**Konsekuensi:** Skema `tickets` bertambah `claim_expires_at` dan `expires_at`. Tidak ada pekerjaan hantu tanpa tiket; backlog yang tak dikerjakan terbersihkan otomatis; riwayat tetap ada di audit log.

## D17 — Commit quiesce per file

**Konteks:** Stitch harus atomik, tetapi agen lain terus membaca/mengedit file yang sama selama proses gabung berjalan.

**Keputusan:** Siklus commit: `commit.request → waiting → quiesce → preflight → stitch → publish → resume`. Saat quiesce, semua edit dan read pada **file terdampak** ditahan; publish menulis atomik (file sementara + rename); hold dilepas setelah publish dan request tertahan dilanjutkan terhadap trunk baru. Hold terbatas per file terdampak, bukan beku global, dan berdeadline (default dari config) dengan error eksplisit bila lewat.

**Konsekuensi:** Tidak ada pembaca yang melihat trunk setengah jadi; commit file berbeda tetap paralel. Latensi commit ditambah durasi quiesce — dicatat sebagai metrik.

## D18 — Buffer RAM dengan journal SSD, bukan swap

**Konteks:** Buffer virtual per tiket di RAM bisa besar saat proyek/agen bertambah; SSD dipertimbangkan sebagai tambahan RAM.

**Keputusan:** Buffer aktif tinggal di RAM. SSD dipakai sebagai **journal delta append-only per tiket**, bukan swap atau mmap umum. Buffer di-rekonstruksi dari trunk + journal sehingga dapat di-evict dari RAM saat idle atau anggaran `editor.buffer.ram_budget_mb` terlampaui, dan selamat dari restart. Evict memakai LRU; buffer yang sedang quiesce tidak boleh di-evict. Journal dibuang setelah commit sukses. Swap/mmap OS tidak dipakai pada MVP karena write amplification, kendali latensi yang lemah, dan durabilitas yang tidak eksplisit.

**Konsekuensi:** Akses buffer yang di-evict lebih lambat (load dari trunk + journal) — dicatat sebagai metrik. SSD menerima tulisan journal; endurance dijaga dengan fsync per checkpoint dan pangkas journal saat commit. Pekerjaan belum-commit kini selamat dari restart, tanpa mengubah D7 (queue tetap tidak direplay).

## D20 — Bahasa inti: Rust (menggantikan Zig)

**Konteks:** PRD awal mensyaratkan core Zig. Implementasi Fase 0 Zig (45/45 test hijau) mengonfirmasi dua temuan: (1) Zig pre-1.0 tidak menjanjikan backward compatibility — migrasi 0.15 → 0.17 merombak `std.Io`, menghapus `@cImport`, dan memindahkan `net`/`fs`/`process`; churn ini berulang di setiap rilis minor; (2) kebutuhan inti proyek — HTTP+SSE server, concurrency dua agen (queue/quiesce/lock), tree-sitter AST slicing, Windows (NFR-6) — justru berada di ekosistem yang paling matang di Rust: SDK resmi MCP (`rmcp`), binding resmi tree-sitter, tokio/axum, rusqlite.

**Keputusan:** Bahasa inti MCP Studio adalah **Rust** (edisi stabil; versi dipin via `rust-toolchain.toml`).

Stack terpilih:
- **Runtime async:** tokio; **HTTP/SSE:** axum + hyper.
- **SQLite:** `rusqlite` dengan feature `bundled` (amalgamation 3.54.x dikompilasi bersama binary — tanpa dependensi sistem, sejalan dengan D-vendored SQLite).
- **MCP:** SDK resmi `rmcp` untuk transport streamable HTTP + SSE; conformance NFR-16 diuji langsung terhadap SDK.
- **tree-sitter:** binding resmi Rust (`tree-sitter`, `tree-sitter-zig` dan lainnya on-demand).
- **Kripto:** Argon2 (`argon2`, RustCrypto), AEAD XChaCha20-Poly1305 (`chacha20poly1305`), TLS `rustls` — tanpa OpenSSL.
- **Serde/clap** untuk config; aset dashboard di-embed (`rust-embed`/`include_bytes`).

**Konsekuensi:**
- Kode Zig Fase 0 (config loader, httpd, mcp handshake, db migration runner, secret service — 45/45 test hijau di Zig 0.17.1) **diarsipkan sebagai referensi** ke `archive/zig-phase0/` saat scaffold Rust dibuat; tidak dikembangkan lagi.
- Dokumen yang menyebut Zig diperbarui: PRD (asumsi core), architecture (modul), coding-rules, testing-strategy (CI), roadmap/execution-plan, README.
- NFR tetap berlaku dan terukur di Rust: binary tunggal (NFR-11, ~8-12 MB), cold start < 200 ms dan idle RSS < 50 MB (NFR-2), tanpa Node.js/CDN.
- Biaya yang diterima: compile time lebih lambat; ukuran binary lebih besar; kurva belajar borrow checker.
- Aturan keamanan D15/D18/T1-T10 tidak berubah; SQLite tetap vendored, master key tetap di luar DB.
- Keputusan ini mencabut asumsi "Core ditulis Zig" di `prd.md` §9; perubahan perilaku lain tidak terjadi.

## D21 — Satu agen, satu workspace; akses lintas hanya read-only

**Konteks:** Agen bekerja paralel dan tidak boleh "buta" terhadap pekerjaan agen lain, tetapi menulis dalam satu workspace bersama mengundang konflik.

**Keputusan:**
- **Satu agen, satu workspace untuk menulis.** Agen tidak berbagi satu workspace untuk mutasi.
- Akses lintas workspace hanya **read-only pada file tertentu** lewat tool terbatas (grep, simbol, preview) untuk kebutuhan seperti membuat adaptor; selalu tercatat di audit.
- Tulis lintas workspace tidak pernah tersedia; state/queue/buffer/secret workspace lain tidak pernah terbaca.
- Kesadaran antar-agen (agar tidak buta) datang dari task board: tiket, kontrak, referensi, dan notice — bukan dari akses mentah ke workspace lain.

**Konsekuensi:** Tool read-only lintas workspace perlu flag `cross_workspace_read` + audit; penulisan tetap satu jalur commit per workspace. Isolasi diuji sebagai "write never crosses, read only via limited tools".

## D22 — Planning-first di `.knowledges` sebelum paralel

**Konteks:** Paralelisasi tanpa rencana awal membuat agen bekerja berdasarkan tebakan, bukan kontrak.

**Keputusan:**
- Sebelum mode paralel aktif, satu agen **planning** menulis artefak awal di `.knowledges` workspace: DRP/plan, roadmap, keputusan awal, dan daftar tiket beserta kontrak fungsinya.
- Jika skill/tool **knl-view** tersedia di environment, agen diarahkan menulis knowledges dengannya (ini cara baku menulis/menyimpan knowledges); panduan ini diteruskan ke agen melalui `mcp_instructions` workspace dan dokumen onboarding.
- Studio menegakkan gate: klaim paralel (lebih dari satu agen aktif) hanya diizinkan setelah artefak planning ada (file `.knowledges` minimal: plan/roadmap + tiket dengan kontrak).

**Konsekuensi:** Workspace baru berjalan single-agent (planning) sampai gate terpenuhi; dashboard menampilkan status gate. Konvensi ini adalah kontrak produk, bukan sekadar dokumentasi.

## D23 — Plan hidup: kontrak tiket, referensi, dan propagasi reaktif

**Konteks:** Plan bukan dokumen statis yang diikuti sampai mati — ia **hidup dan reaktif**. Agen bisa menyadari di tengah isolasi bahwa plan awalnya salah ("fungsinya begini aja lebih pas") dan mengubahnya; pemakai lain yang sedang menulis harus langsung tahu, bukan pas merge. Git pasif: konflik ketahuan saat merge, saat sudah telat. Studio aktif: ketahuan saat plan berubah, saat masih nulis, sebelum commit, sebelum merge.

**Keputusan:**

1. **Kontrak & referensi.** Tiket menyimpan kontrak simbol (`ticket_contracts`: symbol, kind, signature_json berisi parameter, return value, aturan; `version` per kontrak) dan referensi pemakaian (`ticket_refs`: pemakai → pemilik + simbol + `baseline_version`). `ticket_dependencies` tetap untuk urutan/klaim.

2. **Versi plan.** Setiap tiket punya `plan_version` yang naik **setiap** plan diubah — termasuk saat agen di tengah kerja menyadari plan awalnya kurang pas dan melapor ke MCP ("plan tiket gua berubah dari A ke B"). Perubahan plan **langsung** memicu propagasi; tidak menunggu commit.

3. **Graph dua lapis.**
   - *Deklaratif:* refs yang dibuat saat planning — notice wajib + commit di-block bila stale.
   - *Dinamis (read-edge):* setiap baca tiket/plan/simbol dicatat di `ticket_reads`; tiket yang dibaca tanpa di-declare tetap dapat notice informasional saat berubah. Jalan keluar penuhnya ada di preflight commit: simbol yang disentuh buffer dicocokkan dengan kontrak versi terbaru per-simbol — tidak ada yang bisa commit diam-diam pakai asumsi lama, deklaratif atau tidak.

4. **Bentuk notice (MCP request-response, bukan push murni).**
   - *Piggyback:* semua response tool membawa field `notices` — polling terjadi gratis karena agen memang terus memanggil tool; plus `ticket.check` eksplisit.
   - *SSE* dikirim ke dashboard dan agen yang mendengarkan, tetapi tidak diandalkan sebagai satu-satunya jalur.
   - *Enforcement:* commit ditolak bila stale — "reference stale: tiket A v3, buffer berbasis v1; baca ulang, sesuaikan, commit lagi."
   - Notice durable: tersimpan per tiket/agen (`ticket_notices`) sampai agen membaca ulang plan versi baru (ack).

5. **Propagasi hasilnya.** Saat plan/kontrak berubah (versi naik) atau commit mengubah kontrak:
   - tiket sedang dikerjakan (`claimed`/`in_progress`) → notice ke agen pemegang untuk menyesuaikan;
   - tiket sudah commit (`review`/`done`) → sistem mengubah status menjadi **`unfinished`** dengan alasan tercatat di riwayat/audit; tiket kembali bisa diklaim;
   - tiket `open` → notice menempel, terlihat saat klaim.

6. **Livelock: freeze, bukan debounce.** Kalau tiket asal terus berubah dan pemakai tidak pernah bisa commit, itu instabilitas yang harus kelihatan: dashboard menampilkan churn rate per tiket, dan planner/owner bisa **freeze** plan (plan lock, teraudit) agar tetangga land dulu. Auto-debounce tidak ada pada MVP (YAGNI).

**Konsekuensi:** Perubahan kontrak tidak pernah diam-diam — pemakai dinotice saat masih menulis, dan commit tetap dijaga per-simbol. Skema bertambah: `plan_version`, `ticket_contracts.version`, `ticket_refs.baseline_version`, `ticket_reads`, `ticket_notices`, state `unfinished`. `unfinished` dan freeze hanya oleh sistem/planner, bukan agen. Propagasi tidak pernah lintas workspace.

## D24 — Anti-livelock: budget kontrak, optimistic locking, public-hash gate, cycle breaker

**Konteks:** D23 membuat plan hidup dan reaktif; risiko barunya adalah agen yang muter-muter — revisi kontrak tanpa henti (thrash), commit balapan saat tiket asal sedang transisi versi, alert palsu untuk refactor internal, dan ping-pong antar dua tiket yang saling tergantung (A mengubah kontrak karena B, B mengubah balik karena A).

**Keputusan (empat mekanisme):**

1. **Contract freeze budget.** Hak mutasi kontrak publik per tiket terbatas (`ticket.max_contract_mutations`, default 2). Budget habis → kontrak otomatis `Frozen`; `propose_contract_change` berikutnya mengembalikan error deterministik `ERR_CONTRACT_FROZEN` dengan pesan: penuhi signature v-final lewat logika internal, atau panggil `escalate_to_architect`. Eskalasi menulis ringkasan ke tiket induk/planner.

2. **Two-phase commit + optimistic locking.** Tool mutasi (`edit_ast`, `commit_ticket`) wajib membawa `base_versions: {ticket_id → version}`. Pemeriksaan atomik dalam satu transaksi SQLite: satu saja meleset → commit ditolak dan **error menyertakan structured diff kontrak terbaru** agar agen tidak perlu `get_ticket` lagi (hemat round-trip dan token).

3. **Semantic AST gate.** `public_contract_hash` dihitung dari AST (visibility pub, nama, parameter, return type, field pub struct) via tree-sitter. Refactor internal dengan hash sama → tidak menaikkan versi, tidak mengirim alert; tetangga tetap aman commit. Pemisahan jalur: **implicit** (hash AST — otomatis, penangkal noise) vs **explicit** (`propose_contract_change` — perubahan aturan perilaku meski signature sama, selalu bump + propagasi).

4. **Ping-pong detector.** Mutasi kontrak lintas tiket yang saling terhubung dicatat di audit; melebihi ambang dalam jendela waktu (default: >3 mutasi dua arah dalam 3 menit) → kedua tiket dibekukan (`BlockedConflict`/plan freeze) dan ringkasan konflik dilempar ke tiket induk/planner untuk diputuskan sekali jalan.

   **Revisi (audit F2):** sinyal `triggered_by` semula hanya diisi artefak uji; jalur produksi menulis audit `ticket.contract_changed` tanpa `triggered_by`, sehingga breaker tak pernah aktif (temuan audit F2). Kini `triggered_by` diturunkan dari riwayat audit: mutator kontrak terakhir **selain** tiket yang sedang berubah. Deteksi jadi berbasis alternasi temporal dua tiket, bukan notice (notice bisa di-ack sebelum mutasi sehingga tak andal). Trade-off: dua tiket tak-terkait yang bermutasi cepat bergantian bisa terdeteksi sebagai ping-pong — diterima karena ambang default (4+ mutasi bergantian dalam 3 menit) sudah sangat spesifik.

**Konsekuensi:** Skema bertambah `contract_mutations`, `plan_frozen`(+`plan_frozen_reason`) di `tickets`; config baru `ticket.max_contract_mutations`, `ticket.ping_pong.window_ms`, `ticket.ping_pong.threshold`; tool baru `propose_contract_change`, `escalate_to_architect`; `ast-engine` bertugas menghitung `public_contract_hash`. Auto-freeze kini berlaku pada dua kondisi deterministik (budget habis, ping-pong) — revisi atas "manual freeze saja" di D23. History mutasi disimpan di SQLite (audit), bukan in-memory, agar bertahan restart.

## D25 — Grammar AST pertama: Rust

**Konteks:** Dokumen awal (era core Zig) menetapkan grammar Zig sebagai prioritas pertama AST engine. Setelah D20 mengganti core ke Rust, target parse perlu ditinjau: ikut bahasa awal (Zig) atau selaras dengan core (Rust) untuk self-hosting.

**Keputusan:** Grammar pertama AST engine adalah **Rust** (`tree-sitter` 0.27 + `tree-sitter-rust`). Slicing unit dan `public_contract_hash` dihitung untuk item Rust; bahasa lain dimuat on-demand di balik antarmuka `symbolSource` yang sama.

**Konsekuensi:** Studio dapat bekerja pada codebase Rust-nya sendiri (self-hosting); F2a hanya menguji satu bahasa. Dokumen yang menyebut "grammar Zig" diperbarui ke Rust (roadmap, execution-plan, symbol-integration, architecture, prd). Implementasi sumber eksternal `external` dan grammar tambahan masuk backlog.

## Ditunda (backlog)

- Multi-domain per workspace dan riwayat domain.
- WebSocket live update.
- Durable queue/replay.
- Tabel `app_settings` yang dapat diedit dari dashboard.
- Connection profile global lintas workspace.
- Memori proyek (FR-10).
- TOTP MFA, template workspace, backup/restore otomatis.
- ACME/TLS otomatis untuk control plane.
- Cloudflare Access/WAF sebagai kontrol bawaan.
- Dynamic client registration OAuth, kecuali uji Gemini membuktikan wajib.
