# MCP Studio Knowledge Base

MCP Studio adalah server MCP native **Rust** untuk kolaborasi banyak agen AI pada satu proyek: task board terdistribusi, virtual editor berbasis AST yang zero-conflict, tool call queue, observability, proxy/gateway, serta multi-port multi-project. Transport yang didukung adalah **HTTP/streamable dan HTTP+SSE**; stdio tidak diimplementasikan. Dashboard web berfungsi sebagai **control plane single-user**: membuat satu akun sekali di awal, membuat workspace per proyek, lalu mengatur start/stop, port, header, auth, koneksi upstream, serta **tunnel/domain publik** tanpa mengedit file. Tunnel bersifat opsional dan CORS diatur per workspace agar klien browser tidak terblokir. Semua kebutuhan inti berada di dalam server—tanpa proxy eksternal wajib, tanpa runtime Node.js, dan tanpa CDN. Data akun, sesi, workspace, token, connection, tunnel, dan audit disimpan di SQLite; secret dienkripsi dengan master key di luar SQLite.

## Peta baca

- `docs/prd.md` — Product Requirements Document: masalah, tujuan, persona, kebutuhan fungsional/non-fungsional, metrik.
- `docs/architecture.md` — cetak biru teknis: komponen, alur request, modul Rust, storage, concurrency, keamanan.
- `docs/mcp-protocol.md` — conformance HTTP/streamable + HTTP+SSE: session, SSE, error, auth OAuth + PKCE, batas resource.
- `docs/data-model.md` — skema SQLite, pemisahan config/runtime, index, migrasi, secret, backup, dan retensi.
- `docs/control-plane-api.md` — kontrak API dashboard/CLI: endpoint, auth, CSRF, error, operasi asinkron, idempotency.
- `docs/decisions.md` — catatan keputusan arsitektur yang sudah dikunci dan item yang sengaja ditunda.
- `docs/testing-strategy.md` — piramida uji, determinisme dua agen, isolasi, keamanan, fuzz, performa, dan CI matrix.
- `docs/audit.md` — checklist audit pekerjaan: build gate, scan statik, keamanan, sinkronisasi docs, format laporan.
- `docs/threat-model.md` — aset, trust boundary, ancaman, kontrol, dan risiko residual.
- `docs/agent-interface-config.md` — kunci konfigurasi agen, akun, auth, secret, upstream, dan interaksinya dengan queue.
- `roadmap/roadmap.md` — fase, deliverable, exit criteria, dan backlog.
- `roadmap/execution-plan.md` — urutan kerja konkret, task ID, sprint awal, decision gates, dan risiko.
- `features/` — spesifikasi kapabilitas per domain, termasuk `workspaces.md`, `dashboard-control-plane.md`, `accounts-auth.md`, dan `tunnel-domain.md`.
- `coding-rules.md` — aturan implementasi Rust dan prinsip rekayasa.
- `documentation-rules.md` — aturan penulisan dokumen di basis ini.

## Prinsip produk

- **Native Rust:** binary tunggal, latensi rendah, memory safety dijamin compiler (D20).
- **Zero external proxy dependency:** auth, routing, tiket, dan buffer ada di core.
- **Opsional, bukan wajib:** integrasi simbol eksternal bersifat best-effort; fallback selalu tersedia.
- **Implementasi orisinal:** ide dan pola boleh diadaptasi; kode, template, dan teks pihak lain tidak disalin.
- **Keamanan di edge:** verifikasi token, scope per agen, dan isolasi workspace sebelum request menyentuh core.
- **Public ingress opsional:** tunnel/domain hanya menambah jalur masuk; auth tetap wajib dan control plane tidak ikut terekspos.

## Sumber mentah

Transkrip awal visi tersimpan di `../raw/story-v0.1.0.md` sebagai arsip. Dokumen di basis ini adalah versi terstruktur dan menjadi acuan kerja.
