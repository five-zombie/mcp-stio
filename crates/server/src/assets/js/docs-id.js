// MCP Studio Control Plane UI — Konten Blog Dokumentasi (Bahasa Indonesia — Bahasa Sekunder).
window.MCP_STUDIO_DOCS_I18N = window.MCP_STUDIO_DOCS_I18N || {};

window.MCP_STUDIO_DOCS_I18N.id = {
  ui: {
    pageTitle: "Dokumentasi",
    pageSubtitle: "Panduan arsitektur terperinci, batasan keamanan, dan panduan operasional MCP Studio.",
    searchPlaceholder: "Cari artikel, perintah, API, atau konsep...",
    allCategories: "Semua Topik",
    onThisPage: "Di halaman ini",
    readTimeSuffix: "menit baca",
    updatedLabel: "Diperbarui",
    copyCode: "Salin",
    copiedCode: "Tersalin",
    prevArticle: "Sebelumnya",
    nextArticle: "Berikutnya",
    emptyTitle: "Tidak ada artikel yang cocok",
    emptyDesc: "Coba hapus kata kunci pencarian atau kembali ke Semua Topik.",
    resetFilters: "Reset Filter",
    articleCountLabel: "artikel",
    languageLabel: "Bahasa",
    tocEmpty: "Tidak ada subbagian pada panduan ini.",
    calloutLabels: {
      note: "Catatan",
      tip: "Praktik Terbaik",
      warning: "Penjaga Keamanan",
    },
  },
  articles: [
    {
      slug: "getting-started",
      category: "Mulai Cepat",
      title: "Mulai Cepat: Workspace, Cloudflare Tunnel & OAuth 2.1",
      lead: "Siapkan kredensial global Cloudflare Tunnel, buat dan jalankan listener workspace, publikasikan endpoint /mcp dengan OAuth 2.1 + scope cmd:<alias>, lalu mulai sesi coding AI pertama Anda.",
      readTime: 7,
      updated: "2026-12-15",
      tags: ["quickstart", "cloudflare", "tunnel", "workspace", "oauth", "cors", "mulai-cepat"],
      sections: [
        {
          id: "dashboard-prerequisite",
          heading: "Prasyarat Awal (Web Dashboard Control Plane)",
          blocks: [
            {
              type: "callout",
              variant: "note",
              text: "Panduan Mulai Cepat ini mengasumsikan Anda sudah menjalankan `mcp-studio` dengan benar dan telah masuk ke **Web Dashboard Control Plane** (`http://127.0.0.1:8787`). Jika Anda belum menyelesaikan instalasi atau setup operator pertama kali, silakan lihat bagian [Setup Operator Pertama Kali & CLI](#docs/getting-started?section=first-run-setup) di bawah.",
            },
            {
              type: "p",
              text: "Ikuti alur tiga tahap di bawah ini untuk mengekspos workspace terisolasi melalui HTTPS (`/mcp`) bagi konektor AI cloud seperti Gemini Web Connector tanpa membuka port inbound pada firewall server.",
            },
          ],
        },
        {
          id: "global-cloudflare-setup",
          heading: "Langkah 1 — Global Settings: Cloudflare Tunnel",
          blocks: [
            {
              type: "p",
              text: "Buka **Global Settings -> Cloudflare Tunnel** (`#settings`) terlebih dahulu agar kredensial Cloudflare tersimpan terpusat dan dapat dipakai bersama oleh seluruh workspace maupun proxy:",
            },
            {
              type: "ol",
              items: [
                "**Account ID & Tunnel ID:** Masukkan **Account ID** Cloudflare Anda serta **Tunnel ID** target yang dikelola secara remote (`cfd_tunnel`).",
                "**Cloudflare API Token (Least-Privilege):** Tempel API Token dengan cakupan izin minimal `Account -> Cloudflare Tunnel -> Edit`, `Zone -> Zone -> Read`, dan `Zone -> DNS -> Edit`. Token dengan izin berlebih (seperti User API Tokens atau Account IAM) akan ditolak dengan kode `422 overprivileged_api_token`.",
                "**Simpan & Verifikasi:** Simpan konfigurasi global Cloudflare dan pastikan badge status token terverifikasi sebelum menyiapkan workspace.",
              ],
            },
          ],
        },
        {
          id: "create-workspace-listen-first",
          heading: "Langkah 2 — Create Workspace & Listener & Path (Wajib Listen Dulu)",
          blocks: [
            {
              type: "p",
              text: "Buka halaman **Workspaces** (`#workspaces`), buat workspace baru untuk repositori Anda, lalu atur tab **Listener & Path**:",
            },
            {
              type: "ol",
              items: [
                "**Direktori Proyek (`project_dir`):** Pilih folder proyek di dalam root `trusted_dir_projects` yang sudah terdaftar (mendukung deteksi stack otomatis dan pembuatan kerangka `.knowledges/`).",
                "**Listener Port:** Kosongkan **Listener Port** untuk penetapan port otomatis oleh OS atau masukkan port pilihan (misalnya `19450`), lalu klik **Save Settings**.",
                "**Wajib Tekan `Listen` Dulu:** Klik tombol **Listen** pada header workspace dan pastikan status berubah menjadi `running` di `127.0.0.1:<port>` **sebelum** membuka tab **Access & Network**. Sinkronisasi port otomatis Cloudflare serta pengecekan `/health` publik membutuhkan listener lokal yang aktif.",
              ],
            },
            {
              type: "callout",
              variant: "warning",
              text: "Pastikan tombol **Listen** sudah ditekan dan status workspace berstatus `running` sebelum mengonfigurasi Cloudflare Remote Tunnel maupun OAuth 2.1 pada tab **Access & Network**.",
            },
          ],
        },
        {
          id: "access-and-network-setup",
          heading: "Langkah 3 — Tab Access & Network: Tunnel, Timeout, CORS & OAuth 2.1",
          blocks: [
            {
              type: "p",
              text: "Setelah listener aktif (`running`), buka tab **Access & Network** dan lengkapi pengaturan dari atas ke bawah:",
            },
            {
              type: "ol",
              items: [
                "**Cloudflare Remote Tunnel API:** Pastikan Account ID, Tunnel ID, dan status Token global tampil di bagian atas kartu, klik **Load Domains**, pilih domain terotorisasi, lalu isi **Subdomain** satu label (misalnya `mcp`). Menyimpan remote settings otomatis mengisi **Hostname Settings** (`[subdomain].[domain]`) dan menjalankan verifikasi DNS/healthcheck.",
                "**Local Origin Scheme, Host/IP & Port:** Pilih scheme `http` + host loopback `127.0.0.1`, dan biarkan **Port Override** kosong (`Auto`) agar port ingress mengikuti port listener aktif secara otomatis (pastikan **Auto-sync active listener port** tetap tercentang).",
                "**Origin Timeouts & Keep-Alive:** Buka bagian **Origin Timeouts & Keep-Alive** dan sesuaikan `connectTimeout`, `tlsTimeout`, `tcpKeepAlive`, `keepAliveTimeout`, serta `keepAliveConnections` agar proses build, pengujian, atau operasi AST berdurasi panjang selesai tanpa timeout dan heartbeat koneksi tetap terpantau.",
                "**Tunnel Connection (`cloudflared`):** Nyalakan/pastikan koneksi `cloudflared` aktif (`running`), klik **Sync to Cloudflare Now** (otomatis menyinkronkan ingress/CNAME sekaligus menjalankan resolusi DNS dan `/health` lewat `data.verify`), lalu pastikan keduanya berhasil.",
                "**CORS Policy:** Atur **Mode** ke `auto` (mengizinkan loopback dan domain tunnel aktif secara otomatis) atau `custom` bila diperlukan.",
                "**MCP Authentication (OAuth 2.1 & Scopes):** Klik **+ Add Auth** -> pilih **OAuth2 / OIDC Provider** (`OAuth 2.1`) untuk konektor cloud (seperti **Gemini Web Connector**) dengan path default `/mcp`. Aktifkan **Scopes** yang dibutuhkan (`tools:read`, `virtual:write`, `tickets:read`, `tickets:write`, `knowledges:read`, `knowledges:write`, `tools:job`), serta tambahkan scope dinamis `cmd:<alias>` sesuai stack proyek (misalnya `cmd:bun`, `cmd:cargo`, `cmd:npm`), lalu klik **Save OAuth**.",
              ],
            },
          ],
        },
        {
          id: "next-recommendations",
          heading: "Next Recommendations (Klik Langsung Pindah Topik)",
          blocks: [
            {
              type: "p",
              text: "Setelah tunnel workspace dan endpoint OAuth 2.1 aktif, lanjutkan langsung ke topik berikutnya di bawah ini (bahasa aktif Anda akan tetap dipertahankan saat diklik):",
            },
            {
              type: "recommendations",
              items: [
                {
                  badge: "Langkah 4 · Commands",
                  title: "Commands",
                  description: "Daftarkan alias perintah workspace yang aman (dev, test, build, clippy) serta jalankan atau hentikan process group via cmd.exec dan cmd.kill.",
                  href: "#docs/commands-resources-and-ops?section=workspace-commands",
                },
                {
                  badge: "Langkah 5 · Live & Sessions",
                  title: "Live & Sessions (Delegasi)",
                  description: "Pantau sesi MCP yang terhubung, berikan delegasi izin knowledges:write serta manajemen tiket/plan, dan inspeksi trace HTTP langsung.",
                  href: "#docs/tickets-plans-and-virtual-editor?section=guided-workflow",
                },
                {
                  badge: "Langkah 6 · Alur Coding",
                  title: "Start Coding Session",
                  description: "Konfigurasi OAuth Gemini Web atau Bearer token agen lokal, delegasi sesi, user & project profiling, susun PRD & tiket, hingga worker paralel.",
                  href: "#docs/coding-start",
                },
              ],
            },
            {
              type: "ul",
              items: [
                "[Commands — Workspace Commands Terkurasi Dashboard (cmd.*)]( #docs/commands-resources-and-ops?section=workspace-commands )",
                "[Live & Sessions (Delegasi) — Alur Kerja Terpandu 4 Tahap & Peran Sesi]( #docs/tickets-plans-and-virtual-editor?section=guided-workflow )",
                "[Start Coding Session — Setup Client, Profiling, PRD, Planning & Worker Paralel]( #docs/coding-start )",
              ],
            },
          ],
        },
        {
          id: "architecture-overview",
          heading: "Referensi: Pemisahan Control Plane vs. Data Plane",
          blocks: [
            {
              type: "p",
              text: "MCP Studio dikompilasi menjadi satu binary Rust mandiri tanpa ketergantungan runtime Node.js, Python, maupun reverse proxy eksternal. Setiap instance server menjalankan dua bidang kerja yang dipisahkan secara ketat:",
            },
            {
              type: "table",
              headers: ["Bidang (Plane)", "Bind Default", "Autentikasi", "Tanggung Jawab Utama"],
              rows: [
                [
                  "Control Plane (Web Dashboard & REST API)",
                  "127.0.0.1:8787",
                  "Akun operator tunggal Argon2id, cookie sesi HttpOnly, X-CSRF-Token, serta TOTP MFA opsional",
                  "Mengelola workspace, instance proxy, token API, provider OAuth2/OIDC, tunnel, perintah terkelola, dan log audit langsung.",
                ],
                [
                  "Workspace MCP Data Plane",
                  "127.0.0.1:<port_workspace>",
                  "Token Bearer per workspace (mcs_*), OAuth 2.1 + PKCE, atau mode none khusus loopback",
                  "Melayani sesi MCP Streamable HTTP (/mcp) dan HTTP+SSE (/sse), task board, penyuntingan virtual AST, dan antrean eksekusi tool.",
                ],
                [
                  "Standalone Proxy Hub Data Plane",
                  "127.0.0.1:<port_proxy>",
                  "Passthrough (ditangani upstream) atau Edge Multi-Auth (Bearer / OAuth 2.1)",
                  "Meneruskan trafik HTTP Streamable dan SSE secara transparan ke server MCP eksternal seperti Serena atau Tessel MCP.",
                ],
              ],
            },
            {
              type: "callout",
              variant: "warning",
              text: "Cookie sesi Control Plane tidak pernah dikirim ke listener MCP, dan listener MCP tidak pernah membuka endpoint administratif. Meskipun workspace atau proxy diekspos ke publik melalui tunnel, Control Plane tetap terikat pada loopback kecuali Anda menempatkannya secara eksplisit di belakang reverse proxy terautentikasi.",
            },
          ],
        },
        {
          id: "first-run-setup",
          heading: "Referensi: Setup Operator Pertama Kali & CLI",
          blocks: [
            {
              type: "p",
              text: "Saat menjalankan MCP Studio pada direktori data baru, server menghasilkan token setup sekali pakai pada output log konsol (`stderr`) dan mengunci endpoint setup hanya untuk koneksi loopback lokal.",
            },
            {
              type: "code",
              lang: "bash",
              code: "# Jalankan MCP Studio dengan direktori root proyek tepercaya\nmcp-studio --data-dir ~/.local/share/mcp-studio \\\n  --trusted-dir ~/projects\n\n# Perhatikan token setup sekali pakai yang dicetak saat boot:\n# [INFO] first-run setup required; open http://127.0.0.1:8787 and paste token: <setup_token>",
            },
            {
              type: "ol",
              items: [
                "Buka **http://127.0.0.1:8787** dari mesin yang sama (permintaan setup dari luar loopback ditolak dengan kode `403`).",
                "Tempel **Setup Token** dari konsol, tentukan username, dan buat kata sandi yang kuat (minimal **12 karakter**; kata sandi lemah atau umum akan ditolak).",
                "Setelah akun operator tunggal dibuat, `/api/v1/setup` tertutup permanen. Jika lupa kata sandi, lakukan pemulihan lokal melalui `mcp-studio --reset-password <username>`.",
              ],
            },
          ],
        },
        {
          id: "configuration-precedence",
          heading: "Referensi: Urutan Prioritas Konfigurasi Berlapis",
          blocks: [
            {
              type: "p",
              text: "Konfigurasi startup dimuat secara deterministik dalam empat lapisan dari prioritas terendah ke tertinggi: **Default Bawaan -> Berkas JSON Config -> Variabel Lingkungan (`MCP_STUDIO_*`) -> Flag CLI**. Kunci konfigurasi yang tidak dikenal, CIDR tidak valid, atau batas sumber daya tidak aman langsung gagal cepat saat boot dengan exit code `2`.",
            },
            {
              type: "code",
              lang: "json",
              code: "{\n  \"control_plane\": {\n    \"host\": \"127.0.0.1\",\n    \"port\": 8787,\n    \"public_origin\": \"https://studio.example.com\"\n  },\n  \"storage\": {\n    \"data_dir\": \"/var/lib/mcp-studio\"\n  },\n  \"security\": {\n    \"trusted_dir_projects\": [\"/home/dev/projects\"],\n    \"trusted_proxy_cidrs\": [\"127.0.0.1/32\", \"::1/128\"]\n  },\n  \"resource_governor\": {\n    \"soft_ram_pct\": 75,\n    \"hard_ram_pct\": 80,\n    \"min_ram_floor_mb\": 32\n  }\n}",
            },
          ],
        },
        {
          id: "systemd-service",
          heading: "Referensi: Menjalankan sebagai Layanan systemd User di Linux",
          blocks: [
            {
              type: "p",
              text: "Agar server tetap aktif di latar belakang lintas sesi terminal, pasang MCP Studio sebagai unit `systemd --user` dengan batasan memori dan pengaturan arena `glibc` yang selaras dengan Adaptive Resource Governor.",
            },
            {
              type: "code",
              lang: "ini",
              code: "[Unit]\nDescription=MCP Studio Control Plane & Multi-Workspace Server\nAfter=network-online.target\n\n[Service]\nType=simple\nExecStart=%h/.local/bin/mcp-studio --config %h/.config/mcp-studio/config.json\nRestart=on-failure\nRestartSec=3\nMemoryLow=64M\nMemoryHigh=512M\nEnvironment=MALLOC_ARENA_MAX=2\nEnvironment=MALLOC_TRIM_THRESHOLD_=131072\n\n[Install]\nWantedBy=default.target",
            },
            {
              type: "callout",
              variant: "tip",
              text: "Aktifkan lingering (`loginctl enable-linger $USER`) agar layanan pengguna otomatis berjalan saat boot dan menjaga listener workspace tetap hidup setelah logout SSH.",
            },
          ],
        },
      ],
    },
    {
      slug: "coding-start",
      category: "Mulai Cepat",
      title: "Start Coding Session: Setup Client, Profiling, PRD, Planning & Worker Paralel",
      lead: "Hubungkan Gemini Web (OAuth 2.1) atau agen coding lokal (Bearer token / OAuth), delegasikan peran sesi di Live & Sessions, simpan rotasi session_id di mcp-stio.config.yaml, jalankan user/project profiling, susun PRD, dan jalankan worker paralel.",
      readTime: 8,
      updated: "2026-12-15",
      tags: ["coding-start", "gemini-web", "oauth", "bearer", "profiling", "prd", "planning", "tiket", "worker", "mcp-stio.config.yaml"],
      sections: [
        {
          id: "client-mcp-configuration",
          heading: "Langkah 1 — Konfigurasi MCP di Sisi Client",
          blocks: [
            {
              type: "p",
              text: "Sebelum memulai proses profiling maupun penyuntingan kode, pastikan client AI Anda sudah terhubung ke endpoint `/mcp` milik workspace dengan metode autentikasi yang sesuai:",
            },
            {
              type: "table",
              headers: ["Jenis Client", "Autentikasi Disarankan", "Endpoint & Langkah Setup"],
              rows: [
                [
                  "Gemini Web (Cloud)",
                  "OAuth 2.1 + PKCE",
                  "Settings -> Kecerdasan Buatan -> Aplikasi Terhubung -> tab Connector -> klik tombol Custom -> isi URL MCP yang berakhiran `/mcp` (cukup input URL lalu klik Next) -> selesaikan proses handshake OAuth.",
                ],
                [
                  "Local Agent (`agy` / Antigravity, `opencode`, Claude CLI, Gemini CLI)",
                  "Bearer API Token (`mcs_*`) — atau OAuth 2.1 jika client mendukung",
                  "Periksa cara konfigurasi MCP pada masing-masing client (`mcp.json` / `opencode.json` / konfigurasi MCP CLI) dan gunakan `Authorization: Bearer mcs_...` (atau OAuth 2.1) ke `http://127.0.0.1:<port_workspace>/mcp`.",
                ],
              ],
            },
            {
              type: "ol",
              items: [
                "**Gemini Web (Cloud — OAuth 2.1):** Buka **Settings -> Kecerdasan Buatan -> Aplikasi Terhubung -> tab Connector**, tekan tombol **Custom**, isi URL MCP publik workspace Anda yang berakhiran path `/mcp` (cukup input URL lalu tekan **Next**), dan selesaikan proses handshake OAuth 2.1.",
                "**Local Agent (`agy`, `opencode`, Claude CLI, dll.):** Tambahkan endpoint `/mcp` workspace ke berkas konfigurasi MCP masing-masing agen dengan **Bearer API Token** (`mcs_*`) dari tab **Access & Network** (atau OAuth 2.1 bila client mendukung):",
              ],
            },
            {
              type: "code",
              lang: "json",
              code: "// 1. Antigravity (agy) — ~/.gemini/antigravity/mcp_config.json\n{\n  \"mcpServers\": {\n    \"mcp-studio\": {\n      \"serverUrl\": \"http://127.0.0.1:<port_workspace>/mcp\",\n      \"headers\": {\n        \"Authorization\": \"Bearer mcs_<prefix>_<secret>\"\n      }\n    }\n  }\n}\n\n// 2. OpenCode (opencode) — opencode.json\n{\n  \"$schema\": \"https://opencode.ai/config.json\",\n  \"mcp\": {\n    \"mcp-studio\": {\n      \"type\": \"remote\",\n      \"url\": \"http://127.0.0.1:<port_workspace>/mcp\",\n      \"enabled\": true,\n      \"headers\": {\n        \"Authorization\": \"Bearer mcs_<prefix>_<secret>\"\n      }\n    }\n  }\n}\n\n// 3. Claude CLI (.mcp.json) — atau jalankan: claude mcp add --transport http mcp-studio http://127.0.0.1:<port_workspace>/mcp --header \"Authorization: Bearer mcs_<prefix>_<secret>\"\n{\n  \"mcpServers\": {\n    \"mcp-studio\": {\n      \"type\": \"http\",\n      \"url\": \"http://127.0.0.1:<port_workspace>/mcp\",\n      \"headers\": {\n        \"Authorization\": \"Bearer mcs_<prefix>_<secret>\"\n      }\n    }\n  }\n}",
            },
          ],
        },
        {
          id: "connection-check-and-delegation",
          heading: "Langkah 2 — Cek Koneksi & Delegasi Sesi di Live & Sessions",
          blocks: [
            {
              type: "p",
              text: "Setelah client terhubung, verifikasi koneksi tool dan delegasikan hak perencanaan serta penulisan dokumen dari Control Plane:",
            },
            {
              type: "ol",
              items: [
                "**Minta AI Agent Mengecek Koneksi:** Instruksikan agen AI untuk mengecek koneksi MCP (misalnya dengan memeriksa daftar tool MCP atau memanggil `workflow.status`).",
                "**Buka Live & Sessions di MCP Studio Web:** Masuk ke **MCP Studio Web Dashboard -> pilih Workspace -> tab `Live & Sessions`**.",
                "**Delegasikan Planner, Tiket & Knowledge pada Sesi Aktif:** Pilih sesi yang aktif lalu delegasikan izin **Planner**, **Tickets** (`tickets:write` / `ticket_create_delegated`), dan **Knowledge** (`knowledges:write` / `knowledge_write_delegated`). Pastikan model/agen AI yang Anda delegasikan sebagai Lead Planner memiliki kemampuan analisis dan perencanaan arsitektur yang kuat.",
              ],
            },
            {
              type: "callout",
              variant: "note",
              text: "Scope di **Access & Network** memberi izin dasar pada token/grant, sedangkan tab **Live & Sessions** mendelegasikan wewenang tulis (`knowledges:write`, `ticket.create`, `plan.create`, `plan.promote`) ke `session_id` aktif tertentu.",
            },
          ],
        },
        {
          id: "session-init-and-rotation",
          heading: "Langkah 3 — Inisiasi Sesi & Rotasi (`mcp-stio.config.yaml` & `AGENTS.md`)",
          blocks: [
            {
              type: "p",
              text: "Kembali ke AI agent dan minta agen melakukan inisiasi sesi (`workflow.status`). Jika Anda memakai agen lokal seperti `agy`, `opencode`, atau Claude CLI, minta agen menyimpan UUID `session_id` aktif ke dalam **`mcp-stio.config.yaml`** (serta masukkan berkas tersebut ke `.gitignore`) agar identitas sesi tetap terjaga lintas kompresi konteks dan mudah dirotasi:",
            },
            {
              type: "code",
              lang: "yaml",
              code: "# mcp-stio.config.yaml (simpan lokal & gitignore per path worker)\nworkspace:\n  endpoint: \"http://127.0.0.1:<port_workspace>/mcp\"\n  session_id: \"550e8400-e29b-41d4-a716-446655440000\"\n  alias: \"lead-planner\" # label opsional via session.alias\n  role: \"lead_planner\" # lead_planner | worker\nrotation:\n  idle_ttl_seconds: 3600\n  rotated_at: \"2026-12-15T10:00:00Z\"\n  previous_session_ids: []",
            },
            {
              type: "p",
              text: "Tambahkan bagian kebijakan sesi MCP standar ke dalam **`AGENTS.md`** (dan referensikan pula di `GEMINI.md` / `CLAUDE.md`) agar setiap agen lokal mengikuti prosedur pembacaan dan rotasi `session_id` yang seragam:",
            },
            {
              type: "code",
              lang: "markdown",
              code: "## Kebijakan Sesi & Rotasi MCP Studio\n\n1. **Pembacaan Saat Mulai:** Baca `workspace.session_id` dari `./mcp-stio.config.yaml` sebelum memanggil tool MCP apa pun. Kirimkan `session_id` secara eksplisit pada `workflow.status`, `ticket.*`, `buffer.*`, `plan.*`, dan `knowledge.*`.\n2. **Kapan Mempertahankan `session_id`:** Gunakan kembali `session_id` yang tersimpan antar-percakapan, setelah restart IDE, atau setelah kompresi konteks selama tiket/buffer Anda masih aktif dalam batas idle TTL UUID 1 jam.\n3. **Kapan Merotasi `session_id`:** Lakukan rotasi segera apabila (a) sesi kedaluwarsa atau mengembalikan `session_expired`, (b) terjadi pergantian peran (`lead_planner` <-> `worker`), atau (c) menjalankan worker paralel baru.\n4. **Prosedur Rotasi:**\n   - Selesaikan atau lepas pekerjaan terbuka pada sesi lama (`buffer.commit` / `ticket.release`) bila masih aktif.\n   - Buat UUID v4/v7 baru, panggil `workflow.status(session_id=\"<uuid_baru>\")` (dan `session.alias` bila perlu), pindahkan ID lama ke `rotation.previous_session_ids`, lalu perbarui `workspace.session_id` dan `rotation.rotated_at` di `mcp-stio.config.yaml`.\n   - Jika sesi hasil rotasi membutuhkan hak Lead Planner atau `knowledges:write`, delegasikan ulang pada **Dashboard -> Live & Sessions**.",
            },
            {
              type: "ul",
              items: [
                "**Referensikan di Seluruh Berkas Instruksi (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`):** Simpan aturan utama di `AGENTS.md` dan rujuk dari `GEMINI.md` maupun `CLAUDE.md` agar semua agen CLI/IDE membaca `mcp-stio.config.yaml` saat mulai.",
                "**Masukkan `mcp-stio.config.yaml` ke `.gitignore`:** Karena tiap worker paralel memiliki `session_id` dan riwayat rotasi sendiri, pastikan `mcp-stio.config.yaml` diabaikan Git agar state sesi lokal tidak ikut ter-commit.",
              ],
            },
          ],
        },
        {
          id: "profiling-prd-planning-tickets",
          heading: "Langkah 4 — User Profiling, Project Profiling, PRD, Planning & Ticketing",
          blocks: [
            {
              type: "p",
              text: "Setelah sesi Lead Planner terinisialisasi dan terdelegasi, arahkan AI agent secara bertahap untuk menyusun fondasi spesifikasi hingga daftar tiket kerja:",
            },
            {
              type: "ol",
              items: [
                "**User Profiling (Satu per Satu):** Minta AI agent memulai proses **user profiling satu pertanyaan per satu waktu** agar Anda dapat menjawab secara terfokus—mencakup gaya penulisan kode, preferensi stack, standar review, dan batasan kerja.",
                "**Project Profiling:** Minta AI agent melakukan **project profiling**—memetakan struktur repositori, dependensi, batas arsitektur, serta menyusun `.knowledges/project-profile.md`.",
                "**PRD & Blueprint Project:** Lakukan diskusi interaktif dengan AI agent untuk menyusun **PRD Project** dan blueprint arsitektur secara lengkap di dalam `.knowledges/` (`docs/`, `features/<nama>_prd.md`, dan `roadmap.md`).",
                "**Planning:** Minta AI agent menyusun rencana implementasi terstruktur (`features/<nama>_plan.md` serta alur `plan.create` -> `plan.validate` -> `plan.promote`).",
                "**Ticketing:** Minta AI agent memecah rencana kerja menjadi tiket-tiket terlingkup (`ticket.create`) lengkap dengan manifest `files` dan rujukan `knowledge_refs`.",
              ],
            },
          ],
        },
        {
          id: "parallel-worker-sessions",
          heading: "Langkah 5 — Membuka Worker Session & Eksekusi Paralel",
          blocks: [
            {
              type: "p",
              text: "Setelah tiket tersedia di Task Board, Anda dapat membuka **worker session** tambahan (`agy`, `claude`, `opencode`, atau konektor cloud sekunder) untuk mengeksekusi tiket secara paralel:",
            },
            {
              type: "ul",
              items: [
                "**Aturan OAuth Single Session vs. Multi-Session:** Jika worker menggunakan **OAuth 2.1**, pastikan opsi **Single session** **tidak dicentang** (nonaktif) agar tiap worker memperoleh `mcp_session_id` terpisah. Jika **Single session** aktif, gunakan **akun OAuth yang berbeda** untuk tiap worker agar sesi tidak saling menimpa.",
                "**Pisahkan Path Masing-Masing Worker Lokal (`agy`, `claude`, `opencode`, dll.):** Saat menjalankan beberapa worker lokal secara bersamaan, pisahkan direktori/path kerja masing-masing agen (atau pisahkan konfigurasi `mcp-stio.config.yaml` per path worker) agar state lokal dan `session_id` tidak bertabrakan.",
                "**Claim Tiket & Kerja Paralel:** Setiap worker dapat melakukan `ticket.claim` pada tiket terbuka yang tidak terblokir dan bekerja secara paralel dengan aman berkat penguncian file/simbol AST sejak awal serta buffer virtual terisolasi.",
              ],
            },
            {
              type: "callout",
              variant: "tip",
              text: "Pertahankan sesi Lead Planner untuk pembaruan PRD, peninjauan plan, dan triase bug darurat sementara worker paralel mengklaim dan menyelesaikan tiket implementasi.",
            },
          ],
        },
      ],
    },
    {
      slug: "workspaces-and-listeners",
      category: "Platform Inti",
      title: "Workspaces, Keamanan Path & Listener Multi-Port",
      lead: "Isolasi setiap repositori kode ke dalam workspace tersendiri dengan port listener khusus, penjaga symlink kanonik, deteksi stack otomatis, serta sinkronisasi config-as-code.",
      readTime: 6,
      updated: "2026-12-15",
      tags: ["workspaces", "port", "trusted-dirs", "ignored-paths", "config-as-code"],
      sections: [
        {
          id: "workspace-isolation",
          heading: "Isolasi Ketat Antar-Workspace",
          blocks: [
            {
              type: "p",
              text: "Setiap workspace memiliki ruang lingkup SQLite (`workspace_id`), token API, konfigurasi OAuth issuer, buffer penyuntingan virtual, tiket task board, metrik, dan port listener HTTP yang terpisah. Token milik Workspace A tidak dapat mengakses Workspace B, dan kebijakan lintas-workspace secara default hanya mengizinkan inspeksi baca apabila diaktifkan secara eksplisit.",
            },
            {
              type: "ul",
              items: [
                "**Pembatasan Direktori Tepercaya (`trusted_dir_projects`):** Nilai `project_dir` workspace wajib berada di dalam salah satu root `trusted_dir_projects`. Baik traversal leksikal `..` maupun symlink filesystem yang mengarah keluar root tepercaya langsung ditolak sebelum operasi baca atau tulis dijalankan.",
                "**Pengecualian Baca (`ignored_paths`):** Atur pola direktori atau berkas yang dikecualikan (seperti `node_modules`, `target`, `dist`, `.venv`, `.env*`) di tab **Listener & Path**. Aturan ini ditegakkan seragam di `file.read`, `file.list`, `code.grep`, dan pengindeks simbol AST latar belakang.",
                "**Direktori Pengetahuan Terpisah:** Secara default, spesifikasi proyek dan log tiket disimpan di `.knowledges/` (dapat disesuaikan per workspace ke folder berawalan titik yang aman). Tool coding AI (`virtual:write`) diblokir menulis ke `.knowledges/` secara langsung—hanya tool `knowledge.*` yang diizinkan menulis di sana.",
              ],
            },
          ],
        },
        {
          id: "port-management",
          heading: "Manajemen Port Listener, Fallback & Kebijakan Restart Aman",
          blocks: [
            {
              type: "p",
              text: "Anda dapat mengosongkan **Preferred Port** agar sistem operasi menetapkan port bebas secara otomatis, atau mengunci port tertentu (misalnya `19450`). Saat memulai atau me-restart listener, MCP Studio menangani bentrok port secara terkendali:",
            },
            {
              type: "table",
              headers: ["Kebijakan Restart", "Perilaku", "Kapan Digunakan"],
              rows: [
                [
                  "Keep the current port",
                  "Mengikat ulang ke `actual_port` yang sedang aktif saat ini.",
                  "Memuat ulang header, aturan autentikasi, atau instruksi tanpa memutus URL klien lokal.",
                ],
                [
                  "Follow Preferred Port",
                  "Mencoba `preferred_port` terlebih dahulu dan beralih ke port bebas jika `port_fallback` aktif.",
                  "Mengembalikan port pilihan setelah proses sementara lain selesai menggunakannya.",
                ],
                [
                  "Reset Port (switch to new)",
                  "Melepas port lama dan mengikat port bebas baru dari sistem operasi.",
                  "Mengatasi bentrok port permanen dengan layanan lokal lain.",
                ],
              ],
            },
            {
              type: "callout",
              variant: "note",
              text: "Apabila opsi `auto_sync_port` pada Cloudflare Remote Tunnel diaktifkan, setiap perubahan `actual_port` langsung memicu pembaruan latar belakang ke konfigurasi ingress Cloudflare Tunnel tanpa perlu me-restart proses `cloudflared`.",
            },
          ],
        },
        {
          id: "stack-detect-and-config-as-code",
          heading: "Deteksi Stack Otomatis & Config-as-Code",
          blocks: [
            {
              type: "p",
              text: "Saat memilih atau membuat folder proyek melalui pemilih folder di Dashboard, MCP Studio memeriksa berkas penanda (`Cargo.toml`, `package.json`, `pyproject.toml`, `go.mod`, `project.godot`) untuk merekomendasikan `ignored_paths` serta pengaturan indeks simbol AST. Folder kosong dapat membuat kerangka `.knowledges/` (`README.md`, `map.json`) satu klik, sedangkan inisialisasi `.git` dan identitas lokal (`user.name`, `user.email`, opsional `mcp-studio.organisation`) dilakukan dari **Workspace Settings -> Save Settings** (disimpan langsung di `.git/config`, tanpa salinan DB).",
            },
            {
              type: "code",
              lang: "json",
              code: "// Berkas opsional di repositori: mcp-studio.workspace.json (tidak pernah menyimpan secret)\n{\n  \"slug\": \"backend-api\",\n  \"title\": \"Backend API Service\",\n  \"preferred_port\": 19450,\n  \"symbol_source\": \"auto\",\n  \"tool_list_mode\": \"grouped\",\n  \"ignored_paths\": [\"target\", \"node_modules\", \".env*\"],\n  \"cors\": { \"mode\": \"auto\" }\n}",
            },
          ],
        },
      ],
    },
    {
      slug: "tickets-plans-and-virtual-editor",
      category: "Kolaborasi AI",
      title: "Tiket, Rencana Kerja & Virtual Editor Bebas Konflik",
      lead: "Koordinasikan banyak agen AI secara paralel pada repositori yang sama menggunakan manifest berbasis niat, penguncian simbol sejak awal, buffer virtual AST, dan commit atomik.",
      readTime: 8,
      updated: "2026-12-15",
      tags: ["tiket", "plan", "virtual-editor", "ast", "batch-exec", "tool-groups", "tools-schema", "knowledges"],
      sections: [
        {
          id: "mcp-tool-groups",
          heading: "MCP Tool Groups & Schema On-Demand (Default)",
          blocks: [
            {
              type: "p",
              text: "Secara default (`tool_list_mode: \"grouped\"`), `tools/list` hanya mempublikasikan **14 tool bawaan**—12 facade group per domain (`group.*`), `batch.exec`, dan `tools.schema`—serta `group.upstream` secara kondisional bila workspace memiliki upstream MCP aktif. Ukuran `tools/list` turun ~88% dibanding daftar datar 116 tool, sementara 100% kapabilitas tetap dapat dipakai penuh.",
            },
            {
              type: "table",
              headers: ["Tool / Group", "Cakupan Domain", "Daftar Action Kanonis"],
              rows: [
                ["group.workflow", "Alur kerja, sesi & profiling", "`workflow.status`, `session.alias`, `profile.*`"],
                ["group.plans", "Siklus hidup Plan multi-tiket", "`plan.create`, `plan.update`, `plan.list`, `plan.read`, `plan.validate`, `plan.promote`"],
                ["group.tickets", "Task board, klaim & request bugfix", "`ticket.*`, `escalate_to_architect`"],
                ["group.files", "Inspeksi berkas baca-saja", "`file.read`, `file.list`, `code.grep`"],
                ["group.editor", "Virtual Editor buffer & cabang CoW", "`buffer.*`, `virtual.merge`"],
                ["group.symbols", "Navigasi simbol AST & codemod", "`symbol.*`"],
                ["group.knowledge", "Dokumen knowledge & memori proyek", "`knowledge.*`, `memory.*`"],
                ["group.assets", "Inspeksi raw assets & salin satu arah", "`asset.list`, `asset.meta`, `asset.read`, `asset.extract`, `asset.video_frames`, `asset.copy`"],
                ["group.jobs", "Background job & alias perintah", "`job.*`, `cmd.*`"],
                ["group.git", "Operasi Git lokal workspace", "`git.*`"],
                ["group.github", "GitHub Actions, PR & Agent Support Bot", "`gh.*`, `agent_support.create_issue`"],
                ["group.web", "Fetch & crawl HTTP(S) eksternal in-memory (`tools:job`; tanpa `batch.exec`)", "`web.fetch`, `web.crawl`"],
                ["batch.exec", "Pipeline multi-langkah", "Menjalankan nama tool kanonis secara berurutan (menolak `group.*` bersarang)."],
                ["tools.schema", "Inspeksi schema on-demand", "Mengembalikan `inputSchema` & `required_scope` lengkap untuk satu `tool` atau satu `group`."],
                ["group.upstream", "Tool upstream MCP (kondisional)", "Hanya muncul jika workspace memiliki >= 1 `<upstream>.<tool>` yang diizinkan."],
              ],
            },
            {
              type: "code",
              lang: "json",
              code: "// Panggil tool kanonis melalui group pemiliknya\n{\n  \"jsonrpc\": \"2.0\",\n  \"id\": 10,\n  \"method\": \"tools/call\",\n  \"params\": {\n    \"name\": \"group.tickets\",\n    \"arguments\": {\n      \"session_id\": \"550e8400-e29b-41d4-a716-446655440000\",\n      \"action\": \"ticket.claim\",\n      \"arguments\": { \"ticket_id\": \"t_abc123\" }\n    }\n  }\n}\n\n// Ambil schema detail secara on-demand lewat tools.schema\n{\n  \"name\": \"tools.schema\",\n  \"arguments\": { \"session_id\": \"550e8400-e29b-41d4-a716-446655440000\", \"group\": \"editor\" }\n}",
            },
            {
              type: "callout",
              variant: "info",
              text: "Paritas keamanan tetap ketat: setiap panggilan `group.*` di-unwrap ke target kanonis sebelum validasi scope, policy workspace, Policy DSL, kuota, delegasi sesi (`knowledge_write`, `ticket_create`, `lsp_exec`), serta blokir binary `job.start`. Panggilan lintas-group atau `group.*` bersarang langsung ditolak dengan JSON-RPC `-32602`. Mode **Grouped (Recommended)** maupun **Flat (All Tools)** dapat diubah kapan saja lewat **Workspace -> Listener & Path -> MCP Tool List Mode** atau `tool_list_mode` di `mcp-studio.workspace.json`.",
            },
          ],
        },
        {
          id: "guided-workflow",
          heading: "Alur Kerja Terpandu 4 Tahap & Peran Sesi",
          blocks: [
            {
              type: "p",
              text: "Setiap sesi AI memulai pekerjaannya dengan memanggil `workflow.status`. MCP Studio memeriksa kelengkapan `.knowledges/`, plan aktif, tiket terbuka, dan hak delegasi sesi untuk mengembalikan `session_role` (`lead_planner` vs `worker`) serta `next_recommended_action` secara deterministik.",
            },
            {
              type: "ol",
              items: [
                "**Tahap 1 — `profile_onboarding` (Proyek Baru / Greenfield):** Mencatat prinsip arsitektur dan Definition of Done di `.knowledges/project-profile.md` (Tier 0). Dapat dilewati kapan saja melalui `profile.skip`.",
                "**Tahap 2 — `bootstrap_knowledge`:** Menyusun dokumentasi teknis umum di `docs/`, PRD per fitur di `features/<nama>_prd.md`, rencana implementasi di `features/<nama>_plan.md`, dan roadmap global di `roadmap.md`.",
                "**Tahap 3 — `planning`:** Sesi *Lead Planner* terdelegasi mengelompokkan 1–50 draf tiket menjadi DAG (`plan.create`), menjalankan simulasi validasi (`plan.validate`), dan mempromosikannya secara atomik via `plan.promote`.",
                "**Tahap 4 — `execution` & `review_and_sync`:** Worker mengklaim tiket siap kerja (`ticket.claim`), menyunting di dalam buffer virtual terisolasi, menjalankan `ticket.check`, melakukan `buffer.commit` atomik, dan menyinkronkan `.knowledges/`.",
              ],
            },
          ],
        },
        {
          id: "intent-manifests-and-locking",
          heading: "Manifest Deklaratif & Eager Locking",
          blocks: [
            {
              type: "p",
              text: "Setiap tiket wajib mendeklarasikan manifest `files` (`[{ \"op\": \"create\" | \"update\" | \"delete\", \"path\": \"...\", \"symbol\": \"...\" }]`) yang terhubung minimal ke satu rujukan `.knowledges/` (`knowledge_refs`). Saat agen memanggil `ticket.claim`, MCP Studio langsung mengunci berkas atau simbol AST terkait sejak awal sehingga tabrakan edit dicegah sebelum kode ditulis.",
            },
            {
              type: "code",
              lang: "json",
              code: "{\n  \"title\": \"Tambahkan header retry rate-limit pada middleware auth\",\n  \"ticket_type\": \"feature\",\n  \"knowledge_refs\": [\".knowledges/features/auth_plan.md\"],\n  \"files\": [\n    { \"op\": \"update\", \"path\": \"crates/server/src/auth.rs\", \"symbol\": \"enforce_rate_limit\" }\n  ]\n}",
            },
            {
              type: "callout",
              variant: "tip",
              text: "Sesi penyuntingan virtual memiliki batas waktu sewa (default 10 menit, maksimal 30 menit, diperpanjang otomatis saat tool aktif dipanggil). Jika agen berhenti merespons melewati batas sewa, janitor latar belakang memindahkan tiket ke `pending`, membekukan buffer virtual, dan melepas kunci agar agen lain tidak terblokir.",
            },
          ],
        },
        {
          id: "ast-virtual-editor",
          heading: "Penyuntingan Simbol AST, Cabang CoW & Batch Piping",
          blocks: [
            {
              type: "p",
              text: "Seluruh perubahan dijalankan di dalam buffer virtual berbasis RAM yang dipasangkan dengan jurnal delta SSD (`data_dir/buffers/`), sehingga berkas asli di disk tetap utuh sampai `buffer.commit` lolos preflight sintaks/AST dan penggantian atomik `QuiesceGate`.",
            },
            {
              type: "ul",
              items: [
                "**Tree-Sitter Multi-Bahasa & LSP:** Mendukung Rust, TypeScript/TSX, JavaScript, Python, Go, dan GDScript secara bawaan, ditambah LSP sidecar terdelegasi per sesi (`lsp_exec_delegated`).",
                "**Tool Simbol Sadar Referensi:** `symbol.replace`, `symbol.insert`, `symbol.rename` (lengkap dengan pratinjau dampak lintas berkas), `symbol.delete` (ditolak bila simbol masih direferensikan), dan `symbol.transform` (codemod berbasis query S-expression tree-sitter).",
                "**Cabang Virtual Copy-on-Write (CoW):** Agen dapat menguji refactor berisiko di dalam `buffer.branch`, memeriksa diff, lalu memilih `buffer.branch_promote` atau `buffer.branch_drop` tanpa residu di disk.",
                "**Variable Piping `batch.exec`:** Rangkaikan beberapa operasi baca/cari/edit dalam satu panggilan MCP menggunakan `$step.<id>.<field_path>`, `filter`, `aggregate`, dan `return_only_final: true` untuk menghemat pemakaian token secara signifikan.",
              ],
            },
          ],
        },
        {
          id: "workspace-raw-assets",
          heading: "Workspace Raw Assets (`raw-assets/`) & `asset.copy` Satu Arah",
          blocks: [
            {
              type: "p",
              text: "Simpan aset referensi non-kode (gambar, SVG, mockup HTML, video, dan dokumen referensi) di `<knowledge_dir>/raw-assets/{images,svgs,html,videos,raws}/` melalui tab **Raw Assets** pada detail workspace. Penyimpanan murni berbasis filesystem (**tanpa migrasi SQLite**; `SCHEMA_EPOCH` tetap `v1-clean-8`), dan `knowledge.list` melewati `raw-assets/` agar daftar dokumen perencanaan tetap bersih.",
            },
            {
              type: "table",
              headers: ["Kategori", "Ekstensi Diizinkan", "Batas Maks", "Pratinjau Dashboard & Mode Baca AI"],
              rows: [
                ["`images`", "`.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`", "`5 MiB`", "Pratinjau `<img>`; native MCP `image` content block (`asset.read`)."],
                ["`svgs`", "`.svg`", "`2 MiB`", "`<img>` non-inline + toggle Raw XML; teks UTF-8 (`asset.read`)."],
                ["`html`", "`.html`, `.htm`", "`5 MiB`", "Source + `<iframe sandbox=\"\">` (skrip & same-origin dinonaktifkan); teks UTF-8."],
                ["`videos`", "`.mp4`, `.webm`, `.mov`", "`50 MiB`", "`<video controls>` dengan HTTP `Range` `206`; frame opsional via `ffprobe`/`ffmpeg`."],
                ["`raws`", "`.pdf`, `.docx`, `.pptx`, `.xlsx`, `.odt`, `.odp`, `.ods`, `.glb` (`15 MiB`); `.rtf`, `.txt`, `.md`, `.csv` (`10 MiB`); plus `extra_raw_extensions` buatan operator (`<knowledge_dir>/raw-assets-config.json`)", "`10–15 MiB`", "Unduhan `attachment` aman untuk Office/ODF/RTF/GLB serta ekstensi kustom; teks terpaginasi (`asset.extract`) untuk PDF/Office/ODF/RTF."],
              ],
            },
            {
              type: "ul",
              items: [
                "**Unggah Eksklusif Operator & Kuota Hemat:** Kuota total default **`250 MiB`** per workspace dengan penanganan konflik default **`409 duplicate_asset`** (opsi eksplisit `overwrite` atau `rename`). Biner executable, arsip umum (`.zip`/`.tar.gz`), Office lama (`.doc`/`.ppt`/`.xls`), Office bermakro (`.docm`/`.xlsm`/`.pptm`), dan *zip bomb* ditolak.",
                "**Tanpa Tulis/Hapus dari MCP:** Agen AI hanya menerima tool baca `group.assets` (`knowledges:read`) dan **`asset.copy`** satu arah (wajib memiliki **keduanya**: `virtual:write` dan `knowledges:read`). Blok MCP `image` native tidak terpotong batas `default_max_tool_answer_chars`.",
                "**Salin Biner Aman (`asset.copy`):** Menyalin file secara streaming di bawah `QuiesceGate` (`CommitPipeline::copy_file_streaming`), mewajibkan entry manifest tiket aktif untuk `dest_path`, menegakkan kesamaan ekstensi (`extension_mismatch`), memblokir `<knowledge_dir>/` (via `is_knowledges_path_in`), direktori terlarang, dan `ignored_paths`, serta mencatat `edit_provenance` (`op = 'published'`) + `audit_log` (`raw_asset.copy`).",
                "**Cache Cerdas & Helper Git (`F42b`):** Ekstraksi dokumen dan thumbnail frame video disimpan dalam cache LRU RAM SHA-256 terbatas per workspace (masing-masing `16 MiB`; otomatis gugur saat file ditimpa), dan toolbar Raw Assets menyediakan helper idempoten berpenanda untuk `.gitignore` serta `.gitattributes` (Git LFS).",
              ],
            },
          ],
        },
        {
          id: "commit-parity-gate",
          heading: "Commit Parity Gate Native & Eskalasi Human Review",
          blocks: [
            {
              type: "p",
              text: "Sebelum `buffer.commit` atau `virtual.merge` memublikasikan buffer virtual ke disk, MCP Studio menegakkan **Commit Parity Gate** tiga lapis berbasis AST `tree-sitter` native Rust (6 bahasa) serta pengecekan paritas kunci & skema JSON:",
            },
            {
              type: "ol",
              items: [
                "**Komentar Teknis Wajib (`comment`):** Setiap `buffer.commit` (dan setiap tiket pada `virtual.merge`) wajib menyertakan komentar teknis konkret (`>= 15` karakter dan `>= 3` token non-generik). Frasa umum seperti `\"done\"`, `\"fix bug\"`, atau `\"rapikan kode\"` ditolak sebelum menyentuh disk.",
                "**Lapis 1 — Paritas AST & JSON Sadar Pemecahan File (*Split-Aware*):** Mengevaluasi gabungan seluruh berkas `update`, `create`, dan `delete` dalam satu tiket. Pemindahan simbol lintas berkas pecahan dengan hash kontrak identik serta re-export valid (`pub use`, barrel export TS/JS, `__init__.py` Python, atau package Go yang sama) lulus dengan `0%` *false loss*, sedangkan *partial split commit* yang belum men-stage target `op: \"create\"` langsung ditolak (`partial_split_commit`).",
                "**Lapis 2 — Evaluator Alasan AI (`parity_explanations`):** Alasan generik atau simbol pengganti fiktif ditolak kembali ke tiket. Auto-approve hanya berlaku untuk *false positive* yang terbukti mesin atau simbol privat tanpa pemanggil aktif; setiap penghapusan/penyempitan kontrak publik maupun skema JSON wajib dieskalasi ke manusia.",
                "**Lapis 3 — Human Intervention & Pengikatan `bundle_sha256` Sekali Pakai:** Tiket dan buffer virtual yang dieskalasi dibekukan ke `pending` (`awaiting human commit parity review`), terlindungi dari janitor `expires_at` maupun kedaluwarsa sesi idle, dan memancarkan SSE `ticket.parity_review_requested`. Operator meninjau panel **Commit Parity Human Review** bersama **Unified Diff Inspector** lalu memutuskan `approve` atau `reject` via `POST /api/v1/workspaces/{id}/tickets/{ticket_id}/parity-review`. Persetujuan mengikat token sekali pakai tepat pada `bundle_sha256` terverifikasi—mengubah 1 byte saja otomatis menghanguskan persetujuan secara *fail-closed*.",
                "**Auto `git commit` Terbatas Path Wajib (`auto_git_commit`, *hard-locked* per `D56`):** Setiap `buffer.commit` dan `virtual.merge` yang lolos seluruh gate menjalankan `git add -- <committed_paths>` dan `git commit --only -m <comment> -- <committed_paths>` tepat setelah `publish_atomic` sukses dan di luar seluruh lock server. Tidak dapat dimatikan lewat Dashboard Settings, API, file konfigurasi, maupun tool MCP. Perubahan manual pengguna di berkas lain tetap utuh, konflik staged pada path yang sama gagal aman tanpa `git add -A` maupun `git push`, serta setiap percobaan mengembalikan `git_committed` / `git_commit_sha` / `git_commit_error` eksplisit ke respons dan `audit_log` (`commit_parity.git_committed` / `commit_parity.git_commit_failed`).",
                "**Unified Workspace Quality Gates (`workspace.gates`, Khusus Operator):** Atur seluruh toggle per workspace di **Workspace Settings** atau `mcp-studio.workspace.json` (disimpan di `<knowledge_dir>/workspace-gates.json`, tidak pernah membuat `project-profile.md` secara otomatis, tanpa migrasi DB): quality gate default `ON` (`srp_gate`, `commit_parity_gate`, `lsp_diagnostic_gate`, `verification_gate`). Invarian keamanan & integritas—termasuk Auth/Scope/Delegation `D44`, Isolasi Workspace `D21`, Path/Symlink Guard, `QuiesceGate`, `publish_atomic`, `syntax_preflight`, Secret Redaction, Mandatory Commit Comment (`commit_comment_required`), dan Auto `git commit` Terbatas Path (`auto_git_commit`)—bersifat *hard-locked* permanen (`D56`). Tidak ada tool MCP yang dapat mematikan gate (`knowledge.write` dilarang menimpa `workspace-gates.json`, `raw-assets-config.json`, maupun `project-profile.md`); setiap perubahan via Control Plane wajib CSRF, mencatat `workspace.gates_updated` (`before -> after`) ke `audit_log`, menampilkan banner peringatan bila gate utama `OFF`, serta melaporkan status gate di `initialize.instructions` dan `workflow.status`.",
              ],
            },
          ],
        },
        {
          id: "worker-bug-escalation",
          heading: "Laporan Bug Worker & Eskalasi Darurat 1 Menit",
          blocks: [
            {
              type: "p",
              text: "Worker tanpa hak `ticket_create_delegated` tetap dapat melaporkan bug penghambat melalui `ticket.request` (`ticket_type: \"bugfix\"`). Permintaan normal mengirim notifikasi ke Lead Planner untuk ditinjau, sedangkan `urgency: \"emergency\"` (maksimal 5 aktif per sesi) otomatis naik ke status `emergency` setelah **60 detik** jika belum ditinjau—sekaligus menjeda `blocked_ticket_id` agar worker pelapor dapat langsung memperbaiki bug tanpa mengunci dirinya sendiri.",
            },
          ],
        },
      ],
    },
    {
      slug: "authentication-and-oauth",
      category: "Keamanan",
      title: "Multi-Auth, Scopes, OAuth 2.1 + PKCE & MFA",
      lead: "Lindungi endpoint MCP lokal maupun publik dengan lapisan token Bearer, OAuth 2.1 + PKCE S256 bawaan, Single Session 24 jam, TOTP MFA, serta aturan Policy DSL.",
      readTime: 7,
      updated: "2026-12-15",
      tags: ["auth", "bearer", "oauth", "pkce", "scopes", "mfa", "policy-dsl"],
      sections: [
        {
          id: "multi-auth-applies-to",
          heading: "Multi-Auth (+ Add Auth) & Pemisahan Konteks",
          blocks: [
            {
              type: "p",
              text: "Setiap workspace dan instance proxy mendukung beberapa metode autentikasi aktif sekaligus (`+ Add Auth`), masing-masing dibatasi oleh cakupan `Applies To` (`all`, `local_only`, atau `public_only`):",
            },
            {
              type: "table",
              headers: ["Metode", "Format Token", "Konteks Diizinkan", "Karakteristik Utama"],
              rows: [
                [
                  "Bearer API Tokens",
                  "mcs_<prefix>_<secret>",
                  "all, local_only, public_only",
                  "Disimpan sebagai hash SHA-256 + pepper; plaintext tampil sekali; masa berlaku default 365 hari; cabut & rotasi instan.",
                ],
                [
                  "OAuth 2.1 / OIDC Provider",
                  "JWT 3-segmen (RS256/ES256)",
                  "all, local_only, public_only",
                  "Authorization Server bawaan + metadata RFC 9728 + PKCE S256 wajib.",
                ],
                [
                  "No Auth (Loopback Only)",
                  "Tanpa token",
                  "local_only (terkunci)",
                  "Ditolak keras pada permintaan publik atau melalui tunnel (`422 public_requires_auth`).",
                ],
              ],
            },
          ],
        },
        {
          id: "official-scopes",
          heading: "Matriks Scope Least-Privilege",
          blocks: [
            {
              type: "p",
              text: "Setiap token API dan grant OAuth membawa daftar izin eksplisit (allowlist) yang diperiksa sebelum permintaan masuk ke antrean worker:",
            },
            {
              type: "table",
              headers: ["Scope", "Operasi yang Diizinkan"],
              rows: [
                ["tools:read", "Inspeksi baca-saja (`file.read`, `file.list`, `code.grep`, `symbol.list/find/references`, `workflow.status`, `cmd.list/status`) dan tool upstream read-only."],
                ["virtual:write", "Mutasi buffer virtual & AST (`buffer.*`, `symbol.replace/insert/rename/delete/transform`, `virtual.merge`). Mewarisi `tools:read`."],
                ["tickets:read / tickets:write", "Melihat task board & plan (`tickets:read`) vs mengklaim, mengubah status, mengajukan, atau mempromosikan tiket (`tickets:write`)."],
                ["knowledges:read / knowledges:write", "Membaca `.knowledges/` & memori (`knowledges:read`) vs membuat kerangka atau menulis dokumen/memori (`knowledges:write` + delegasi sesi)."],
                ["tools:job & cmd:<alias>", "Menjalankan perintah latar belakang (`job.start`, `cmd.exec`, `cmd.kill`, `session.run_probe`) serta tool web keluar in-memory (`web.fetch`, `web.crawl`). Memerlukan scope `cmd:<alias>` yang sesuai untuk perintah workspace."],
                ["git:read / git:write / gh:read / gh:write", "Tool Git (status/diff/commit/push), GitHub Actions/PR terstruktur, serta `agent_support.create_issue` untuk pelaporan issue bot dengan pemblokiran flag destruktif."],
                ["proxy:write", "Memanggil tool non-read-only pada server MCP upstream yang terhubung."],
              ],
            },
          ],
        },
        {
          id: "oauth-single-session",
          heading: "Persetujuan OAuth 2.1, Single Session (24 Jam) & Refresh",
          blocks: [
            {
              type: "p",
              text: "Konektor AI cloud seperti Gemini Web atau Claude sering melakukan koneksi ulang antar-percakapan. Pada layar persetujuan OAuth (`#view-consent`), operator dapat mengaktifkan **Single session** dan **Remember in SQLite**:",
            },
            {
              type: "ul",
              items: [
                "**Kesinambungan Sesi 24 Jam:** Grant `single_session` mengikat seluruh koneksi ulang dari klien tersebut ke satu `mcp_session_id` kanonik berumur 24 jam, sehingga kepemilikan tiket dan delegasi sesi tetap terjaga.",
                "**Perpanjangan Aktif Tiap 5 Jam:** Selama masih ada proses aktif (tiket ter-klaim, operasi berjalan, atau job/command aktif), masa berlaku sesi diperbarui setiap 5 jam. Sesi yang terputus tanpa aktivitas kedaluwarsa otomatis setelah 24 jam dan membuka kembali tiket yang terbengkalai.",
                "**Rotasi Refresh Token Atomik:** Refresh token dirotasi dalam satu transaksi SQLite dengan *grace window* singkat untuk retry paralel serta pencabutan seluruh keluarga token jika terjadi replay.",
              ],
            },
          ],
        },
        {
          id: "mfa-and-policy-dsl",
          heading: "TOTP MFA Operator & Policy DSL Workspace",
          blocks: [
            {
              type: "p",
              text: "Operator dapat mengaktifkan autentikator TOTP 6-digit beserta kode pemulihan sekali pakai pada menu **Global Settings -> Account & Security** (dapat di-reset secara lokal melalui `mcp-studio --reset-mfa`). Di dalam masing-masing workspace, aturan **Policy DSL** memungkinkan pembatasan akses granuler berdasarkan `agent_id`, `session_source`, `tool`, `path`, `branch`, atau jendela waktu UTC.",
            },
          ],
        },
      ],
    },
    {
      slug: "standalone-proxy-hub",
      category: "Gerbang Proxy",
      title: "Standalone MCP Proxy Hub (#proxy-hub)",
      lead: "Ekspos server MCP eksternal lokal maupun remote (seperti Serena atau Tessel MCP) melalui listener reverse proxy mandiri dengan injeksi header terenkripsi dan Edge Auth opsional.",
      readTime: 6,
      updated: "2026-12-16",
      tags: ["proxy-hub", "reverse-proxy", "serena", "ssrf", "passthrough", "edge-auth", "coordinated", "agent-support"],
      sections: [
        {
          id: "why-standalone-proxy",
          heading: "Arsitektur Transparent Reverse Proxy",
          blocks: [
            {
              type: "p",
              text: "Berbeda dari agregasi upstream milik workspace (yang menambahkan awalan `<upstream>.<tool>`), setiap instance pada **MCP Proxy** (`#proxy-hub`) adalah gerbang transparan mandiri. Trafik HTTP Streamable (`POST/GET/DELETE /mcp`) dan HTTP+SSE (`/sse`) diteruskan langsung ke server MCP tujuan tanpa mengubah `serverInfo`, kapabilitas, maupun skema tool aslinya.",
            },
            {
              type: "ul",
              items: [
                "**Isolasi Multi-Instance:** Jalankan listener proxy terpisah untuk Serena, Tessel MCP, atau layanan MCP SaaS remote—masing-masing memiliki port, hostname tunnel, kebijakan CORS, inspektor trace request, dan aturan autentikasi sendiri.",
                "**Dukungan Target Loopback dengan Penjaga SSRF:** Aktifkan **Allow localhost target** untuk mem-proxy server MCP lokal (`http://127.0.0.1:<port>/mcp`). Meski target loopback diizinkan, penjaga SSRF tetap memblokir alamat link-local/metadata cloud (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`) dan melucuti header sensitif saat redirect lintas origin.",
              ],
            },
          ],
        },
        {
          id: "forwarded-headers-and-auth",
          heading: "Forwarded Headers AEAD & Passthrough vs. Edge Auth",
          blocks: [
            {
              type: "p",
              text: "Pada **Tab 3 — Target MCP & Headers**, Anda dapat mengatur header tambahan yang disuntikkan ke setiap permintaan upstream (misalnya `X-API-Key` atau `Authorization` upstream). Nilai sensitif dienkripsi dengan XChaCha20-Poly1305 AEAD di tabel `secrets` dan dimasker di tampilan UI.",
            },
            {
              type: "table",
              headers: ["Mode Edge Auth", "Token Klien Masuk", "Header Authorization ke Upstream"],
              rows: [
                [
                  "Passthrough (Default)",
                  "Tidak divalidasi di sisi edge proxy.",
                  "Diteruskan utuh ke server MCP tujuan kecuali ditimpa oleh header injeksi.",
                ],
                [
                  "Edge Bearer / OAuth 2.1",
                  "Divalidasi di sisi edge proxy (`401` + metadata RFC 9728 jika tidak sah).",
                  "Header `Authorization` milik klien dihapus sebelum diteruskan agar kredensial edge tidak bocor ke upstream.",
                ],
              ],
            },
            {
              type: "callout",
              variant: "warning",
              text: "Saat mengekspos proxy bermode `passthrough` melalui tunnel publik, MCP Studio mewajibkan konfirmasi eksplisit (`confirm_target_handles_auth`) agar server MCP lokal tanpa autentikasi tidak terekspos secara tidak sengaja.",
            },
          ],
        },
        {
          id: "proxy-mcp-mode-coordinated",
          heading: "MCP Mode: Transparent vs. Coordinated MCP",
          blocks: [
            {
              type: "p",
              text: "Pada **Proxy & Target -> Upstream Target**, setiap instance proxy mandiri memiliki pilihan **MCP Mode** (`mcp_mode`):",
            },
            {
              type: "table",
              headers: ["MCP Mode", "Penanganan JSON-RPC", "Guard Eksposur Publik"],
              rows: [
                [
                  "`transparent` (Forward Only — Default)",
                  "Meneruskan seluruh trafik HTTP/SSE dan JSON-RPC apa adanya ke `target_url` tanpa intersepsi isi MCP.",
                  "Mengizinkan Edge Auth (`bearer`/`oauth`) atau `passthrough` dengan `confirm_target_handles_auth`.",
                ],
                [
                  "`coordinated` (Drive / Coordinated MCP)",
                  "Menggabungkan tool lokal `agent_support.create_issue` ke respons `tools/list` upstream (JSON maupun Streamable SSE) serta mengeksekusi `tools/call` untuk `agent_support.create_issue` secara lokal tanpa meneruskan ke `target_url`. Tool upstream lain, `initialize`, dan stream SSE tetap diteruskan utuh.",
                  "Wajib menggunakan Edge Auth (`bearer` atau `oauth`) tanpa `passthrough` publik (`confirm_target_handles_auth` tidak dapat melewati guard Edge Auth).",
                ],
              ],
            },
            {
              type: "ul",
              items: [
                "**Pemisahan Scope:** Pada mode `coordinated`, token Edge Bearer (`mcs_*`) maupun JWT OAuth 2.1 wajib memiliki scope `gh:write` atau `agent_support:write` untuk melihat dan memanggil `agent_support.create_issue`; token tanpa scope tersebut tetap meneruskan seluruh tool MCP upstream secara normal.",
                "**Repo Eksplisit & Isolasi per Proxy:** Pemanggilan `agent_support.create_issue` melalui Proxy Hub mewajibkan argumen `repo` (`owner/repo`) eksplisit yang lolos `allowed_repos`, menerapkan rate limit terisolasi per `proxy:{proxy_id}`, menyisipkan atribusi nama proxy, serta mencatat audit log bebas rahasia.",
              ],
            },
          ],
        },
      ],
    },
    {
      slug: "cloudflare-remote-tunnel",
      category: "Jaringan & Tunnel",
      title: "Sinkronisasi Cloudflare Remote Tunnel, Guard & CORS",
      lead: "Atur aturan ingress Cloudflare Tunnel dan record DNS CNAME langsung dari Dashboard dengan verifikasi token least-privilege serta pengaman anti-wipe dan anti-hijack.",
      readTime: 8,
      updated: "2026-12-19",
      tags: ["cloudflare", "tunnel", "dns", "cname", "cors", "anti-wipe", "keamanan"],
      sections: [
        {
          id: "cloudflare-token-policy",
          heading: "Kebijakan Token API Cloudflare Least-Privilege",
          blocks: [
            {
              type: "p",
              text: "MCP Studio berkomunikasi langsung dengan `https://api.cloudflare.com/client/v4` untuk mengelola tunnel yang dikelola secara remote (`config_src == \"cloudflare\"`) serta record DNS `CNAME`. Sebelum menyimpan atau memakai token API Cloudflare, MCP Studio menjalankan verifikasi aktif beserta probe negatif atas izin berlebih:",
            },
            {
              type: "table",
              headers: ["Cakupan Izin (Permission)", "Status", "Alasan"],
              rows: [
                ["Account -> Cloudflare Tunnel -> Edit", "Wajib", "Membaca dan memperbarui aturan ingress `cfd_tunnel/{tunnel_id}/configurations`."],
                ["Zone -> Zone -> Read", "Wajib", "Mengambil daftar zona domain aktif terotorisasi (`GET /zones?status=active`)."],
                ["Zone -> DNS -> Edit", "Wajib", "Membuat, memperbarui, dan menghapus record `CNAME` milik service (`<tunnel_id>.cfargotunnel.com`)."],
                ["User API Tokens / Account IAM / Workers", "Dilarang (422)", "Ditolak dengan kode `422 overprivileged_api_token` dan tidak pernah disimpan di SQLite."],
              ],
            },
          ],
        },
        {
          id: "anti-wipe-and-anti-hijack",
          heading: "Empat Pengaman Anti-Wipe & Anti-Hijack",
          blocks: [
            {
              type: "p",
              text: "Satu Cloudflare Tunnel sering melayani beberapa aplikasi berbeda di server Anda. MCP Studio menerapkan empat pengaman struktural agar proses sinkronisasi atau penghapusan workspace/proxy tidak pernah mengganggu aplikasi lain:",
            },
            {
              type: "ol",
              items: [
                "**Penandaan Kepemilikan DNS Ketat (Tanpa Auto-Adopt):** Setiap record DNS `CNAME` yang dibuat MCP Studio diberi tag `comment: \"managed-by:mcp-studio:<owner_type>:<owner_id>\"` (`<= 100` karakter). Record DNS atau rute ingress tanpa tag pemilik yang persis cocok—termasuk CNAME manual yang mengarah ke tunnel yang sama—diklasifikasikan sebagai `external` dan ditolak dengan `409 external_resource_protected`.",
                "**Penjaga Konfigurasi Anti-Wipe (`ensure_tunnel_config_safe_to_mutate`):** Sebelum mengirim `PUT .../configurations`, MCP Studio memastikan `GET .../configurations` mengembalikan array `config.ingress` yang valid apabila rute eksisting diharapkan. Jika Cloudflare mengembalikan `config: null` atau tidak terbaca, mutasi dibatalkan dengan `409 tunnel_config_unreadable`.",
                "**Penggabungan Shared-Ingress Aman:** Hanya memperbarui aturan ingress milik hostname target secara in-place sambil mempertahankan seluruh sibling hostname, aturan berbasis path, pengaturan tingkat atas (seperti `warp-routing`), dan catch-all wajib `{ \"service\": \"http_status:404\" }` di akhir array.",
                "**Gerbang Pembersihan Terverifikasi DNS:** Saat menghapus proxy atau membersihkan rute yatim, `PUT .../configurations` untuk menghapus aturan ingress **hanya** dijalankan setelah record DNS `CNAME` milik service tersebut benar-benar ditemukan dan dihapus terlebih dahulu (`dns_action == \"deleted\"`).",
              ],
            },
          ],
        },
        {
          id: "subdomain-loopback-and-cors",
          heading: "Allowlist Subdomain, Kunci Loopback & CORS per Workspace",
          blocks: [
            {
              type: "p",
              text: "Hostname publik disusun ketat sebagai `[subdomain satu label] . [zona terotorisasi]` (memblokir root apex `@`, wildcard `*`, titik bertingkat, serta label infrastruktur seperti `www`, `mail`, `smtp`, `ns1`–`ns4`). Klik **Save Remote Settings** atau **Sync to Cloudflare Now** otomatis mempropagasi `[subdomain].[domain]` ke **Hostname Settings** (tidak perlu mengetik ulang secara manual) dan menjalankan verifikasi DNS + `/health` (`POST .../tunnel/cloudflare/sync` mengembalikan `data.verify`). Target origin lokal dikunci pada lapisan API maupun SQLite `CHECK` khusus ke alamat loopback (`127.0.0.1`, `localhost`, `::1`).",
            },
            {
              type: "callout",
              variant: "tip",
              text: "Gunakan mode CORS `auto` pada workspace atau proxy agar klien MCP berbasis browser pada domain publik Anda otomatis menerima header `Access-Control-Allow-Origin`, `Vary: Origin`, dan `Mcp-Session-Id` tanpa membuka origin wildcard.",
            },
          ],
        },
        {
          id: "standalone-tunnel-hosts",
          heading: "Menu Global: Standalone Tunnel Host (`#tunnel-hosts`)",
          blocks: [
            {
              type: "p",
              text: "Gunakan menu global **Tunnel Host** di sidebar untuk mempublikasikan layanan loopback lokal tanpa terikat ke workspace maupun instance proxy. Setiap entri memakai ulang kredensial Cloudflare global, mewajibkan `origin_port` manual (`1..=65535`), mengunci `origin_host` ke loopback (`127.0.0.1`, `localhost`, `::1`, `[::1]`), dan memberi tag `comment: \"managed-by:mcp-studio:tunnel_host:<id>\"` pada record DNS `CNAME`.",
            },
            {
              type: "ul",
              items: [
                "**Inventaris Route Terfilter:** Default menampilkan **Tunnel Host only** (`?scope=tunnel_host`). Ubah dropdown ke **All (MCP Studio managed)** (`?scope=all_managed`) untuk meninjau route Tunnel Host, Workspace, dan Proxy secara bersamaan tanpa menampilkan route eksternal.",
                "**Pembersihan Yatim & Hapus Terverifikasi:** Menghapus Tunnel Host atau menekan **Check Orphans** hanya menghapus rule ingress setelah record DNS `CNAME` miliknya terverifikasi dan terhapus (`dns_action == \"deleted\"`).",
                "**Pengenalan Lintas Menu:** Inventaris route Workspace dan Proxy Hub mengenali entri Tunnel Host sebagai `MCP Studio (Tunnel Host: <label>)` dan menolak bentrokan subdomain dengan `409 external_resource_protected`.",
              ],
            },
          ],
        },
      ],
    },
    {
      slug: "agent-support-github-app",
      category: "Alur Kerja Agen",
      title: "Agent Support Bot & Pelaporan Issue GitHub (GitHub App)",
      lead: "Izinkan agen MCP yang terhubung membuat issue GitHub pada repositori terdaftar dengan identitas bot (<app-slug>[bot]) melalui tool agent_support.create_issue tanpa memakai token akun pribadi.",
      readTime: 5,
      updated: "2026-12-16",
      tags: ["agent-support", "github-app", "create_issue", "bot", "gh:write", "audit"],
      sections: [
        {
          id: "agent-support-overview",
          heading: "Mengapa Memakai Identitas Bot GitHub App",
          blocks: [
            {
              type: "p",
              text: "Saat agen AI menemukan bug atau kendala teknis, tool `agent_support.create_issue` membuka issue GitHub menggunakan identitas **GitHub App Installation** (`<app-slug>[bot]`), bukan akun pribadi pengembang. MCP Studio menandatangani JWT `RS256` berumur singkat (`<= 10 menit`), menukarkannya ke Installation Access Token yang di-cache di memori, serta menyimpan private key `.pem` dalam kondisi terenkripsi AEAD (`XChaCha20-Poly1305`).",
            },
            {
              type: "callout",
              variant: "tip",
              text: "Konfigurasikan GitHub App cukup sekali di **Global Settings -> Agent Support Bot** (`#settings`) agar seluruh workspace dapat berbagi integrasi bot yang sama tanpa menaruh kunci GitHub di dalam folder proyek.",
            },
          ],
        },
        {
          id: "github-app-installation-setup",
          heading: "Panduan Penyiapan GitHub App Installation & Dashboard",
          blocks: [
            {
              type: "ol",
              items: [
                "**Buat GitHub App:** Di GitHub, buka **Settings -> Developer settings -> GitHub Apps -> New GitHub App**, lalu beri izin **Repository permissions -> Issues: Read & write** (`Metadata: Read-only` otomatis ikut terpilih).",
                "**Buat Private Key (.pem):** Pada bagian **Private keys**, klik **Generate a private key** untuk mengunduh berkas `.pem` dan catat **App ID** aplikasi Anda.",
                "**Install ke Repositori Target:** Klik **Install App**, pilih **Only select repositories** (disarankan), pilih repositori target, lalu salin angka **Installation ID** dari URL instalasi (`/settings/installations/<id>`).",
                "**Simpan di MCP Studio:** Buka **Global Settings -> Agent Support Bot**, aktifkan checkbox tool, isi **App ID**, **Installation ID**, tempel **Private Key (.pem)**, daftar **Allowed Repositories** (`owner/repo`), tambahkan **Default Labels** bila perlu, lalu klik **Save Agent Support**.",
                "**Uji Koneksi:** Klik **Test Connection** untuk memverifikasi login bot (`<app-slug>[bot]`), akun instalasi, izin `issues:write`, dan penerbitan token instalasi sebelum memberi scope `gh:write` ke agen.",
              ],
            },
            {
              type: "callout",
              variant: "warning",
              text: "Private key `.pem` bersifat write-only: respons Control Plane (`GET /api/control/agent-support`) hanya mengembalikan `has_private_key` dan label bertopeng (`•••••••• (PEM configured)`), tidak pernah plaintext ataupun ciphertext kunci.",
            },
          ],
        },
        {
          id: "agent-support-create-issue-tool",
          heading: "Referensi MCP Tool: `agent_support.create_issue`",
          blocks: [
            {
              type: "p",
              text: "Pemanggil pada endpoint Workspace `/mcp` harus memiliki token Bearer atau grant OAuth 2.1 dengan scope `gh:write`, dan tool `agent_support.create_issue` harus diizinkan oleh kebijakan tool workspace. Pada instance **Standalone Proxy Hub** bermode **MCP Mode: Coordinated MCP** (`mcp_mode: \"coordinated\"`), pemanggil membutuhkan scope `gh:write` atau `agent_support:write` (atau passthrough lokal loopback) dan wajib menyertakan parameter `repo` secara eksplisit.",
            },
            {
              type: "table",
              headers: ["Parameter", "Tipe", "Wajib", "Deskripsi & Batasan"],
              rows: [
                ["`agent_name`", "string", "Ya", "Nama agen AI pelapor (mis. `Antigravity`). Satu baris, tanpa karakter kontrol, maks 100 karakter."],
                ["`agent_model`", "string", "Ya", "Identitas model agen pelapor (mis. `Gemini 4 Hydrogen`). Satu baris, tanpa karakter kontrol, maks 120 karakter."],
                ["`title`", "string", "Ya", "Judul issue satu baris yang ringkas. Tanpa karakter kontrol, maks 256 karakter."],
                ["`body`", "string", "Ya", "Isi laporan issue dalam format Markdown (maks 32 KiB). Blok metadata atribusi ditambahkan otomatis."],
                ["`repo`", "string", "Tidak", "Target `owner/repo`. Jika dikosongkan, otomatis membaca `git remote get-url origin` workspace aktif; wajib terdaftar di `allowed_repos`."],
                ["`labels`", "string[]", "Tidak", "Daftar label tambahan yang digabung (deduplikasi case-insensitive) dengan `default_labels` (maks 20 label, 50 byte/label)."],
                ["`session_id`", "string | null", "Tidak", "UUID sesi MCP persisten (bila memakai permintaan terikat sesi)."],
              ],
            },
            {
              type: "code",
              lang: "json",
              code: "{\n  \"jsonrpc\": \"2.0\",\n  \"id\": 1,\n  \"method\": \"tools/call\",\n  \"params\": {\n    \"name\": \"agent_support.create_issue\",\n    \"arguments\": {\n      \"agent_name\": \"Antigravity\",\n      \"agent_model\": \"Gemini 4 Hydrogen\",\n      \"repo\": \"five-zombie/mcp-stio\",\n      \"title\": \"Perbaiki retry backoff SSE saat tunnel timeout\",\n      \"body\": \"## Ringkasan\\nKoneksi ulang terhenti setelah jeda 30 detik.\\n\\n## Langkah Reproduksi\\n1. Jalankan tunnel workspace...\",\n      \"labels\": [\"bug\", \"tunnel\"]\n    }\n  }\n}",
            },
            {
              type: "p",
              text: "Jika berhasil, tool mengembalikan `{ repo, issue_number, html_url, author_login, labels }`, dengan `author_login` berupa `<app-slug>[bot]`.",
            },
          ],
        },
        {
          id: "agent-support-guardrails",
          heading: "Pengaman Keamanan, Rate Limit & Atribusi Otomatis",
          blocks: [
            {
              type: "ul",
              items: [
                "**Allowlist Repositori Ketat:** Permintaan ke repositori di luar `allowed_repos` (atau saat allowlist kosong) langsung ditolak dengan kode `repo_not_allowed`.",
                "**Rate Limit per Workspace:** Dibatasi maksimal **10 issue per jendela geser 5 menit** per workspace (`rate_limited` disertai `retry_after_ms`) untuk mencegah loop tak terkendali.",
                "**Blok Atribusi Otomatis:** MCP Studio menyisipkan blok metadata terstruktur (`Agent Name`, `Agent Model`, `Workspace`, dan `Timestamp` UTC) di bagian bawah setiap issue.",
                "**Audit Log Bebas Rahasia:** Pemanggilan sukses (`agent_support.create_issue`) maupun gagal (`agent_support.create_issue.failed`) dicatat ke tabel audit tanpa token atau private key.",
              ],
            },
          ],
        },
      ],
    },
    {
      slug: "commands-resources-and-ops",
      category: "Operasional",
      title: "Workspace Commands, Resource Governor & Operasional",
      lead: "Jalankan layanan proyek terkurasi dengan aman, batasi pemakaian RAM pada plafon 75%–80% dengan degradasi bertahap, pantau trace SSE langsung, dan lakukan backup atau replikasi state.",
      readTime: 6,
      updated: "2026-12-15",
      tags: ["commands", "resource-governor", "memori", "prometheus", "webhook", "backup"],
      sections: [
        {
          id: "workspace-commands",
          heading: "Workspace Commands Terkurasi Dashboard (cmd.*)",
          blocks: [
            {
              type: "p",
              text: "Binary shell bebas (`sh`, `bash`, `rm`, `git`) diblokir pada `job.start`. Sebagai gantinya, operator mendaftarkan perintah bernama (`service` atau `oneshot`) per workspace di tab **Commands**—misalnya `dev`, `test`, atau `clippy`—lalu memberi izin ke agen melalui scope `tools:job` + `cmd:<alias>`.",
            },
            {
              type: "ul",
              items: [
                "**Isolasi Process-Group:** Setiap perintah dijalankan dalam OS process group tersendiri (`pgid`) dengan pelucutan variabel lingkungan sensitif serta ring buffer output `VecDeque` terbatas `32 KiB`. Memanggil `cmd.kill` menghentikan seluruh pohon proses anak secara bersih sehingga tidak ada port yang tertahan.",
                "**Auto-Start saat Boot:** Perintah yang ditandai `auto_start` dan `enabled` otomatis dijalankan bersamaan dengan listener workspace terkait.",
              ],
            },
          ],
        },
        {
          id: "adaptive-resource-governor",
          heading: "Adaptive Resource Governor (Plafon RAM 75%–80%)",
          blocks: [
            {
              type: "p",
              text: "MCP Studio memantau `/proc/meminfo` (`MemAvailable`), Linux PSI (`/proc/pressure/{memory,cpu}`), `/proc/self/statm`, dan batas cgroup v2 secara berkala untuk menegakkan **soft ceiling 75%** dan **hard ceiling 80%** dari RAM efektif yang tersedia, sembari menjamin batas bawah kelangsungan hidup non-nol (`>= 32 MiB` RAM, `>= 2` worker interaktif).",
            },
            {
              type: "table",
              headers: ["Tingkat Tekanan", "Kondisi Pemicu", "Tindakan Pelepasan Kooperatif"],
              rows: [
                ["L0 — Normal", "RAM < 75% soft ceiling & PSI rendah", "Konkurensi worker penuh, cache SQLite normal (`8 MiB`), caching trace & baca penuh."],
                ["L1 — Tight", "RAM >= 75% atau tekanan memori/CPU ringan", "Mengeluarkan trace HTTP dingin/kedaluwarsa, entri read cache, dan cache ringkasan workspace."],
                ["L2 — Contention", "Tekanan berkelanjutan mendekati batas keras 80%", "Memindahkan buffer virtual dingin ke jurnal delta SSD, menjalankan `PRAGMA shrink_memory`, dan menurunkan worker latar belakang."],
                ["L3 — Survival Floor", "Berada pada atau di atas batas keras 80%", "Mencadangkan 15% kapasitas floor untuk jalur commit/release (`buffer.commit`, `ticket.release`, `cmd.kill`) dan mengembalikan `503` + `Retry-After` pada alokasi besar."],
              ],
            },
          ],
        },
        {
          id: "srp-by-default-gate",
          heading: "SRP-by-Default Enforcement Gate (FR-18)",
          blocks: [
            {
              type: "p",
              text: "MCP Studio menegakkan disiplin *Single Responsibility Principle* (SRP) dan *reuse-first* secara native di Rust berbasis analisis AST `tree-sitter` untuk 6 bahasa (Rust, TypeScript/TSX, JavaScript, Python, Go, GDScript) tanpa migrasi SQLite baru. Atur `workspace.gates.srp_gate` (`srp_gate_mode`) per workspace di **Workspace Settings** atau `mcp-studio.workspace.json` (`balanced` default, `strict`, `warn`, `off`).",
            },
            {
              type: "ul",
              items: [
                "**Hulu (`ticket.create`):** Memblokir file *grab-bag* generik (`utils.*`, `helpers.*`, `misc.*`, `common.*`, `shared.*`), mengevaluasi blast-radius terhadap `effort_estimate` serta cakupan multi-verb, dan otomatis menyisipkan `reuse_candidates` dari `workspace_symbols`.",
                "**Tengah (`buffer.patch` / `symbol.insert` / `symbol.replace`):** Menyisipkan `srp_hints` non-blocking termasuk peringatan duplikat AST, pertumbuhan flag parameter `bool`, dan `srp_file_size_advisory` produksi non-test (`soft_warn = 600`, `hard_warn = 1.000`, ratchet legacy `+50`).",
                "**Hilir (`buffer.commit`):** Memakai ulang parse tree syntax preflight serta LRU cache fingerprint terisolasi per workspace yang terhubung ke `ResourceGovernor` untuk menegakkan `srp_exact_duplicate`, `srp_same_name_duplicate`, dan *diff-only ratchet* `srp_god_function`. Waiver ter-scope (`srp_waivers`) wajib menyertakan alasan teknis konkret (`>= 20` karakter, `>= 3` token teknis), dicatat ke `audit_log` (`srp.waiver_applied`), dan tampil sebagai badge di Ticket Diff Inspector.",
                "**Emergency SRP Split (`FR-18.10`):** Worker tanpa `ticket.create` dapat mengajukan `ticket.request(ticket_type=\"refactor\")` yang terhubung ke `blocked_ticket_id`, menampilkan badge `SRP Split` beserta relasi `Blocks: <ticket_id>` di Task Board dan Diff Inspector.",
              ],
            },
          ],
        },
        {
          id: "versioning-and-self-update",
          heading: "Versioning, Breaking Change 3-Tier & CLI Self-Update (FR-20)",
          blocks: [
            {
              type: "p",
              text: "MCP Studio mengambil informasi versi langsung dari Git Tags dan rilis publik GitHub (`five-zombie/mcp-stio`) tanpa file manifest statis di repositori Git. Operator dapat memeriksa versi, diff lintas-versi, dan risiko breaking change melalui tab **Global Settings -> Updates & Versions** (cache memori terbatas TTL 15 menit) maupun perintah CLI `mcp-studio update`.",
            },
            {
              type: "table",
              headers: ["Tier", "Marker Baris 1 Release Body", "Aturan Default SemVer", "Gate CLI & Perlindungan Data"],
              rows: [
                ["`safe`", "`<!-- mcp-studio-update: safe -->`", "Patch (`0.2.5 -> 0.2.6` atau `1.2 -> 1.3`)", "Lanjut setelah verifikasi SHA-256 & smoke test `--help`; menyimpan `mcp-studio.prev`."],
                ["`minor-breaking`", "`<!-- mcp-studio-update: minor-breaking -->`", "Minor pada `0.x` (`0.2.x -> 0.3.x`)", "Berhenti dengan exit `10`; membuat snapshot WAL-safe `data_dir/backups/pre-update-*.db`; wajib `--allow-minor-breaking`."],
                ["`major-breaking`", "`<!-- mcp-studio-update: major-breaking -->`", "Major (`1.x -> 2.x`)", "Blokir keras exit `10` meski `--yes` dipakai; override (`--allow-major-breaking`) mengarsipkan `data_dir.bak-<old>`."],
              ],
            },
            {
              type: "code",
              lang: "bash",
              code: "# Daftar rilis non-draft (default limit 10, rentang valid 1..=100)\nmcp-studio update --list --limit 20 --page 1\n\n# Inspeksi diff commit, akumulasi tier tertinggi & gabungan Migration Notes\nmcp-studio update --diff-to v0.3.0 --files\n\n# Update dengan verifikasi checksum, smoke test & backup rollback\nmcp-studio update --version v0.3.0 --allow-minor-breaking\n\n# Kembalikan binary dari mcp-studio.prev\nmcp-studio update --rollback",
            },
          ],
        },
        {
          id: "observability-backup-replication",
          heading: "Telemetri Langsung, Webhook, Backup & Replikasi",
          blocks: [
            {
              type: "code",
              lang: "bash",
              code: "# Buat bundel backup terenkripsi (database + konfigurasi, terpisah dari master.key)\nmcp-studio --backup /var/backups/mcp-studio-2026-12-15.bundle\n\n# Ekspor delta replikasi lintas mesin terenkripsi\nmcp-studio --replication-export /tmp/studio-sync.delta\n\n# Tampilkan ringkasan status TUI headless melalui SSH\nmcp-studio --status",
            },
            {
              type: "p",
              text: "Log real-time, trace permintaan HTTP tertunda (dengan redaksi secret otomatis), metrik Prometheus (`/api/v1/metrics/prometheus`), serta webhook bertanda tangan HMAC-SHA256 (`workspace.error`, `ticket.frozen`, `ticket.emergency`, `quota.exceeded`) tersedia langsung pada halaman **Observability** dan **Global Settings**.",
            },
          ],
        },
      ],
    },
  ],
};
