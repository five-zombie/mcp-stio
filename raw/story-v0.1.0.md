Mantap. Kita tambahkan metrik operasional dan analitik transparan langsung ke dalam dokumen visi tersebut agar server **MCP Studio Code** tidak cuma pintar dalam manajemen agen, tapi juga punya *observability* (telemetri) yang tajam—mengingat pentingnya *metrics tracking* untuk debugging sistem multi-agent.

Berikut pembaruan pada file markdown **`mcp-studio-code-vision.md`** dengan tambahan **Tools Usage by Count**, **Execution Queue**, dan metrik telemetri penting lainnya:

```markdown
# MCP Studio Code: Vision, Goals, & Architectural Blueprint

Dokumen ini mencatat seluruh niat baik, cita-cita, dan cetak biru arsitektur untuk pengembangan **MCP Studio Code**—sebuah ekosistem server MCP built-in yang dirancang untuk kolaborasi multi-agent AI secara paralel pada proyek yang sama dengan efisiensi tingkat tinggi dan zero-conflict.

---

## 1. Core Vision & Unique Differentiators (Keunggulan Unik)
*   **Multi-Agent Swarm Collaboration:** Memungkinkan banyak agen AI (dari berbagai platform/client) untuk "mengeroyok" satu proyek secara bersamaan tanpa saling menginjak atau menimpa pekerjaan satu sama lain.
*   **Built-in Architecture (Zero External Proxy Dependencies):** Mengintegrasikan seluruh kebutuhan autentikasi, manajemen tiket, dan virtual editor langsung di dalam core runtime server, tanpa bergantung pada sidecar proxy eksternal seperti `mcp-auth-proxy`.
*   **Efficient by Default:** Hemat penggunaan token dan sumber daya sistem melalui pemisahan konteks semantik, payload minimalis, dan manajemen memori yang ketat.
*   **Dibangun dengan Zig:** Core runtime diimplementasikan menggunakan Zig demi kontrol memori eksplisit, latensi rendah tanpa garbage collector, dan performa native yang deterministik.
*   **Integrasi Opsional knl-view:** mcp-studio tidak meng-embed atau memelihara fitur graph knl-view. Jika `knl-view` tersedia di environment, mcp-studio memakainya untuk query simbol; jika tidak, mcp-studio tetap berjalan mandiri dengan tree-sitter.

---

## 2. Core Features & Architecture Design

### A. MCP Tiket (Distributed Agent Task Board)
*   **Native State Machine:** Sistem antrean tugas berbasis SQLite/Key-Value lokal di dalam server MCP.
*   **Atomic Task Claiming:** Agen memanggil tool untuk mengambil tiket secara atomik (`SELECT ... FOR UPDATE`), mencegah dua agen mengerjakan tugas yang identik.
*   **Dependency & Scope Locking:** Tiket terhubung dengan batasan file/modul, memastikan agen hanya fokus dan memiliki akses ke area kode yang menjadi tanggung jawabnya.

### B. Virtual Editor & File-Splitting (Zero-Conflict Editing)
*   **AST-Aware Slicing:** File besar tidak dibagi secara mentah berdasarkan baris, melainkan dipecah berdasarkan struktur logis atau AST (Abstract Syntax Tree) seperti fungsi, struct, atau modul.
*   **In-Memory Ephemeral Buffers:** Saat agen mengedit bagian kode, perubahan terjadi di virtual buffer terisolasi berbasis RAM, bukan langsung menulis file fisik di disk.
*   **Smart AST Stitcher (Merge Engine):** 
    *   Jika agen bekerja di blok AST yang berbeda, perubahan digabungkan secara otomatis (concat) ke trunk utama secara atomik.
    *   Jika terjadi bentrok di blok yang sama, server menolak commit dan meminta agen melakukan *re-base* berbasis diff delta.

### C. Built-in Authentication & Multi-Tenant Routing
*   **Native Token Verifier:** Validasi Bearer Token (JWT/PASETO) langsung pada handshake awal SSE/HTTP MCP.
*   **Scoped Permissions per Agent:** Pemetaan klaim token langsung ke ID agen dan tiket yang dipegang, memastikan keamanan akses tingkat fungsi/file.

### D. Ephemeral Copy-on-Write (CoW) Virtual Branching & Pre-flight
*   **Virtual Branching:** Memori-based branch ultra-ringan per tiket agen untuk eksperimen kode. Jika gagal, di-*drop* dalam milidetik tanpa meninggalkan sampah di repo fisik.
*   **In-Memory Sandboxed Linting:** Pengecekan syntax/compiler kilat secara otomatis begitu agen melakukan commit pada virtual buffer, memastikan hanya kode bersih yang masuk ke proyek utama.

### E. Bahasa Pemrograman & Runtime: Zig
*   **Zig sebagai Core Language:** Seluruh komponen server—mulai dari state machine tiket, virtual editor, hingga merge engine AST—ditulis dalam Zig untuk menghasilkan binary native yang ringan dan cepat.
*   **Manajemen Memori Eksplisit:** Memanfaatkan allocator dan arena per-tiket agar siklus hidup memori jelas, sehingga buffer virtual dapat dibuang seketika tanpa overhead garbage collector.
*   **Concurrency Deterministik:** Memanfaatkan thread dan struktur data efisien untuk melayani banyak agen secara paralel dengan latensi yang stabil.
*   **Interop C ABI:** Memudahkan integrasi dengan library native seperti SQLite, parser AST, dan komponen sistem lain tanpa lapisan FFI yang berat.

### F. MCP Tool Call Queue & Scheduler
*   **Antrean Terpusat:** Setiap pemanggilan tool MCP masuk ke satu antrean sebelum dieksekusi, sehingga tidak ada tool yang berjalan di luar kendali scheduler.
*   **Concurrency & Fairness:** Batas paralel global dan per-agen, dengan penjadwalan adil (round-robin/weighted) agar satu agen tidak memonopoli worker.
*   **Prioritas & Backpressure:** Operasi kritis (`claim_ticket`, `commit_virtual_buffer`) diprioritaskan; saat antrean penuh server memberi backpressure/penolakan eksplisit, bukan men-drop request diam-diam.
*   **Lifecycle & Timeout:** Status `queued → running → done | failed | timeout | cancelled`, dengan deadline per tool dan dukungan pembatalan.
*   **Idempotency & Ordering:** Setiap pemanggilan membawa idempotency key; mutasi file dijalankan berurutan lewat satu jalur commit agar tidak ada balapan.
*   **Isolasi Kegagalan:** Kegagalan satu tool tidak menggagalkan antrean; retry terbatas dan circuit breaker per tool.

---

## 3. Telemetry, Observability, & Analytics (Built-in Metrics)
Untuk memantau performa swarm agent secara *real-time* dan mendeteksi agen yang mengalami *infinite loop* atau salah sasaran, MCP Studio menyertakan modul metrik bawaan:

### A. Tools Usage by Count (`mcp_metrics_tools`)
*   **Tracking Frekuensi Pemanggilan:** Mencatat statistik berapa kali setiap tool MCP dipanggil (misalnya: `read_file`, `commit_virtual_buffer`, `claim_ticket`) secara global maupun per `agent_id`.
*   **Identifikasi Bottleneck:** Membantu mendeteksi apakah agen tertentu terlalu sering memanggil tool baca yang sama berulang-ulang (indikasi kehabisan konteks atau halusinasi).

### B. Execution Queue & Latency Tracking (`mcp_metrics_queue`)
*   **State Antrean Real-time:** Memonitor status antrean tugas (`pending`, `running`, `waiting_merge`, `failed`).
*   **Execution Time Profiling:** Mengukur durasi waktu eksekusi dari tiap *pre-flight check*, waktu tunggu *AST stitcher*, hingga latensi respons per agent.

### C. Agent Activity & Conflict Hotspots (`mcp_metrics_conflicts`)
*   **Collision Rate:** Melacak seberapa sering dua agen mencoba mengedit blok AST atau file yang sama secara bersamaan.
*   **Token & Delta Efficiency:** Mencatat ukuran patch (diff) rata-rata yang dikirimkan agen untuk mengukur efisiensi bandwidth dan token.

### D. Tool Call Queue Telemetry (`mcp_metrics_toolqueue`)
*   **Queue Depth & Wait Time:** Panjang antrean dan waktu tunggu per tool maupun per `agent_id`.
*   **Throughput & Saturation:** Jumlah tool yang selesai per detik, utilisasi worker, dan waktu antrean terlama sebagai indikator bottleneck.
*   **Failure Breakdown:** Rasio status `failed`, `timeout`, `cancelled`, dan jumlah retry per tool, sehingga antrean yang macet terlihat sebelum menjadi kegagalan global.

---

## 4. Niat Baik & Dampak Jangka Panjang
1.  **Menghilangkan Bottleneck AI Coding:** Mengatasi masalah klasik di mana agen AI sering merusak file satu sama lain karena bekerja secara sekuensial atau berebut file utuh.
2.  **Efisiensi Token Maksimal:** Memangkas pemborosan token LLM dengan mengirimkan hanya potongan AST yang relevan dengan tiket aktif (Smart Semantic Router).
3.  **Standar Baru Kolaborasi Agentic:** Menciptakan lingkungan kerja software engineering otonom yang rapi, terstruktur, transparan, dan siap pakai untuk skala produksi maupun proyek indie (seperti pengembangan engine dan game).

---

## 5. Integrasi Simbol: knl-view Opsional + Tree-sitter Fallback

**Keputusan arsitektur:** mcp-studio **tidak meng-embed knl-view** dan **tidak memelihara fitur graph knl-view**. Tracing, module trace, PRD, decision, roasted, change-decision, AnchorDB, dan SQLite bukan scope mcp-studio—itu tetap domain knl-view bila dipakai. Yang mcp-studio butuhkan hanyalah **informasi simbol** untuk mendukung pemahaman kode dan AST-aware slicing.

### A. Dua Sumber Simbol

*   **knl-view jika tersedia:** Saat membutuhkan query simbol, mcp-studio mendeteksi apakah `knl-view` ada (binary di PATH atau endpoint yang dikonfigurasi). Jika ada, mcp-studio mendelegasikan query ke knl-view dan mengonsumsi output JSON-nya. Tidak ada fork, tidak ada vendor, tidak ada dependency build.
*   **Tree-sitter sebagai fallback mandiri:** Jika `knl-view` tidak tersedia atau tidak bisa dihubungi, mcp-studio tetap berjalan penuh dengan mengekstrak simbol sendiri via tree-sitter (Zig grammar terlebih dahulu, bahasa lain dimuat on-demand).
*   **Adapter tipis:** Kedua sumber diakses lewat satu antarmuka internal `symbolSource` dengan dua implementasi—`knlview` dan `treesitter`—sehingga tool MCP dan pemanggil lain tidak perlu tahu sumbernya.

### B. Batasan

*   Output tree-sitter hanya untuk kebutuhan internal sesi: definisi simbol, posisi/rentang, dan batas AST—bukan graph persistence, bukan pengganti knl-view.
*   Tidak ada kegagalan keras saat knl-view tidak ada; fallback selalu tersedia.
*   Tidak menambahkan runtime Node.js, binary eksternal wajib, atau skema database baru untuk simbol.
*   Ketersediaan knl-view bersifat *best-effort*: jika hasilnya tidak lengkap, mcp-studio memakai fallback tree-sitter untuk simbol yang tidak ter-cover.

---

## 6. Agent Interface & Configuration

Permukaan konfigurasi untuk interaksi agen dan pembatasan penggunaan tool. Nilai-nilai ini menjadi input langsung bagi **Tool Call Queue** (2F) dan **Tool Call Queue Telemetry** (3D).

| Key | Nilai / Default | Fungsi |
| --- | --- | --- |
| `agent_interface` | `REPL` | Mode antarmuka agen; `REPL` sebagai default interaktif. |
| `agent_logs` | aktif | Mencatat aktivitas agen dan pemanggilan tool untuk audit/debug. |
| `line_ending` | `native` | Konvensi akhir baris saat menulis file: `lf`, `crlf`, atau `native`. |
| `trace_lsp_communication` | `false` | Tracing lalu lintas LSP; opt-in karena mahal dan berisik. |
| `trusted_dir_projects` | daftar | Direktori proyek yang dipercaya untuk operasi tulis/eksekusi. |
| `ignored_paths` | daftar | Path yang dikecualikan dari scanning, indexing, dan tracing simbol. |
| `registered_external_tool` | daftar | Tool eksternal yang terdaftar dan boleh dipanggil scheduler. |
| `symbol_info_budget` | batas | Budget maksimum informasi simbol yang dikirim per query. |
| `default_max_tool_answer_chars` | batas | Batas default panjang jawaban tool agar konteks tidak membengkak. |
| `mcp_timeout` | durasi | Timeout default pemanggilan MCP sebelum dianggap `timeout`. |

*   **Budaya aman:** `trace_lsp_communication` default `false`, dan hanya `trusted_dir_projects` yang boleh menerima operasi mutasi.
*   **Hemat konteks:** `symbol_info_budget` dan `default_max_tool_answer_chars` membatasi output di hulu, sebelum masuk ke queue dan telemetri.

---

## 7. Kebutuhan Kemampuan Inti

Daftar ini adalah kebutuhan produk yang ditulis independen—bukan salinan kode, konfigurasi, atau dokumentasi pihak lain. Fokus pada kapabilitas yang paling berdampak.

1.  **Editing berbasis simbol:** Perubahan diarahkan ke unit simbol (fungsi, struct, method), bukan nomor baris. Termasuk mengganti isi simbol serta menyisipkan kode sebelum/sesudahnya.
2.  **Keamanan berbasis referensi:** Sebelum rename atau hapus, sistem memeriksa seluruh referensi. Operasi destruktif ditolak bila simbol masih digunakan.
3.  **Komposisi operasi dalam satu permintaan:** Beberapa langkah dapat dijalankan sekaligus, dan hanya hasil akhir yang masuk konteks agen. Ini mengurangi jumlah tool call dan beban antrean.
4.  **Pengungkapan bertahap dan pembatasan output:** Daftar kemampuan tersedia di awal; detail diambil sesuai kebutuhan. Ukuran informasi simbol dan jawaban tool dibatasi agar konteks tetap ramping.
5.  **Memori proyek:** Catatan Markdown yang dapat dibaca manusia, dengan scope proyek dan global, referensi antar-catatan yang tetap konsisten, serta onboarding sekali per proyek untuk mencatat struktur, build, dan test.

---

## 8. Potensi sebagai MCP Proxy/Gateway

MCP Studio berpotensi menjadi **satu pintu masuk** untuk banyak server MCP, sehingga klien tidak perlu tahu topologi di belakangnya. Ini berbeda dari prinsip *zero external proxy dependency*: mcp-studio tidak membutuhkan proxy eksternal, tetapi dapat berperan sebagai gateway itu sendiri.

*   **Agregasi & routing:** Menggabungkan beberapa upstream MCP menjadi satu endpoint, dengan routing berdasarkan agen, tenant, tiket, atau scope.
*   **Auth & kebijakan di edge:** Verifikasi token, allowlist/denylist tool, pembatasan scope, dan redaksi secret sebelum request diteruskan ke upstream.
*   **Kontrol trafik:** Memanfaatkan Tool Call Queue untuk rate limit, prioritas, fairness, backpressure, dan kuota per agen maupun per upstream.
*   **Observability terpusat:** Metrik, log, dan audit trail per upstream—latensi, error rate, retry, dan volume pemanggilan tool.
*   **Resiliensi:** Timeout, retry terbatas, circuit breaker, health check, serta failover/fallback antar upstream.
*   **Kompatibilitas protokol:** Menjembatani stdio, SSE, dan HTTP/streamable, sekaligus menyeragamkan schema dan namespace tool.
*   **Efisiensi & isolasi:** Caching aman untuk panggilan read-only, idempotensi untuk mencegah efek ganda, dan batas akses per upstream/agen.

---

## 9. Multi-Port, Multi-Project

Satu instance mcp-studio dapat membuka **lebih dari satu port**, masing-masing terikat ke proyek dan identitas yang berbeda.

*   **Banyak listener dalam satu proses:** Setiap listener memiliki `port`, `host`, dan `project path` sendiri; default tetap satu listener agar kompatibel.
*   **Konfigurasi per listener:** Title/branding, token dan scope auth, daftar upstream, batas queue, backend simbol, serta `ignored_paths` ditentukan terpisah per listener.
*   **Isolasi state:** Antrean, metrik, memori, virtual buffer, dan direktori tepercaya per listener tidak saling bocor.
*   **Identitas jelas:** Endpoint root/health menampilkan title dan proyek aktif, sehingga klien tahu sedang terhubung ke proyek mana.
*   **Lifecycle mandiri:** Start/stop/reload per listener; port bentrok terdeteksi dan dapat fallback ke port bebas.
*   **Operasional:** Health check, log, dan audit per listener; dashboard dapat menampilkan seluruh listener beserta statusnya.

---

## 10. GUI & Dashboard

*   **Web dashboard lokal:** GUI utama berupa web app yang disajikan langsung oleh server Zig. Aset di-embed ke dalam binary, jadi tidak ada runtime Node.js dan tidak ada CDN.
*   **Frontend ringan:** HTML/CSS/JS dengan komponen ringan (vanilla/Web Components atau Preact). Build dilakukan saat kompilasi; hasil akhirnya aset statis.
*   **Live update:** Metrik, antrean, dan log diperbarui lewat SSE/WebSocket, dengan polling sebagai fallback.
*   **Halaman inti:** Queue & tool calls, telemetry, logs, listeners/projects, konfigurasi, serta status upstream.
*   **TUI opsional:** Untuk lingkungan headless/SSH tanpa browser.
*   **Desktop opsional:** Pembungkus webview bila suatu saat dibutuhkan aplikasi native, tanpa mengubah inti server.

```
