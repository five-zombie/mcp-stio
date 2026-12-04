# Workspaces

- **Status:** Draft
- **PRD:** FR-8, FR-13, FR-14
- **Fase:** 3 (model + SQLite), 5 (tunnel/CORS), 7 (multi-port penuh)
- **Terkait:** `tunnel-domain.md`

Workspace adalah unit terkecil yang dikelola dashboard: satu proyek, satu endpoint MCP, satu set konfigurasi. Semua proyek dijalankan sebagai workspace yang terisolasi.

## Definisi

| Aspek | Isi |
| --- | --- |
| **Identitas** | `id`, `slug` unik, `title`, `description`. |
| **Proyek** | `project_dir` absolut, harus berada di `trusted_dir_projects`. |
| **Listener** | `host`, preferred `port`, fallback, status runtime. |
| **MCP** | `mcp_name`, `mcp_version`, `mcp_instructions` untuk `initialize`. |
| **Auth** | `bearer`, `oauth`, atau `none` (loopback). |
| **Kebijakan** | `ignored_paths`, queue limits, symbol source, header, CORS. |
| **Public access** | Tunnel opsional, hostname/domain, public URL, status. |
| **Lifecycle** | `auto_start`, status, port aktual, error terakhir. |

## Alur pembuatan

1. Buka wizard dari dashboard.
2. Pilih direktori proyek (file picker atau input path).
3. Isi title dan slug (slug diturunkan otomatis, dapat diubah).
4. Pilih port; tampilkan status ketersediaan.
5. Pilih mode auth: bearer (buat token) atau OAuth (isi issuer/audience/scope).
6. Atur header opsional, CORS, dan `ignored_paths`.
7. Opsional: aktifkan public access (provider tunnel + hostname); auth `none` ditolak untuk publik.
8. Review, lalu **Create**.
9. Workspace tersimpan sebagai `stopped`; pengguna dapat langsung **Start**.

## Lifecycle

```
created → stopped → starting → running → stopping → stopped
                       │                     │
                       └── error ◀───────────┘
```

- **Start:** validasi direktori/port, buka listener, jalankan self-test.
- **Stop:** berhenti menerima koneksi baru, drain request aktif, tutup listener.
- **Restart:** stop graceful + start dengan konfigurasi terbaru.
- **Reload:** terapkan perubahan aman tanpa memutus koneksi bila memungkinkan.
- **Delete:** hentikan listener, hapus data workspace; direktori proyek tidak dihapus.

## Port

- Setiap workspace menyimpan **preferred port**.
- Bila bentrok dan `port_fallback` aktif, pilih port bebas dan tampilkan port aktual.
- Port aktual selalu ditampilkan di dashboard; konfigurasi tetap menyimpan preferred port.
- Perubahan port memerlukan restart workspace.
- Binding default `127.0.0.1`; membuka ke jaringan harus eksplisit.

## Public access

- Tunnel bersifat opsional per workspace; default `none`.
- Satu domain aktif per workspace dipetakan ke satu listener/port; domain kedua ditolak pada MVP.
- `public_url` menjadi origin CORS `auto` untuk workspace tersebut; `auto` efektif `off` bila `public_url` kosong.
- Workspace dengan auth `none` tidak boleh memakai tunnel.
- Tunnel boleh hidup tanpa listener, tetapi statusnya `degraded` dan request publik gagal jelas.
- Perubahan port listener memerlukan restart tunnel.
- Domain dan status DNS disimpan per workspace (`pending`/`active`/`mismatch`/`error`).
- Control plane tetap di port sendiri; tidak ikut domain workspace.

## Isolasi

- Queue, metrik, buffer, sesi, dan token terikat `workspace_id`.
- Tidak ada query lintas workspace tanpa izin eksplisit.
- Kegagalan satu workspace tidak menghentikan workspace lain.
- Direktori proyek yang sama boleh dipakai lebih dari satu workspace, tetapi dashboard wajib menampilkan peringatan konflik tulis; tidak ada penggabungan otomatis antar workspace.
- **Satu agen, satu workspace untuk menulis** (D21): agen tidak berbagi satu workspace untuk mutasi.
- Akses lintas workspace hanya **read-only pada file tertentu** lewat tool terbatas (grep, simbol, preview) untuk kebutuhan seperti membuat adaptor; selalu tercatat di audit dan tidak pernah membuka state/queue/buffer/secret workspace lain.
- Tulis lintas workspace tidak pernah tersedia.

## Clone, export, import

- **Clone:** menduplikasi konfigurasi dengan slug dan port baru; token/secret tidak ikut.
- **Export:** JSON konfigurasi tanpa secret, aman untuk version control.
- **Import:** validasi path, port, dan auth sebelum membuat workspace.

## Aturan & edge case

- Slug duplikat ditolak.
- Direktori tidak ada/tidak dapat ditulis → workspace tidak dapat start.
- Port di bawah 1024 atau sudah dipakai → error jelas atau fallback.
- `project_dir` di luar trusted dirs → create/start ditolak.
- Menghapus workspace tidak menghapus kode pengguna.
- Dua workspace pada direktori yang sama diberi peringatan konflik.
- Hostname publik ganda ditolak; satu hostname hanya untuk satu target.
- Workspace publik tanpa auth ditolak sebelum tunnel di-start.
- DNS belum aktif bukan alasan menghapus workspace; status tetap `pending`.

## Acceptance criteria

- [ ] Workspace dibuat dari wizard dengan direktori, title, port, dan auth.
- [ ] Start/stop/restart bekerja independen per workspace.
- [ ] Port bentrok terdeteksi dan fallback bekerja bila diaktifkan.
- [ ] State workspace terisolasi.
- [ ] Export/import tidak membocorkan secret.
- [ ] Delete tidak menghapus direktori proyek.
- [ ] Port dan title MCP tampil benar di `initialize` dan dashboard.
- [ ] Workspace dapat dipetakan ke domain publik dengan CORS yang benar.
- [ ] Workspace publik tanpa auth ditolak.

## Telemetri

- Status dan uptime per workspace.
- Port preferred vs aktual, jumlah fallback.
- Error start/stop dan alasan.
- Jumlah workspace aktif.
- Status tunnel/domain per workspace dan jumlah reconnect.
