# Dashboard Control Plane

- **Status:** Draft
- **PRD:** FR-9, FR-11, FR-14
- **Fase:** 4 (control plane), 5 (tunnel/CORS)
- **Terkait:** `tunnel-domain.md`, `workspaces.md`

Dashboard adalah **control plane**: tempat membuat akun, membuat workspace, dan mengoperasikan listener tanpa mengedit file. Data plane (listener MCP) tetap berjalan terpisah.

## Pemisahan control plane & data plane

- Dashboard berjalan pada port sendiri (default `127.0.0.1:8787`).
- Listener MCP per workspace berjalan pada port masing-masing.
- Cookie sesi dashboard tidak pernah dikirim ke listener MCP.
- Control plane boleh dimatikan; listener yang sudah berjalan tetap melayani.
- Semua aksi control plane masuk audit log.

## Halaman inti

| Halaman | Isi |
| --- | --- |
| **Setup** | Hanya saat first-run: buat akun pertama. |
| **Login** | Username/password; OAuth opsional, hanya untuk akun tunggal yang sudah terdaftar. Tidak ada tombol daftar via OAuth. |
| **Overview** | Semua workspace, status, port, health, quick actions. |
| **Workspace detail** | Config, auth, header, upstream connections, public access, logs, metrics, tools, danger zone. |
| **Create workspace** | Wizard direktori → title → port → auth → upstream → public access → review. |
| **Settings** | Instance (read-only dari file/env), keamanan, backup, versi. |
| **Audit** | Riwayat aksi dashboard. |
| **System** | Disk, database, port, versi, diagnostik. |

## Kontrol operasional

- **Start / Stop / Restart / Reload** per workspace, dengan progres dan hasil.
- **Set port:** tampilkan status bebas/bentrok; fallback opsional.
- **Title MCP:** nama, versi, dan instruksi `initialize`.
- **Header editor:**
  - response headers,
  - required inbound headers,
  - CORS,
  - upstream headers (per connection profile).
- **Auth:** pilih bearer/oauth; buat, rotasi, dan cabut token.
- **Koneksi upstream:** tambah connection profile (nama, URL, transport, auth mode, header), uji koneksi, dan aktifkan/nonaktifkan.
- **Akun:** satu akun lokal; halaman pengaturan menautkan identitas OAuth ke akun tersebut; tidak ada auto-create dari login dan tidak ada akun tambahan.
- **Public access (tunnel):** provider, hostname, public URL, start/stop, verifikasi domain, status health.
- **CORS editor:** mode, origin, method, header, expose header, credentials, max-age.
- **Ignored paths & symbol source.**
- **Auto-start** dan **maintenance/read-only mode.**
- **Clone workspace:** duplikasi config dengan slug/port baru; token dan secret tidak ikut.
- **Delete workspace** dengan konfirmasi ketik nama.

## Header editor

- Validasi nama header dan nilai (tanpa CR/LF).
- Blokir header terlarang: `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, dan hop-by-hop lain.
- Tandai header sensitif sebagai secret; nilai dimasker dan diredaksi di log.
- Pratinjau efek header pada respons/request sebelum disimpan.
- Perubahan header tertentu butuh restart; tampilkan badge.
- Untuk upstream, header disimpan per connection profile dan dapat memuat `Authorization: Bearer ...`.
- Nilai secret hanya dapat diganti, tidak dapat dibaca kembali setelah disimpan.

## Koneksi upstream

- Form connection: nama, URL, transport (`streamable`/`sse`), auth mode, header, timeout, dan health path.
- Tombol **Test connection** menjalankan `initialize` + `tools/list` dan menampilkan latensi/error.
- Header sensitif disimpan terenkripsi dan dimasker; tidak pernah dikirim ke browser setelah disimpan.
- URL divalidasi: hanya `http`/`https`, blokir alamat link-local/metadata, dan batasi redirect.
- Connection profile bersifat per workspace pada MVP; pemakaian ulang antar workspace dilakukan lewat clone workspace atau export/import tanpa secret.
- Namespace tool tetap unik per proxy.
- Export/import connection profile tidak menyertakan secret.

## Public access (tunnel & domain)

- Panel per workspace/proxy: provider (`none`/`cloudflare`/`generic`/`external`), satu hostname aktif, public URL, status.
- Start/stop/restart tunnel tanpa menghentikan listener; reconnect dengan status `degraded`.
- Instruksi DNS sesuai provider; tombol **Verify domain** menampilkan `pending`/`active`/`mismatch`.
- Tombol **Test public endpoint** memanggil health publik dan menampilkan latensi.
- Peringatan keras bila workspace `auth: none` akan diekspos publik.
- CORS `auto` mengizinkan `public_url`; UI menampilkan origin efektif.
- Pratinjau preflight: origin + method + header yang diminta vs diizinkan.
- Token tunnel hanya dimasukkan sekali; setelah disimpan ditampilkan termasker.
- Control plane tidak ikut terekspos kecuali diaktifkan eksplisit dengan domain terpisah.

## Diagnostik & self-test

- Cek port bebas, direktori ada dan dapat ditulis, git terdeteksi, grammar tersedia.
- Setelah start: handshake MCP internal dan laporan latensi.
- Tombol **Test connection** yang menampilkan hasil `initialize` dan tool list.
- Tampilkan error terakhir dan saran perbaikan.

## Koneksi klien

- Generate snippet konfigurasi klien untuk HTTP/streamable dan HTTP+SSE.
- Tampilkan endpoint, nama tool, dan status auth.
- Sertakan contoh `Authorization: Bearer ...` dan catatan OAuth + PKCE untuk klien yang mendukung.
- Tombol salin; tidak pernah menampilkan token penuh setelah dibuat.

## Live update

- SSE untuk status, queue, metrik, dan log.
- Polling sebagai fallback bila koneksi live gagal.
- WebSocket tidak dipakai pada MVP; masuk backlog bila SSE tidak cukup.
- Log dapat difilter per workspace/level dan diunduh.

## Ide tambahan

### Masuk MVP

1. **Setup token dari console:** mencegah orang lain menyelesaikan setup akun pertama.
2. **Port auto-assign:** pilih port bebas dan tampilkan aktual.
3. **Graceful drain saat stop:** tidak memutus request yang sedang berjalan.
4. **Token show-once + rotate + last-used:** keamanan dan audit.
5. **Export/import workspace tanpa secret:** memindahkan konfigurasi antar mesin.
6. **Self-test setelah start:** memastikan workspace benar-benar siap.
7. **Audit aksi dashboard:** siapa mengubah apa dan kapan.
8. **Password reset via CLI:** pemulihan tanpa email.
9. **Logout semua sesi:** mencabut sesi yang mencurigakan.
10. **Maintenance/read-only toggle:** menghentikan mutasi saat perawatan.
11. **Snippet konfigurasi klien:** mempercepat onboarding.
12. **CLI parity:** semua aksi dashboard dapat dilakukan headless.
13. **Domain → CORS otomatis:** menambah `public_url` ke origin yang diizinkan tanpa edit manual.
14. **Pratinjau preflight CORS:** melihat hasil `OPTIONS` sebelum menyimpan.
15. **Test public endpoint:** memastikan domain benar-benar sampai ke listener.
16. **Peringatan auth `none` + publik:** mencegah ekspos tanpa autentikasi.
17. **Tunnel health terpisah:** `degraded` saat listener mati, bukan `running` palsu.

### Later

- TOTP MFA untuk akun tunggal.
- Template workspace (blank, proxy, read-only, multi-agent).
- WebSocket untuk live update.
- Multi-domain per workspace dan riwayat domain.
- Backup/restore database dan konfigurasi.
- Export metrik ke Prometheus.
- Webhook/notifikasi saat workspace error.
- TLS/ACME atau panduan reverse proxy.
- Analitik pemakaian dan biaya per workspace.
- Deteksi otomatis bahasa/package manager saat memilih direktori.
- Sinkronisasi config-as-code dengan repo.

## Aturan & edge case

- Aksi mutasi tanpa CSRF token ditolak.
- Aksi pada workspace yang sedang transisi mengembalikan status `busy`.
- Perubahan port saat running menawarkan restart, bukan memaksa.
- Menutup browser tidak menghentikan workspace.
- Control plane tidak pernah mengeksekusi tool MCP.
- OAuth dashboard tanpa akun terdaftar ditolak; UI tidak menawarkan registrasi.
- Callback OAuth di port workspace ditolak.
- Ubah port listener saat tunnel aktif → tawarkan restart tunnel.
- DNS belum propagasi → status `pending`, bukan error keras.
- Tunnel hidup tetapi listener mati → tampilkan `degraded` dan alasan.
- CORS `custom` tanpa `public_url` di origin → tampilkan peringatan.
- Error ditampilkan dengan tindakan yang bisa dilakukan, bukan stack trace mentah.

## Acceptance criteria

- [ ] First-run hanya menampilkan setup; setelah akun ada, setup tertutup.
- [ ] Workspace dapat dibuat, di-start, di-stop, dan di-restart dari dashboard.
- [ ] Port, title MCP, dan header dapat diubah dan diterapkan.
- [ ] Bearer/OAuth dapat dipilih per workspace.
- [ ] Connection profile upstream (URL + header/Bearer) dapat dibuat, diuji, dan dipakai proxy.
- [ ] Login OAuth dashboard hanya untuk akun terdaftar; tidak ada auto-provisioning dan tidak ada akun kedua.
- [ ] Callback OAuth hanya di control plane.
- [ ] Workspace/proxy dapat dihubungkan ke domain publik dan CORS bekerja.
- [ ] Tunnel dapat di-start/stop/restart dan status health akurat.
- [ ] Workspace `auth: none` tidak dapat diekspos publik dari UI.
- [ ] Diagnostik dan self-test menampilkan hasil yang jelas, termasuk OAuth metadata.
- [ ] Audit log mencatat aksi dan aktor.
- [ ] Aset dashboard ter-embed; tanpa CDN.
- [ ] Control plane dapat dimatikan tanpa menghentikan listener.

## Telemetri

- Latensi aksi control plane dan tingkat keberhasilan.
- Jumlah workspace per status.
- Error start/stop dan alasan.
- Login sukses/gagal dan rate-limit hits.
- Status tunnel, reconnect, dan latensi health publik.
- Preflight CORS allow/deny per origin.
