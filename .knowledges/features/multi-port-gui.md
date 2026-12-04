# Multi-Port & GUI

- **Status:** Draft
- **PRD:** FR-8, FR-9, FR-14
- **Fase:** 4 (dashboard), 5 (public ingress), 7 (multi-port penuh)
- **Terkait:** `workspaces.md`, `dashboard-control-plane.md`, `tunnel-domain.md`

Satu instance dapat melayani beberapa workspace pada port berbeda, dengan dashboard sebagai control plane.

## Multi-port, multi-workspace

- **Banyak listener dalam satu proses:** setiap workspace punya `port`, `host`, dan `project_dir` sendiri.
- **Konfigurasi per workspace:** title MCP, auth, upstream, batas queue, backend simbol, `ignored_paths`, header.
- **Isolasi state:** antrean, metrik, memori, virtual buffer, sesi, dan trusted dirs tidak saling bocor.
- **Identitas jelas:** endpoint root/health menampilkan title dan proyek aktif.
- **Lifecycle mandiri:** start/stop/restart/reload per workspace; port bentrok terdeteksi dan dapat fallback.
- **Operasional:** health check, log, dan audit per workspace; dashboard menampilkan seluruh workspace.
- **Public ingress opsional:** setiap workspace/proxy dapat dipetakan ke domain sendiri lewat tunnel, dengan CORS yang sesuai.

### Edge case

- Port bentrok: workspace gagal start dengan pesan jelas atau memilih port bebas sesuai kebijakan.
- Reload satu workspace tidak menghentikan workspace lain.
- Direktori proyek yang sama boleh dipakai dua workspace, tetapi wajib diberi peringatan konflik tulis.
- Kegagalan storage satu workspace terisolasi.
- Domain publik terpasang ke port yang salah → status `mismatch`; verifikasi domain menampilkan target aktual.
- Control plane dan workspace tidak berbagi domain/port tanpa konfigurasi eksplisit.

## GUI & dashboard

- **Control plane terpisah:** dashboard berjalan pada port sendiri (default `127.0.0.1:8787`), bukan pada listener MCP.
- **Web dashboard lokal:** disajikan server; aset di-embed ke binary.
- **Tanpa runtime Node.js, tanpa CDN.**
- **Frontend ringan:** HTML/CSS/JS (vanilla/Web Components atau Preact); build saat kompilasi.
- **Live update:** SSE, polling sebagai fallback; WebSocket ditunda ke backlog.
- **Halaman inti:** overview workspace, create wizard, queue & tool calls, telemetry, logs, auth, header, config, upstream.
- **TUI opsional:** untuk headless/SSH.
- **Desktop opsional:** pembungkus webview; inti server tidak berubah.

## Acceptance criteria

- [ ] Dua workspace pada dua port berjalan dengan state terisolasi.
- [ ] Satu workspace gagal tanpa menjatuhkan workspace lain.
- [ ] Health/root menampilkan title dan proyek yang benar.
- [ ] Dashboard dapat menampilkan dan mengontrol semua workspace.
- [ ] Control plane berjalan di port terpisah dan dapat dimatikan tanpa menghentikan listener.
- [ ] Aset dashboard ter-embed; tidak ada request ke CDN.
- [ ] Live update bekerja; polling menjadi fallback.
- [ ] Workspace dapat diekspos ke domain publik dengan CORS yang benar.
- [ ] Control plane tidak ikut terekspos kecuali diaktifkan eksplisit.

## Telemetri

- Status dan uptime per workspace.
- Port preferred vs aktual, proyek, dan versi.
- Error start/reload dan konflik port.
