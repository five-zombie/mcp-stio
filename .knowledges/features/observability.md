# Observability

- **Status:** Draft
- **PRD:** FR-6
- **Fase:** 4 (dasar di Fase 1)

Visibilitas real-time atas queue, tool, konflik, dan upstream agar masalah terdeteksi sebelum menjadi kegagalan global.

## Metrik

### Tool usage

- Frekuensi pemanggilan per tool, global dan per `agent_id`.
- Deteksi agen yang berulang memanggil tool baca yang sama (indikasi kehabisan konteks/halusinasi).

### Queue & latensi

- Tampilan antrean (turunan, bukan state persisten): `pending`, `running`, `waiting_merge`, `completed`, `failed`.
- State eksekusi tool yang dipersistenkan tetap: `queued`, `running`, `succeeded`, `failed`, `timed_out`, `cancelled`, `expired`.
- Durasi preflight, waktu tunggu stitcher, dan latensi respons per agen.
- Kedalaman antrean, throughput, utilisasi worker, wait time terpanjang.

### Konflik

- Collision rate: dua agen menyentuh blok/file yang sama.
- Ukuran delta/patch rata-rata untuk mengukur efisiensi bandwidth dan token.

### Tool queue telemetry

- Queue depth dan wait time per tool/agen.
- Throughput, saturasi worker, dan waktu tunggu terpanjang.
- Rincian `failed`, `timed_out`, `cancelled`, `expired`, dan retry per tool.

### Control plane

- Status workspace: `stopped`, `starting`, `running`, `stopping`, `degraded`, `error`.
- Latensi dan tingkat keberhasilan aksi start/stop/restart/reload.
- Port preferred vs aktual dan jumlah fallback.
- Login sukses/gagal, rate-limit hits, dan jumlah sesi aktif.
- Aksi konfigurasi (port, header, auth) beserta aktor dari audit log.

### Public ingress

- Status tunnel per workspace/proxy: `stopped`, `starting`, `running`, `degraded`, `error`.
- Jumlah reconnect dan latensi health publik.
- Preflight CORS: jumlah allow/deny per origin dan latensi.
- Request publik yang ditolak auth/CORS.
- Status DNS: `pending`, `active`, `mismatch`, `error`.

## Prinsip

- Metrik tidak memuat secret atau isi file.
- Agregasi murah di hot path; perhitungan berat dilakukan asinkron.
- Setiap metrik punya definisi dan satuan yang jelas.
- Data mentah dipangkas berkala; agregat disimpan lebih lama.

## Penyajian

- Endpoint metrik per listener.
- Web dashboard dengan SSE; polling sebagai fallback. WebSocket tidak dipakai pada MVP.
- TUI opsional untuk headless/SSH.
- Audit trail terpisah dari metrik performa.

## Acceptance criteria

- [ ] Metrik queue/tool/konflik akurat dibanding log sumber.
- [ ] Metrik control plane (start/stop/port/auth) tersedia per workspace.
- [ ] Metrik tunnel, domain, dan CORS tersedia per workspace/proxy.
- [ ] Dashboard memperbarui data < 1 detik.
- [ ] Tidak ada secret di metrik, log, atau UI.
- [ ] Metrik tetap tersedia saat sebagian upstream gagal.
- [ ] Definisi metrik terdokumentasi.

## Telemetri metrik

- Tingkat kehilangan sampel.
- Latensi penulisan metrik.
- Ukuran penyimpanan dan retensi.
