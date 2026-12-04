# Proxy / Gateway

- **Status:** Draft
- **PRD:** FR-7, FR-14
- **Fase:** 6
- **Terkait:** `tunnel-domain.md`

Kemampuan menjadi satu pintu masuk untuk banyak server MCP. Berbeda dari prinsip *zero external proxy dependency*: MCP Studio tidak membutuhkan proxy eksternal, tetapi dapat **menjadi** gateway itu sendiri.

## Perilaku

- **Agregasi & routing:** menggabungkan beberapa upstream menjadi satu endpoint; routing berdasarkan agen, workspace, tiket, atau scope.
- **Auth & kebijakan di edge:** verifikasi token, allowlist/denylist tool, batas scope, dan redaksi secret.
- **Kontrol trafik:** memakai queue untuk rate limit, prioritas, fairness, backpressure, dan kuota per agen/upstream.
- **Observability terpusat:** metrik, log, dan audit per upstream—latensi, error rate, retry, volume.
- **Resiliensi:** timeout, retry terbatas, circuit breaker, health check, failover/fallback.
- **Connection profile:** setiap upstream punya nama, URL, transport, auth mode, header, timeout, dan health check yang diatur dari dashboard. Pada MVP profile bersifat per workspace; reuse lewat clone/export-import.
- **Header & Bearer:** header koneksi (termasuk `Authorization: Bearer ...`) disimpan terenkripsi, dimasker, dan dapat diuji sebelum dipakai.
- **Kompatibilitas protokol:** menjembatani HTTP/streamable dan HTTP+SSE; schema dan namespace diseragamkan. stdio tidak didukung.
- **Efisiensi & isolasi:** cache aman untuk read-only, idempotensi, batas akses per upstream/agen.
- **Public ingress:** proxy dapat diekspos ke satu domain aktif lewat tunnel, dengan CORS yang dikonfigurasi terpisah dari workspace.

## Aturan & edge case

- Upstream tak terdaftar ditolak (deny by default).
- Namespace tool mencegah bentrok antar upstream.
- Upstream mati tidak boleh menjatuhkan gateway; request dialihkan atau gagal dengan jelas.
- Retry tidak boleh menggandakan efek mutasi tanpa idempotency key.
- Cache hanya untuk panggilan read-only dan dapat di-invalidasi.
- Secret upstream tidak bocor ke klien atau log.
- URL upstream hanya `http`/`https`; alamat link-local/metadata diblokir dan redirect dibatasi.
- Kredensial upstream tidak diteruskan ke host lain saat redirect.
- Connection profile tanpa secret dapat diekspor/diimpor; secret harus diisi ulang.
- Proxy publik tanpa auth tetap ditolak meski CORS mengizinkan origin.
- Domain proxy tidak boleh bertabrakan dengan domain workspace.

## Acceptance criteria

- [ ] Klien memakai satu endpoint untuk dua upstream atau lebih.
- [ ] Connection profile dengan URL + header/Bearer dapat dibuat, diuji, dan dipakai.
- [ ] Failover bekerja saat satu upstream tidak sehat.
- [ ] Namespace tool konsisten dan tidak bentrok.
- [ ] Policy edge menolak tool/path yang tidak diizinkan.
- [ ] Retry tidak menggandakan mutasi.
- [ ] Upstream ke alamat metadata/link-local ditolak.
- [ ] Metrik per upstream tersedia.
- [ ] Proxy dapat diakses lewat domain publik dengan CORS yang benar.

## Telemetri

- Latensi dan error rate per upstream.
- Jumlah retry, circuit breaker open, dan failover.
- Cache hit/miss dan tingkat invalidasi.
- Volume tool per upstream/agen.
