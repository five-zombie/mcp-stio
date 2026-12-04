# Tool Call Queue

- **Status:** Draft
- **PRD:** FR-3, FR-5, FR-6
- **Fase:** 1

Antrean terpusat yang memastikan setiap pemanggilan tool dieksekusi dengan adil, aman, dan teramati.

## Masalah

Tanpa antrean, satu agen dapat memonopoli worker, tool berjalan di luar kendali, dan kegagalan sulit dilacak.

## Perilaku

- Semua pemanggilan tool masuk antrean sebelum eksekusi.
- Queue berjalan in-memory pada MVP; riwayat dan idempotensi disimpan di SQLite (`tool_calls`), bukan sebagai durable replay queue.
- Batas paralel global dan per-agen; penjadwalan round-robin/weighted.
- Prioritas untuk operasi kritis seperti klaim tiket dan commit buffer.
- Antrean penuh menghasilkan backpressure eksplisit, bukan drop diam-diam.
- Siklus hidup: `queued → running → succeeded | failed | timed_out | cancelled`; `expired` bila deadline lewat sebelum `running`.
- Idempotency key mencegah efek ganda.
- Mutasi dijalankan berurutan lewat satu jalur commit.
- Retry terbatas dan circuit breaker per tool.

## Antarmuka (indikatif)

| Operasi | Deskripsi |
| --- | --- |
| `queue.enqueue` | Memasukkan request dengan prioritas, deadline, idempotency key. |
| `queue.status` | Status request berdasarkan id. |
| `queue.cancel` | Membatalkan request yang belum selesai. |
| `queue.stats` | Kedalaman, throughput, wait time, kegagalan. |

## Aturan & edge case

- Tool tak terdaftar ditolak saat admission.
- Request yang melewati deadline saat masih `queued` berstatus `expired`; yang melewati deadline saat `running` berstatus `timed_out`.
- Cancel setelah `running` menerima sinyal; worker memeriksa di titik aman.
- Retry hanya untuk error yang idempoten; mutasi tidak di-retry otomatis tanpa key.
- Kegagalan satu tool tidak menghentikan antrean.
- Idempotency key sama mengembalikan hasil yang sama, bukan eksekusi baru.

## Acceptance criteria

- [ ] Tidak ada tool yang berjalan di luar queue.
- [ ] Satu agen tidak dapat menghabiskan seluruh worker.
- [ ] Antrean penuh mengembalikan backpressure yang jelas.
- [ ] Semua request berakhir pada status eksplisit.
- [ ] Idempotency key mencegah eksekusi ganda.
- [ ] Cancel dan timeout benar-benar menghentikan pekerjaan.

## Telemetri

- Kedalaman antrean dan wait time per tool/agen.
- Throughput, utilisasi worker, dan waktu tunggu terpanjang.
- Rasio `failed`, `timed_out`, `cancelled`, `expired`, dan jumlah retry.
