# Documentation Rules

## Struktur

- `docs/` — dokumen produk dan teknis lintas fitur: PRD, arsitektur, konfigurasi.
- `features/` — satu file per domain kapabilitas; berisi perilaku, antarmuka, edge case, dan acceptance criteria.
- `roadmap/` — fase, deliverable, exit criteria, dan backlog.
- Root — `README.md` (indeks), `coding-rules.md`, `documentation-rules.md`, dan `map.json` (dekorasi menu).

## Gaya penulisan

- Satu topik per file; nama file `kebab-case.md`.
- Setiap file diawali `# Judul` dan satu paragraf tujuan.
- Narasi dalam bahasa Indonesia; identifier kode, nama tool, dan kunci konfigurasi dalam bahasa Inggris.
- Gunakan daftar dan tabel agar mudah dipindai; hindari paragraf panjang.
- Tandai status dokumen: `Draft`, `Accepted`, atau `Superseded`.

## ID & rujukan

- PRD memakai ID stabil: `FR-<domain>.<nomor>` dan `NFR-<nomor>`.
- Feature doc merujuk ID PRD yang relevan.
- Gunakan path relatif untuk tautan antar-dokumen.

## Keamanan & kebersihan

- Jangan menulis secret, token, kredensial, atau data pribadi.
- Jangan menyalin dokumentasi, template, atau teks pihak lain.
- Hapus placeholder "Nothing here yet" saat folder sudah berisi dokumen.

## Sinkronisasi

- Setiap menambah/menghapus dokumen, perbarui `README.md` dan `map.json`.
- Setelah perubahan file, jalankan `knl-view sources sync`.
