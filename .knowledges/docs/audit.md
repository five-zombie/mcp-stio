# Audit Checklist

- **Status:** Accepted
- **Dokumen terkait:** `coding-rules.md`, `testing-strategy.md`, `../AGENTS.md`, `threat-model.md`
- **Kapan dijalankan:** (1) sebelum menutup setiap sub-fase, (2) sebelum commit besar, (3) saat ada perubahan aturan.

Prosedur audit pekerjaan terhadap aturan proyek. Semua pemeriksaan bersifat
**otomatis atau semi-otomatis** (perintah eksplisit) — hasil "terlihat rapi"
bukan bukti. Audit yang menemukan pelanggaran → perbaiki dulu → audit ulang.
Gap yang tidak diperbaiki harus **dicatat dengan rencana** (sub-fase mana),
bukan setengah jadi.

## 1. Build Quality Gate (otomatis)

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

| Perintah | Menegakkan |
| --- | --- |
| `fmt --check` | format konsisten |
| `clippy -D warnings` | tanpa warning + lint kepatuhan (unwrap/expect deny di non-test) |
| `test --workspace` | semua perilaku teruji |

## 2. Scan statik (semi-otomatis)

```sh
# a. unwrap/expect di kode produksi — HARUS KOSONG (lint juga menolak)
for f in crates/core/src/*.rs crates/storage/src/*.rs \
         crates/server/src/*.rs crates/ast-engine/src/*.rs; do
  awk '/#\[cfg\(test\)\]/{exit} /(\.unwrap\(\)|\.expect\()/{print FILENAME":"NR}' "$f"
done | grep -v unwrap_or

# b. panic!/todo!/unimplemented! di produksi — HARUS KOSONG
for f in crates/core/src/*.rs crates/storage/src/*.rs \
         crates/server/src/*.rs crates/ast-engine/src/*.rs; do
  awk '/#\[cfg\(test\)\]/{exit} /(panic!|todo!|unimplemented!)/{print FILENAME":"NR}' "$f"
done

# c. unsafe — HARUS KOSONG tanpa keputusan tertulis (decisions.md)
grep -rn "unsafe" crates/*/src --include="*.rs"

# d. let _ = — klasifikasi manual tiap kemunculan:
#    by-design (dengan komentar justifikasi) vs menelan kegagalan (perbaiki)
grep -rn "let _ =" crates/*/src --include="*.rs"
```

Klasifikasi `let _ =` yang **sah** (wajib ada komentar justifikasi di kode):
- rollback best-effort pada transaksi yang sudah gagal;
- oneshot send ke penerima yang sudah pergi (hasil tetap tercatat executor);
- `OnceLock::set` startup (gagal = bug wiring, terlihat jelas di jalur pakai).

Klasifikasi yang **tidak sah**: kegagalan persistensi riwayat/audit —
lihat NFR-4; wajib terlihat (metrics/error), contoh: `persist_errors`.

## 3. Keamanan (semi-otomatis)

```sh
# secret tidak masuk log — variabel sensitif tidak boleh muncul di call log
grep -rn "master_key.key\|plaintext\|secret_value\|token_value" crates/server/src
```

| Pemeriksaan | Acuan |
| --- | --- |
| Secret di log/error/response | threat-model T3 |
| Host/Origin divalidasi | T1 |
| SSRF guard upstream | T2 |
| Isolasi workspace (tulis lintas ditolak) | D21, T6 |

Pemeriksaan keamanan perilaku (bukan statik) diuji oleh suite di
`testing-strategy.md` §3.3/§3.8 — audit hanya memastikan suite-nya berjalan.

## 4. Sinkronisasi dokumentasi (manual, wajib)

- Perubahan perilaku → dokumen terkait di `.knowledges/` ikut berubah.
- Keputusan baru → `docs/decisions.md` (format Konteks/Keputusan/Konsekuensi).
- `map.json` + `README.md` diperbarui bila menambah/menghapus dokumen.
- `knl-view sources sync` dijalankan setelah semua edit.

## 5. Format laporan audit

Setiap audit ditutup dengan tabel:

| # | Aturan | Metode | Hasil |
| --- | --- | --- | --- |
| 1 | Build gate | 3 perintah | ✅/❌ |
| 2 | Zero unwrap/expect | scan statik | ✅/❌ |
| 3 | Panic/unsafe/`let _ =` | scan + klasifikasi | ✅/❌ |
| 4 | Secret tidak di log | grep + review | ✅/❌ |
| 5 | Docs tersinkron | cek berkas | ✅/❌ |

Gap yang ditemukan: **dicatat di tabel dengan rencana** (sub-fase mana diperbaiki),
lalu jangan lupa `knl-view sources sync` dan commit.

## Acceptance criteria

- [ ] Audit dijalankan sebelum menutup setiap sub-fase dan hasilnya dilaporkan.
- [ ] Tidak ada langkah audit yang manual-bisa-dilupakan: yang bisa otomatis
      masuk gate/CI, sisanya berupa perintah eksplisit di dokumen ini.
- [ ] Setiap gap punya rencana perbaikan dengan sub-fase tujuan.
- [ ] Justifikasi `let _ =`/`#[allow]` selalu ada di kode, bukan hanya di laporan.
