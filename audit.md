# Audit Checklist

- **Status:** Accepted
- **Dokumen terkait:** `AGENTS.md`, `.knowledges/coding-rules.md`, `.knowledges/docs/testing-strategy.md`, `.knowledges/docs/threat-model.md`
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
`.knowledges/docs/testing-strategy.md` §3.3/§3.8 — audit hanya memastikan suite-nya berjalan.

## 4. Skill audit — audit mendalam per domain

Skill yang terpasang (`.agents/skills/`, terkunci di `skills-lock.json`) adalah
**alat audit domain**. Setiap skill punya fungsi audit spesifik dan pemicunya;
jalankan sesuai area yang disentuh sub-fase, bukan semuanya setiap saat.

| Skill | Fungsi audit | Pemicu (kapan dijalankan) |
| --- | --- | --- |
| **knl-view** | Navigasi arsitektur tanpa grep: trace-before-edit, verifikasi konektivitas simbol (anti dead-code), deteksi dependency coupling/circular, `sources sync` sesudah edit | **Wajib** sebelum & sesudah setiap edit (protokol AGENTS.md) |
| **architecture-and-config-hygiene** | Batas modul SRP, dependency melingkar, dead code, duplikasi logika, default config yang tidak aman, validasi startup | Setiap sub-fase selesai; wajib saat menyentuh `config/`, batas crate, atau struktur modul baru |
| **business-logic-and-input-validation** | Kebenaran domain: transisi state tiket, boundary condition (scope kosong = deny), validasi input di boundary, kalkulasi (deadline, budget kontrak) | Menyentuh task board, queue semantics, scope/enforcement, plan-hidup (D23/D24) |
| **data-integrity-and-lifecycle** | Integrity skema (constraint, FK komposit), keamanan transaksi (klaim atomik), mutasi idempotent, retensi/lifecycle (janitor, expires_at) | Menyentuh migrasi, skema, query SQL, atau CRUD tiket/tool_calls |
| **application-security-and-isolation** | Authn/authz, isolasi workspace (D21), injection, SSRF, path traversal, secret exposure, disclosure di log/error, CVE dependensi | Menyentuh auth, routing, tunnel, upstream, secret service; wajib per rilis |
| **evidence-led-concurrency-and-delivery** | Keandalan async: cancellation, failure isolation, ownership, durability, idempotency, backpressure, fairness, graceful shutdown | Menyentuh queue, worker, quiesce (D17), journal buffer (D18), sesi |
| **resilience-and-error-handling** | Silent error (audit `let _ =`), keputusan skip/retry/fallback/propagate, budget retry/timeout, isolasi kegagalan | Menyentuh error paths, upstream proxy, tunnel reconnect, drain/stop |
| **observability-and-audit-trail** | Logging terstruktur, cardinality metrik, health/liveness, **audit trail append-only**, alarm (persist_errors) | Menyentuh metrics, logging, healthz, audit_log, atau menambah alaram baru |
| **api-contracts-and-integrations** | Paritas kontrak MCP (schema `tools/list`), kompatibilitas versi protokol, fidelity serialisasi JSON-RPC, versioning | Menyentuh `mcp-protocol.md`, handler MCP, schema tool, atau integrasi upstream |
| **performance-and-resource-efficiency** | Bukti NFR: latensi queue (NFR-1), startup/RSS (NFR-2), throughput (NFR-3), anggaran RAM buffer (D18), alokasi hot path | Benchmark akhir sub-fase; wajib sebelum rilis |

Skill lingkungan (di luar proyek):

| Skill | Fungsi audit | Pemicu |
| --- | --- | --- |
| **graphify** | Analisis graf mendalam sebagai fallback bila knl-view tidak menjawab (mis. hubungan lintas dokumen `.knowledges`) | Hanya atas permintaan eksplisit (aturan AGENTS.md) |
| **skill-creator** | Mengaudit & mengoptimalkan skill sendiri (trigger accuracy, evals) | Saat aturan audit/skill berubah agar checklist tetap akurat |

**Aturan pakai:** satu perubahan biasanya menyentuh 1–3 skill — jalankan audit
skill tersebut, bukan semuanya. Audit penuh (semua skill) hanya di akhir
sub-fase besar dan sebelum rilis. Hasil audit skill dituangkan ke format
laporan di §6; temuan struktural → `decisions.md`, temuan domain → test baru
di `testing-strategy.md`.

## 5. Sinkronisasi dokumentasi (manual, wajib)

- Perubahan perilaku → dokumen terkait di `.knowledges/` ikut berubah.
- Keputusan baru → `docs/decisions.md` (format Konteks/Keputusan/Konsekuensi).
- `map.json` + `README.md` diperbarui bila menambah/menghapus dokumen.
- `knl-view sources sync` dijalankan setelah semua edit.

## 6. Format laporan audit

Setiap audit ditutup dengan tabel:

| # | Aturan | Metode | Hasil |
| --- | --- | --- | --- |
| 1 | Build gate | 3 perintah | ✅/❌ |
| 2 | Zero unwrap/expect | scan statik | ✅/❌ |
| 3 | Panic/unsafe/`let _ =` | scan + klasifikasi | ✅/❌ |
| 4 | Secret tidak di log | grep + review | ✅/❌ |
| 5 | Docs tersinkron | cek berkas | ✅/❌ |
| 6 | Skill domain terkait | audit per skill (§4) | ✅/❌ + temuan |

Gap yang ditemukan: **dicatat di tabel dengan rencana** (sub-fase mana diperbaiki),
lalu jangan lupa `knl-view sources sync` dan commit.

## Acceptance criteria

- [ ] Audit dijalankan sebelum menutup setiap sub-fase dan hasilnya dilaporkan.
- [ ] Tidak ada langkah audit yang manual-bisa-dilupakan: yang bisa otomatis
      masuk gate/CI, sisanya berupa perintah eksplisit di dokumen ini.
- [ ] Setiap gap punya rencana perbaikan dengan sub-fase tujuan.
- [ ] Justifikasi `let _ =`/`#[allow]` selalu ada di kode, bukan hanya di laporan.
