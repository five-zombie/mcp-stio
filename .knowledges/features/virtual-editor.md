# Virtual Editor

- **Status:** Draft — F2d (preflight + CoW branch + symbol editing) selesai
- **PRD:** FR-2, FR-4
- **Fase:** 2
- **Implementasi F2b:** `mcp-studio-core::editor::buffer` (`BufferStore`, D18)
- **Implementasi F2c:** `mcp-studio-core::editor::{stitcher, gate, commit}` (`BlockEdit`, `QuiesceGate`, `CommitPipeline`, D17)
- **Implementasi F2d:** `mcp-studio-core::editor::{preflight, symbol}`, `buffer::branch`, `ast-engine::{check_syntax, definition_name_range}`

Editor in-memory berbasis AST yang menggabungkan perubahan agen secara aman.

## Masalah

Edit berbasis baris pada file utuh mudah bentrok dan boros konteks. Menulis langsung ke disk membuat kegagalan sulit dibatalkan.

## Perilaku

- File dipecah menjadi unit AST: fungsi, struct, method, modul.
- Setiap tiket mendapat buffer virtual terisolasi di RAM.
- Perubahan pada unit berbeda digabung otomatis ke trunk.
- Perubahan pada unit yang sama ditolak dan agen diminta rebase berbasis delta.
- Virtual branch copy-on-write dapat dibuat untuk eksperimen dan dibuang seketika.
- Preflight (syntax/compile) berjalan sebelum commit.
- Editing diarahkan ke simbol: ganti isi, sisip sebelum/sesudah, rename, hapus aman.
- Dua agen boleh mengedit file yang sama selama unit AST-nya berbeda; studio menyatukan (stitch) bagian-bagian file saat commit.

## Penyimpanan buffer: RAM + journal SSD

Buffer aktif tinggal di RAM, tetapi SSD dipakai sebagai lapisan tahanan agar pekerjaan tidak hilang dan RAM tidak jadi batas keras:

- Setiap patch ditulis sebagai **delta journal append-only** ke SSD (`data_dir/buffers/<workspace>/<ticket>.journal`); fsync dijalankan pada checkpoint, bukan tiap operasi mikro.
- Buffer di-rekonstruksi dari trunk + journal; disk hanya menyimpan delta terhadap versi trunk tertentu — tidak ada dua sumber kebenaran.
- **Evict:** buffer tanpa aktivitas melewati `editor.buffer.idle_evict_after`, atau anggaran `editor.buffer.ram_budget_mb` terlampaui → isi RAM dilepas, buffer tetap hidup secara logis; akses berikutnya memuat ulang dari trunk + journal (LRU).
- Buffer yang sedang dalam quiesce commit tidak boleh di-evict.
- Setelah commit sukses, buffer dan journal tiket dibuang — kerja sudah menjadi bagian trunk; tidak ada snapshot ganda.
- Restart proses tidak menghilangkan pekerjaan yang belum commit: journal dimuat ulang saat boot dan buffer di-rekonstruksi. Queue tetap tidak direplay (D7 tetap berlaku).
- SSD endurance: journal append-only delta dipangkas saat commit; tidak ada penulisan ulang file penuh tiap edit.
- Isolasi tetap: satu journal per tiket, permission `0600`, tidak pernah berisi secret.

## Implementasi F2b (buffer + journal)

Modul `mcp-studio-core::editor::buffer`:

- `BufferStore::new(root, workspace, config)` — `root` = `data_dir/buffers`; direktori `<root>/<ws>` dibuat; id tiket/workspace divalidasi (tanpa separator/path traversal).
- `open(ticket, trunk)` — muat/rekonstruksi dari trunk + journal (idempoten; dipakai juga untuk reload setelah evict).
- `begin_file(ticket, path, trunk)` — daftarkan berkas dengan hash trunk sebagai basis.
- `patch(ticket, path, start, end, repl)` — ganti rentang byte `[start,end)`; tulis op ke journal (append + flush).
- `preview(ticket, path)` — isi gabungan tanpa menulis disk.
- `checkpoint(ticket)` — `fsync` journal.
- `evict_idle()` / `enforce_ram_budget()` — lepas isi RAM (LRU); `set_pinned` melindungi buffer quiesce dari evict.
- `discard(ticket)` — buang buffer + journal tanpa residu (dipakai setelah commit sukses).

Format journal: NDJSON append-only, permission `0600`. Record `base` menyimpan `path` + hash trunk; record `op` menyimpan `seq`, `path`, `start`, `end`, `repl`. Isi RAM = trunk + op yang diterapkan berurutan; di disk hanya delta — tidak ada dua sumber kebenaran. Urutan durabilitas: op ditulis ke journal (append + flush) **sebelum** isi RAM diubah, sehingga kegagalan I/O tidak meninggalkan RAM yang lebih maju dari journal (audit F2). Op delta **tidak** dimirror di RAM (journal = satu-satunya sumber delta), sehingga `evict` benar-benar melepas memori; hanya `next_seq` yang disimpan untuk kelanjutan penomoran. Trunk berubah (hash beda) → `TrunkChanged`. Ekor tornado (baris terakhir tanpa newline penutup akibat crash di tengah `write_all`) diabaikan saat muat agar op yang sudah ter-fsync tetap pulih; baris lengkap yang tidak valid → `CorruptJournal`. Kombinasi mana pun tidak pernah menyentuh trunk.

## Implementasi F2c (stitcher + quiesce + commit)

- `mcp-studio-core::editor::stitcher` — murni, tanpa I/O. `BlockEdit` menyatakan penggantian rentang byte trunk-relatif dengan `block` sebagai identitas unit AST. `stitch(base, committed, pending)` menggabungkan edit unit berbeda (offset digeser mengikuti insert/delete `committed`), menolak unit yang sama dengan `StitchError::Conflict { delta }` (materi rebase), dan menolak byte tumpang tindih antar unit (`Overlap`).
- `mcp-studio-core::editor::gate` — `QuiesceGate` per berkas, state machine murni (waktu eksplisit). `begin` mengambil hold atau menunggu (`Deferred`); selama hold `access` edit/read → `Blocked` dan dicatat; `finish` melepas hold, melanjutkan akses tertahan, mempromosikan commit yang menunggu; `expire` melepas hold yang lewat deadline. Berkas berbeda independen.
- `mcp-studio-core::editor::commit` — `CommitPipeline`: `begin` hold → `preflight` (closure; validasi nyata F2d) → `stitch` → `publish_atomic` (file sementara + `fsync` + `rename`, fsync direktori) → lepas hold → `discard` buffer tiket. Gagal preflight/stitch tunduk aturan: hold dilepas, trunk tidak tersentuh, buffer tetap. Path traversal (`..`, absolut) ditolak.
- `commit_contract_change` (`mcp-studio-storage::tickets`) — upsert kontrak + audit + propagasi (`plan_propagation` → notice/`unfinished`) dalam **satu transaksi**; menutup celah audit F2a/F2b: kegagalan di antara keduanya tidak bisa lagi menaikkan versi tanpa notice.

Validasi G2c: `crates/core/tests/two_agent_commit.rs` menjalankan dua agen pada satu berkas — simbol berbeda tergabung (hasil tidak bergantung urutan), simbol sama ditolak dengan delta, replay 100× deterministik, serta quiesce menahan baca berkas yang sama tanpa memblokir commit berkas lain.

## Implementasi F2d (preflight, CoW branch, symbol editing)

- `ast-engine`: `check_syntax` (node `ERROR`/`MISSING` → `SyntaxError` berposisi) untuk preflight; `definition_name_range` (rentang token nama item) untuk rename.
- `mcp-studio-core::editor::preflight` — `syntax_preflight(bytes)` memvalidasi UTF-8 + sintaks Rust; dipasang sebagai `preflight` di `CommitPipeline` sehingga kode invalid ditolak sebelum publish.
- `mcp-studio-core::editor::symbol` — operasi simbol → `BlockEdit` trunk-relatif: `plan_replace` (ganti isi unit), `plan_insert` (sebelum/sesudah, offset nol), `plan_rename` (nama definisi + seluruh referensi; tolak ambigu/kata kunci/nama invalid), `plan_delete` (tolak bila masih direferensikan kecuali `force`).
- `mcp-studio-core::editor::buffer::branch(src, dst)` — cabang copy-on-write: isi RAM dibagi (`Arc`) sampai patch pertama pada cabang, journal disalin agar reload setara; `discard` membuang cabang tanpa residu dan tidak menyentuh sumber.
- Crate `core` kini bergantung pada `ast-engine` (DAG tetap asiklik: ast-engine → core → storage/server).

## Siklus commit (quiesce)

Commit bukan tulis langsung; ia melewati state tunggu agar gabungan atomik dan konsisten:

```
commit.request → waiting (idle) → quiesce (hold edit/read) → preflight
             → stitch → publish (tulis atomik ke disk) → resume (lepas hold)
```

- **waiting:** request commit masuk antrean per file; commit lain pada file yang sama dieksekusi satu per satu.
- **quiesce:** sebelum `execute`, semua edit dan read pada file terdampak **ditahan** (edit baru ditolak sementara, read diantrikan), tidak ada yang melihat setengah jadi.
- **preflight + stitch + publish** berjalan tanpa interupsi; tulis ke disk memakai file sementara + rename atomik.
- **resume:** hold dilepas; request yang ditahan dilanjutkan terhadap versi trunk baru; buffer tiket lain pada file yang sama menerima delta untuk rebase.
- **Propagasi kontrak (D23):** setelah publish, studio memeriksa apakah commit mengubah kontrak simbol yang direferensikan tiket lain (`ticket_refs`/`ticket_contracts`); ya → notice ke agen pemakai yang sedang bekerja, atau tiket pemakai yang sudah commit ditandai `unfinished` dengan alasan.
- Hold terbatas **per file terdampak**, bukan global; berdeadline (default dari config) dan melebihi itu mengembalikan error yang jelas.
- Bila preflight gagal, commit dibatalkan, hold dilepas, dan trunk tidak berubah.

## Antarmuka (indikatif)

| Operasi | Deskripsi |
| --- | --- |
| `buffer.open` | Membuka buffer virtual untuk tiket. |
| `buffer.patch` | Menerapkan patch ke unit simbol. |
| `buffer.preview` | Menampilkan hasil gabungan tanpa menulis disk. |
| `buffer.commit` | Commit atomik setelah preflight. |
| `buffer.discard` | Membuang buffer/branch. |
| `symbol.replace` | Mengganti isi simbol. |
| `symbol.insert` | Menyisip sebelum/sesudah simbol. |
| `symbol.rename` | Rename dengan pemeriksaan referensi. |
| `symbol.delete` | Hapus aman; ditolak bila masih dipakai. |

## Aturan & edge case

- Dua edit pada unit berbeda harus dapat digabung tanpa intervensi.
- Edit pada unit yang sama: commit pertama menang; yang kedua ditolak dengan delta.
- Edit/read yang ditahan saat quiesce tidak boleh hilang; ia dilanjutkan atau ditolak eksplisit, tidak pernah diam-diam.
- Commit pada file berbeda berjalan paralel; hold pada satu file tidak membekukan file lain.
- Preflight gagal berarti commit ditolak; buffer tetap hidup untuk perbaikan.
- Branch yang dibuang tidak boleh menyisakan file atau entri storage.
- `symbol.delete` ditolak bila referensi masih ada, kecuali mode paksa eksplisit dengan audit.
- File dengan sintaks rusak tidak boleh merusak trunk; buffer terisolasi.

## Acceptance criteria

- [x] Dua simbol berbeda di satu file tergabung benar. _(F2c: `stitcher::stitch`)_
- [x] Konflik simbol yang sama menghasilkan penolakan yang jelas. _(F2c: `StitchError::Conflict` + delta rebase)_
- [x] Preflight mencegah kode tidak valid masuk trunk. _(F2d: `syntax_preflight` via `CommitPipeline`)_
- [x] Branch gagal dibuang tanpa residu. _(F2d: `BufferStore::branch` + `discard`)_
- [x] Rename memperbarui referensi dan menolak jika ambigu. _(F2d: `symbol::plan_rename`)_
- [x] Commit bersifat atomik: sukses semua atau tidak sama sekali. _(F2c: temp+rename; preflight/konflik batal tanpa menyentuh trunk)_
- [x] Edit/read pada file terdampak ditahan selama quiesce dan dilanjutkan setelah publish; tidak ada yang melihat trunk setengah jadi. _(F2c: `QuiesceGate`)_
- [x] Hold berdeadline; melebihi deadline menghasilkan error, bukan deadlock. _(F2c: `QuiesceGate::expire`)_
- [x] Commit file berbeda berjalan paralel tanpa saling menahan. _(F2c: gate per berkas)_
- [x] Restart di tengah pekerjaan: buffer di-rekonstruksi dari trunk + journal; tidak ada edit hilang. _(F2b)_
- [x] Buffer idle di-evict lalu dimuat ulang; hasil edit identik, tidak ada perubahan diam-diam. _(F2b)_
- [x] Anggaran RAM terlampaui → evict LRU; buffer quiesce tidak pernah di-evict (pin). _(F2b)_
- [x] Journal korup ditolak dengan error jelas; ekor tornado (baris terakhir tanpa newline) diabaikan agar op ter-fsync tetap pulih; trunk tidak pernah tersentuh. _(F2b)_
- [x] Commit sukses → journal tiket dibuang tanpa sisa file. _(F2c: `CommitPipeline` memanggil `discard` setelah publish)_

## Telemetri

- Jumlah commit sukses/gagal dan alasan.
- Collision rate per file/simbol.
- Ukuran delta/patch dan waktu stitching.
- Durasi quiesce per commit dan jumlah request yang ditahan/dilanjutkan.
- Jumlah buffer aktif vs evicted, ukuran journal per tiket, latensi restore dari journal.
