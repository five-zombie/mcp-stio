# Task Board

- **Status:** Draft
- **PRD:** FR-1
- **Fase:** 1

Papan tugas terdistribusi untuk mengoordinasikan agen tanpa pekerjaan ganda.

## Masalah

Tanpa klaim atomik, dua agen dapat mengerjakan tiket yang sama. Tanpa scope, agen dapat menyentuh area di luar tanggung jawabnya. Dan Git itu pasif: konflik baru ketahuan saat merge, saat sudah telat. MCP Studio aktif: ketahuan saat plan berubah, saat masih nulis, sebelum commit, sebelum merge (D23).

## Perilaku

- Tiket memiliki state eksplisit: `open → claimed → in_progress → review → done`, dengan `cancelled`/`blocked` sebagai cabang dan `unfinished` sebagai state yang diset **sistem** saat tiket selesai dinonvalidkan oleh perubahan kontrak (D23).
- Klaim bersifat atomik: hanya satu agen yang berhasil untuk satu tiket.
- Tiket dapat bergantung pada tiket lain; tiket terblokir tidak dapat diklaim.
- Scope menentukan file/modul yang boleh disentuh agen.
- Riwayat transisi dicatat untuk audit.

## Workflow planning-first

Paralel tanpa rencana awal membuat agen bekerja berdasarkan tebakan (D22):

1. **Fase planning (satu agen):** agen pertama menulis artefak di `.knowledges` workspace — plan/DRP, roadmap, keputusan awal — lalu membuat tiket dengan kontrak fungsinya.
2. **Gate paralel:** klaim oleh lebih dari satu agen hanya aktif setelah artefak planning ada (plan/roadmap + tiket berkontrak). Studio menampilkan status gate di dashboard.
3. **knl-view:** bila skill/tool knl-view tersedia di environment agen, panduan `mcp_instructions` workspace mengarahkan agen menulis knowledges dengannya — itu cara baku menulis dan menyimpan knowledges.

## Kontrak & referensi tiket

Tiket bukan sekadar judul; ia membawa rencana teknis yang **hidup** (D23):

- **Kontrak simbol** (`ticket_contracts` + `version`): setiap fungsi/struct yang direncanakan dicatat dengan nama, parameter, return value, dan aturan pemakaiannya. Tiket punya `plan_version` yang naik setiap plan berubah.
- **Referensi** (`ticket_refs` + `baseline_version`): tiket dapat memakai simbol dari tiket lain (contoh: penggunaan fungsi dari tiket sebelumnya); `next ticket` dinyatakan sebagai dependency biasa.
- **Read-edge dinamis** (`ticket_reads`): tiket yang dibaca agen di tengah jalan (tanpa deklarasi formal) tetap tercatat dan mendapat notice informasional saat berubah.
- **Agen boleh mengubah plan tiketnya di tengah kerja:** ia melapor ke MCP ("plan berubah dari A ke B"), bukan ke agen lain. MCP naikkan `plan_version`, cari pemakai lewat refs + read-edges, dan notice mereka **sekarang** — saat mereka masih menulis.
- **Bentuk notice:** piggyback pada semua response tool + `ticket.check` + SSE ke dashboard; jaring pengaman: commit ditolak bila stale ("reference stale: A v3, buffer berbasis v1"). Notice durable di `ticket_notices` sampai agen membaca ulang versi baru (ack).
- **Propagasi hasil:** tiket sedang dikerjakan → notice; tiket sudah commit → sistem set `unfinished` + alasan di riwayat/audit; tiket `open` → notice menempel saat klaim.
- **Livelock:** churn rate per tiket tampil di dashboard; planner/owner dapat **freeze** plan (teraudit) agar tetangga land dulu. Tidak ada auto-debounce.
- **Anti-livelock deterministik (D24):**
  - **Budget kontrak:** `contract_mutations` melewati `ticket.max_contract_mutations` (default 2) → kontrak Frozen; `propose_contract_change` berikutnya mengembalikan `ERR_CONTRACT_FROZEN` — jalurnya logika internal atau `escalate_to_architect`.
  - **Optimistic locking:** `edit_ast`/`commit_ticket` wajib membawa `base_versions: {ticket_id → version}`; diverifikasi atomik dalam satu transaksi; stale → tolak dengan **structured diff kontrak terbaru di error** (tanpa round-trip `get_ticket` tambahan).
  - **Public-hash gate:** refactor internal dengan `public_contract_hash` sama (visibility pub, nama, params, return, field pub) → tanpa bump versi, tanpa alert; `propose_contract_change` eksplisit (aturan perilaku meski signature sama) selalu bump + propagasi.
  - **Ping-pong breaker:** mutasi dua arah antar tiket terhubung melebihi ambang dalam jendela waktu → kedua tiket dibekukan + ringkasan konflik ke tiket induk/planner.
- Propagasi hanya dalam satu workspace; tidak pernah lintas workspace.

## Antarmuka (indikatif)

| Operasi | Deskripsi |
| --- | --- |
| `ticket.create` | Membuat tiket dengan scope, dependency, dan prioritas. |
| `ticket.claim` | Klaim atomik oleh `agent_id`. |
| `ticket.release` | Melepas klaim dengan alasan. |
| `ticket.update` | Mengubah state dengan validasi transisi. |
| `ticket.list` | Daftar tiket sesuai filter/scope. |
| `ticket.history` | Riwayat transisi dan pemegang tiket. |
| `ticket.contract` | Set/diperbarui kontrak simbol (fungsi, parameter, return, aturan); menaikkan `plan_version` dan memicu propagasi. |
| `ticket.propose_contract_change` | Usulan revisi kontrak publik; dibatasi budget (`ERR_CONTRACT_FROZEN` saat habis). |
| `escalate_to_architect` | Eskalasi konflik kontrak ke tiket induk/planner dengan ringkasan. |
| `ticket.ref` | Tandai pemakaian simbol dari tiket lain (dengan versi baseline). |
| `ticket.check` | Cek notice + kestalenan referensi sebelum commit. |
| `ticket.freeze` | Planner/owner membekukan plan tiket agar tetangga bisa land (teraudit). |
| `ticket.notices` | Daftar notice per tiket/agen. |

## Aturan & edge case

- Klaim ganda mengembalikan error yang dapat ditindaklanjuti, bukan sukses palsu.
- Tiket `done` tidak dapat diklaim ulang tanpa membuka tiket baru — kecuali dinonvalidkan sistem menjadi `unfinished` (D23); tiket `unfinished` dapat diklaim lagi untuk penyesuaian.
- Dependency siklus ditolak saat pembuatan.
- Scope kosong berarti tidak ada area yang boleh diubah (deny by default), bukan akses penuh.
- Klaim kedaluwarsa dapat dilepas otomatis setelah batas waktu, dengan audit.
- `unfinished` hanya diset sistem (propagasi kontrak/janitor), bukan agen; alasan wajib ada.
- Notice untuk tiket `claimed`/`in_progress` tidak pernah hilang: dikirim via SSE dan tersimpan sampai tiket diperbarui.

## Enforcement tiket

Studio yang menegakkan kepatuhan agen terhadap tiket; agen tidak dapat bekerja di luar tiket:

- `buffer.open`, `buffer.patch`, dan tool mutasi wajib membawa `ticket_id` yang diklaim agen tersebut. Tanpa tiket → `ticket_required`; tiket bukan milik agen → `ticket_not_owned`; scope tidak mencakup target → `scope_denied`.
- State yang mengizinkan kerja: `claimed`, `in_progress`, dan `unfinished` (setelah penyesuaian) saja. Tiket `review`/`blocked`/`done` menolak edit baru.
- Klaim punya lease (`claim_expires_at`); agen memperpanjang lease saat aktif bekerja. Lease habis → klaim dilepas janitor, buffer tiket tersebut dibekukan (tidak bisa commit) dengan audit.
- Tiket expired (`expires_at` lewat) pada state `open`/`blocked`/`cancelled` dihapus oleh studio (janitor), bukan oleh agen. Tiket `claimed`/`in_progress` tidak dihapus; lease dilepas dulu. Semua delete dicatat di audit.

## Acceptance criteria

- [ ] Dua klaim bersamaan pada satu tiket: tepat satu berhasil.
- [ ] Tiket dengan dependency belum selesai tidak dapat diklaim.
- [ ] Perubahan state di luar transisi valid ditolak.
- [ ] Riwayat mencatat agen, waktu, dan alasan.
- [ ] Test konkurensi klaim deterministik.
- [ ] Mutasi tanpa tiket valid ditolak dengan kode error yang benar.
- [ ] Lease klaim habis → klaim dilepas otomatis dan buffer dibekukan dengan audit.
- [ ] Tiket expired pada state `open`/`blocked`/`cancelled` dihapus janitor dengan audit; `claimed`/`in_progress` tidak dihapus.
- [ ] Gate paralel: klaim agen kedua ditolak sebelum artefak planning di `.knowledges` ada (D22).
- [ ] Ubah plan tiket di tengah kerja → `plan_version` naik → notice piggyback muncul di response tool agen pemakai yang sedang bekerja.
- [ ] Commit dengan referensi stale ditolak dengan pesan versi; ack terjadi saat membaca ulang plan versi baru.
- [ ] Rename/ubah aturan fungsi pada commit → notice terkirim ke agen tiket pemakai yang sedang bekerja.
- [ ] Tiket pemakai yang sudah commit → `unfinished` + alasan di riwayat dan audit; tiket kembali bisa diklaim.
- [ ] Read-edge: agen yang membaca tiket lain tanpa deklarasi tetap mendapat notice informasional.
- [ ] Freeze plan oleh planner teraudit; dashboard menampilkan churn rate.
- [ ] Budget kontrak habis → kontrak Frozen; `propose_contract_change` mengembalikan `ERR_CONTRACT_FROZEN` deterministik; eskalasi tercatat.
- [ ] `base_versions` meleset → commit ditolak dengan structured diff kontrak terbaru di error (tanpa round-trip tambahan).
- [ ] Refactor internal (public hash sama) → tidak menaikkan versi, tidak mengirim alert, tetangga aman commit.
- [ ] Ping-pong dua tiket → keduanya dibekukan + ringkasan konflik ke tiket induk/planner.
- [ ] Propagasi tidak pernah melewati batas workspace.

## Telemetri

- Jumlah tiket per state dan per agen.
- Waktu tunggu klaim dan durasi pengerjaan.
- Tingkat klaim gagal dan alasan penolakan.
- Jumlah notice propagasi per commit dan tiket yang masuk `unfinished`.
- Status gate planning per workspace.
