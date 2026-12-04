# Threat Model

- **Status:** Draft
- **Dokumen terkait:** `architecture.md`, `mcp-protocol.md`, `data-model.md`, `control-plane-api.md`, `testing-strategy.md`, `../features/accounts-auth.md`, `../features/security-routing.md`, `../features/tunnel-domain.md`

MCP Studio berjalan di laptop developer dan dapat diekspos ke internet lewat tunnel. Model ancaman karena itu menggabungkan dua dunia: **aplikasi lokal single-user** dan **resource server publik** untuk klien MCP/browser. Dokumen ini menetapkan aset, trust boundary, ancaman utama, kontrol, dan risiko residual yang diterima pada MVP.

## 1. Prinsip

- **Deny by default:** semua endpoint butuh auth kecuali `/setup` (sebelum akun ada), health internal, dan preflight CORS.
- **Satu pengguna, banyak agen:** tidak ada multi-user/RBAC; batas keamanan utama adalah akun tunggal dan `workspace_id`.
- **Control plane dan data plane dipisah:** port dashboard tidak sama dengan port MCP, dan tunnel workspace tidak mengekspos control plane.
- **Secret tidak pernah menjadi plaintext yang persisten:** master key di luar SQLite.
- **Kegagalan harus aman:** error tidak membocorkan detail sensitif; status tidak boleh tampak sehat saat gagal.

## 2. Aset

| Aset | Dampak bila bocor/rusak |
| --- | --- |
| Password & sesi dashboard | Pengambil alihan control plane, akses ke semua workspace. |
| Bearer token workspace | Eksekusi tool dan akses data proyek. |
| OAuth client secret & token upstream | Akses ke layanan pihak ketiga atas nama pengguna. |
| Token tunnel | Pengambil alihan domain publik. |
| Isi `project_dir` | Kebocoran kode/IP, kerusakan repositori. |
| Database SQLite | Metadata akun, workspace, audit, hash secret. |
| Master key | Dekripsi semua secret di database/backup. |
| Audit log | Bukti aktivitas; integritasnya penting untuk investigasi. |

## 3. Trust boundary

```
[Internet / klien browser]
        │  (tunnel, TLS di edge / reverse proxy)
        ▼
[Data plane: listener MCP per workspace]  ── CORS, Host/Origin, auth
        │
        ▼
[Core: queue, tiket, storage, proxy]  ── isolasi workspace
        │
        ▼
[SQLite + secret service + master key]  ── enkripsi, hash, audit

[Control plane: dashboard/CLI]  ── sesi opaque + CSRF
        │
        ▼
[Instance config: file/env]  ── read-only di dashboard
```

Boundary penting:

- **Internet ↔ data plane:** tidak dipercaya. Auth, Host/Origin, CORS, dan batas body wajib.
- **Data plane ↔ core:** request yang lolos auth tetap wajib membawa `workspace_id` dan scope.
- **Core ↔ SQLite:** query wajib terfilter workspace; secret tidak pernah dikembalikan mentah.
- **Dashboard ↔ core:** sesi dashboard adalah jalur administratif; CSRF wajib.
- **Proses ↔ OS keyring/file key:** master key adalah akar kepercayaan; bila bocor, seluruh secret bocor.
- **Core ↔ upstream:** upstream adalah pihak ketiga; credential dan redirect harus dibatasi.

## 4. Ancaman & kontrol

### T1 — DNS rebinding pada listener lokal

**Skenario:** halaman web jahat membuka `http://127.0.0.1:<port>` dari browser korban dan mengirim request ke MCP lokal.

**Kontrol:**
- Validasi `Host` terhadap host yang dikonfigurasi (loopback/domain).
- Validasi `Origin` untuk request browser; origin asing ditolak.
- Token bearer/OAuth tetap wajib; CORS bukan pengganti auth.
- Cookie dashboard `SameSite` dan tidak dapat dipakai lintas origin.

**Residual:** klien non-browser yang sudah memegang token tetap dapat memanggil; itu perilaku yang diinginkan.

### T2 — SSRF lewat URL upstream

**Skenario:** operator/agen memasukkan URL upstream yang menunjuk ke metadata cloud, `localhost`, atau jaringan internal, lalu server meneruskan request dengan credential.

**Kontrol:**
- Skema hanya `http`/`https`.
- Tolak loopback, link-local, metadata cloud, dan alamat privat kecuali diizinkan eksplisit untuk development.
- Redirect tidak diikuti otomatis ke target terlarang.
- Timeout dan batas respons.
- Test connection menampilkan target yang sebenarnya.

**Residual:** allowlist jaringan internal yang sengaja dibuka tetap berisiko bila salah konfigurasi; dokumentasikan dan audit.

### T3 — Kompromi secret

**Skenario:** penyerang mendapat akses file/database/backup dan mencoba membaca token/header sensitif.

**Kontrol:**
- Enkripsi AEAD dengan nonce unik dan AAD `owner_type:owner_id:name`.
- Master key di OS keyring → file `0600` → env; tidak pernah di SQLite.
- `key_version` untuk rotasi; rotasi re-enkripsi.
- Secret write-only di API; UI hanya menampilkan masker/`has_token`.
- Log, error, dan audit diredaksi.

**Residual:** bila master key dan database sama-sama bocor, secret dapat didekripsi. Backup tanpa key tidak dapat dipulihkan—ini konsekuensi yang diterima dan harus didokumentasikan ke operator.

### T4 — Eksposur tunnel yang tidak disengaja

**Skenario:** workspace lokal dengan `auth_mode: none` ikut terekspos ke domain publik; atau control plane ikut terekspos.

**Kontrol:**
- `auth_mode: none` hanya untuk loopback dan tidak boleh diekspos publik.
- Start tunnel ditolak (`422 public_requires_auth`) bila auth `none`.
- Control plane tidak memakai tunnel workspace; eksposur publik hanya lewat konfigurasi eksplisit.
- `tunnel.auto_start` default `false`.
- Satu domain aktif per workspace; bentrok hostname ditolak.

**Residual:** operator dapat sengaja mengonfigurasi control plane di belakang reverse proxy; itu keputusan operasional dengan tanggung jawab TLS/akses.

### T5 — Penyalahgunaan auth

**Skenario:** brute force login, credential stuffing, token guessing, atau replay.

**Kontrol:**
- Argon2id untuk password; verifikasi konstan-waktu.
- Rate limit login dan respons yang tidak membocorkan keberadaan akun.
- Bearer token acak berentropi tinggi; DB menyimpan hash + prefix; perbandingan konstan-waktu.
- Scope/expiry/revoke per token; last-used untuk audit.
- Sesi opaque dengan idle/absolute timeout; CSRF untuk mutasi.
- OAuth PKCE S256, validasi `audience`/`resource`, dan `401` challenge.
- OAuth dashboard hanya untuk akun yang sudah ada; tanpa auto-provisioning.

**Residual:** phishing terhadap satu pengguna tetap mungkin; MFA TOTP masuk backlog.

### T6 — Isolasi workspace bocor

**Skenario:** bug query atau cache membuat workspace A membaca state B.

**Kontrol:**
- Setiap tabel operasional membawa `workspace_id`; query tanpa filter ditolak.
- FK komposit mencegah dependency/lock lintas workspace.
- Token workspace A ditolak di workspace B.
- Cache/metrik/buffer dipisah per workspace.
- Test isolasi menjadi gate Fase 1.

**Residual:** `project_dir` yang sama pada dua workspace dapat menyebabkan konflik tulis di filesystem; dashboard memperingatkan, tetapi tidak menggabungkan state.

### T7 — Request smuggling & header injection

**Skenario:** header dengan CR/LF atau nama terlarang dipakai untuk menyusupkan request ke upstream/proxy.

**Kontrol:**
- Nama header divalidasi menurut RFC 7230; nilai tanpa CR/LF.
- Header terlarang (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`) tidak dapat di-override.
- Batas ukuran header dan body.
- Parser HTTP diuji dengan fuzz.

**Residual:** perilaku reverse proxy eksternal di luar kendali; dokumentasikan konfigurasi yang didukung.

### T8 — Path traversal pada akses proyek

**Skenario:** tool/agen meminta path di luar `project_dir`.

**Kontrol:**
- Resolusi path dinormalisasi dan diverifikasi berada di dalam `project_dir`.
- Symlink yang keluar ditolak atau diperingatkan sesuai kebijakan.
- Ignored/read-only pattern dihormati.
- Fuzz path.

**Residual:** filesystem yang di-mount secara khusus dapat memiliki semantik berbeda; uji per platform.

### T9 — DoS lokal/publik

**Skenario:** request besar, SSE lambat, atau queue banjir membuat server kehabisan memori/CPU.

**Kontrol:**
- Batas body/header, timeout, dan backpressure.
- Queue in-memory dengan batas; item `expired` saat deadline lewat.
- SSE heartbeat dan pemutusan klien lambat.
- Rate limit auth dan batas koneksi.
- Load/soak test nightly.

**Residual:** single-user berarti tidak ada isolasi kuota antar pengguna; satu klien agresif dapat memengaruhi workspace lain di instance yang sama. Kuota per workspace ada di backlog.

### T10 — Kehilangan integritas audit

**Skenario:** penyerang menghapus/mengubah audit untuk menutupi aktivitas.

**Kontrol:**
- Audit ditulis append-only dari aplikasi; tidak ada endpoint edit/hapus.
- Retensi eksplisit; backup menyertakan audit.
- Aksi sensitif (auth, token, delete, tunnel) selalu tercatat.

**Residual:** penyerang dengan akses filesystem penuh dapat mengubah database; itu di luar model ancaman aplikasi.

## 5. Matriks risiko

| ID | Kemungkinan | Dampak | Level | Status |
| --- | --- | --- | --- | --- |
| T1 DNS rebinding | Sedang | Tinggi | Tinggi | Dikontrol |
| T2 SSRF | Sedang | Tinggi | Tinggi | Dikontrol |
| T3 secret compromise | Rendah | Kritis | Tinggi | Dikontrol sebagian |
| T4 tunnel exposure | Sedang | Tinggi | Tinggi | Dikontrol |
| T5 auth abuse | Sedang | Tinggi | Tinggi | Dikontrol |
| T6 isolasi bocor | Rendah | Tinggi | Sedang | Dikontrol + diuji |
| T7 smuggling | Rendah | Tinggi | Sedang | Dikontrol |
| T8 path traversal | Sedang | Sedang | Sedang | Dikontrol |
| T9 DoS | Sedang | Sedang | Sedang | Dikontrol sebagian |
| T10 audit tamper | Rendah | Sedang | Rendah | Diterima |

## 6. Risiko residual yang diterima (MVP)

- **Satu pengguna, tanpa RBAC:** kompromi akun berarti kompromi penuh. MFA ditunda.
- **Tanpa ACME:** TLS dashboard publik bergantung pada reverse proxy.
- **Tanpa durable queue:** restart menghapus item yang belum selesai; item ditandai `expired`/`failed`, bukan diputar ulang.
- **Tanpa enkripsi SQLCipher:** database tidak dienkripsi penuh; hanya secret yang dienkripsi. Perlindungan bergantung pada permission file dan disk.
- **Tanpa Cloudflare Access/WAF bawaan:** kontrol edge adalah tanggung jawab operator.
- **Dynamic client registration OAuth** belum diputuskan sampai uji Gemini.
- **`project_dir` bersama** dapat menyebabkan konflik tulis di luar kendali aplikasi; hanya diperingatkan.

## 7. Verifikasi

Setiap kontrol di atas harus punya test di `testing-strategy.md`:

- T1 → test Host/Origin.
- T2 → test SSRF/redirect.
- T3 → test redaksi, enkripsi, rotasi, backup tanpa key.
- T4 → test `public_requires_auth`, control plane tidak terekspos.
- T5 → test rate limit, token hash, PKCE, CSRF.
- T6 → suite isolasi workspace.
- T7 → fuzz header + test header terlarang.
- T8 → fuzz path + test symlink.
- T9 → load/soak + backpressure.
- T10 → test audit append-only dan cakupan aksi.

## 8. Acceptance criteria

- [ ] Setiap trust boundary punya kontrol yang eksplisit.
- [ ] Setiap ancaman tingkat Tinggi punya test yang gagal bila kontrol dilepas.
- [ ] Tidak ada secret plaintext di database, log, error, atau backup.
- [ ] Workspace `auth_mode: none` tidak dapat diekspos publik.
- [ ] Control plane tidak terekspos lewat tunnel workspace tanpa konfigurasi eksplisit.
- [ ] Risiko residual didokumentasikan dan disetujui untuk MVP.
