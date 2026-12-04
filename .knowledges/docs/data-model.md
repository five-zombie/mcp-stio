# Data Model & Migrasi

- **Status:** Draft
- **Dokumen terkait:** `architecture.md`, `mcp-protocol.md`, `agent-interface-config.md`, `../features/accounts-auth.md`, `../features/workspaces.md`
- **Fase:** 0 (fondasi), 3 (akun/workspace/auth), 6 (upstream), 7 (multi-listener)

Dokumen ini mengunci bentuk data yang disimpan, batas antara **konfigurasi** dan **runtime state**, aturan migrasi, serta penanganan secret. Skema di sini adalah kontrak implementasi, bukan sekadar ilustrasi.

## 1. Prinsip

- **SQLite WAL, satu writer:** semua tulisan lewat satu jalur agar tidak ada konflik tulis.
- **Config ≠ runtime:** keinginan operator disimpan terpisah dari kondisi aktual listener.
- **Isolasi workspace:** setiap tabel operasional membawa `workspace_id`; query tanpa filter workspace ditolak. Tenant tidak dimodelkan terpisah; `workspace_id` adalah batas isolasi.
- **Secret tidak pernah plaintext:** nilai sensitif disimpan terenkripsi dan hanya dapat diganti, bukan dibaca ulang.
- **Forward-only migration:** rollback memakai backup, bukan down-migration.
- **Audit tahan penghapusan:** menghapus workspace tidak menghapus jejak audit.
- **Deny by default:** constraint dan validasi aplikasi menolak kombinasi tidak aman (mis. `auth: none` + publik).
- **ID stabil dan sortable:** gunakan UUIDv7/ULID berbasis waktu; ID tidak pernah berubah.

## 2. Konvensi

| Aspek | Aturan |
| --- | --- |
| ID | `TEXT` UUIDv7/ULID; akun memakai `INTEGER` singleton `id = 1`. |
| Waktu | `INTEGER` epoch milidetik UTC; nama kolom `*_at`. |
| Boolean | `INTEGER` 0/1 dengan `CHECK (col IN (0,1))`. |
| JSON | `TEXT` JSON tervalidasi saat tulis; bukan tempat menyimpan secret. |
| Enum | `TEXT` + `CHECK` eksplisit, bukan angka ajaib. |
| Nama | `slug` mengikuti `^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`. |
| Path | Disimpan absolut dan sudah dikanonikalisasi sebelum masuk DB. |
| Soft delete | Tidak dipakai untuk workspace; penghapusan eksplisit + audit. |
| Mutasi | Selalu perbarui `updated_at`; audit mencatat aktor dan aksi. |

## 3. Pemisahan config dan runtime

**Config** adalah yang diinginkan operator: judul, direktori, port pilihan, auth, header, CORS, tunnel, connection profile.

**Runtime** adalah kondisi aktual: status listener, port aktual, PID, error terakhir, status tunnel, health upstream, sesi aktif, isi queue.

Aturan:

- Dashboard menulis config; supervisor menulis runtime.
- Restart aplikasi **tidak** mengubah config.
- Runtime dibersihkan/direkonsiliasi saat boot: listener yang tidak hidup ditandai `stopped`, bukan dibiarkan `running`.
- Port pilihan (`preferred_port`) dan port aktual (`actual_port`) tidak pernah disatukan.
- Error runtime tidak menimpa config; ia disimpan di `*_runtime.last_error`.

**Instance vs workspace config:**

- **Instance config** (`trusted_dir_projects`, `control_plane.port`, `mcp_timeout` default, `secret.*`) bersumber dari default → file → env → CLI. Nilainya **tidak** disimpan di SQLite dan tidak dapat diubah dari dashboard pada MVP (read-only).
- **Workspace config** bersumber dari default → file → DB dashboard. Env/CLI tidak menimpa config workspace.
- Tidak ada tabel `app_settings` pada MVP; jika nanti diperlukan, tambahkan dengan migrasi eksplisit.

## 4. Diagram entitas

```text
users 1───* sessions
  │
  └───* oauth_identities

workspaces 1───1 workspace_runtime
  │  │  │
  │  │  └───* upstream_connections 1───1 upstream_runtime
  │  │
  │  └───* api_tokens
  │  └───1 workspace_oauth_config
  │  └───1 tunnel_config 1───1 tunnel_runtime
  │  └───* tickets 1───* ticket_locks
  │  │              └───* ticket_dependencies
  │  └───* tool_calls
  │  └───* operations
  │
  └───* audit_log

secrets (polymorphic owner: dashboard_oauth, workspace_oauth, upstream_connection, tunnel)
```

## 5. Skema

### 5.1 Meta & migrasi

```sql
CREATE TABLE schema_migrations (
  version     INTEGER PRIMARY KEY,
  name        TEXT NOT NULL,
  applied_at  INTEGER NOT NULL
);

CREATE TABLE app_meta (
  key         TEXT PRIMARY KEY,
  value       TEXT NOT NULL,
  updated_at  INTEGER NOT NULL
);
```

`app_meta` menyimpan `schema_version`, `app_version`, `instance_id`, `setup_completed_at`, dan `key_version` aktif. Nilai sensitif tidak boleh masuk sini.

### 5.2 Akun & sesi dashboard

```sql
CREATE TABLE users (
  id             INTEGER PRIMARY KEY CHECK (id = 1),
  username       TEXT NOT NULL UNIQUE,
  display_name   TEXT NOT NULL,
  password_hash  TEXT NOT NULL,
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL
);

CREATE TABLE sessions (
  id_hash        BLOB PRIMARY KEY,
  user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at     INTEGER NOT NULL,
  last_seen      INTEGER NOT NULL,
  expires_at     INTEGER NOT NULL,
  ip             TEXT,
  user_agent     TEXT
);

CREATE TABLE dashboard_oauth_config (
  id               INTEGER PRIMARY KEY CHECK (id = 1),
  enabled          INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
  issuer           TEXT,
  client_id        TEXT,
  scopes_json      TEXT NOT NULL DEFAULT '["openid","profile","email"]',
  redirect_uri     TEXT,
  allow_email_link INTEGER NOT NULL DEFAULT 0 CHECK (allow_email_link IN (0,1)),
  allowed_domains_json TEXT NOT NULL DEFAULT '[]',
  updated_at       INTEGER NOT NULL
);

CREATE TABLE oauth_identities (
  id             TEXT PRIMARY KEY,
  user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  issuer         TEXT NOT NULL,
  subject        TEXT NOT NULL,
  email          TEXT,
  linked_at      INTEGER NOT NULL,
  last_login_at  INTEGER,
  UNIQUE (issuer, subject)
);
```

- `users` hanya boleh satu baris. Aplikasi menolak insert kedua; migrasi awal tidak membuat baris.
- `password_hash` menyimpan Argon2id lengkap dengan parameter.
- `id_hash` adalah hash sesi; nilai mentah hanya ada di cookie. Sesi dashboard memakai token **opaque**, bukan JWT/PASETO.
- Client secret dashboard OAuth disimpan di `secrets`, bukan di tabel ini.

### 5.3 Workspace & runtime

```sql
CREATE TABLE workspaces (
  id                  TEXT PRIMARY KEY,
  slug                TEXT NOT NULL UNIQUE,
  title               TEXT NOT NULL,
  description         TEXT NOT NULL DEFAULT '',
  project_dir         TEXT NOT NULL,
  host                TEXT NOT NULL DEFAULT '127.0.0.1',
  preferred_port      INTEGER,
  mcp_name            TEXT NOT NULL,
  mcp_version         TEXT NOT NULL,
  mcp_instructions    TEXT NOT NULL DEFAULT '',
  auth_mode           TEXT NOT NULL CHECK (auth_mode IN ('bearer','oauth','none')),
  enabled             INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  auto_start          INTEGER NOT NULL DEFAULT 0 CHECK (auto_start IN (0,1)),
  maintenance         INTEGER NOT NULL DEFAULT 0 CHECK (maintenance IN (0,1)),
  symbol_source       TEXT NOT NULL DEFAULT 'auto' CHECK (symbol_source IN ('auto','treesitter','external')),
  ignored_paths_json  TEXT NOT NULL DEFAULT '[]',
  response_headers_json TEXT NOT NULL DEFAULT '{}',
  require_headers_json  TEXT NOT NULL DEFAULT '[]',
  cors_json           TEXT NOT NULL DEFAULT '{"mode":"auto"}',
  created_at          INTEGER NOT NULL,
  updated_at          INTEGER NOT NULL
);

CREATE TABLE workspace_runtime (
  workspace_id  TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  status        TEXT NOT NULL CHECK (status IN ('stopped','starting','running','stopping','degraded','error')),
  actual_port   INTEGER,
  pid           INTEGER,
  started_at    INTEGER,
  last_error    TEXT,
  updated_at    INTEGER NOT NULL
);

CREATE TABLE operations (
  id            TEXT PRIMARY KEY,
  workspace_id  TEXT REFERENCES workspaces(id) ON DELETE SET NULL,
  kind          TEXT NOT NULL CHECK (kind IN (
                  'workspace.start','workspace.stop','workspace.restart','workspace.reload',
                  'workspace.delete','tunnel.start','tunnel.stop','tunnel.restart',
                  'connection.test','port.check','diagnostics.run')),
  state         TEXT NOT NULL CHECK (state IN ('queued','running','succeeded','failed','cancelled')),
  error_code    TEXT,
  error_message TEXT,
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL,
  finished_at   INTEGER
);
```

Aturan:

- `preferred_port` `NULL` berarti auto-assign; `actual_port` hanya di `workspace_runtime`.
- Port valid `1024–65535` untuk listener; port di bawah 1024 hanya dengan izin eksplisit.
- `auth_mode = 'none'` hanya sah bila `host` loopback **dan** tidak ada tunnel aktif.
- Satu operasi aktif per workspace; operasi kedua mengembalikan konflik.
- `operations` adalah catatan jangka pendek; boleh dipangkas setelah 30 hari.

### 5.4 Auth workspace

```sql
CREATE TABLE api_tokens (
  id            TEXT PRIMARY KEY,
  workspace_id  TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  token_hash    BLOB NOT NULL UNIQUE,
  prefix        TEXT NOT NULL,
  scopes_json   TEXT NOT NULL,
  expires_at    INTEGER,
  last_used_at  INTEGER,
  revoked_at    INTEGER,
  created_at    INTEGER NOT NULL
);

CREATE TABLE workspace_oauth_config (
  workspace_id       TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  issuer             TEXT NOT NULL,
  client_id          TEXT,
  scopes_json        TEXT NOT NULL DEFAULT '[]',
  audience           TEXT,
  resource           TEXT,
  pkce_required      INTEGER NOT NULL DEFAULT 1 CHECK (pkce_required IN (0,1)),
  jwks_cache_ttl_ms  INTEGER NOT NULL DEFAULT 600000,
  introspection      INTEGER NOT NULL DEFAULT 0 CHECK (introspection IN (0,1)),
  updated_at         INTEGER NOT NULL
);

CREATE TABLE mcp_sessions (
  id_hash          BLOB PRIMARY KEY,
  workspace_id     TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  agent_id         TEXT,
  protocol_version TEXT NOT NULL,
  created_at       INTEGER NOT NULL,
  last_seen        INTEGER NOT NULL,
  expires_at       INTEGER NOT NULL
);
```

- `token_hash` = SHA-256(token + pepper); `prefix` untuk identifikasi UI.
- `scopes_json` adalah array string tervalidasi; tidak ada scope wildcard tersembunyi.
- Client secret OAuth workspace (bila ada) berada di `secrets`.
- `mcp_sessions` memisahkan sesi protokol dari sesi dashboard; logout dashboard tidak menghapusnya.

### 5.5 Upstream & secret

```sql
CREATE TABLE upstream_connections (
  id             TEXT PRIMARY KEY,
  workspace_id   TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name           TEXT NOT NULL,
  url            TEXT NOT NULL,
  transport      TEXT NOT NULL CHECK (transport IN ('streamable','sse')),
  auth_mode      TEXT NOT NULL DEFAULT 'none' CHECK (auth_mode IN ('none','bearer','header')),
  headers_json   TEXT NOT NULL DEFAULT '{}',
  timeout_ms     INTEGER NOT NULL DEFAULT 60000 CHECK (timeout_ms BETWEEN 1000 AND 600000),
  health_path    TEXT NOT NULL DEFAULT '/health',
  enabled        INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL,
  UNIQUE (workspace_id, name)
);

CREATE TABLE upstream_runtime (
  connection_id   TEXT PRIMARY KEY REFERENCES upstream_connections(id) ON DELETE CASCADE,
  status          TEXT NOT NULL CHECK (status IN ('unknown','healthy','degraded','down')),
  latency_ms      INTEGER,
  last_checked_at INTEGER,
  last_error      TEXT,
  updated_at      INTEGER NOT NULL
);

CREATE TABLE secrets (
  id           TEXT PRIMARY KEY,
  owner_type   TEXT NOT NULL CHECK (owner_type IN ('dashboard_oauth','workspace_oauth','upstream_connection','tunnel')),
  owner_id     TEXT NOT NULL,
  name         TEXT NOT NULL,
  nonce        BLOB NOT NULL,
  ciphertext   BLOB NOT NULL,
  key_version  INTEGER NOT NULL,
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL,
  UNIQUE (owner_type, owner_id, name)
);
```

- `headers_json` hanya berisi header non-secret. Header sensitif disimpan di `secrets` dengan nama `header:<lowercase-name>` dan ditandai di metadata UI.
- Tidak ada header upstream tingkat workspace; semua header upstream berasal dari connection profile agar tidak ada dua sumber kebenaran.
- `secrets` bersifat polimorfik; pembersihan dilakukan dalam transaksi yang sama saat owner dihapus.
- AAD enkripsi: `owner_type + ":" + owner_id + ":" + name`.
- Tidak ada endpoint yang mengembalikan ciphertext atau plaintext secret; hanya metadata dan status “sudah diisi”.

### 5.6 Tunnel

```sql
CREATE TABLE tunnel_config (
  workspace_id              TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  provider                  TEXT NOT NULL DEFAULT 'none' CHECK (provider IN ('none','cloudflare','generic','external')),
  hostname                  TEXT,
  public_url                TEXT,
  command                   TEXT,
  auto_start                INTEGER NOT NULL DEFAULT 0 CHECK (auto_start IN (0,1)),
  health_path               TEXT NOT NULL DEFAULT '/health',
  trusted_proxy_cidrs_json  TEXT NOT NULL DEFAULT '[]',
  verify_public_url         INTEGER NOT NULL DEFAULT 0 CHECK (verify_public_url IN (0,1)),
  updated_at                INTEGER NOT NULL
);

CREATE TABLE tunnel_runtime (
  workspace_id    TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  runtime_status  TEXT NOT NULL CHECK (runtime_status IN ('stopped','starting','running','degraded','error')),
  dns_status      TEXT NOT NULL CHECK (dns_status IN ('pending','active','mismatch','error')),
  last_checked_at INTEGER,
  last_error      TEXT,
  updated_at      INTEGER NOT NULL
);
```

- Token tunnel berada di `secrets` dengan `owner_type='tunnel'`, `name='token'`.
- `runtime_status` dan `dns_status` sengaja dipisah: DNS bisa `active` sementara proses tunnel `error`, atau sebaliknya.
- `provider='none'` mewajibkan `hostname`/`public_url` kosong.
- `auto_start` default `0`; tunnel bersifat opt-in dan tidak ikut start hanya karena workspace start.
- Satu domain aktif per workspace pada MVP; `hostname` dan `public_url` unik agar satu domain tidak menunjuk dua target. Multi-domain/riwayat domain ditunda.

### 5.7 Task board & queue (Fase 1+)

```sql
CREATE TABLE tickets (
  id              TEXT PRIMARY KEY,
  workspace_id    TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  title           TEXT NOT NULL,
  description     TEXT NOT NULL DEFAULT '',
  state           TEXT NOT NULL CHECK (state IN ('open','claimed','in_progress','review','blocked','done','cancelled','unfinished')),
  owner_agent     TEXT,
  scope_json      TEXT NOT NULL DEFAULT '[]',
  claim_expires_at INTEGER,
  expires_at      INTEGER,
  plan_version    INTEGER NOT NULL DEFAULT 1,
  contract_mutations INTEGER NOT NULL DEFAULT 0,
  plan_frozen     INTEGER NOT NULL DEFAULT 0,
  plan_frozen_reason TEXT NOT NULL DEFAULT '',
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL,
  UNIQUE (workspace_id, id)
);

CREATE TABLE ticket_dependencies (
  workspace_id     TEXT NOT NULL,
  ticket_id        TEXT NOT NULL,
  depends_on_id    TEXT NOT NULL,
  PRIMARY KEY (workspace_id, ticket_id, depends_on_id),
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, depends_on_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE,
  CHECK (ticket_id <> depends_on_id)
);

CREATE TABLE ticket_locks (
  workspace_id TEXT NOT NULL,
  ticket_id    TEXT NOT NULL,
  path         TEXT NOT NULL,
  symbol       TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (workspace_id, path, symbol),
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

-- Kontrak simbol yang direncanakan tiket (nama, parameter, return, aturan).
CREATE TABLE ticket_contracts (
  workspace_id   TEXT NOT NULL,
  ticket_id      TEXT NOT NULL,
  symbol         TEXT NOT NULL,
  kind           TEXT NOT NULL CHECK (kind IN ('function','struct','enum','trait','module')),
  signature_json TEXT NOT NULL DEFAULT '{}',
  -- Hash SHA-256 permukaan publik dari AST (D24 #3); '' = belum tervalidasi AST.
  public_hash    TEXT NOT NULL DEFAULT '',
  version        INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (workspace_id, ticket_id, symbol),
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

-- Referensi pemakaian: tiket ini MEMAKAI simbol dari tiket lain.
CREATE TABLE ticket_refs (
  workspace_id     TEXT NOT NULL,
  ticket_id        TEXT NOT NULL,
  ref_ticket_id    TEXT NOT NULL,
  symbol           TEXT NOT NULL,
  baseline_version INTEGER NOT NULL DEFAULT 1, -- versi kontrak saat deklarasi/di-ack
  note             TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (workspace_id, ticket_id, ref_ticket_id, symbol),
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, ref_ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

-- Read-edge dinamis: siapa yang pernah membaca tiket/plan lain (D23).
CREATE TABLE ticket_reads (
  workspace_id  TEXT NOT NULL,
  reader_ticket TEXT NOT NULL,
  read_ticket   TEXT NOT NULL,
  last_version  INTEGER NOT NULL,
  read_at       INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, reader_ticket, read_ticket),
  FOREIGN KEY (workspace_id, reader_ticket)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, read_ticket)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

-- Notice durable per tiket; dikirim ulang (piggyback/SSE) sampai di-ack.
CREATE TABLE ticket_notices (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  ticket_id    TEXT NOT NULL,
  from_ticket  TEXT NOT NULL,
  symbol       TEXT NOT NULL DEFAULT '',
  kind         TEXT NOT NULL CHECK (kind IN ('plan_changed','stale_ref','unfinished_set')),
  message      TEXT NOT NULL,
  state        TEXT NOT NULL CHECK (state IN ('pending','acked')),
  created_at   INTEGER NOT NULL,
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_contracts_symbol ON ticket_contracts(workspace_id, symbol);
CREATE INDEX idx_refs_symbol      ON ticket_refs(workspace_id, symbol);
CREATE INDEX idx_reads_target     ON ticket_reads(workspace_id, read_ticket);
CREATE INDEX idx_notices_pending  ON ticket_notices(workspace_id, ticket_id, state);
```

- Klaim tiket memakai transaksi `BEGIN IMMEDIATE` + `UPDATE ... WHERE state='open'`.
- `ticket_locks` mencegah dua tiket menulis simbol yang sama; `symbol = ''` berarti lock tingkat file.
- FK komposit `(workspace_id, ticket_id)` mencegah dependency/lock menautkan tiket lintas workspace.
- `tool_calls` menyimpan riwayat eksekusi dan idempotency key; queue itu sendiri in-memory pada MVP (tanpa durable replay).
- `claim_expires_at` adalah lease klaim; janitor melepas klaim kedaluwarsa → tiket kembali `open`, dicatat di audit.
- `expires_at` adalah TTL tiket; janitor menghapus tiket expired yang `open`/`blocked`/`cancelled` (studio yang melakukan delete, bukan agen). Tiket `claimed`/`in_progress` tidak dihapus; lease-nya dilepas dulu.
- `unfinished` adalah state yang diset **sistem** saat commit tiket lain mengubah kontrak simbol yang direferensikan; alasan dicatat di riwayat transisi dan audit (D23). Agen tidak dapat menyetel `unfinished` langsung.
- `ticket_contracts`/`ticket_refs` hanya valid dalam satu workspace (FK komposit); dipakai untuk pencarian propagasi per simbol (`idx_contracts_symbol`, `idx_refs_symbol`).
- **Plan hidup (D23):** `plan_version` tiket naik setiap plan diubah — termasuk perubahan di tengah kerja agen — dan langsung memicu propagasi (notice/`unfinished`) ke pemakai; tidak menunggu commit.
- `ticket_reads` mencatat read-edge dinamis (siapa membaca tiket lain); notice informasional mengalir ke reader tanpa perlu deklarasi formal.
- Preflight commit memverifikasi simbol yang disentuh buffer terhadap kontrak versi terbaru; stale → commit ditolak dengan pesan versi (`stale_ref`), notice di-ack saat agen membaca ulang plan versi baru.
- Freeze plan (plan lock) hanya oleh planner/owner, teraudit; dashboard menampilkan churn rate per tiket.
- **Anti-livelock (D24):** `contract_mutations` melampaui `ticket.max_contract_mutations` → kontrak Frozen + `ERR_CONTRACT_FROZEN` deterministik (jalur: logika internal atau `escalate_to_architect`). Tool mutasi wajib membawa `base_versions` (per-simbol `ticket::symbol` sejak F2a, fallback per-tiket); diverifikasi atomik dalam satu transaksi, stale → tolak + structured diff di error. Refactor internal dengan `public_contract_hash` sama tidak menaikkan versi/tidak mengirim alert; `propose_contract_change` eksplisit selalu menaikkan versi. Ping-pong mutasi dua arah (>3 dalam jendela default 3 menit) → kedua tiket dibekukan + eskalasi ke tiket induk. History mutasi di audit (SQLite), bukan in-memory.
- `ticket_contracts.public_hash` (migrasi `0003_phase2a`, F2a) menyimpan hash AST permukaan publik (grammar Rust). `ticket.contract` dengan `source` bersifat **implicit**: versi naik hanya bila hash berubah; `ticket.propose_contract_change` bersifat **explicit**: selalu naik. Upsert tanpa `source` mereset hash ke `''` (gate nonaktif sampai divalidasi ulang).

```sql
CREATE TABLE tool_calls (
  id               TEXT PRIMARY KEY,
  workspace_id     TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  ticket_id        TEXT REFERENCES tickets(id) ON DELETE SET NULL,
  agent_id         TEXT,
  tool_name        TEXT NOT NULL,
  state            TEXT NOT NULL CHECK (state IN ('queued','running','succeeded','failed','timed_out','cancelled','expired')),
  idempotency_key  TEXT,
  deadline_at      INTEGER,
  created_at       INTEGER NOT NULL,
  started_at       INTEGER,
  finished_at      INTEGER,
  error_code       TEXT,
  UNIQUE (workspace_id, idempotency_key)
);
```

- State final: `queued`, `running`, `succeeded`, `failed`, `timed_out`, `cancelled`, `expired`.
- `expired` = deadline lewat sebelum `running`; `timed_out` = eksekusi melewati deadline.
- State antrean di dashboard (`pending`, `running`, `waiting_merge`, `completed`, `failed`) adalah tampilan turunan, bukan enum yang disimpan.

### 5.8 Audit, metrik, event

```sql
CREATE TABLE audit_log (
  id            TEXT PRIMARY KEY,
  actor_type    TEXT NOT NULL CHECK (actor_type IN ('user','cli','system','oauth')),
  actor_id      TEXT,
  action        TEXT NOT NULL,
  workspace_id  TEXT,
  target_type   TEXT,
  target_id     TEXT,
  ip            TEXT,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at    INTEGER NOT NULL
);

CREATE TABLE metrics_rollup (
  bucket_start INTEGER NOT NULL,
  bucket_size  TEXT NOT NULL CHECK (bucket_size IN ('1m','5m','1h','1d')),
  workspace_id TEXT NOT NULL,
  metric       TEXT NOT NULL,
  value        REAL NOT NULL,
  PRIMARY KEY (bucket_start, bucket_size, workspace_id, metric)
);
```

- `audit_log.workspace_id` sengaja **tanpa FK** agar riwayat tetap ada setelah workspace dihapus.
- `metadata_json` tidak boleh memuat token, password, header sensitif, atau isi file.
- Metrik mentah dipangkas; rollup disimpan lebih lama.

## 6. Index & constraint penting

```sql
CREATE INDEX idx_sessions_expires        ON sessions(expires_at);
CREATE UNIQUE INDEX idx_runtime_actual_port
  ON workspace_runtime(actual_port)
  WHERE actual_port IS NOT NULL AND status IN ('starting','running','degraded');
CREATE INDEX idx_tokens_workspace        ON api_tokens(workspace_id, revoked_at);
CREATE INDEX idx_mcp_sessions_expires    ON mcp_sessions(expires_at);
CREATE INDEX idx_connections_workspace   ON upstream_connections(workspace_id);
CREATE INDEX idx_operations_workspace    ON operations(workspace_id, created_at);
CREATE INDEX idx_tickets_workspace_state ON tickets(workspace_id, state);
CREATE INDEX idx_tool_calls_workspace    ON tool_calls(workspace_id, created_at);
CREATE INDEX idx_audit_created           ON audit_log(created_at);
CREATE INDEX idx_audit_workspace         ON audit_log(workspace_id, created_at);
CREATE UNIQUE INDEX idx_tunnel_hostname
  ON tunnel_config(hostname) WHERE hostname IS NOT NULL;
CREATE UNIQUE INDEX idx_tunnel_public_url
  ON tunnel_config(public_url) WHERE public_url IS NOT NULL;
```

Constraint aplikasi yang tidak bisa diekspresikan di SQL:

- Hanya satu user.
- `auth_mode='none'` → host loopback dan `tunnel_config.provider='none'`.
- `public_url` harus `https://` untuk provider tunnel; `http://` hanya untuk `external` loopback.
- `preferred_port` tidak boleh sama dengan port control plane.
- Nama header valid menurut RFC 7230; nilai tanpa CR/LF.
- `upstream_connections.url` hanya `http`/`https`, bukan link-local/metadata.
- Satu domain aktif per workspace (`hostname`/`public_url` unik).
- `cors.mode='auto'` efektif `off` bila `public_url` kosong.
- Dua workspace boleh memakai `project_dir` yang sama, tetapi dashboard menampilkan peringatan konflik tulis.
- Instance settings tidak disimpan di SQLite pada MVP.

## 7. Secret & master key

- Master key 32 byte acak; **tidak disimpan di SQLite**.
- Urutan sumber: OS keyring → file `0600` (`~/.local/share/mcp-studio/master.key`) → env `MCP_STUDIO_MASTER_KEY`.
- Cipher default XChaCha20-Poly1305; alternatif AES-256-GCM.
- Setiap secret punya nonce unik dan `key_version`.
- Rotasi: dekripsi dengan key lama → enkripsi dengan key baru → naikkan `key_version` → hapus key lama setelah semua baris termigrasi.
- Jika key hilang, secret tidak dapat dipulihkan; UI menandai “perlu diisi ulang”.
- Key tidak pernah diturunkan dari password, tidak masuk export, dan tidak muncul di log/error.

## 8. Migrasi

- File migrasi: `migrations/0001_init.sql`, `0002_...sql`; satu transaksi per file.
- `schema_migrations` mencatat versi yang sudah diterapkan.
- Binary menolak start bila versi DB **lebih baru** dari yang didukung.
- Sebelum migrasi: backup otomatis (`VACUUM INTO` atau backup API) + catat versi asal.
- Migrasi harus **idempoten dalam transaksi** dan tidak bergantung pada data runtime.
- Tidak ada down-migration; rollback = restore backup.
- Perubahan destruktif (drop/rename kolom) memerlukan flag eksplisit dan dokumentasi upgrade.
- Migrasi dijalankan dengan lock tunggal; instance kedua menunggu atau gagal dengan pesan jelas.

## 9. Penghapusan & retensi

**Hapus workspace:**

1. Hentikan listener dan tunnel.
2. Cabut token dan sesi MCP.
3. Hapus config, runtime, connection, secret, ticket, dan tool call terkait (cascade).
4. Hapus direktori journal buffer `data_dir/buffers/<workspace>/` (D18).
5. Simpan audit dengan `workspace_id = NULL` dan snapshot nama/slug di `metadata_json`.
6. **Direktori proyek tidak disentuh.**

**Retensi:**

| Data | Retensi default |
| --- | --- |
| Sesi kedaluwarsa | dipangkas harian |
| Operasi selesai | 30 hari |
| Tool call | 30 hari (dapat dikonfigurasi) |
| Audit | 1 tahun |
| Metrik mentah | 7 hari |
| Rollup metrik | 90 hari |

## 10. Backup, restore, export

- Backup DB memakai SQLite backup API atau `VACUUM INTO`; jangan copy file saat WAL aktif tanpa checkpoint.
- Backup **tidak** menyertakan master key; key dibackup terpisah.
- Backup DB **tidak** menyertakan journal buffer; pekerjaan belum-commit hidup di file journal (`data_dir/buffers/`). Backup journal opsional terpisah bila diinginkan.
- Restore wajib cocok dengan key yang benar; jika tidak, secret harus diisi ulang.
- Export workspace berisi config non-secret + connection profile non-secret; tidak pernah berisi token, client secret, header sensitif, atau isi file.
- Import membuat workspace baru dengan slug baru bila bentrok; secret harus diisi ulang.
- Export/import tidak memindahkan direktori proyek.

## 11. Invariant

- [ ] Tidak mungkin ada dua user.
- [ ] Tidak mungkin ada dua workspace dengan slug sama.
- [ ] Tidak mungkin ada dua listener aktif memakai `actual_port` sama.
- [ ] `auth: none` tidak mungkin disimpan untuk host non-loopback atau tunnel aktif.
- [ ] Token, client secret, header sensitif, dan token tunnel tidak pernah tersimpan plaintext.
- [ ] Menghapus workspace tidak menghapus direktori proyek.
- [ ] Audit tetap ada setelah workspace dihapus.
- [ ] Runtime state tidak pernah menimpa config.
- [ ] DB versi lebih baru menolak start, bukan merusak data.
- [ ] Key hilang menghasilkan status yang jelas, bukan data rusak diam-diam.

## 12. Acceptance criteria

- [ ] Skema awal dapat dibuat dari nol dengan satu migrasi.
- [ ] Migrasi berjalan dalam transaksi dan menghasilkan backup sebelum perubahan.
- [ ] Constraint single-user, slug unik, dan port unik diuji.
- [ ] `auth: none` + publik ditolak di lapisan data/aplikasi.
- [ ] Secret terenkripsi, termasker, dan dapat dirotasi.
- [ ] Restore DB tanpa key menghasilkan error yang dapat ditindaklanjuti.
- [ ] Hapus workspace membersihkan data terkait tetapi mempertahankan audit.
- [ ] Export tidak mengandung secret.
- [ ] Query lintas workspace tidak mungkin dilakukan tanpa filter eksplisit.
