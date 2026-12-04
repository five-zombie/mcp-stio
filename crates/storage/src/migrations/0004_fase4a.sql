-- 0004_fase4a: control plane auth (F4a): akun single-user, sesi dashboard,
-- konfigurasi OAuth dashboard, dan identitas OAuth.
--
-- Skema mengikuti .knowledges/docs/data-model.md §5.2, dengan satu tambahan:
-- `sessions.csrf_hash` menyimpan hash token CSRF per-sesi
-- (docs/control-plane-api.md §4.2 "Token CSRF terikat ke sesi"). Nilai mentah
-- hanya dikirim sekali di response; DB hanya menyimpan hash.
--
-- `users` hanya boleh satu baris (CHECK id = 1); migrasi tidak membuat baris —
-- baris dibuat lewat setup first-run (FR-12.1/FR-12.2).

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
  csrf_hash      BLOB NOT NULL,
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

CREATE INDEX idx_sessions_expires ON sessions(expires_at);
CREATE INDEX idx_sessions_user    ON sessions(user_id);
