-- 0004_phase4a: control plane auth (F4a): single-user account, dashboard sessions,
-- dashboard OAuth configuration, and OAuth identities.
--
-- Schema follows .knowledges/docs/data-model.md §5.2, with one addition:
-- `sessions.csrf_hash` stores the per-session CSRF token hash
-- (docs/control-plane-api.md §4.2 "CSRF token bound to session"). The raw value
-- is sent only once in the response; the DB stores only the hash.
--
-- `users` may only have one row (CHECK id = 1); the migration does not create a row —
-- the row is created via first-run setup (FR-12.1/FR-12.2).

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
