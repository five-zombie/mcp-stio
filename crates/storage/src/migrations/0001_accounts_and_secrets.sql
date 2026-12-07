-- 0001_accounts_and_secrets: v1-clean baseline for metadata, single-user auth,
-- polymorphic AEAD secrets, and append-only audit log (D39).

CREATE TABLE app_meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

INSERT INTO app_meta (key, value) VALUES ('schema_epoch', 'v1-clean-2');
INSERT INTO app_meta (key, value) VALUES ('schema_baseline', '0001');
INSERT INTO app_meta (key, value) VALUES ('key_version', '1');
INSERT INTO app_meta (key, value) VALUES ('schema_created_at_ms', CAST(strftime('%s','now') AS INTEGER) * 1000);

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
  id                   INTEGER PRIMARY KEY CHECK (id = 1),
  enabled              INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
  issuer               TEXT,
  client_id            TEXT,
  scopes_json          TEXT NOT NULL DEFAULT '["openid","profile","email"]',
  redirect_uri         TEXT,
  allow_email_link     INTEGER NOT NULL DEFAULT 0 CHECK (allow_email_link IN (0,1)),
  allowed_domains_json TEXT NOT NULL DEFAULT '[]',
  updated_at           INTEGER NOT NULL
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

CREATE INDEX idx_sessions_expires ON sessions(expires_at);
CREATE INDEX idx_sessions_user    ON sessions(user_id);
CREATE INDEX idx_secrets_owner    ON secrets(owner_type, owner_id);
CREATE INDEX idx_audit_created    ON audit_log(created_at);
CREATE INDEX idx_audit_workspace  ON audit_log(workspace_id, created_at);
