-- 0021_oauth_single_session_and_remember: OAuth consent single_session flag
-- and SQLite-persisted remembered consents (T-28.1, D45).

ALTER TABLE oauth_auth_codes ADD COLUMN single_session INTEGER NOT NULL DEFAULT 0 CHECK (single_session IN (0,1));
ALTER TABLE oauth_refresh_tokens ADD COLUMN single_session INTEGER NOT NULL DEFAULT 0 CHECK (single_session IN (0,1));
ALTER TABLE proxy_oauth_auth_codes ADD COLUMN single_session INTEGER NOT NULL DEFAULT 0 CHECK (single_session IN (0,1));
ALTER TABLE proxy_oauth_refresh_tokens ADD COLUMN single_session INTEGER NOT NULL DEFAULT 0 CHECK (single_session IN (0,1));

CREATE TABLE oauth_remembered_consents (
  target_kind          TEXT NOT NULL CHECK (target_kind IN ('workspace','proxy')),
  target_id            TEXT NOT NULL,
  user_id              INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  client_id            TEXT NOT NULL,
  redirect_uri         TEXT NOT NULL,
  resource             TEXT NOT NULL DEFAULT '',
  scopes_json          TEXT NOT NULL DEFAULT '[]',
  single_session       INTEGER NOT NULL DEFAULT 0 CHECK (single_session IN (0,1)),
  pinned_session_id    TEXT,
  session_refreshed_at INTEGER,
  session_expires_at   INTEGER,
  created_at           INTEGER NOT NULL,
  updated_at           INTEGER NOT NULL,
  revoked_at           INTEGER,
  PRIMARY KEY (target_kind, target_id, client_id, redirect_uri, resource)
);

CREATE INDEX idx_oauth_remembered_consents_target
  ON oauth_remembered_consents(target_kind, target_id, revoked_at);
CREATE INDEX idx_oauth_remembered_consents_user
  ON oauth_remembered_consents(user_id, revoked_at);
