-- 0070_proxy_oauth_refresh_tokens: Proxy Hub OAuth 2.1 refresh tokens with rotation grace & single-session.

CREATE TABLE proxy_oauth_refresh_tokens (
  token_hash     BLOB PRIMARY KEY,
  proxy_id       TEXT NOT NULL REFERENCES proxy_instances(id) ON DELETE CASCADE,
  client_id      TEXT NOT NULL,
  user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  resource       TEXT,
  single_session INTEGER NOT NULL DEFAULT 0 CHECK (single_session IN (0,1)),
  rotated_at     INTEGER,
  expires_at     INTEGER NOT NULL,
  revoked_at     INTEGER,
  created_at     INTEGER NOT NULL
);

CREATE INDEX idx_proxy_oauth_rt_proxy ON proxy_oauth_refresh_tokens(proxy_id, client_id);
