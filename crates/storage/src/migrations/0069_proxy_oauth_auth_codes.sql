-- 0069_proxy_oauth_auth_codes: Proxy Hub OAuth 2.1 authorization codes (PKCE S256 & single-session).

CREATE TABLE proxy_oauth_auth_codes (
  code_hash             BLOB PRIMARY KEY,
  proxy_id              TEXT NOT NULL REFERENCES proxy_instances(id) ON DELETE CASCADE,
  client_id             TEXT NOT NULL,
  user_id               INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  redirect_uri          TEXT NOT NULL,
  code_challenge        TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL DEFAULT 'S256',
  resource              TEXT,
  single_session        INTEGER NOT NULL DEFAULT 0 CHECK (single_session IN (0,1)),
  expires_at            INTEGER NOT NULL,
  used_at               INTEGER,
  created_at            INTEGER NOT NULL
);

CREATE INDEX idx_proxy_oauth_codes_exp ON proxy_oauth_auth_codes(expires_at);
