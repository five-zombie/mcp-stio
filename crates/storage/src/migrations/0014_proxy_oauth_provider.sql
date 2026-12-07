-- 0014_proxy_oauth_provider: Built-in OAuth 2.1 DCR / Auth Code / Refresh Token tables for standalone Proxy Hub.

CREATE TABLE proxy_oauth_dynamic_clients (
  client_id                  TEXT PRIMARY KEY,
  proxy_id                   TEXT NOT NULL REFERENCES proxy_instances(id) ON DELETE CASCADE,
  client_name                TEXT NOT NULL DEFAULT '',
  redirect_uris_json         TEXT NOT NULL,
  grant_types_json           TEXT NOT NULL,
  response_types_json        TEXT NOT NULL,
  token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
  client_secret_hash         BLOB,
  created_at                 INTEGER NOT NULL,
  last_used_at               INTEGER
);

CREATE TABLE proxy_oauth_auth_codes (
  code_hash             BLOB PRIMARY KEY,
  proxy_id              TEXT NOT NULL REFERENCES proxy_instances(id) ON DELETE CASCADE,
  client_id             TEXT NOT NULL,
  user_id               INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  redirect_uri          TEXT NOT NULL,
  code_challenge        TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL DEFAULT 'S256',
  resource              TEXT,
  expires_at            INTEGER NOT NULL,
  used_at               INTEGER,
  created_at            INTEGER NOT NULL
);

CREATE TABLE proxy_oauth_refresh_tokens (
  token_hash    BLOB PRIMARY KEY,
  proxy_id      TEXT NOT NULL REFERENCES proxy_instances(id) ON DELETE CASCADE,
  client_id     TEXT NOT NULL,
  user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  resource      TEXT,
  expires_at    INTEGER NOT NULL,
  revoked_at    INTEGER,
  created_at    INTEGER NOT NULL
);

CREATE INDEX idx_proxy_oauth_dcr_proxy   ON proxy_oauth_dynamic_clients(proxy_id, created_at DESC);
CREATE INDEX idx_proxy_oauth_codes_exp   ON proxy_oauth_auth_codes(expires_at);
CREATE INDEX idx_proxy_oauth_rt_proxy    ON proxy_oauth_refresh_tokens(proxy_id, client_id);
