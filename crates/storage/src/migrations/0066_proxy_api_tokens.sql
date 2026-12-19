-- 0066_proxy_api_tokens: bearer tokens and optional scopes for Proxy Hub instances.

CREATE TABLE proxy_api_tokens (
  id           TEXT PRIMARY KEY,
  proxy_id     TEXT NOT NULL REFERENCES proxy_instances(id) ON DELETE CASCADE,
  token_hash   BLOB NOT NULL UNIQUE,
  prefix       TEXT NOT NULL,
  scopes_json  TEXT NOT NULL DEFAULT '[]',
  expires_at   INTEGER,
  last_used_at INTEGER,
  revoked_at   INTEGER,
  created_at   INTEGER NOT NULL
);

CREATE INDEX idx_proxy_api_tokens_proxy ON proxy_api_tokens(proxy_id);
