-- 0067_proxy_oauth_config: OAuth 2.1 configuration and token TTL per Proxy Hub instance.

CREATE TABLE proxy_oauth_config (
  proxy_id              TEXT PRIMARY KEY REFERENCES proxy_instances(id) ON DELETE CASCADE,
  issuer                TEXT NOT NULL,
  client_id             TEXT,
  scopes_json           TEXT NOT NULL DEFAULT '[]',
  audience              TEXT,
  resource              TEXT,
  pkce_required         INTEGER NOT NULL DEFAULT 1 CHECK (pkce_required IN (0,1)),
  jwks_cache_ttl_ms     INTEGER NOT NULL DEFAULT 600000,
  access_token_ttl_secs INTEGER,
  updated_at            INTEGER NOT NULL
);
