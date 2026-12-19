-- 0031_workspace_oauth_config: per-workspace OAuth 2.1 resource server & token TTL settings.

CREATE TABLE workspace_oauth_config (
  workspace_id          TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  issuer                TEXT NOT NULL,
  client_id             TEXT,
  scopes_json           TEXT NOT NULL DEFAULT '[]',
  audience              TEXT,
  resource              TEXT,
  pkce_required         INTEGER NOT NULL DEFAULT 1 CHECK (pkce_required IN (0,1)),
  jwks_cache_ttl_ms     INTEGER NOT NULL DEFAULT 600000,
  introspection         INTEGER NOT NULL DEFAULT 0 CHECK (introspection IN (0,1)),
  access_token_ttl_secs INTEGER,
  updated_at            INTEGER NOT NULL
);
