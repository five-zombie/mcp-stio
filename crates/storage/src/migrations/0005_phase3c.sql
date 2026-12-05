-- 0005_phase3c: workspace auth (F3c) — bearer tokens, OAuth resource server,
-- and MCP protocol sessions. Schema follows .knowledges/docs/data-model.md §5.4.
--
-- Notes:
--   * `api_tokens.token_hash` = SHA-256(token + pepper); only the hash + `prefix`
--     are stored. The raw token exists only in the creation response.
--   * `workspace_oauth_config` stores per-workspace resource server configuration;
--     client secret (if any) lives in the `secrets` table (F3a/F5).
--   * `mcp_sessions` separates protocol sessions from dashboard sessions.

CREATE TABLE api_tokens (
  id            TEXT PRIMARY KEY,
  workspace_id  TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  token_hash    BLOB NOT NULL UNIQUE,
  prefix        TEXT NOT NULL,
  scopes_json   TEXT NOT NULL,
  expires_at    INTEGER,
  last_used_at  INTEGER,
  revoked_at    INTEGER,
  created_at    INTEGER NOT NULL
);

CREATE TABLE workspace_oauth_config (
  workspace_id       TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  issuer             TEXT NOT NULL,
  client_id          TEXT,
  scopes_json        TEXT NOT NULL DEFAULT '[]',
  audience           TEXT,
  resource           TEXT,
  pkce_required      INTEGER NOT NULL DEFAULT 1 CHECK (pkce_required IN (0,1)),
  jwks_cache_ttl_ms  INTEGER NOT NULL DEFAULT 600000,
  introspection      INTEGER NOT NULL DEFAULT 0 CHECK (introspection IN (0,1)),
  updated_at         INTEGER NOT NULL
);

CREATE TABLE mcp_sessions (
  id_hash          BLOB PRIMARY KEY,
  workspace_id     TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  agent_id         TEXT,
  protocol_version TEXT NOT NULL,
  created_at       INTEGER NOT NULL,
  last_seen        INTEGER NOT NULL,
  expires_at       INTEGER NOT NULL
);

CREATE INDEX idx_tokens_workspace     ON api_tokens(workspace_id, revoked_at);
CREATE INDEX idx_mcp_sessions_expires ON mcp_sessions(expires_at);
