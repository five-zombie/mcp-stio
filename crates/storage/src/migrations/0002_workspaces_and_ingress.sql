-- 0002_workspaces_and_ingress: v1-clean baseline for workspaces, HTTP policy split,
-- runtime lifecycle, bearer/OAuth/DCR auth, MCP sessions + delegations, tunnels, and upstreams (D39).

CREATE TABLE workspaces (
  id                    TEXT PRIMARY KEY,
  slug                  TEXT NOT NULL UNIQUE,
  title                 TEXT NOT NULL,
  description           TEXT NOT NULL DEFAULT '',
  project_dir           TEXT NOT NULL,
  host                  TEXT NOT NULL DEFAULT '127.0.0.1',
  preferred_port        INTEGER,
  mcp_name              TEXT NOT NULL,
  mcp_version           TEXT NOT NULL,
  mcp_instructions      TEXT NOT NULL DEFAULT '',
  auth_mode             TEXT NOT NULL CHECK (auth_mode IN ('bearer','oauth','none')),
  enabled               INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  auto_start            INTEGER NOT NULL DEFAULT 0 CHECK (auto_start IN (0,1)),
  maintenance           INTEGER NOT NULL DEFAULT 0 CHECK (maintenance IN (0,1)),
  symbol_source         TEXT NOT NULL DEFAULT 'auto' CHECK (symbol_source IN ('auto','knl-view','lsp','treesitter')),
  require_plan_approval INTEGER NOT NULL DEFAULT 0 CHECK (require_plan_approval IN (0,1)),
  created_at            INTEGER NOT NULL,
  updated_at            INTEGER NOT NULL
);

CREATE TABLE workspace_http_policy (
  workspace_id          TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  ignored_paths_json    TEXT NOT NULL DEFAULT '[]',
  response_headers_json TEXT NOT NULL DEFAULT '{}',
  require_headers_json  TEXT NOT NULL DEFAULT '[]',
  cors_json             TEXT NOT NULL DEFAULT '{"mode":"auto"}',
  updated_at            INTEGER NOT NULL
);

CREATE TABLE workspace_runtime (
  workspace_id  TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  status        TEXT NOT NULL CHECK (status IN ('stopped','starting','running','stopping','degraded','error')),
  actual_port   INTEGER,
  pid           INTEGER,
  started_at    INTEGER,
  last_error    TEXT,
  updated_at    INTEGER NOT NULL
);

CREATE TABLE operations (
  id            TEXT PRIMARY KEY,
  workspace_id  TEXT REFERENCES workspaces(id) ON DELETE SET NULL,
  kind          TEXT NOT NULL CHECK (kind IN (
                  'workspace.start','workspace.stop','workspace.restart','workspace.reload',
                  'workspace.delete','tunnel.start','tunnel.stop','tunnel.restart',
                  'connection.test','port.check','diagnostics.run')),
  state         TEXT NOT NULL CHECK (state IN ('queued','running','succeeded','failed','cancelled')),
  error_code    TEXT,
  error_message TEXT,
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL,
  finished_at   INTEGER
);

CREATE TABLE workspace_auth_methods (
  workspace_id  TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  method        TEXT NOT NULL CHECK (method IN ('bearer','oauth','none')),
  applies_to    TEXT NOT NULL DEFAULT 'all' CHECK (applies_to IN ('all','local_only','public_only')),
  enabled       INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  updated_at    INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, method),
  CHECK (method <> 'none' OR applies_to = 'local_only')
);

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

CREATE TABLE oauth_dynamic_clients (
  client_id                  TEXT PRIMARY KEY,
  workspace_id               TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  client_name                TEXT NOT NULL DEFAULT '',
  redirect_uris_json         TEXT NOT NULL,
  grant_types_json           TEXT NOT NULL,
  response_types_json        TEXT NOT NULL,
  token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
  client_secret_hash         BLOB,
  scopes_json                TEXT NOT NULL DEFAULT '[]',
  created_at                 INTEGER NOT NULL,
  last_used_at               INTEGER
);

CREATE TABLE oauth_auth_codes (
  code_hash             BLOB PRIMARY KEY,
  workspace_id          TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  client_id             TEXT NOT NULL,
  user_id               INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  redirect_uri          TEXT NOT NULL,
  code_challenge        TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL DEFAULT 'S256',
  scopes_json           TEXT NOT NULL,
  resource              TEXT,
  expires_at            INTEGER NOT NULL,
  used_at               INTEGER,
  created_at            INTEGER NOT NULL
);

CREATE TABLE oauth_refresh_tokens (
  token_hash    BLOB PRIMARY KEY,
  workspace_id  TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  client_id     TEXT NOT NULL,
  user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  scopes_json   TEXT NOT NULL,
  resource      TEXT,
  expires_at    INTEGER NOT NULL,
  revoked_at    INTEGER,
  created_at    INTEGER NOT NULL
);

CREATE TABLE mcp_sessions (
  id_hash          BLOB PRIMARY KEY,
  workspace_id     TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  session_key      TEXT NOT NULL DEFAULT '',
  session_source   TEXT NOT NULL DEFAULT 'mcp_header' CHECK (session_source IN ('mcp_header','body_uuid')),
  alias            TEXT NOT NULL DEFAULT '',
  agent_id         TEXT,
  protocol_version TEXT NOT NULL,
  idle_ttl_ms      INTEGER NOT NULL DEFAULT 1200000,
  created_at       INTEGER NOT NULL,
  last_seen        INTEGER NOT NULL,
  expires_at       INTEGER NOT NULL
);

CREATE TABLE mcp_session_delegations (
  workspace_id    TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  session_id_hash BLOB NOT NULL REFERENCES mcp_sessions(id_hash) ON DELETE CASCADE,
  capability      TEXT NOT NULL CHECK (capability IN ('knowledge_write','ticket_create','lsp_exec')),
  granted_by      TEXT,
  granted_at      INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, session_id_hash, capability)
);

CREATE TABLE tunnel_config (
  workspace_id              TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  provider                  TEXT NOT NULL DEFAULT 'none' CHECK (provider IN ('none','cloudflare','generic','external')),
  hostname                  TEXT UNIQUE,
  public_url                TEXT UNIQUE,
  command                   TEXT,
  auto_start                INTEGER NOT NULL DEFAULT 0 CHECK (auto_start IN (0,1)),
  health_path               TEXT NOT NULL DEFAULT '/health',
  trusted_proxy_cidrs_json  TEXT NOT NULL DEFAULT '[]',
  verify_public_url         INTEGER NOT NULL DEFAULT 0 CHECK (verify_public_url IN (0,1)),
  updated_at                INTEGER NOT NULL
);

CREATE TABLE tunnel_runtime (
  workspace_id    TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  runtime_status  TEXT NOT NULL CHECK (runtime_status IN ('stopped','starting','running','degraded','error')),
  dns_status      TEXT NOT NULL CHECK (dns_status IN ('pending','active','mismatch','error')),
  last_checked_at INTEGER,
  last_error      TEXT,
  updated_at      INTEGER NOT NULL
);

CREATE TABLE upstream_connections (
  id             TEXT PRIMARY KEY,
  workspace_id   TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name           TEXT NOT NULL,
  url            TEXT NOT NULL,
  transport      TEXT NOT NULL DEFAULT 'streamable' CHECK (transport IN ('streamable','sse')),
  auth_mode      TEXT NOT NULL DEFAULT 'none' CHECK (auth_mode IN ('none','bearer','header')),
  headers_json   TEXT NOT NULL DEFAULT '{}',
  timeout_ms     INTEGER NOT NULL DEFAULT 60000 CHECK (timeout_ms BETWEEN 1000 AND 600000),
  health_path    TEXT NOT NULL DEFAULT '/health',
  enabled        INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL,
  UNIQUE (workspace_id, name)
);

CREATE TABLE upstream_runtime (
  connection_id   TEXT PRIMARY KEY REFERENCES upstream_connections(id) ON DELETE CASCADE,
  status          TEXT NOT NULL DEFAULT 'unknown' CHECK (status IN ('unknown','healthy','degraded','down')),
  latency_ms      INTEGER,
  last_checked_at INTEGER,
  last_error      TEXT,
  updated_at      INTEGER NOT NULL
);

CREATE INDEX idx_operations_workspace      ON operations(workspace_id, created_at DESC);
CREATE INDEX idx_operations_active         ON operations(workspace_id, state);
CREATE INDEX idx_tokens_workspace          ON api_tokens(workspace_id, revoked_at);
CREATE INDEX idx_oauth_dcr_workspace       ON oauth_dynamic_clients(workspace_id, created_at DESC);
CREATE INDEX idx_oauth_codes_expires       ON oauth_auth_codes(expires_at);
CREATE INDEX idx_oauth_rt_workspace        ON oauth_refresh_tokens(workspace_id, client_id);
CREATE INDEX idx_mcp_sessions_expires      ON mcp_sessions(expires_at);
CREATE INDEX idx_mcp_sessions_workspace_key ON mcp_sessions(workspace_id, session_key);
CREATE INDEX idx_mcp_session_delegations_ws ON mcp_session_delegations(workspace_id, capability);
CREATE INDEX idx_connections_workspace     ON upstream_connections(workspace_id, enabled);
