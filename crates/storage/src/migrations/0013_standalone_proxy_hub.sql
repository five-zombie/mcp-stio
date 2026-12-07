-- 0013_standalone_proxy_hub: Standalone Transparent MCP Proxy Gateway (#proxy-hub, F25 / D43).

CREATE TABLE proxy_instances (
  id                          TEXT PRIMARY KEY,
  slug                        TEXT NOT NULL UNIQUE,
  title                       TEXT NOT NULL,
  description                 TEXT NOT NULL DEFAULT '',
  host                        TEXT NOT NULL DEFAULT '127.0.0.1',
  preferred_port              INTEGER,
  target_url                  TEXT NOT NULL DEFAULT '',
  transport                   TEXT NOT NULL DEFAULT 'streamable' CHECK (transport IN ('streamable','sse')),
  timeout_ms                  INTEGER NOT NULL DEFAULT 30000 CHECK (timeout_ms BETWEEN 1000 AND 300000),
  allow_localhost_target      INTEGER NOT NULL DEFAULT 1 CHECK (allow_localhost_target IN (0,1)),
  forwarded_headers_json      TEXT NOT NULL DEFAULT '{}',
  confirm_target_handles_auth INTEGER NOT NULL DEFAULT 0 CHECK (confirm_target_handles_auth IN (0,1)),
  cors_json                   TEXT NOT NULL DEFAULT '{"mode":"auto"}',
  enabled                     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  auto_start                  INTEGER NOT NULL DEFAULT 0 CHECK (auto_start IN (0,1)),
  created_at                  INTEGER NOT NULL,
  updated_at                  INTEGER NOT NULL
);

CREATE TABLE proxy_auth_methods (
  proxy_id    TEXT NOT NULL REFERENCES proxy_instances(id) ON DELETE CASCADE,
  method      TEXT NOT NULL CHECK (method IN ('passthrough','bearer','oauth')),
  applies_to  TEXT NOT NULL DEFAULT 'all' CHECK (applies_to IN ('all','local_only','public_only')),
  enabled     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  updated_at  INTEGER NOT NULL,
  PRIMARY KEY (proxy_id, method)
);

CREATE TABLE proxy_api_tokens (
  id            TEXT PRIMARY KEY,
  proxy_id      TEXT NOT NULL REFERENCES proxy_instances(id) ON DELETE CASCADE,
  token_hash    BLOB NOT NULL UNIQUE,
  prefix        TEXT NOT NULL,
  expires_at    INTEGER,
  last_used_at  INTEGER,
  revoked_at    INTEGER,
  created_at    INTEGER NOT NULL
);

CREATE INDEX idx_proxy_api_tokens_proxy ON proxy_api_tokens(proxy_id);

CREATE TABLE proxy_oauth_config (
  proxy_id           TEXT PRIMARY KEY REFERENCES proxy_instances(id) ON DELETE CASCADE,
  issuer             TEXT NOT NULL,
  client_id          TEXT,
  scopes_json        TEXT NOT NULL DEFAULT '[]',
  audience           TEXT,
  resource           TEXT,
  pkce_required      INTEGER NOT NULL DEFAULT 1 CHECK (pkce_required IN (0,1)),
  jwks_cache_ttl_ms  INTEGER NOT NULL DEFAULT 600000,
  updated_at         INTEGER NOT NULL
);

CREATE TABLE proxy_tunnels (
  proxy_id        TEXT PRIMARY KEY REFERENCES proxy_instances(id) ON DELETE CASCADE,
  provider        TEXT NOT NULL DEFAULT 'none' CHECK (provider IN ('none','cloudflare','external')),
  hostname        TEXT,
  tunnel_id       TEXT,
  runtime_status  TEXT NOT NULL DEFAULT 'stopped' CHECK (runtime_status IN ('stopped','starting','running','degraded','error')),
  dns_status      TEXT NOT NULL DEFAULT 'unknown',
  last_error      TEXT,
  updated_at      INTEGER NOT NULL
);

CREATE TABLE proxy_runtime (
  proxy_id     TEXT PRIMARY KEY REFERENCES proxy_instances(id) ON DELETE CASCADE,
  status       TEXT NOT NULL DEFAULT 'stopped' CHECK (status IN ('stopped','starting','running','error')),
  actual_port  INTEGER,
  started_at   INTEGER,
  last_error   TEXT,
  updated_at   INTEGER NOT NULL
);

-- Extend polymorphic AEAD secrets table to support 'proxy_instance' owner_type.
CREATE TABLE secrets_new (
  id           TEXT PRIMARY KEY,
  owner_type   TEXT NOT NULL CHECK (owner_type IN ('dashboard_oauth','workspace_oauth','upstream_connection','tunnel','account_mfa','webhook','proxy_instance')),
  owner_id     TEXT NOT NULL,
  name         TEXT NOT NULL,
  nonce        BLOB NOT NULL,
  ciphertext   BLOB NOT NULL,
  key_version  INTEGER NOT NULL,
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL,
  UNIQUE (owner_type, owner_id, name)
);

INSERT INTO secrets_new (id, owner_type, owner_id, name, nonce, ciphertext, key_version, created_at, updated_at)
SELECT id, owner_type, owner_id, name, nonce, ciphertext, key_version, created_at, updated_at
FROM secrets;

DROP TABLE secrets;
ALTER TABLE secrets_new RENAME TO secrets;
CREATE INDEX idx_secrets_owner ON secrets(owner_type, owner_id);
