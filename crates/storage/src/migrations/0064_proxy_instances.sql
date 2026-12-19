-- 0064_proxy_instances: standalone transparent/coordinated MCP proxy gateway instances.

CREATE TABLE proxy_instances (
  id                          TEXT PRIMARY KEY,
  slug                        TEXT NOT NULL UNIQUE,
  title                       TEXT NOT NULL,
  description                 TEXT NOT NULL DEFAULT '',
  host                        TEXT NOT NULL DEFAULT '127.0.0.1',
  preferred_port              INTEGER,
  target_url                  TEXT NOT NULL DEFAULT '',
  transport                   TEXT NOT NULL DEFAULT 'streamable' CHECK (transport IN ('streamable','sse')),
  mcp_mode                    TEXT NOT NULL DEFAULT 'transparent' CHECK (mcp_mode IN ('transparent','coordinated')),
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
