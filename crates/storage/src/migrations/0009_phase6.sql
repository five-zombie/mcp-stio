-- Phase 6: Proxy / Gateway — upstream_connections & upstream_runtime (data-model.md §5.5).

CREATE TABLE IF NOT EXISTS upstream_connections (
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

CREATE TABLE IF NOT EXISTS upstream_runtime (
  connection_id   TEXT PRIMARY KEY REFERENCES upstream_connections(id) ON DELETE CASCADE,
  status          TEXT NOT NULL DEFAULT 'unknown' CHECK (status IN ('unknown','healthy','degraded','down')),
  latency_ms      INTEGER,
  last_checked_at INTEGER,
  last_error      TEXT,
  updated_at      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_connections_workspace
  ON upstream_connections(workspace_id, enabled);
