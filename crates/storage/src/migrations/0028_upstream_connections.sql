-- 0028_upstream_connections: table schema and indexes.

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

CREATE INDEX idx_connections_workspace ON upstream_connections(workspace_id, enabled);
