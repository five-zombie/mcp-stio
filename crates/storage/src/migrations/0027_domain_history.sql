-- 0027_domain_history: table schema and indexes.

CREATE TABLE domain_history (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  hostname     TEXT NOT NULL,
  action       TEXT NOT NULL CHECK (action IN ('added','promoted_primary','verified','removed')),
  dns_status   TEXT,
  detail       TEXT NOT NULL DEFAULT '',
  created_at   INTEGER NOT NULL
);

CREATE INDEX idx_domain_history_ws ON domain_history(workspace_id, created_at DESC);
