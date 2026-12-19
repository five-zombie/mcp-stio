-- 0018_workspace_runtime: table schema.

CREATE TABLE workspace_runtime (
  workspace_id  TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  status        TEXT NOT NULL CHECK (status IN ('stopped','starting','running','stopping','degraded','error')),
  actual_port   INTEGER,
  pid           INTEGER,
  started_at    INTEGER,
  last_error    TEXT,
  updated_at    INTEGER NOT NULL
);
