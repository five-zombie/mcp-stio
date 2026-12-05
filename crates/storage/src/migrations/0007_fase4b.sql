-- 0007_fase4b: tabel operations asinkron untuk lifecycle workspace/tunnel/diagnostik
-- (T-4.4, docs/data-model.md §5.3).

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

CREATE INDEX idx_operations_workspace ON operations(workspace_id, created_at DESC);
CREATE INDEX idx_operations_active    ON operations(workspace_id, state);
