-- 0055_workspace_symbols: table schema and indexes.

CREATE TABLE workspace_symbols (
  workspace_id  TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  path          TEXT NOT NULL,
  language      TEXT NOT NULL,
  name          TEXT NOT NULL,
  kind          TEXT NOT NULL,
  is_public     INTEGER NOT NULL DEFAULT 0 CHECK (is_public IN (0,1)),
  start_byte    INTEGER NOT NULL,
  end_byte      INTEGER NOT NULL,
  start_line    INTEGER NOT NULL,
  end_line      INTEGER NOT NULL,
  contract_hash TEXT,
  file_mtime_ms INTEGER NOT NULL DEFAULT 0,
  updated_at    INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, path, name, start_byte)
);

CREATE INDEX idx_workspace_symbols_ws_name ON workspace_symbols(workspace_id, name);
CREATE INDEX idx_workspace_symbols_ws_path ON workspace_symbols(workspace_id, path);
