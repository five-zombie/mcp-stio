-- 0056_workspace_symbol_refs: table schema and indexes.

CREATE TABLE workspace_symbol_refs (
  workspace_id  TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  path          TEXT NOT NULL,
  symbol_name   TEXT NOT NULL,
  start_byte    INTEGER NOT NULL,
  end_byte      INTEGER NOT NULL,
  line          INTEGER NOT NULL,
  column        INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, path, symbol_name, start_byte)
);

CREATE INDEX idx_workspace_symbol_refs_ws_path ON workspace_symbol_refs(workspace_id, path);
CREATE INDEX idx_workspace_symbol_refs_ws_sym ON workspace_symbol_refs(workspace_id, symbol_name);
