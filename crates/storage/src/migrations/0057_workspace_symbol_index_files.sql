-- 0057_workspace_symbol_index_files: table schema.

CREATE TABLE workspace_symbol_index_files (
  workspace_id  TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  path          TEXT NOT NULL,
  language      TEXT NOT NULL,
  file_mtime_ms INTEGER NOT NULL DEFAULT 0,
  indexed_at    INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, path)
);
