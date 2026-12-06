-- 0018_symbol_index: incremental cross-file workspace symbol & reference index (T-15.2 / D37).
CREATE TABLE workspace_symbols (
    workspace_id  TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    path          TEXT NOT NULL,
    language      TEXT NOT NULL,
    name          TEXT NOT NULL,
    kind          TEXT NOT NULL,
    is_public     INTEGER NOT NULL DEFAULT 0,
    start_byte    INTEGER NOT NULL,
    end_byte      INTEGER NOT NULL,
    start_line    INTEGER NOT NULL,
    end_line      INTEGER NOT NULL,
    contract_hash TEXT,
    file_mtime_ms INTEGER NOT NULL DEFAULT 0,
    updated_at    INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, path, name, start_byte)
);

CREATE INDEX idx_workspace_symbols_ws_name
    ON workspace_symbols(workspace_id, name);

CREATE INDEX idx_workspace_symbols_ws_path
    ON workspace_symbols(workspace_id, path);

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

CREATE INDEX idx_workspace_symbol_refs_ws_sym
    ON workspace_symbol_refs(workspace_id, symbol_name);

CREATE INDEX idx_workspace_symbol_refs_ws_path
    ON workspace_symbol_refs(workspace_id, path);

CREATE TABLE workspace_symbol_index_files (
    workspace_id  TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    path          TEXT NOT NULL,
    language      TEXT NOT NULL,
    file_mtime_ms INTEGER NOT NULL DEFAULT 0,
    indexed_at    INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, path)
);
