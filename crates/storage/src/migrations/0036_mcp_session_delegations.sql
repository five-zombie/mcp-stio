-- 0036_mcp_session_delegations: table schema and indexes.

CREATE TABLE mcp_session_delegations (
  workspace_id    TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  session_id_hash BLOB NOT NULL REFERENCES mcp_sessions(id_hash) ON DELETE CASCADE,
  capability      TEXT NOT NULL CHECK (capability IN ('knowledge_write','ticket_create','lsp_exec')),
  granted_by      TEXT,
  granted_at      INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, session_id_hash, capability)
);

CREATE INDEX idx_mcp_session_delegations_ws ON mcp_session_delegations(workspace_id, capability);
