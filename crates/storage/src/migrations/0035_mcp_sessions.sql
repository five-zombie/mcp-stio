-- 0035_mcp_sessions: table schema and indexes.

CREATE TABLE mcp_sessions (
  id_hash          BLOB PRIMARY KEY,
  workspace_id     TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  session_key      TEXT NOT NULL DEFAULT '',
  session_source   TEXT NOT NULL DEFAULT 'mcp_header' CHECK (session_source IN ('mcp_header','body_uuid')),
  alias            TEXT NOT NULL DEFAULT '',
  agent_id         TEXT,
  protocol_version TEXT NOT NULL,
  idle_ttl_ms      INTEGER NOT NULL DEFAULT 1200000,
  created_at       INTEGER NOT NULL,
  last_seen        INTEGER NOT NULL,
  expires_at       INTEGER NOT NULL
);

CREATE INDEX idx_mcp_sessions_expires ON mcp_sessions(expires_at);
CREATE INDEX idx_mcp_sessions_workspace_key ON mcp_sessions(workspace_id, session_key);
