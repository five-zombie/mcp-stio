-- 0054_edit_provenance: edit provenance ledger with session and model attribution (F38 / F39).

CREATE TABLE edit_provenance (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  workspace_id    TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  ticket_id       TEXT NOT NULL,
  agent_id        TEXT NOT NULL DEFAULT '',
  mcp_session_id  TEXT,
  model_entry_key TEXT,
  path            TEXT NOT NULL,
  op              TEXT NOT NULL CHECK (op IN ('published','deleted','reverted')),
  before_hash     TEXT NOT NULL,
  after_hash      TEXT NOT NULL,
  before_content  TEXT NOT NULL DEFAULT '',
  unified_diff    TEXT NOT NULL DEFAULT '',
  created_at      INTEGER NOT NULL,
  reverted_at     INTEGER
);

CREATE INDEX idx_edit_provenance_ws_path ON edit_provenance(workspace_id, path, created_at DESC);
CREATE INDEX idx_edit_provenance_ws_ticket ON edit_provenance(workspace_id, ticket_id, created_at DESC);
CREATE INDEX idx_edit_provenance_ws_session ON edit_provenance(workspace_id, mcp_session_id, created_at DESC);
