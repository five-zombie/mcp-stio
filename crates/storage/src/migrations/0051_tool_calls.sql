-- 0051_tool_calls: table schema and indexes.

CREATE TABLE tool_calls (
  id              TEXT PRIMARY KEY,
  workspace_id    TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  ticket_id       TEXT REFERENCES tickets(id) ON DELETE SET NULL,
  agent_id        TEXT,
  tool_name       TEXT NOT NULL,
  state           TEXT NOT NULL CHECK (state IN ('queued','running','succeeded','failed','timed_out','cancelled','expired')),
  idempotency_key TEXT,
  deadline_at     INTEGER,
  created_at      INTEGER NOT NULL,
  started_at      INTEGER,
  finished_at     INTEGER,
  error_code      TEXT,
  UNIQUE (workspace_id, idempotency_key)
);

CREATE INDEX idx_tool_calls_workspace ON tool_calls(workspace_id, created_at);
