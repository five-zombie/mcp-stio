-- 0058_durable_queue_jobs: table schema and indexes.

CREATE TABLE durable_queue_jobs (
  id              TEXT PRIMARY KEY,
  workspace_id    TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  idempotency_key TEXT,
  tool_name       TEXT NOT NULL,
  agent_id        TEXT NOT NULL DEFAULT '',
  session_id      TEXT,
  ticket_id       TEXT,
  is_idempotent   INTEGER NOT NULL DEFAULT 0 CHECK (is_idempotent IN (0, 1)),
  payload_json    TEXT NOT NULL DEFAULT '{}',
  state           TEXT NOT NULL CHECK (state IN ('queued','running','completed','failed','abandoned_on_restart')),
  attempt_count   INTEGER NOT NULL DEFAULT 0,
  max_attempts    INTEGER NOT NULL DEFAULT 3,
  last_error      TEXT,
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL,
  completed_at    INTEGER
);

CREATE UNIQUE INDEX idx_durable_queue_ws_idem ON durable_queue_jobs(workspace_id, idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE INDEX idx_durable_queue_ws_state ON durable_queue_jobs(workspace_id, state, created_at ASC);
