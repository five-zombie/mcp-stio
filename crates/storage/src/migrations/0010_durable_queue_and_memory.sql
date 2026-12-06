-- 0010_durable_queue_and_memory: durable queue checkpoints for controlled boot replay (T-20.1)
-- and project/global Markdown memory tables for FR-10 (T-20.2).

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

CREATE UNIQUE INDEX idx_durable_queue_ws_idem
  ON durable_queue_jobs(workspace_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE INDEX idx_durable_queue_ws_state
  ON durable_queue_jobs(workspace_id, state, created_at ASC);

CREATE TABLE project_memories (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT REFERENCES workspaces(id) ON DELETE CASCADE,
  scope        TEXT NOT NULL CHECK (scope IN ('project', 'global')),
  name         TEXT NOT NULL,
  content      TEXT NOT NULL DEFAULT '',
  read_only    INTEGER NOT NULL DEFAULT 0 CHECK (read_only IN (0, 1)),
  ignored      INTEGER NOT NULL DEFAULT 0 CHECK (ignored IN (0, 1)),
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL,
  CHECK (
    (scope = 'global' AND workspace_id IS NULL) OR
    (scope = 'project' AND workspace_id IS NOT NULL)
  )
);

CREATE UNIQUE INDEX idx_project_memories_project_name
  ON project_memories(workspace_id, name)
  WHERE scope = 'project';

CREATE UNIQUE INDEX idx_project_memories_global_name
  ON project_memories(name)
  WHERE scope = 'global';

CREATE TABLE memory_onboarding (
  workspace_id TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  completed_at INTEGER NOT NULL,
  summary_json TEXT NOT NULL DEFAULT '{}'
);
