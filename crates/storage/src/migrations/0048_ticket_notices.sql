-- 0048_ticket_notices: table schema and indexes.

CREATE TABLE ticket_notices (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  ticket_id    TEXT NOT NULL,
  from_ticket  TEXT NOT NULL,
  symbol       TEXT NOT NULL DEFAULT '',
  kind         TEXT NOT NULL CHECK (kind IN (
                 'plan_changed','stale_ref','unfinished_set',
                 'conflict_escalation','operator_note',
                 'ticket_requested','ticket_emergency','ticket_request_rejected')),
  message      TEXT NOT NULL,
  state        TEXT NOT NULL CHECK (state IN ('pending','acked')),
  created_at   INTEGER NOT NULL,
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_notices_pending ON ticket_notices(workspace_id, ticket_id, state);
