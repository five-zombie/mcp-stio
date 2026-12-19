-- 0049_ticket_notes: table schema and indexes.

CREATE TABLE ticket_notes (
  id             TEXT PRIMARY KEY,
  workspace_id   TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  ticket_id      TEXT NOT NULL,
  author         TEXT NOT NULL DEFAULT 'operator',
  category       TEXT NOT NULL DEFAULT 'general'
                   CHECK (category IN ('scope_wrong','rule_wrong','early_action','general')),
  note           TEXT NOT NULL,
  acked_by_agent TEXT,
  acked_at       INTEGER,
  created_at     INTEGER NOT NULL,
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_ticket_notes_ticket ON ticket_notes(workspace_id, ticket_id, created_at);
