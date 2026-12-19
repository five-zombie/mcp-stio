-- 0044_ticket_locks: table schema.

CREATE TABLE ticket_locks (
  workspace_id TEXT NOT NULL,
  ticket_id    TEXT NOT NULL,
  path         TEXT NOT NULL,
  symbol       TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (workspace_id, path, symbol),
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);
