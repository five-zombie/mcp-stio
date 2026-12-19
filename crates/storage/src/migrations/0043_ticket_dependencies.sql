-- 0043_ticket_dependencies: table schema.

CREATE TABLE ticket_dependencies (
  workspace_id  TEXT NOT NULL,
  ticket_id     TEXT NOT NULL,
  depends_on_id TEXT NOT NULL,
  PRIMARY KEY (workspace_id, ticket_id, depends_on_id),
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, depends_on_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE,
  CHECK (ticket_id <> depends_on_id)
);
