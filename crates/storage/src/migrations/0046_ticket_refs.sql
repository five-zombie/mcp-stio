-- 0046_ticket_refs: table schema and indexes.

CREATE TABLE ticket_refs (
  workspace_id     TEXT NOT NULL,
  ticket_id        TEXT NOT NULL,
  ref_ticket_id    TEXT NOT NULL,
  symbol           TEXT NOT NULL,
  baseline_version INTEGER NOT NULL DEFAULT 1,
  note             TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (workspace_id, ticket_id, ref_ticket_id, symbol),
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, ref_ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_refs_symbol ON ticket_refs(workspace_id, symbol);
CREATE INDEX idx_refs_target ON ticket_refs(workspace_id, ref_ticket_id);
