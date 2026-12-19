-- 0045_ticket_contracts: table schema and indexes.

CREATE TABLE ticket_contracts (
  workspace_id   TEXT NOT NULL,
  ticket_id      TEXT NOT NULL,
  symbol         TEXT NOT NULL,
  kind           TEXT NOT NULL CHECK (kind IN ('function','struct','enum','trait','module')),
  signature_json TEXT NOT NULL DEFAULT '{}',
  public_hash    TEXT NOT NULL DEFAULT '',
  version        INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (workspace_id, ticket_id, symbol),
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_contracts_symbol ON ticket_contracts(workspace_id, symbol);
