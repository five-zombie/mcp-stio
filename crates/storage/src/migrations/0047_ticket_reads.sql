-- 0047_ticket_reads: table schema and indexes.

CREATE TABLE ticket_reads (
  workspace_id  TEXT NOT NULL,
  reader_ticket TEXT NOT NULL,
  read_ticket   TEXT NOT NULL,
  last_version  INTEGER NOT NULL,
  read_at       INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, reader_ticket, read_ticket),
  FOREIGN KEY (workspace_id, reader_ticket)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, read_ticket)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_reads_target ON ticket_reads(workspace_id, read_ticket);
