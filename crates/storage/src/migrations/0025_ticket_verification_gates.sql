-- 0025_ticket_verification_gates: per-workspace required verification commands
-- and per-ticket command execution evidence (`ticket_command_verifications`).

ALTER TABLE workspace_commands
  ADD COLUMN require_for_ticket_done INTEGER NOT NULL DEFAULT 0
    CHECK (require_for_ticket_done IN (0, 1));

CREATE TABLE ticket_command_verifications (
  workspace_id      TEXT NOT NULL,
  ticket_id         TEXT NOT NULL,
  command_id        TEXT NOT NULL REFERENCES workspace_commands(id) ON DELETE CASCADE,
  alias             TEXT NOT NULL,
  exit_code         INTEGER,
  output_sha256     TEXT NOT NULL DEFAULT '',
  ran_at            INTEGER NOT NULL,
  tree_state_stamp  TEXT NOT NULL DEFAULT '',
  verified_ok       INTEGER NOT NULL DEFAULT 0 CHECK (verified_ok IN (0, 1)),
  PRIMARY KEY (workspace_id, ticket_id, command_id),
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_ticket_cmd_verifications_ticket
  ON ticket_command_verifications(workspace_id, ticket_id);
