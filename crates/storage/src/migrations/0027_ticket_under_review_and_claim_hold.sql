-- 0027_ticket_under_review_and_claim_hold: support 'under_review' state, paused escalation,
-- grace claim hold + 1x extend, in-flight claim pause, and priority_session_id steering.
-- pragma:rebuild_with_fk_off

CREATE TABLE tickets_new (
  id                             TEXT PRIMARY KEY,
  workspace_id                   TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  title                          TEXT NOT NULL,
  description                    TEXT NOT NULL DEFAULT '',
  state                          TEXT NOT NULL CHECK (state IN (
                                   'open','requested','under_review','emergency','claimed','in_progress',
                                   'review','blocked','pending','done','cancelled','unfinished')),
  pending_reason                 TEXT NOT NULL DEFAULT '',
  owner_agent                    TEXT,
  mcp_session_id                 TEXT,
  created_by_session_id          TEXT,
  request_urgency                TEXT NOT NULL DEFAULT 'normal'
                                   CHECK (request_urgency IN ('normal','emergency')),
  request_reason                 TEXT NOT NULL DEFAULT '',
  request_evidence               TEXT NOT NULL DEFAULT '',
  blocked_ticket_id              TEXT,
  emergency_at                   INTEGER,
  escalation_paused_remaining_ms INTEGER,
  ticket_type                    TEXT CHECK (ticket_type IS NULL OR ticket_type IN ('feature','refactor','bugfix','cleanup')),
  files_json                     TEXT NOT NULL DEFAULT '[]',
  knowledge_refs_json            TEXT NOT NULL DEFAULT '[]',
  plan_id                        TEXT,
  milestone                      TEXT NOT NULL DEFAULT '',
  claim_expires_at               INTEGER,
  claim_hold_at                  INTEGER,
  claim_extended_count           INTEGER NOT NULL DEFAULT 0,
  claim_paused_at                INTEGER,
  priority_session_id            TEXT,
  expires_at                     INTEGER,
  plan_version                   INTEGER NOT NULL DEFAULT 1,
  contract_mutations             INTEGER NOT NULL DEFAULT 0,
  plan_frozen                    INTEGER NOT NULL DEFAULT 0 CHECK (plan_frozen IN (0,1)),
  plan_frozen_reason             TEXT NOT NULL DEFAULT '',
  created_at                     INTEGER NOT NULL,
  updated_at                     INTEGER NOT NULL,
  UNIQUE (workspace_id, id),
  FOREIGN KEY (workspace_id, plan_id)
    REFERENCES plans(workspace_id, id) ON DELETE CASCADE
);

INSERT INTO tickets_new (
  id, workspace_id, title, description, state, pending_reason, owner_agent,
  mcp_session_id, created_by_session_id, request_urgency, request_reason,
  request_evidence, blocked_ticket_id, emergency_at, escalation_paused_remaining_ms,
  ticket_type, files_json, knowledge_refs_json, plan_id, milestone,
  claim_expires_at, claim_hold_at, claim_extended_count, claim_paused_at,
  priority_session_id, expires_at, plan_version, contract_mutations,
  plan_frozen, plan_frozen_reason, created_at, updated_at
)
SELECT
  id, workspace_id, title, description, state, pending_reason, owner_agent,
  mcp_session_id, created_by_session_id, request_urgency, request_reason,
  request_evidence, blocked_ticket_id, emergency_at, NULL,
  ticket_type, files_json, knowledge_refs_json, plan_id, milestone,
  claim_expires_at, NULL, 0, NULL,
  NULL, expires_at, plan_version, contract_mutations,
  plan_frozen, plan_frozen_reason, created_at, updated_at
FROM tickets;

DROP TABLE tickets;
ALTER TABLE tickets_new RENAME TO tickets;

CREATE INDEX idx_tickets_workspace_state  ON tickets(workspace_id, state);
CREATE INDEX idx_tickets_workspace_session ON tickets(workspace_id, mcp_session_id);
CREATE INDEX idx_tickets_workspace_creator_session ON tickets(workspace_id, created_by_session_id, state);
CREATE INDEX idx_tickets_workspace_plan   ON tickets(workspace_id, plan_id);
CREATE INDEX idx_tickets_priority_session ON tickets(workspace_id, priority_session_id, state);
