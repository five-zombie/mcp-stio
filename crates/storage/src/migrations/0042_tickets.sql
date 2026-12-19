-- 0042_tickets: intent-driven tickets with claim hold, escalation pause, F37 capability requirements, F38 track-record attribution, F39 active_dispute_id, and F40 probe & effort calibration fields.

CREATE TABLE tickets (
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
  effort_estimate                TEXT NOT NULL DEFAULT 'xs' CHECK (effort_estimate IN ('xs','s','m','l')),
  min_context                    INTEGER NOT NULL DEFAULT 0 CHECK (min_context >= 0),
  min_reasoning                  TEXT NOT NULL DEFAULT 'low' CHECK (min_reasoning IN ('low','medium','high','xhigh')),
  provider_policy                TEXT NOT NULL DEFAULT 'any' CHECK (provider_policy IN ('any','on_prem_only')),
  expertise_refs_json            TEXT NOT NULL DEFAULT '[]',
  env_requirements_json          TEXT NOT NULL DEFAULT '[]',
  completion_proof               TEXT NOT NULL DEFAULT '',
  min_track_record               REAL NOT NULL DEFAULT 0.0 CHECK (min_track_record >= 0.0 AND min_track_record <= 1.0),
  selected_model_key             TEXT,
  require_probe                  INTEGER NOT NULL DEFAULT 0 CHECK (require_probe IN (0,1)),
  probe_id                       TEXT,
  active_dispute_id              TEXT,
  claim_expires_at               INTEGER,
  claim_hold_at                  INTEGER,
  claim_extended_count           INTEGER NOT NULL DEFAULT 0,
  claim_paused_at                INTEGER,
  claimed_at                     INTEGER,
  completed_at                   INTEGER,
  actual_duration_ms             INTEGER CHECK (actual_duration_ms IS NULL OR actual_duration_ms >= 0),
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

CREATE INDEX idx_tickets_workspace_state ON tickets(workspace_id, state);
CREATE INDEX idx_tickets_workspace_session ON tickets(workspace_id, mcp_session_id);
CREATE INDEX idx_tickets_workspace_creator_session ON tickets(workspace_id, created_by_session_id, state);
CREATE INDEX idx_tickets_workspace_plan ON tickets(workspace_id, plan_id);
CREATE INDEX idx_tickets_priority_session ON tickets(workspace_id, priority_session_id, state);
CREATE INDEX idx_tickets_ws_capability ON tickets(workspace_id, state, effort_estimate, provider_policy);
CREATE INDEX idx_tickets_ws_active_dispute ON tickets(workspace_id, active_dispute_id) WHERE active_dispute_id IS NOT NULL;
CREATE INDEX idx_tickets_ws_calibration ON tickets(workspace_id, state, effort_estimate) WHERE state = 'done' AND actual_duration_ms IS NOT NULL;
