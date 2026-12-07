-- 0003_tasks_plans_and_editor: v1-clean baseline for plans, intent-driven tickets
-- (with composite FK to plans and no legacy scope_json), contracts, notices, notes,
-- tool call history, and metrics rollup (D39).

CREATE TABLE plans (
  id                  TEXT PRIMARY KEY,
  workspace_id        TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  title               TEXT NOT NULL,
  goal                TEXT NOT NULL DEFAULT '',
  kind                TEXT NOT NULL DEFAULT 'sprint'
                        CHECK (kind IN ('sprint','milestone','epic','hotfix')),
  status              TEXT NOT NULL DEFAULT 'draft'
                        CHECK (status IN ('draft','ready','promoted','completed','cancelled')),
  knowledge_refs_json TEXT NOT NULL DEFAULT '[]',
  milestones_json     TEXT NOT NULL DEFAULT '[]',
  draft_tickets_json  TEXT NOT NULL DEFAULT '[]',
  approved_by         TEXT,
  approved_at         INTEGER,
  created_by_agent    TEXT,
  created_at          INTEGER NOT NULL,
  updated_at          INTEGER NOT NULL,
  UNIQUE (workspace_id, id)
);

CREATE TABLE tickets (
  id                  TEXT PRIMARY KEY,
  workspace_id        TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  title               TEXT NOT NULL,
  description         TEXT NOT NULL DEFAULT '',
  state                 TEXT NOT NULL CHECK (state IN (
                          'open','requested','emergency','claimed','in_progress',
                          'review','blocked','pending','done','cancelled','unfinished')),
  pending_reason        TEXT NOT NULL DEFAULT '',
  owner_agent           TEXT,
  mcp_session_id        TEXT,
  created_by_session_id TEXT,
  request_urgency       TEXT NOT NULL DEFAULT 'normal'
                          CHECK (request_urgency IN ('normal','emergency')),
  request_reason        TEXT NOT NULL DEFAULT '',
  request_evidence      TEXT NOT NULL DEFAULT '',
  blocked_ticket_id     TEXT,
  emergency_at          INTEGER,
  ticket_type           TEXT CHECK (ticket_type IS NULL OR ticket_type IN ('feature','refactor','bugfix','cleanup')),
  files_json          TEXT NOT NULL DEFAULT '[]',
  knowledge_refs_json TEXT NOT NULL DEFAULT '[]',
  plan_id             TEXT,
  milestone           TEXT NOT NULL DEFAULT '',
  claim_expires_at    INTEGER,
  expires_at          INTEGER,
  plan_version        INTEGER NOT NULL DEFAULT 1,
  contract_mutations  INTEGER NOT NULL DEFAULT 0,
  plan_frozen         INTEGER NOT NULL DEFAULT 0 CHECK (plan_frozen IN (0,1)),
  plan_frozen_reason  TEXT NOT NULL DEFAULT '',
  created_at          INTEGER NOT NULL,
  updated_at          INTEGER NOT NULL,
  UNIQUE (workspace_id, id),
  FOREIGN KEY (workspace_id, plan_id)
    REFERENCES plans(workspace_id, id) ON DELETE CASCADE
);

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

CREATE TABLE ticket_locks (
  workspace_id TEXT NOT NULL,
  ticket_id    TEXT NOT NULL,
  path         TEXT NOT NULL,
  symbol       TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (workspace_id, path, symbol),
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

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

CREATE TABLE tool_calls (
  id              TEXT PRIMARY KEY,
  workspace_id    TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  ticket_id       TEXT REFERENCES tickets(id) ON DELETE SET NULL,
  agent_id        TEXT,
  tool_name       TEXT NOT NULL,
  state           TEXT NOT NULL CHECK (state IN ('queued','running','succeeded','failed','timed_out','cancelled','expired')),
  idempotency_key TEXT,
  deadline_at     INTEGER,
  created_at      INTEGER NOT NULL,
  started_at      INTEGER,
  finished_at     INTEGER,
  error_code      TEXT,
  UNIQUE (workspace_id, idempotency_key)
);

CREATE TABLE metrics_rollup (
  bucket_start INTEGER NOT NULL,
  bucket_size  TEXT NOT NULL CHECK (bucket_size IN ('1m','5m','1h','1d')),
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  metric       TEXT NOT NULL,
  value        REAL NOT NULL,
  PRIMARY KEY (bucket_start, bucket_size, workspace_id, metric)
);

CREATE INDEX idx_plans_workspace_status   ON plans(workspace_id, status);
CREATE INDEX idx_tickets_workspace_state  ON tickets(workspace_id, state);
CREATE INDEX idx_tickets_workspace_session ON tickets(workspace_id, mcp_session_id);
CREATE INDEX idx_tickets_workspace_creator_session ON tickets(workspace_id, created_by_session_id, state);
CREATE INDEX idx_tickets_workspace_plan   ON tickets(workspace_id, plan_id);
CREATE INDEX idx_contracts_symbol         ON ticket_contracts(workspace_id, symbol);
CREATE INDEX idx_refs_symbol              ON ticket_refs(workspace_id, symbol);
CREATE INDEX idx_refs_target              ON ticket_refs(workspace_id, ref_ticket_id);
CREATE INDEX idx_reads_target             ON ticket_reads(workspace_id, read_ticket);
CREATE INDEX idx_notices_pending          ON ticket_notices(workspace_id, ticket_id, state);
CREATE INDEX idx_ticket_notes_ticket      ON ticket_notes(workspace_id, ticket_id, created_at);
CREATE INDEX idx_tool_calls_workspace     ON tool_calls(workspace_id, created_at);
