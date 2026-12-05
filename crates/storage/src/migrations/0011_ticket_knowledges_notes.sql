-- 0011_ticket_knowledges_notes: Phase 9 (D27 & D28).
-- 1. Add `knowledge_refs_json` and `pending_reason` columns to `tickets`,
--    and extend the `state` CHECK constraint to include `'pending'`.
-- 2. Add `ticket_notes` table for operator correction/early-action notes.
-- 3. Extend the `ticket_notices.kind` CHECK constraint to include `'operator_note'`.
-- 4. Migrate old scope `'tools:write'` -> `'virtual:write'` in `api_tokens`
--    and `workspace_oauth_config` idempotently.

CREATE TABLE tickets_new (
  id                  TEXT PRIMARY KEY,
  workspace_id        TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  title               TEXT NOT NULL,
  description         TEXT NOT NULL DEFAULT '',
  state               TEXT NOT NULL CHECK (state IN ('open','claimed','in_progress','review','blocked','pending','done','cancelled','unfinished')),
  pending_reason      TEXT NOT NULL DEFAULT '',
  owner_agent         TEXT,
  scope_json          TEXT NOT NULL DEFAULT '[]',
  knowledge_refs_json TEXT NOT NULL DEFAULT '[]',
  claim_expires_at    INTEGER,
  expires_at          INTEGER,
  plan_version        INTEGER NOT NULL DEFAULT 1,
  contract_mutations  INTEGER NOT NULL DEFAULT 0,
  plan_frozen         INTEGER NOT NULL DEFAULT 0,
  plan_frozen_reason  TEXT NOT NULL DEFAULT '',
  created_at          INTEGER NOT NULL,
  updated_at          INTEGER NOT NULL,
  UNIQUE (workspace_id, id)
);

INSERT INTO tickets_new (
  id, workspace_id, title, description, state, pending_reason,
  owner_agent, scope_json, knowledge_refs_json,
  claim_expires_at, expires_at, plan_version, contract_mutations,
  plan_frozen, plan_frozen_reason, created_at, updated_at
)
SELECT
  id, workspace_id, title, description, state, '',
  owner_agent, scope_json, '[]',
  claim_expires_at, expires_at, plan_version, contract_mutations,
  plan_frozen, plan_frozen_reason, created_at, updated_at
FROM tickets;

DROP TABLE tickets;
ALTER TABLE tickets_new RENAME TO tickets;
CREATE INDEX idx_tickets_workspace_state ON tickets(workspace_id, state);

CREATE TABLE ticket_notices_new (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  ticket_id    TEXT NOT NULL,
  from_ticket  TEXT NOT NULL,
  symbol       TEXT NOT NULL DEFAULT '',
  kind         TEXT NOT NULL CHECK (kind IN ('plan_changed','stale_ref','unfinished_set','conflict_escalation','operator_note')),
  message      TEXT NOT NULL,
  state        TEXT NOT NULL CHECK (state IN ('pending','acked')),
  created_at   INTEGER NOT NULL,
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

INSERT INTO ticket_notices_new (
  id, workspace_id, ticket_id, from_ticket, symbol, kind, message, state, created_at
)
SELECT
  id, workspace_id, ticket_id, from_ticket, symbol, kind, message, state, created_at
FROM ticket_notices;

DROP TABLE ticket_notices;
ALTER TABLE ticket_notices_new RENAME TO ticket_notices;
CREATE INDEX idx_notices_pending ON ticket_notices(workspace_id, ticket_id, state);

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

UPDATE api_tokens
   SET scopes_json = COALESCE(
     (
       SELECT json_group_array(val)
         FROM (
           SELECT DISTINCT
                  CASE WHEN value = 'tools:write' THEN 'virtual:write' ELSE value END AS val
             FROM json_each(api_tokens.scopes_json)
         )
     ),
     '[]'
   )
 WHERE scopes_json LIKE '%tools:write%';

UPDATE workspace_oauth_config
   SET scopes_json = COALESCE(
     (
       SELECT json_group_array(val)
         FROM (
           SELECT DISTINCT
                  CASE WHEN value = 'tools:write' THEN 'virtual:write' ELSE value END AS val
             FROM json_each(workspace_oauth_config.scopes_json)
         )
     ),
     '[]'
   )
 WHERE scopes_json LIKE '%tools:write%';
