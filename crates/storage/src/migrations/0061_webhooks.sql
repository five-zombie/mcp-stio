-- 0061_webhooks: table schema and indexes.

CREATE TABLE webhooks (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT REFERENCES workspaces(id) ON DELETE CASCADE,
  url          TEXT NOT NULL,
  events_json  TEXT NOT NULL DEFAULT '["workspace.error","ticket.frozen","plan.promoted","quota.exceeded"]',
  enabled      INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL
);

CREATE INDEX idx_webhooks_ws ON webhooks(workspace_id, enabled);
