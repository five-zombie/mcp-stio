-- 0063_workspace_contract_events: table schema and indexes.

CREATE TABLE workspace_contract_events (
  id                    TEXT PRIMARY KEY,
  subscription_id       TEXT NOT NULL REFERENCES workspace_contract_subscriptions(id) ON DELETE CASCADE,
  consumer_workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  provider_workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  watch_kind            TEXT NOT NULL CHECK (watch_kind IN ('symbol', 'file')),
  target_path           TEXT NOT NULL,
  target_symbol         TEXT NOT NULL DEFAULT '',
  previous_hash         TEXT NOT NULL DEFAULT '',
  new_hash              TEXT NOT NULL DEFAULT '',
  created_ticket_id     TEXT,
  state                 TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'acked')),
  created_at            INTEGER NOT NULL
);

CREATE INDEX idx_wce_consumer_pending ON workspace_contract_events(consumer_workspace_id, state, created_at DESC);
