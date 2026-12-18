-- Cross-Workspace Contract Change Watchers (Phase 35 / Gate G35).
--
-- Allows an authenticated operator to subscribe a consumer workspace to public
-- symbol signatures (`watch_kind = 'symbol'`) or contract files (`watch_kind = 'file'`)
-- in a provider workspace without ever granting cross-workspace write access (D21).

CREATE TABLE IF NOT EXISTS workspace_contract_subscriptions (
  id                    TEXT PRIMARY KEY,
  consumer_workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  provider_workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  watch_kind            TEXT NOT NULL CHECK (watch_kind IN ('symbol', 'file')),
  target_path           TEXT NOT NULL,
  target_symbol         TEXT NOT NULL DEFAULT '',
  last_known_hash       TEXT NOT NULL DEFAULT '',
  auto_request_ticket   INTEGER NOT NULL DEFAULT 0 CHECK (auto_request_ticket IN (0, 1)),
  enabled               INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  created_at            INTEGER NOT NULL,
  updated_at            INTEGER NOT NULL,
  last_changed_at       INTEGER,
  CHECK (consumer_workspace_id <> provider_workspace_id),
  UNIQUE (consumer_workspace_id, provider_workspace_id, watch_kind, target_path, target_symbol)
);

CREATE INDEX IF NOT EXISTS idx_wcs_provider_path
  ON workspace_contract_subscriptions(provider_workspace_id, target_path, enabled);

CREATE INDEX IF NOT EXISTS idx_wcs_consumer
  ON workspace_contract_subscriptions(consumer_workspace_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS workspace_contract_events (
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

CREATE INDEX IF NOT EXISTS idx_wce_consumer_pending
  ON workspace_contract_events(consumer_workspace_id, state, created_at DESC);
