-- 0062_workspace_contract_subscriptions: table schema and indexes.

CREATE TABLE workspace_contract_subscriptions (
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

CREATE INDEX idx_wcs_consumer ON workspace_contract_subscriptions(consumer_workspace_id, updated_at DESC);
CREATE INDEX idx_wcs_provider_path ON workspace_contract_subscriptions(provider_workspace_id, target_path, enabled);
