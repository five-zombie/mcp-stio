-- 0008_webhooks: notification webhooks per workspace or system-wide and
-- 'webhook' owner_type in AEAD secrets table (F18: T-18.4).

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

CREATE TABLE secrets_new (
  id           TEXT PRIMARY KEY,
  owner_type   TEXT NOT NULL CHECK (owner_type IN ('dashboard_oauth','workspace_oauth','upstream_connection','tunnel','account_mfa','webhook')),
  owner_id     TEXT NOT NULL,
  name         TEXT NOT NULL,
  nonce        BLOB NOT NULL,
  ciphertext   BLOB NOT NULL,
  key_version  INTEGER NOT NULL,
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL,
  UNIQUE (owner_type, owner_id, name)
);

INSERT INTO secrets_new (id, owner_type, owner_id, name, nonce, ciphertext, key_version, created_at, updated_at)
SELECT id, owner_type, owner_id, name, nonce, ciphertext, key_version, created_at, updated_at
FROM secrets;

DROP TABLE secrets;
ALTER TABLE secrets_new RENAME TO secrets;
CREATE INDEX idx_secrets_owner ON secrets(owner_type, owner_id);
