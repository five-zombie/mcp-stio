-- 0011_secrets: table schema and indexes.

CREATE TABLE secrets (
  id           TEXT PRIMARY KEY,
  owner_type   TEXT NOT NULL CHECK (owner_type IN ('dashboard_oauth','workspace_oauth','upstream_connection','tunnel','account_mfa','webhook','proxy_instance')),
  owner_id     TEXT NOT NULL,
  name         TEXT NOT NULL,
  nonce        BLOB NOT NULL,
  ciphertext   BLOB NOT NULL,
  key_version  INTEGER NOT NULL,
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL,
  UNIQUE (owner_type, owner_id, name)
);

CREATE INDEX idx_secrets_owner ON secrets(owner_type, owner_id);
