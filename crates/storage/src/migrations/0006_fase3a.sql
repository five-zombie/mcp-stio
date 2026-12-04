-- 0006_fase3a: tabel secrets polimorfik terenkripsi AEAD (T-3.12, docs/data-model.md §5.5)
-- dan key_version aktif di app_meta untuk rotasi kunci.

CREATE TABLE secrets (
  id           TEXT PRIMARY KEY,
  owner_type   TEXT NOT NULL CHECK (owner_type IN ('dashboard_oauth','workspace_oauth','upstream_connection','tunnel')),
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

INSERT OR IGNORE INTO app_meta (key, value)
  VALUES ('key_version', '1');
