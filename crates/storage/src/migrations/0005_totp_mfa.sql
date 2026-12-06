-- 0005_totp_mfa: single-user TOTP MFA status, hashed one-time recovery codes,
-- and 'account_mfa' owner_type in AEAD secrets table (F17: T-17.1).

ALTER TABLE users ADD COLUMN mfa_enabled     INTEGER NOT NULL DEFAULT 0 CHECK (mfa_enabled IN (0,1));
ALTER TABLE users ADD COLUMN mfa_enrolled_at INTEGER;
ALTER TABLE users ADD COLUMN mfa_last_step   INTEGER;

CREATE TABLE mfa_recovery_codes (
  id         TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash  BLOB NOT NULL UNIQUE,
  used_at    INTEGER,
  created_at INTEGER NOT NULL
);

CREATE INDEX idx_mfa_recovery_user ON mfa_recovery_codes(user_id, used_at);

CREATE TABLE secrets_new (
  id           TEXT PRIMARY KEY,
  owner_type   TEXT NOT NULL CHECK (owner_type IN ('dashboard_oauth','workspace_oauth','upstream_connection','tunnel','account_mfa')),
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
