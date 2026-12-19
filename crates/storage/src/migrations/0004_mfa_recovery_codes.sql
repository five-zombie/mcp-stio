-- 0004_mfa_recovery_codes: table schema and indexes.

CREATE TABLE mfa_recovery_codes (
  id         TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash  BLOB NOT NULL UNIQUE,
  used_at    INTEGER,
  created_at INTEGER NOT NULL
);

CREATE INDEX idx_mfa_recovery_user ON mfa_recovery_codes(user_id, used_at);
