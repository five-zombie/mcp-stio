-- 0082_mfa_trusted_devices: 24-hour trusted-device MFA bypass tokens (SHA-256 hash only).
CREATE TABLE IF NOT EXISTS mfa_trusted_devices (
  token_hash   BLOB PRIMARY KEY,
  user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at   INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mfa_trusted_user ON mfa_trusted_devices(user_id, expires_at);
