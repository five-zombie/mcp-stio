-- 0080_webauthn_credentials: WebAuthn / Passkey credentials for operator MFA.

CREATE TABLE webauthn_credentials (
  id              TEXT PRIMARY KEY,
  user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id   TEXT NOT NULL UNIQUE,
  label           TEXT NOT NULL,
  passkey_json    TEXT NOT NULL,
  rp_id           TEXT NOT NULL,
  created_at      INTEGER NOT NULL,
  last_used_at    INTEGER
);

CREATE INDEX idx_webauthn_user ON webauthn_credentials(user_id, created_at);
