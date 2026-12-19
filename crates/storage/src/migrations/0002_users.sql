-- 0002_users: single-user dashboard account with optional TOTP MFA state.

CREATE TABLE users (
  id              INTEGER PRIMARY KEY CHECK (id = 1),
  username        TEXT NOT NULL UNIQUE,
  display_name    TEXT NOT NULL,
  password_hash   TEXT NOT NULL,
  mfa_enabled     INTEGER NOT NULL DEFAULT 0 CHECK (mfa_enabled IN (0,1)),
  mfa_enrolled_at INTEGER,
  mfa_last_step   INTEGER,
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL
);
