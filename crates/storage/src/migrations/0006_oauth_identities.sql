-- 0006_oauth_identities: table schema.

CREATE TABLE oauth_identities (
  id             TEXT PRIMARY KEY,
  user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  issuer         TEXT NOT NULL,
  subject        TEXT NOT NULL,
  email          TEXT,
  linked_at      INTEGER NOT NULL,
  last_login_at  INTEGER,
  UNIQUE (issuer, subject)
);
