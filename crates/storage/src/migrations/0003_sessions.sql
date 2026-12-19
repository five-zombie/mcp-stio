-- 0003_sessions: table schema and indexes.

CREATE TABLE sessions (
  id_hash        BLOB PRIMARY KEY,
  user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf_hash      BLOB NOT NULL,
  created_at     INTEGER NOT NULL,
  last_seen      INTEGER NOT NULL,
  expires_at     INTEGER NOT NULL,
  ip             TEXT,
  user_agent     TEXT
);

CREATE INDEX idx_sessions_expires ON sessions(expires_at);
CREATE INDEX idx_sessions_user ON sessions(user_id);
