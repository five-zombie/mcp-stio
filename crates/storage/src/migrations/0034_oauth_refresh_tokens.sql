-- 0034_oauth_refresh_tokens: workspace OAuth 2.1 refresh tokens with rotation grace & single-session.

CREATE TABLE oauth_refresh_tokens (
  token_hash     BLOB PRIMARY KEY,
  workspace_id   TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  client_id      TEXT NOT NULL,
  user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  scopes_json    TEXT NOT NULL,
  resource       TEXT,
  single_session INTEGER NOT NULL DEFAULT 0 CHECK (single_session IN (0,1)),
  rotated_at     INTEGER,
  expires_at     INTEGER NOT NULL,
  revoked_at     INTEGER,
  created_at     INTEGER NOT NULL
);

CREATE INDEX idx_oauth_rt_workspace ON oauth_refresh_tokens(workspace_id, client_id);
