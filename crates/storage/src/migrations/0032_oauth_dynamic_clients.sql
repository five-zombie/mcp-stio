-- 0032_oauth_dynamic_clients: table schema and indexes.

CREATE TABLE oauth_dynamic_clients (
  client_id                  TEXT PRIMARY KEY,
  workspace_id               TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  client_name                TEXT NOT NULL DEFAULT '',
  redirect_uris_json         TEXT NOT NULL,
  grant_types_json           TEXT NOT NULL,
  response_types_json        TEXT NOT NULL,
  token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
  client_secret_hash         BLOB,
  scopes_json                TEXT NOT NULL DEFAULT '[]',
  created_at                 INTEGER NOT NULL,
  last_used_at               INTEGER
);

CREATE INDEX idx_oauth_dcr_workspace ON oauth_dynamic_clients(workspace_id, created_at DESC);
