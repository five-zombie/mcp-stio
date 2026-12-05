-- 0013_oauth_dcr_provider: Built-in OAuth 2.1 Authorization Server + RFC 7591 Dynamic Client Registration (DCR)
-- Supports cloud 3rd-party MCP clients (Gemini, Claude, ChatGPT, MCP Inspector) with PKCE S256 & refresh rotation.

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

CREATE TABLE oauth_auth_codes (
    code_hash             BLOB PRIMARY KEY,
    workspace_id          TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    client_id             TEXT NOT NULL,
    user_id               INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    redirect_uri          TEXT NOT NULL,
    code_challenge        TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL DEFAULT 'S256',
    scopes_json           TEXT NOT NULL,
    resource              TEXT,
    expires_at            INTEGER NOT NULL,
    used_at               INTEGER,
    created_at            INTEGER NOT NULL
);
CREATE INDEX idx_oauth_codes_expires ON oauth_auth_codes(expires_at);

CREATE TABLE oauth_refresh_tokens (
    token_hash    BLOB PRIMARY KEY,
    workspace_id  TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    client_id     TEXT NOT NULL,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scopes_json   TEXT NOT NULL,
    resource      TEXT,
    expires_at    INTEGER NOT NULL,
    revoked_at    INTEGER,
    created_at    INTEGER NOT NULL
);
CREATE INDEX idx_oauth_rt_workspace ON oauth_refresh_tokens(workspace_id, client_id);
