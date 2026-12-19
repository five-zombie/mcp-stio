-- 0024_tunnel_config: table schema.

CREATE TABLE tunnel_config (
  workspace_id              TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  provider                  TEXT NOT NULL DEFAULT 'none' CHECK (provider IN ('none','cloudflare','generic','external','ngrok','tailscale','bore')),
  hostname                  TEXT UNIQUE,
  public_url                TEXT UNIQUE,
  command                   TEXT,
  auto_start                INTEGER NOT NULL DEFAULT 0 CHECK (auto_start IN (0,1)),
  health_path               TEXT NOT NULL DEFAULT '/health',
  trusted_proxy_cidrs_json  TEXT NOT NULL DEFAULT '[]',
  verify_public_url         INTEGER NOT NULL DEFAULT 0 CHECK (verify_public_url IN (0,1)),
  cf_access_team_domain     TEXT,
  cf_access_aud             TEXT,
  cf_access_jwks_url        TEXT,
  updated_at                INTEGER NOT NULL
);
