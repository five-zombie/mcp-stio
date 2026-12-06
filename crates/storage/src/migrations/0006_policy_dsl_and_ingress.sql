-- 0006_policy_dsl_and_ingress: per-workspace Policy DSL JSON, Cloudflare Access JWT
-- validation fields, and additional tunnel providers (ngrok, tailscale, bore) (F17: T-17.2, T-17.3).

ALTER TABLE workspace_http_policy
  ADD COLUMN policy_dsl_json TEXT NOT NULL DEFAULT '{"mode":"deny_overrides","default_effect":"allow","rules":[]}';

CREATE TABLE tunnel_config_new (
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

INSERT INTO tunnel_config_new (
  workspace_id, provider, hostname, public_url, command, auto_start,
  health_path, trusted_proxy_cidrs_json, verify_public_url, updated_at
)
SELECT
  workspace_id, provider, hostname, public_url, command, auto_start,
  health_path, trusted_proxy_cidrs_json, verify_public_url, updated_at
FROM tunnel_config;

DROP TABLE tunnel_config;
ALTER TABLE tunnel_config_new RENAME TO tunnel_config;
