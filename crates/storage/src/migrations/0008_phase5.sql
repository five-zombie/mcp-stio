-- 0008_phase5: per-workspace tunnel configuration & runtime (T-5.1, docs/data-model.md §5.6).
-- Tunnel token is stored encrypted in the `secrets` table (owner_type='tunnel', name='token').

CREATE TABLE tunnel_config (
  workspace_id              TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  provider                  TEXT NOT NULL DEFAULT 'none' CHECK (provider IN ('none','cloudflare','generic','external')),
  hostname                  TEXT UNIQUE,
  public_url                TEXT UNIQUE,
  command                   TEXT,
  auto_start                INTEGER NOT NULL DEFAULT 0 CHECK (auto_start IN (0,1)),
  health_path               TEXT NOT NULL DEFAULT '/health',
  trusted_proxy_cidrs_json  TEXT NOT NULL DEFAULT '[]',
  verify_public_url         INTEGER NOT NULL DEFAULT 0 CHECK (verify_public_url IN (0,1)),
  updated_at                INTEGER NOT NULL
);

CREATE TABLE tunnel_runtime (
  workspace_id    TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  runtime_status  TEXT NOT NULL CHECK (runtime_status IN ('stopped','starting','running','degraded','error')),
  dns_status      TEXT NOT NULL CHECK (dns_status IN ('pending','active','mismatch','error')),
  last_checked_at INTEGER,
  last_error      TEXT,
  updated_at      INTEGER NOT NULL
);
