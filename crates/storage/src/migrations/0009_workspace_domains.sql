-- 0009_workspace_domains: multi-domain support per workspace (primary + aliases)
-- and append-only domain_history (F19: T-19.1).

CREATE TABLE workspace_domains (
  id               TEXT PRIMARY KEY,
  workspace_id     TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  hostname         TEXT NOT NULL UNIQUE,
  public_url       TEXT NOT NULL UNIQUE,
  is_primary       INTEGER NOT NULL DEFAULT 0 CHECK (is_primary IN (0,1)),
  dns_status       TEXT NOT NULL DEFAULT 'pending' CHECK (dns_status IN ('pending','active','mismatch','error')),
  last_verified_at INTEGER,
  created_at       INTEGER NOT NULL,
  updated_at       INTEGER NOT NULL
);

CREATE UNIQUE INDEX idx_workspace_domains_primary
  ON workspace_domains(workspace_id)
  WHERE is_primary = 1;

CREATE INDEX idx_workspace_domains_ws
  ON workspace_domains(workspace_id, is_primary DESC, created_at ASC);

CREATE TABLE domain_history (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  hostname     TEXT NOT NULL,
  action       TEXT NOT NULL CHECK (action IN ('added','promoted_primary','verified','removed')),
  dns_status   TEXT,
  detail       TEXT NOT NULL DEFAULT '',
  created_at   INTEGER NOT NULL
);

CREATE INDEX idx_domain_history_ws ON domain_history(workspace_id, created_at DESC);

-- Backfill existing tunnel_config domains as primary rows in workspace_domains.
INSERT OR IGNORE INTO workspace_domains (
  id, workspace_id, hostname, public_url, is_primary, dns_status, created_at, updated_at
)
SELECT
  'dom-init-' || workspace_id,
  workspace_id,
  LOWER(TRIM(hostname)),
  COALESCE(NULLIF(TRIM(public_url), ''), 'https://' || LOWER(TRIM(hostname))),
  1,
  'pending',
  updated_at,
  updated_at
FROM tunnel_config
WHERE hostname IS NOT NULL AND TRIM(hostname) <> '';
