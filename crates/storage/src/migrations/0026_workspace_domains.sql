-- 0026_workspace_domains: table schema and indexes.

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

CREATE UNIQUE INDEX idx_workspace_domains_primary ON workspace_domains(workspace_id) WHERE is_primary = 1;
CREATE INDEX idx_workspace_domains_ws ON workspace_domains(workspace_id, is_primary DESC, created_at ASC);
