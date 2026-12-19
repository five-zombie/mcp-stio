-- 0025_tunnel_runtime: table schema.

CREATE TABLE tunnel_runtime (
  workspace_id    TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  runtime_status  TEXT NOT NULL CHECK (runtime_status IN ('stopped','starting','running','degraded','error')),
  dns_status      TEXT NOT NULL CHECK (dns_status IN ('pending','active','mismatch','error')),
  last_checked_at INTEGER,
  last_error      TEXT,
  updated_at      INTEGER NOT NULL
);
