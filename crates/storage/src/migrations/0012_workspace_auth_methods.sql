-- 0012_workspace_auth_methods: Multi-Auth MCP per workspace (F24 / D42).
-- Idempotent with baseline 0002 for fresh databases while upgrading existing v1-clean-2 databases.

CREATE TABLE IF NOT EXISTS workspace_auth_methods (
  workspace_id  TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  method        TEXT NOT NULL CHECK (method IN ('bearer','oauth','none')),
  applies_to    TEXT NOT NULL DEFAULT 'all' CHECK (applies_to IN ('all','local_only','public_only')),
  enabled       INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  updated_at    INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, method),
  CHECK (method <> 'none' OR applies_to = 'local_only')
);
