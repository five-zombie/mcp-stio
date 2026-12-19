-- 0019_workspace_auth_methods: table schema.

CREATE TABLE workspace_auth_methods (
  workspace_id  TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  method        TEXT NOT NULL CHECK (method IN ('bearer','oauth','none')),
  applies_to    TEXT NOT NULL DEFAULT 'all' CHECK (applies_to IN ('all','local_only','public_only')),
  enabled       INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  updated_at    INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, method),
  CHECK (method <> 'none' OR applies_to = 'local_only')
);
