-- 0019_workspace_symbol_source_lsp: Phase 15 / D37 (T-15.3).
-- Extend `workspaces.symbol_source` CHECK constraint to include `'knl-view'` and `'lsp'`.

CREATE TABLE workspaces_new (
  id                    TEXT PRIMARY KEY,
  slug                  TEXT NOT NULL UNIQUE,
  title                 TEXT NOT NULL,
  description           TEXT NOT NULL DEFAULT '',
  project_dir           TEXT NOT NULL,
  host                  TEXT NOT NULL DEFAULT '127.0.0.1',
  preferred_port        INTEGER,
  mcp_name              TEXT NOT NULL,
  mcp_version           TEXT NOT NULL,
  mcp_instructions      TEXT NOT NULL DEFAULT '',
  auth_mode             TEXT NOT NULL CHECK (auth_mode IN ('bearer','oauth','none')),
  enabled               INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  auto_start            INTEGER NOT NULL DEFAULT 0 CHECK (auto_start IN (0,1)),
  maintenance           INTEGER NOT NULL DEFAULT 0 CHECK (maintenance IN (0,1)),
  symbol_source         TEXT NOT NULL DEFAULT 'auto' CHECK (symbol_source IN ('auto','knl-view','lsp','treesitter','external')),
  ignored_paths_json    TEXT NOT NULL DEFAULT '[]',
  response_headers_json TEXT NOT NULL DEFAULT '{}',
  require_headers_json  TEXT NOT NULL DEFAULT '[]',
  cors_json             TEXT NOT NULL DEFAULT '{"mode":"auto"}',
  require_plan_approval INTEGER NOT NULL DEFAULT 0,
  created_at            INTEGER NOT NULL,
  updated_at            INTEGER NOT NULL
);

INSERT INTO workspaces_new (
  id, slug, title, description, project_dir, host, preferred_port,
  mcp_name, mcp_version, mcp_instructions, auth_mode, enabled,
  auto_start, maintenance, symbol_source, ignored_paths_json,
  response_headers_json, require_headers_json, cors_json,
  require_plan_approval, created_at, updated_at
)
SELECT
  id, slug, title, description, project_dir, host, preferred_port,
  mcp_name, mcp_version, mcp_instructions, auth_mode, enabled,
  auto_start, maintenance, symbol_source, ignored_paths_json,
  response_headers_json, require_headers_json, cors_json,
  require_plan_approval, created_at, updated_at
FROM workspaces;

DROP TABLE workspaces;
ALTER TABLE workspaces_new RENAME TO workspaces;
