-- 0016_workspaces: registered project workspaces and MCP runtime settings.

CREATE TABLE workspaces (
  id                    TEXT PRIMARY KEY,
  slug                  TEXT NOT NULL UNIQUE,
  title                 TEXT NOT NULL,
  description           TEXT NOT NULL DEFAULT '',
  project_dir           TEXT NOT NULL,
  knowledge_dir         TEXT NOT NULL DEFAULT '.knowledges',
  host                  TEXT NOT NULL DEFAULT '127.0.0.1',
  preferred_port        INTEGER,
  mcp_name              TEXT NOT NULL,
  mcp_version           TEXT NOT NULL,
  mcp_instructions      TEXT NOT NULL DEFAULT '',
  auth_mode             TEXT NOT NULL CHECK (auth_mode IN ('bearer','oauth','none')),
  tool_list_mode        TEXT NOT NULL DEFAULT 'grouped' CHECK (tool_list_mode IN ('grouped','flat')),
  enabled               INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  auto_start            INTEGER NOT NULL DEFAULT 0 CHECK (auto_start IN (0,1)),
  maintenance           INTEGER NOT NULL DEFAULT 0 CHECK (maintenance IN (0,1)),
  symbol_source         TEXT NOT NULL DEFAULT 'auto' CHECK (symbol_source IN ('auto','knl-view','lsp','treesitter')),
  require_plan_approval INTEGER NOT NULL DEFAULT 0 CHECK (require_plan_approval IN (0,1)),
  created_at            INTEGER NOT NULL,
  updated_at            INTEGER NOT NULL
);
