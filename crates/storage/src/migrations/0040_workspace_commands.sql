-- 0040_workspace_commands: per-workspace named command aliases and ticket verification gates.

CREATE TABLE workspace_commands (
  id                      TEXT PRIMARY KEY,
  workspace_id            TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  alias                   TEXT NOT NULL,
  command                 TEXT NOT NULL,
  cwd_rel                 TEXT NOT NULL DEFAULT '',
  mode                    TEXT NOT NULL DEFAULT 'service' CHECK (mode IN ('service','oneshot')),
  auto_start              INTEGER NOT NULL DEFAULT 0 CHECK (auto_start IN (0,1)),
  enabled                 INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  require_for_ticket_done INTEGER NOT NULL DEFAULT 0 CHECK (require_for_ticket_done IN (0,1)),
  timeout_ms              INTEGER,
  description             TEXT NOT NULL DEFAULT '',
  created_at              INTEGER NOT NULL,
  updated_at              INTEGER NOT NULL,
  UNIQUE (workspace_id, alias)
);

CREATE INDEX idx_workspace_commands_autostart ON workspace_commands(auto_start, enabled);
CREATE INDEX idx_workspace_commands_ws ON workspace_commands(workspace_id, alias);
