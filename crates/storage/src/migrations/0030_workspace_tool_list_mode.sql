-- 0030_workspace_tool_list_mode: per-workspace MCP tools/list exposure mode ('grouped' | 'flat').

ALTER TABLE workspaces ADD COLUMN tool_list_mode TEXT NOT NULL DEFAULT 'grouped'
    CHECK (tool_list_mode IN ('grouped', 'flat'));
