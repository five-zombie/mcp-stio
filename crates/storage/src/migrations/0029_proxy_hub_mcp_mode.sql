-- 0029_proxy_hub_mcp_mode: Coordinated MCP mode & optional proxy token scopes (Plan D / AS-D.1).
-- 'transparent' (default): forward-only reverse proxy with zero MCP payload interception.
-- 'coordinated': merges local agent_support.create_issue into tools/list and executes it locally on tools/call.

ALTER TABLE proxy_instances
  ADD COLUMN mcp_mode TEXT NOT NULL DEFAULT 'transparent'
  CHECK (mcp_mode IN ('transparent', 'coordinated'));

ALTER TABLE proxy_api_tokens
  ADD COLUMN scopes_json TEXT NOT NULL DEFAULT '[]';
