-- 0012_ticket_mcp_session_id: Phase 9 D29 (T-9.9).
-- 1. Bind tickets to the effective agent session ID (`tickets.mcp_session_id`).
-- 2. Extend `mcp_sessions` with `session_key`, `session_source` (`mcp_header` 20m vs
--    `body_uuid` 1h), `alias` (set via `session.alias` or Dashboard rename), and `idle_ttl_ms`.

ALTER TABLE tickets ADD COLUMN mcp_session_id TEXT;
CREATE INDEX idx_tickets_workspace_session ON tickets(workspace_id, mcp_session_id);

ALTER TABLE mcp_sessions ADD COLUMN session_key TEXT NOT NULL DEFAULT '';
ALTER TABLE mcp_sessions ADD COLUMN session_source TEXT NOT NULL DEFAULT 'mcp_header'
  CHECK (session_source IN ('mcp_header','body_uuid'));
ALTER TABLE mcp_sessions ADD COLUMN alias TEXT NOT NULL DEFAULT '';
ALTER TABLE mcp_sessions ADD COLUMN idle_ttl_ms INTEGER NOT NULL DEFAULT 1200000;
CREATE INDEX idx_mcp_sessions_workspace_key ON mcp_sessions(workspace_id, session_key);
