-- 0083_hot_path_indexes: covering index for active tickets per session and partial index for janitor pending scan.

CREATE INDEX IF NOT EXISTS idx_tickets_ws_session_state
  ON tickets(workspace_id, mcp_session_id, state);

CREATE INDEX IF NOT EXISTS idx_tickets_pending_ws
  ON tickets(workspace_id, id)
  WHERE state = 'pending';
