-- 0007_quotas_and_token_analytics: per-workspace resource/rate quotas and
-- per-agent/session token & delta-efficiency cost analytics (F18: T-18.2, T-18.3).

CREATE TABLE workspace_quotas (
  workspace_id             TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  max_tool_calls_per_minute INTEGER NOT NULL DEFAULT 0 CHECK (max_tool_calls_per_minute >= 0),
  max_execution_ms_per_hour INTEGER NOT NULL DEFAULT 0 CHECK (max_execution_ms_per_hour >= 0),
  max_buffer_bytes         INTEGER NOT NULL DEFAULT 0 CHECK (max_buffer_bytes >= 0),
  max_index_symbols        INTEGER NOT NULL DEFAULT 0 CHECK (max_index_symbols >= 0),
  max_daily_tokens         INTEGER NOT NULL DEFAULT 0 CHECK (max_daily_tokens >= 0),
  cost_per_1k_input_micros INTEGER NOT NULL DEFAULT 0 CHECK (cost_per_1k_input_micros >= 0),
  cost_per_1k_output_micros INTEGER NOT NULL DEFAULT 0 CHECK (cost_per_1k_output_micros >= 0),
  updated_at               INTEGER NOT NULL
);

CREATE TABLE agent_token_usage (
  workspace_id          TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  agent_id              TEXT NOT NULL,
  session_key           TEXT NOT NULL DEFAULT '',
  bucket_day            TEXT NOT NULL,
  tool_calls            INTEGER NOT NULL DEFAULT 0 CHECK (tool_calls >= 0),
  input_tokens          INTEGER NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
  output_tokens         INTEGER NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
  delta_saved_tokens    INTEGER NOT NULL DEFAULT 0 CHECK (delta_saved_tokens >= 0),
  estimated_cost_micros INTEGER NOT NULL DEFAULT 0 CHECK (estimated_cost_micros >= 0),
  updated_at            INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, agent_id, session_key, bucket_day)
);

CREATE INDEX idx_agent_token_usage_ws_day ON agent_token_usage(workspace_id, bucket_day DESC);
