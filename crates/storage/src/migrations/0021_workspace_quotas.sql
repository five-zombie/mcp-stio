-- 0021_workspace_quotas: table schema.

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
