-- 0053_agent_token_usage: table schema and indexes.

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
