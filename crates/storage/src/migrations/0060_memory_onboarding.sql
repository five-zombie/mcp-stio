-- 0060_memory_onboarding: table schema.

CREATE TABLE memory_onboarding (
  workspace_id TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  completed_at INTEGER NOT NULL,
  summary_json TEXT NOT NULL DEFAULT '{}'
);
