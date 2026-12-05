-- 0001_baseline: migration foundation.
-- Operational tables (workspaces, tickets, tool_calls, etc.) are added
-- per phase per .knowledges/docs/data-model.md; do not define them
-- here before their phase arrives.

CREATE TABLE IF NOT EXISTS app_meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

INSERT OR IGNORE INTO app_meta (key, value) VALUES ('schema_baseline', '0001');
INSERT OR IGNORE INTO app_meta (key, value) VALUES ('schema_created_at_ms', CAST(strftime('%s','now') AS INTEGER) * 1000);
