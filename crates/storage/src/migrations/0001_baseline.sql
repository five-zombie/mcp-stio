-- 0001_baseline: fondasi migrasi.
-- Tabel operasional (workspaces, tickets, tool_calls, dst.) ditambahkan
-- per fase sesuai .knowledges/docs/data-model.md; jangan mendefinisikannya
-- di sini sebelum fasenya tiba.

CREATE TABLE IF NOT EXISTS app_meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

INSERT OR IGNORE INTO app_meta (key, value) VALUES ('schema_baseline', '0001');
INSERT OR IGNORE INTO app_meta (key, value) VALUES ('schema_created_at_ms', CAST(strftime('%s','now') AS INTEGER) * 1000);
