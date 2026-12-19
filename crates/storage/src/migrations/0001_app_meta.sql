-- 0001_app_meta: schema epoch and key version metadata (v1-clean-7 baseline).

CREATE TABLE app_meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

INSERT INTO app_meta (key, value) VALUES ('schema_epoch', 'v1-clean-7');
INSERT INTO app_meta (key, value) VALUES ('schema_baseline', '0001');
INSERT INTO app_meta (key, value) VALUES ('key_version', '1');
INSERT INTO app_meta (key, value) VALUES ('schema_created_at_ms', CAST(strftime('%s','now') AS INTEGER) * 1000);
