-- 0072_proxy_runtime: table schema.

CREATE TABLE proxy_runtime (
  proxy_id     TEXT PRIMARY KEY REFERENCES proxy_instances(id) ON DELETE CASCADE,
  status       TEXT NOT NULL DEFAULT 'stopped' CHECK (status IN ('stopped','starting','running','error')),
  actual_port  INTEGER,
  started_at   INTEGER,
  last_error   TEXT,
  updated_at   INTEGER NOT NULL
);
