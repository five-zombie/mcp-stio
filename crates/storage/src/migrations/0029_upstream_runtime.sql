-- 0029_upstream_runtime: table schema.

CREATE TABLE upstream_runtime (
  connection_id   TEXT PRIMARY KEY REFERENCES upstream_connections(id) ON DELETE CASCADE,
  status          TEXT NOT NULL DEFAULT 'unknown' CHECK (status IN ('unknown','healthy','degraded','down')),
  latency_ms      INTEGER,
  last_checked_at INTEGER,
  last_error      TEXT,
  updated_at      INTEGER NOT NULL
);
