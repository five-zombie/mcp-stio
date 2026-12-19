-- 0052_metrics_rollup: table schema.

CREATE TABLE metrics_rollup (
  bucket_start INTEGER NOT NULL,
  bucket_size  TEXT NOT NULL CHECK (bucket_size IN ('1m','5m','1h','1d')),
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  metric       TEXT NOT NULL,
  value        REAL NOT NULL,
  PRIMARY KEY (bucket_start, bucket_size, workspace_id, metric)
);
