-- 0012_audit_log: table schema and indexes.

CREATE TABLE audit_log (
  id            TEXT PRIMARY KEY,
  actor_type    TEXT NOT NULL CHECK (actor_type IN ('user','cli','system','oauth')),
  actor_id      TEXT,
  action        TEXT NOT NULL,
  workspace_id  TEXT,
  target_type   TEXT,
  target_id     TEXT,
  ip            TEXT,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at    INTEGER NOT NULL
);

CREATE INDEX idx_audit_created ON audit_log(created_at);
CREATE INDEX idx_audit_workspace ON audit_log(workspace_id, created_at);
