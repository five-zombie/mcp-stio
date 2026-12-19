-- 0020_workspace_audit_state: per-workspace audit cadence, profiling skip, and deferral state.

CREATE TABLE workspace_audit_state (
  workspace_id                 TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  changes_since_audit          INTEGER NOT NULL DEFAULT 0,
  last_audit_at                INTEGER,
  profiling_skipped            INTEGER NOT NULL DEFAULT 0 CHECK (profiling_skipped IN (0,1)),
  profiling_skipped_at         INTEGER,
  audit_deferred_until_changes INTEGER,
  audit_deferred_reason        TEXT,
  audit_deferred_at            INTEGER,
  updated_at                   INTEGER NOT NULL
);
