-- 0038_session_capability_profiles: per-session time window and environment capability report (F37).

CREATE TABLE session_capability_profiles (
  workspace_id     TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  session_key      TEXT NOT NULL,
  available_window TEXT NOT NULL DEFAULT '30min' CHECK (available_window IN ('3min','30min','4h','wave')),
  env_report_json  TEXT NOT NULL DEFAULT '{}',
  updated_at       INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, session_key)
);
