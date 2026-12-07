-- 0011_user_profile: Global User Profile singleton & workspace audit cadence tracker (F23 / D41).

CREATE TABLE user_profile (
  id                         INTEGER PRIMARY KEY CHECK (id = 1),
  user_id                    INTEGER REFERENCES users(id) ON DELETE CASCADE,
  role                       TEXT NOT NULL DEFAULT 'solo_dev',
  engineering_maturity       TEXT NOT NULL DEFAULT '',
  autonomy_level             TEXT NOT NULL DEFAULT 'ask_on_architecture'
                               CHECK (autonomy_level IN ('execute_first','ask_on_architecture','strict_gate')),
  tradeoff_bias              TEXT NOT NULL DEFAULT 'pragmatic_value_first',
  communication_style        TEXT NOT NULL DEFAULT 'concise_direct',
  pushback_level             TEXT NOT NULL DEFAULT 'sparring_partner',
  negative_constraints_json  TEXT NOT NULL DEFAULT '[]',
  updated_at                 INTEGER NOT NULL
);

CREATE TABLE workspace_audit_state (
  workspace_id         TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  changes_since_audit  INTEGER NOT NULL DEFAULT 0,
  last_audit_at        INTEGER,
  updated_at           INTEGER NOT NULL
);
