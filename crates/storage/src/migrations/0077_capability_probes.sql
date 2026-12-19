-- 0077_capability_probes: opt-in workspace-scoped bounded capability probes backed by workspace_commands (F40 / RFC #4).

CREATE TABLE capability_probes (
  id                            TEXT PRIMARY KEY,
  workspace_id                  TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  probe_key                     TEXT NOT NULL,
  command_id                    TEXT NOT NULL REFERENCES workspace_commands(id) ON DELETE CASCADE,
  description                   TEXT NOT NULL DEFAULT '',
  min_reasoning                 TEXT NOT NULL DEFAULT 'low' CHECK (min_reasoning IN ('low','medium','high','xhigh')),
  reputation_bypass_rate        REAL NOT NULL DEFAULT 0.8 CHECK (reputation_bypass_rate >= 0.0 AND reputation_bypass_rate <= 1.0),
  reputation_bypass_min_samples INTEGER NOT NULL DEFAULT 5 CHECK (reputation_bypass_min_samples >= 0),
  ttl_ms                        INTEGER NOT NULL DEFAULT 604800000 CHECK (ttl_ms > 0),
  enabled                       INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  created_at                    INTEGER NOT NULL,
  updated_at                    INTEGER NOT NULL,
  UNIQUE (workspace_id, id),
  UNIQUE (workspace_id, probe_key)
);

CREATE INDEX idx_capability_probes_ws ON capability_probes(workspace_id, enabled, probe_key);
