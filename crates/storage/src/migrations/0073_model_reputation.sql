-- 0073_model_reputation: persistent empirical reputation ledger keyed across ephemeral MCP sessions (F38).

CREATE TABLE model_reputation (
  workspace_id      TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  provider          TEXT NOT NULL,
  family            TEXT NOT NULL,
  version           TEXT NOT NULL DEFAULT '',
  effort            TEXT NOT NULL CHECK (effort IN ('low','medium','high','xhigh')),
  tickets_completed INTEGER NOT NULL DEFAULT 0 CHECK (tickets_completed >= 0),
  tickets_rejected  INTEGER NOT NULL DEFAULT 0 CHECK (tickets_rejected >= 0),
  disputes_lost     INTEGER NOT NULL DEFAULT 0 CHECK (disputes_lost >= 0),
  acceptance_rate   REAL NOT NULL DEFAULT 0.0 CHECK (acceptance_rate >= 0.0 AND acceptance_rate <= 1.0),
  measured_at       INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (workspace_id, provider, family, version, effort)
);

CREATE INDEX idx_model_reputation_ws_measured ON model_reputation(workspace_id, measured_at DESC);
