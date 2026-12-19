-- 0037_session_model_manifests: concrete model entries declared by an MCP session (F37).

CREATE TABLE session_model_manifests (
  workspace_id     TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  session_key      TEXT NOT NULL,
  model_entry_key  TEXT NOT NULL,
  model_name       TEXT NOT NULL,
  provider         TEXT NOT NULL,
  family           TEXT NOT NULL,
  version          TEXT NOT NULL DEFAULT '',
  effort           TEXT NOT NULL CHECK (effort IN ('low','medium','high','xhigh')),
  raw_effort       TEXT NOT NULL DEFAULT '',
  context_window   INTEGER NOT NULL DEFAULT 0 CHECK (context_window >= 0),
  cost_class       TEXT NOT NULL DEFAULT 'medium' CHECK (cost_class IN ('free','low','medium','high','frontier')),
  privacy          TEXT NOT NULL DEFAULT 'cloud' CHECK (privacy IN ('cloud','on_prem')),
  endpoint_hint    TEXT NOT NULL DEFAULT '',
  credential_tag   TEXT NOT NULL DEFAULT '',
  verified_on_prem INTEGER NOT NULL DEFAULT 0 CHECK (verified_on_prem IN (0,1)),
  updated_at       INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, session_key, model_entry_key)
);

CREATE INDEX idx_smm_ws_session ON session_model_manifests(workspace_id, session_key);
CREATE INDEX idx_smm_ws_model ON session_model_manifests(workspace_id, provider, family, version, effort);
