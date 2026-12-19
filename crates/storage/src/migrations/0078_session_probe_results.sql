-- 0078_session_probe_results: historical outcomes of session capability probes (F40 / RFC #4).

CREATE TABLE session_probe_results (
  id              TEXT PRIMARY KEY,
  workspace_id    TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  probe_id        TEXT NOT NULL,
  session_key     TEXT NOT NULL,
  model_entry_key TEXT,
  exit_code       INTEGER,
  passed          INTEGER NOT NULL CHECK (passed IN (0,1)),
  elapsed_ms      INTEGER NOT NULL DEFAULT 0 CHECK (elapsed_ms >= 0),
  output_sha256   TEXT NOT NULL DEFAULT '',
  output_tail     TEXT NOT NULL DEFAULT '',
  ran_at          INTEGER NOT NULL,
  expires_at      INTEGER NOT NULL,
  FOREIGN KEY (workspace_id, probe_id)
    REFERENCES capability_probes(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_spr_ws_session_probe ON session_probe_results(workspace_id, session_key, probe_id, ran_at DESC);
