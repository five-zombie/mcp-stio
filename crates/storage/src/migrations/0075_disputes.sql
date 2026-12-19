-- 0075_disputes: first-class multi-lead & worker evidence-weighted dispute records (F39 / RFC #3).

CREATE TABLE disputes (
  id                   TEXT PRIMARY KEY,
  workspace_id         TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  subject_ticket_id    TEXT NOT NULL,
  opened_by_session_id TEXT NOT NULL,
  scope_kind           TEXT NOT NULL CHECK (scope_kind IN (
                         'test_result','spec_compliance','api_consistency',
                         'verification_gate','review_decision','claim_decision')),
  wave_key             TEXT NOT NULL DEFAULT '',
  issue_fingerprint    TEXT NOT NULL DEFAULT '',
  position_a_json      TEXT NOT NULL DEFAULT '{}',
  position_b_json      TEXT NOT NULL DEFAULT '{}',
  state                TEXT NOT NULL DEFAULT 'open'
                         CHECK (state IN ('open','voting','resolved','escalated')),
  resolution           TEXT CHECK (resolution IS NULL OR resolution IN (
                         'approve','reject','split','escalated_to_human','disagree_and_commit')),
  final                INTEGER NOT NULL DEFAULT 0 CHECK (final IN (0,1)),
  voting_closes_at     INTEGER,
  created_at           INTEGER NOT NULL,
  resolved_at          INTEGER,
  UNIQUE (workspace_id, id),
  CHECK (final = 0 OR state = 'resolved'),
  CHECK (state <> 'resolved' OR (resolution IS NOT NULL AND resolved_at IS NOT NULL)),
  FOREIGN KEY (workspace_id, subject_ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_disputes_ws_state ON disputes(workspace_id, state, created_at DESC);
CREATE INDEX idx_disputes_ws_ticket ON disputes(workspace_id, subject_ticket_id, created_at DESC);
CREATE INDEX idx_disputes_ws_wave ON disputes(workspace_id, wave_key, created_at DESC);
CREATE UNIQUE INDEX idx_disputes_ws_issue_final
  ON disputes(workspace_id, subject_ticket_id, issue_fingerprint)
  WHERE final = 1 AND issue_fingerprint <> '';
