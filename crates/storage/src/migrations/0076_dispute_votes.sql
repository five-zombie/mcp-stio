-- 0076_dispute_votes: one-vote-per-session evidence-weighted dispute ballots (F39 / RFC #3).

CREATE TABLE dispute_votes (
  id                      TEXT PRIMARY KEY,
  workspace_id            TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  dispute_id              TEXT NOT NULL,
  session_key             TEXT NOT NULL,
  voter_role              TEXT NOT NULL CHECK (voter_role IN ('worker','lead')),
  vote                    TEXT NOT NULL CHECK (vote IN ('up','down')),
  rationale               TEXT NOT NULL DEFAULT '',
  evidence_refs_json      TEXT NOT NULL DEFAULT '[]',
  verified_evidence_count INTEGER NOT NULL DEFAULT 0 CHECK (verified_evidence_count >= 0),
  author_excluded         INTEGER NOT NULL DEFAULT 0 CHECK (author_excluded IN (0,1)),
  computed_weight         REAL NOT NULL DEFAULT 0.0 CHECK (computed_weight >= 0.0),
  created_at              INTEGER NOT NULL,
  UNIQUE (dispute_id, session_key),
  FOREIGN KEY (workspace_id, dispute_id)
    REFERENCES disputes(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_dispute_votes_ws_dispute ON dispute_votes(workspace_id, dispute_id, created_at ASC);
