-- 0039_session_knowledge_reads: per-session log of knowledge files read prior to ticket claim (F37).

CREATE TABLE session_knowledge_reads (
  workspace_id   TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  session_key    TEXT NOT NULL,
  path           TEXT NOT NULL,
  content_sha256 TEXT NOT NULL DEFAULT '',
  read_at        INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, session_key, path)
);

CREATE INDEX idx_skr_ws_session ON session_knowledge_reads(workspace_id, session_key, read_at DESC);
