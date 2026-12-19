-- 0041_plans: table schema and indexes.

CREATE TABLE plans (
  id                  TEXT PRIMARY KEY,
  workspace_id        TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  title               TEXT NOT NULL,
  goal                TEXT NOT NULL DEFAULT '',
  kind                TEXT NOT NULL DEFAULT 'sprint'
                        CHECK (kind IN ('sprint','milestone','epic','hotfix')),
  status              TEXT NOT NULL DEFAULT 'draft'
                        CHECK (status IN ('draft','ready','promoted','completed','cancelled')),
  knowledge_refs_json TEXT NOT NULL DEFAULT '[]',
  milestones_json     TEXT NOT NULL DEFAULT '[]',
  draft_tickets_json  TEXT NOT NULL DEFAULT '[]',
  approved_by         TEXT,
  approved_at         INTEGER,
  created_by_agent    TEXT,
  created_at          INTEGER NOT NULL,
  updated_at          INTEGER NOT NULL,
  UNIQUE (workspace_id, id)
);

CREATE INDEX idx_plans_workspace_status ON plans(workspace_id, status);
