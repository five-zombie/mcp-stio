-- 0016_workflow_plans: Phase 12 / D32 (Guided Workflow & Plan-to-Tickets Promotion).
-- 1. Create `plans` table for multi-ticket sprint/milestone planning with readiness gate & approval.
-- 2. Link `tickets` to optional `(plan_id, milestone)`.
-- 3. Add workspace-level `require_plan_approval` toggle (default 0 = off).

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

ALTER TABLE tickets ADD COLUMN plan_id TEXT;
ALTER TABLE tickets ADD COLUMN milestone TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_tickets_workspace_plan ON tickets(workspace_id, plan_id);

ALTER TABLE workspaces ADD COLUMN require_plan_approval INTEGER NOT NULL DEFAULT 0;
