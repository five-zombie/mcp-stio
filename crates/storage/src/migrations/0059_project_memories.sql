-- 0059_project_memories: table schema and indexes.

CREATE TABLE project_memories (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT REFERENCES workspaces(id) ON DELETE CASCADE,
  scope        TEXT NOT NULL CHECK (scope IN ('project', 'global')),
  name         TEXT NOT NULL,
  content      TEXT NOT NULL DEFAULT '',
  read_only    INTEGER NOT NULL DEFAULT 0 CHECK (read_only IN (0, 1)),
  ignored      INTEGER NOT NULL DEFAULT 0 CHECK (ignored IN (0, 1)),
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL,
  CHECK (
    (scope = 'global' AND workspace_id IS NULL) OR
    (scope = 'project' AND workspace_id IS NOT NULL)
  )
);

CREATE UNIQUE INDEX idx_project_memories_global_name ON project_memories(name) WHERE scope = 'global';
CREATE UNIQUE INDEX idx_project_memories_project_name ON project_memories(workspace_id, name) WHERE scope = 'project';
