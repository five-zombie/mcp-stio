-- 0019_workspace_knowledge_dir: configurable per-workspace knowledge directory (default '.knowledges').

ALTER TABLE workspaces ADD COLUMN knowledge_dir TEXT NOT NULL DEFAULT '.knowledges';
