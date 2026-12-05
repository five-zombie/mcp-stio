-- 0010_no_default_workspace: do not inject a built-in default workspace.
-- Clean up the old ws-dev-0001 seed if it is still empty and unconfigured.
DELETE FROM workspaces
 WHERE id = 'ws-dev-0001'
   AND slug = 'dev'
   AND project_dir = ''
   AND description = 'Phase 1 default workspace';
