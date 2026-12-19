-- 0017_workspace_http_policy: per-workspace HTTP header, path ignore, CORS, and Policy DSL config.

CREATE TABLE workspace_http_policy (
  workspace_id          TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  ignored_paths_json    TEXT NOT NULL DEFAULT '[]',
  response_headers_json TEXT NOT NULL DEFAULT '{}',
  require_headers_json  TEXT NOT NULL DEFAULT '[]',
  cors_json             TEXT NOT NULL DEFAULT '{"mode":"auto"}',
  policy_dsl_json       TEXT NOT NULL DEFAULT '{"mode":"deny_overrides","default_effect":"allow","rules":[]}',
  updated_at            INTEGER NOT NULL
);
