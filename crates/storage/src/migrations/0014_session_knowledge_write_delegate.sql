-- 0014_session_knowledge_write_delegate: explicit per-session delegation required for `knowledge.write`.
-- Token/OAuth scope `knowledges:write` only declares that the workspace/token accepts knowledge writes;
-- an active MCP session MUST also have `knowledge_write_delegated = 1` granted from the workspace Sessions panel.
ALTER TABLE mcp_sessions ADD COLUMN knowledge_write_delegated INTEGER NOT NULL DEFAULT 0;
