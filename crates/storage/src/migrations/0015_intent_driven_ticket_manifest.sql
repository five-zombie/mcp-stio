-- 0015_intent_driven_ticket_manifest: Phase 11 / D31.
-- 1. Add optional `ticket_type` (`feature` | `refactor` | `bugfix` | `cleanup`) and
--    declarative `files_json` (`Array of Objects` `{op, path, symbol?}`) columns to `tickets`.
-- 2. Backfill `files_json` from existing `scope_json` entries (`op = "update"`, no `symbol`)
--    so legacy rows stay backward-compatible.

ALTER TABLE tickets ADD COLUMN ticket_type TEXT
  CHECK (ticket_type IS NULL OR ticket_type IN ('feature','refactor','bugfix','cleanup'));

ALTER TABLE tickets ADD COLUMN files_json TEXT NOT NULL DEFAULT '[]';

UPDATE tickets
   SET files_json = COALESCE(
     (
       SELECT json_group_array(
                json_object('op', 'update', 'path', value)
              )
         FROM json_each(tickets.scope_json)
        WHERE typeof(value) = 'text' AND trim(value) != ''
     ),
     '[]'
   )
 WHERE files_json = '[]' AND scope_json != '[]';
