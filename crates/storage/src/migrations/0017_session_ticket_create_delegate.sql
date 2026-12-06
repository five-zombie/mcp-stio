-- 0017_session_ticket_create_delegate: explicit per-session delegation required for ticket lifecycle tools
-- (`ticket.create`, `ticket.delete`, `ticket.freeze`, `plan.create`, `plan.update`, `plan.promote`).
-- Token/OAuth scope `tickets:write` allows claiming/updating/working on tickets, while creating,
-- deleting, freezing, or promoting plans into tickets requires explicit delegation from the workspace Sessions panel.
ALTER TABLE mcp_sessions ADD COLUMN ticket_create_delegated INTEGER NOT NULL DEFAULT 0;
