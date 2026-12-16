-- 0026_audit_deferral: lead-acknowledged temporary deferral for audit_due during active fix waves.

ALTER TABLE workspace_audit_state ADD COLUMN audit_deferred_until_changes INTEGER;
ALTER TABLE workspace_audit_state ADD COLUMN audit_deferred_reason TEXT;
ALTER TABLE workspace_audit_state ADD COLUMN audit_deferred_at INTEGER;
