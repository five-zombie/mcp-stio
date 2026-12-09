-- 0017_workspace_profiling_skip: persistent per-workspace opt-out for automatic profile onboarding (AUD-18).

ALTER TABLE workspace_audit_state ADD COLUMN profiling_skipped INTEGER NOT NULL DEFAULT 0 CHECK (profiling_skipped IN (0,1));
ALTER TABLE workspace_audit_state ADD COLUMN profiling_skipped_at INTEGER;
