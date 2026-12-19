-- 0022_workspace_capability_policy: per-workspace on_prem allowlist, effort claim windows, F38 reputation policy, and F39 dispute policy.

CREATE TABLE workspace_capability_policy (
  workspace_id                   TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  on_prem_providers_json         TEXT NOT NULL DEFAULT '[]',
  on_prem_endpoint_prefixes_json TEXT NOT NULL DEFAULT '[]',
  on_prem_credential_tags_json   TEXT NOT NULL DEFAULT '[]',
  xs_claim_window_ms             INTEGER NOT NULL DEFAULT 180000 CHECK (xs_claim_window_ms > 0),
  s_claim_window_ms              INTEGER NOT NULL DEFAULT 1800000 CHECK (s_claim_window_ms > 0),
  m_claim_window_ms              INTEGER NOT NULL DEFAULT 1800000 CHECK (m_claim_window_ms > 0),
  m_max_claim_extends            INTEGER NOT NULL DEFAULT 4 CHECK (m_max_claim_extends >= 0),
  allow_self_claim_effort_l      INTEGER NOT NULL DEFAULT 0 CHECK (allow_self_claim_effort_l IN (0,1)),
  reputation_decay_days          INTEGER NOT NULL DEFAULT 30 CHECK (reputation_decay_days >= 1),
  reputation_cold_start_rate     REAL NOT NULL DEFAULT 0.5 CHECK (reputation_cold_start_rate >= 0.0 AND reputation_cold_start_rate <= 1.0),
  reputation_min_samples         INTEGER NOT NULL DEFAULT 3 CHECK (reputation_min_samples >= 0),
  dispute_voting_window_ms       INTEGER NOT NULL DEFAULT 86400000 CHECK (dispute_voting_window_ms > 0),
  dispute_quorum_min_voters      INTEGER NOT NULL DEFAULT 3 CHECK (dispute_quorum_min_voters >= 1),
  disputes_per_wave_cap          INTEGER NOT NULL DEFAULT 5 CHECK (disputes_per_wave_cap >= 1),
  updated_at                     INTEGER NOT NULL
);
