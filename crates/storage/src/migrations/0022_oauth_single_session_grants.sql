-- 0022_oauth_single_session_grants: Single-session OAuth grant lifecycle state
-- (24h TTL, 5h refresh cadence while active, and >24h rollover; T-28.2 / D45).

CREATE TABLE oauth_single_session_grants (
  target_kind        TEXT NOT NULL CHECK (target_kind IN ('workspace','proxy')),
  target_id          TEXT NOT NULL,
  grant_subject      TEXT NOT NULL,
  client_id          TEXT NOT NULL DEFAULT '',
  session_key        TEXT NOT NULL,
  created_at         INTEGER NOT NULL,
  last_refreshed_at  INTEGER NOT NULL,
  last_seen          INTEGER NOT NULL,
  expires_at         INTEGER NOT NULL,
  PRIMARY KEY (target_kind, target_id, grant_subject)
);

CREATE INDEX idx_oauth_single_session_grants_exp
  ON oauth_single_session_grants(expires_at);
CREATE INDEX idx_oauth_single_session_grants_session
  ON oauth_single_session_grants(target_kind, target_id, session_key);
