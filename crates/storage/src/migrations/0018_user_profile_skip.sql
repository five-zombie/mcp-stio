-- 0018_user_profile_skip: global persistent opt-out state for Global User Profile (requires explicit user confirmation).

CREATE TABLE user_profile_state (
  id          INTEGER PRIMARY KEY CHECK (id = 1),
  skipped     INTEGER NOT NULL DEFAULT 0 CHECK (skipped IN (0,1)),
  skipped_at  INTEGER,
  updated_at  INTEGER NOT NULL
);
