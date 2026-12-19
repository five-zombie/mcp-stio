-- 0010_user_profile_state: table schema.

CREATE TABLE user_profile_state (
  id          INTEGER PRIMARY KEY CHECK (id = 1),
  skipped     INTEGER NOT NULL DEFAULT 0 CHECK (skipped IN (0,1)),
  skipped_at  INTEGER,
  updated_at  INTEGER NOT NULL
);
