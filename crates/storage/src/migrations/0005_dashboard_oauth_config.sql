-- 0005_dashboard_oauth_config: table schema.

CREATE TABLE dashboard_oauth_config (
  id                   INTEGER PRIMARY KEY CHECK (id = 1),
  enabled              INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
  issuer               TEXT,
  client_id            TEXT,
  scopes_json          TEXT NOT NULL DEFAULT '["openid","profile","email"]',
  redirect_uri         TEXT,
  allow_email_link     INTEGER NOT NULL DEFAULT 0 CHECK (allow_email_link IN (0,1)),
  allowed_domains_json TEXT NOT NULL DEFAULT '[]',
  updated_at           INTEGER NOT NULL
);
