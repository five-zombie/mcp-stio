-- 0016_oauth_expiry_and_rt_grace: configurable OAuth token expiry (default 1 year)
-- and refresh token rotation timestamp for concurrent-refresh grace window (AUD-20, AUD-21).

ALTER TABLE workspace_oauth_config ADD COLUMN access_token_ttl_secs INTEGER;
ALTER TABLE proxy_oauth_config ADD COLUMN access_token_ttl_secs INTEGER;

ALTER TABLE oauth_refresh_tokens ADD COLUMN rotated_at INTEGER;
ALTER TABLE proxy_oauth_refresh_tokens ADD COLUMN rotated_at INTEGER;
