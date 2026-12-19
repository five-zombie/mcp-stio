-- 0014_cloudflare_global_settings: singleton instance-wide Cloudflare Account ID & Tunnel ID.

CREATE TABLE cloudflare_global_settings (
  id          INTEGER PRIMARY KEY CHECK (id = 1),
  account_id  TEXT,
  tunnel_id   TEXT,
  updated_at  INTEGER NOT NULL
);

INSERT INTO cloudflare_global_settings (id, account_id, tunnel_id, updated_at)
VALUES (1, NULL, NULL, 0);
