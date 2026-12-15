-- 0024_cloudflare_global_settings: Global Cloudflare Tunnel credentials (Account ID & Tunnel ID).
-- Stores instance-wide Cloudflare Account ID and Tunnel ID shared across all workspaces and proxies.
-- The scoped Cloudflare API Token remains AEAD-encrypted inside `secrets` under owner `__global__`.

CREATE TABLE cloudflare_global_settings (
  id          INTEGER PRIMARY KEY CHECK (id = 1),
  account_id  TEXT,
  tunnel_id   TEXT,
  updated_at  INTEGER NOT NULL
);

INSERT INTO cloudflare_global_settings (id, account_id, tunnel_id, updated_at)
VALUES (
  1,
  (SELECT account_id FROM cloudflare_remote_tunnel_config WHERE account_id IS NOT NULL AND trim(account_id) != '' ORDER BY updated_at DESC LIMIT 1),
  (SELECT tunnel_id FROM cloudflare_remote_tunnel_config WHERE tunnel_id IS NOT NULL AND trim(tunnel_id) != '' ORDER BY updated_at DESC LIMIT 1),
  0
);
