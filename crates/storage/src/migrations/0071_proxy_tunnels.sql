-- 0071_proxy_tunnels: table schema.

CREATE TABLE proxy_tunnels (
  proxy_id        TEXT PRIMARY KEY REFERENCES proxy_instances(id) ON DELETE CASCADE,
  provider        TEXT NOT NULL DEFAULT 'none' CHECK (provider IN ('none','cloudflare','external')),
  hostname        TEXT,
  tunnel_id       TEXT,
  runtime_status  TEXT NOT NULL DEFAULT 'stopped' CHECK (runtime_status IN ('stopped','starting','running','degraded','error')),
  dns_status      TEXT NOT NULL DEFAULT 'unknown',
  last_error      TEXT,
  updated_at      INTEGER NOT NULL
);
