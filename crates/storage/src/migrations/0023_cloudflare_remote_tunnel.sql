-- 0023_cloudflare_remote_tunnel: Cloudflare Remote Tunnel Control Plane Sync (Fase 36 / F36).
-- Stores non-secret Cloudflare Remote Tunnel & Zone DNS configuration per workspace or proxy
-- instance. Scoped Cloudflare API Tokens remain AEAD-encrypted inside `secrets`.

CREATE TABLE cloudflare_remote_tunnel_config (
  owner_type              TEXT NOT NULL CHECK (owner_type IN ('workspace','proxy')),
  owner_id                TEXT NOT NULL,
  account_id              TEXT,
  tunnel_id               TEXT,
  zone_id                 TEXT,
  subdomain               TEXT,
  zone_name               TEXT,
  origin_scheme           TEXT NOT NULL DEFAULT 'http' CHECK (origin_scheme IN ('http','https')),
  origin_host             TEXT NOT NULL DEFAULT '127.0.0.1' CHECK (origin_host IN ('127.0.0.1','localhost','::1','[::1]')),
  origin_port_override    INTEGER CHECK (origin_port_override IS NULL OR (origin_port_override BETWEEN 1 AND 65535)),
  auto_sync_port          INTEGER NOT NULL DEFAULT 1 CHECK (auto_sync_port IN (0,1)),
  manage_dns              INTEGER NOT NULL DEFAULT 1 CHECK (manage_dns IN (0,1)),
  dns_proxied             INTEGER NOT NULL DEFAULT 1 CHECK (dns_proxied IN (0,1)),
  dns_ttl                 INTEGER NOT NULL DEFAULT 1 CHECK (dns_ttl = 1 OR (dns_ttl BETWEEN 60 AND 86400)),
  connect_timeout_secs    INTEGER NOT NULL DEFAULT 30 CHECK (connect_timeout_secs BETWEEN 1 AND 300),
  tls_timeout_secs        INTEGER NOT NULL DEFAULT 10 CHECK (tls_timeout_secs BETWEEN 1 AND 300),
  tcp_keep_alive_secs     INTEGER NOT NULL DEFAULT 30 CHECK (tcp_keep_alive_secs BETWEEN 5 AND 600),
  keep_alive_timeout_secs INTEGER NOT NULL DEFAULT 90 CHECK (keep_alive_timeout_secs BETWEEN 5 AND 3600),
  keep_alive_connections  INTEGER NOT NULL DEFAULT 100 CHECK (keep_alive_connections BETWEEN 1 AND 1000),
  http_host_header        TEXT,
  no_tls_verify           INTEGER NOT NULL DEFAULT 0 CHECK (no_tls_verify IN (0,1)),
  no_happy_eyeballs       INTEGER NOT NULL DEFAULT 0 CHECK (no_happy_eyeballs IN (0,1)),
  last_synced_at          INTEGER,
  last_synced_service     TEXT,
  last_synced_hostname    TEXT,
  last_sync_status        TEXT NOT NULL DEFAULT 'never' CHECK (last_sync_status IN ('never','synced','error')),
  last_sync_error         TEXT,
  updated_at              INTEGER NOT NULL,
  PRIMARY KEY (owner_type, owner_id)
);
