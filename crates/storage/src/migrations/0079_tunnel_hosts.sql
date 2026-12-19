-- 0079_tunnel_hosts: standalone Cloudflare Remote Tunnel host entries decoupled from workspaces and proxies.

CREATE TABLE tunnel_hosts (
  id          TEXT PRIMARY KEY,
  slug        TEXT NOT NULL UNIQUE,
  label       TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  enabled     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL
);

CREATE INDEX idx_tunnel_hosts_enabled_label ON tunnel_hosts(enabled DESC, label ASC);
