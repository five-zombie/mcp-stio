-- 0065_proxy_auth_methods: table schema.

CREATE TABLE proxy_auth_methods (
  proxy_id    TEXT NOT NULL REFERENCES proxy_instances(id) ON DELETE CASCADE,
  method      TEXT NOT NULL CHECK (method IN ('passthrough','bearer','oauth')),
  applies_to  TEXT NOT NULL DEFAULT 'all' CHECK (applies_to IN ('all','local_only','public_only')),
  enabled     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  updated_at  INTEGER NOT NULL,
  PRIMARY KEY (proxy_id, method)
);
