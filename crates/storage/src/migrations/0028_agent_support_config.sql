-- 0028_agent_support_config: Singleton configuration for Agent Support GitHub App bot (AS-A.1).
-- Private key PEM is AEAD-encrypted (XChaCha20-Poly1305) with the external master key
-- and is never returned in plaintext by storage views or Control Plane APIs.

CREATE TABLE agent_support_config (
  id                    INTEGER PRIMARY KEY CHECK (id = 1),
  enabled               INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
  provider              TEXT NOT NULL DEFAULT 'github_app' CHECK (provider IN ('github_app')),
  app_id                TEXT NOT NULL DEFAULT '',
  installation_id       TEXT NOT NULL DEFAULT '',
  encrypted_private_key BLOB,
  allowed_repos_json    TEXT NOT NULL DEFAULT '[]',
  default_labels_json   TEXT NOT NULL DEFAULT '[]',
  updated_at            INTEGER NOT NULL
);

INSERT INTO agent_support_config (
  id, enabled, provider, app_id, installation_id,
  encrypted_private_key, allowed_repos_json, default_labels_json, updated_at
)
VALUES (1, 0, 'github_app', '', '', NULL, '[]', '[]', 0);
