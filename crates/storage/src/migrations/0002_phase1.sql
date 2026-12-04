-- 0002_phase1: MVP single-project (Fase 1).
-- Skema mengikuti .knowledges/docs/data-model.md: workspaces (dev), tickets
-- dengan plan-hidup (D23) + anti-livelock (D24), tool_calls, audit_log.
-- Tabel F3+ (sessions, api_tokens, tunnel, dst.) BELUM di sini.

CREATE TABLE workspaces (
  id                  TEXT PRIMARY KEY,
  slug                TEXT NOT NULL UNIQUE,
  title               TEXT NOT NULL,
  description         TEXT NOT NULL DEFAULT '',
  project_dir         TEXT NOT NULL,
  host                TEXT NOT NULL DEFAULT '127.0.0.1',
  preferred_port      INTEGER,
  mcp_name            TEXT NOT NULL,
  mcp_version         TEXT NOT NULL,
  mcp_instructions    TEXT NOT NULL DEFAULT '',
  auth_mode           TEXT NOT NULL CHECK (auth_mode IN ('bearer','oauth','none')),
  enabled             INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  auto_start          INTEGER NOT NULL DEFAULT 0 CHECK (auto_start IN (0,1)),
  maintenance         INTEGER NOT NULL DEFAULT 0 CHECK (maintenance IN (0,1)),
  symbol_source       TEXT NOT NULL DEFAULT 'auto' CHECK (symbol_source IN ('auto','treesitter','external')),
  ignored_paths_json  TEXT NOT NULL DEFAULT '[]',
  response_headers_json TEXT NOT NULL DEFAULT '{}',
  require_headers_json  TEXT NOT NULL DEFAULT '[]',
  cors_json           TEXT NOT NULL DEFAULT '{"mode":"auto"}',
  created_at          INTEGER NOT NULL,
  updated_at          INTEGER NOT NULL
);

CREATE TABLE workspace_runtime (
  workspace_id  TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  status        TEXT NOT NULL CHECK (status IN ('stopped','starting','running','stopping','degraded','error')),
  actual_port   INTEGER,
  pid           INTEGER,
  started_at    INTEGER,
  last_error    TEXT,
  updated_at    INTEGER NOT NULL
);

-- Workspace dev untuk Fase 1 (single-project); workspace penuh datang F3.
INSERT INTO workspaces (id, slug, title, description, project_dir, mcp_name, mcp_version, auth_mode, created_at, updated_at)
  VALUES ('ws-dev-0001', 'dev', 'Dev workspace', 'Fase 1 default workspace', '', 'mcp-studio-dev', '0.1.0', 'none', CAST(strftime('%s','now') AS INTEGER) * 1000, CAST(strftime('%s','now') AS INTEGER) * 1000);

CREATE TABLE tickets (
  id              TEXT PRIMARY KEY,
  workspace_id    TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  title           TEXT NOT NULL,
  description     TEXT NOT NULL DEFAULT '',
  state           TEXT NOT NULL CHECK (state IN ('open','claimed','in_progress','review','blocked','done','cancelled','unfinished')),
  owner_agent     TEXT,
  scope_json      TEXT NOT NULL DEFAULT '[]',
  claim_expires_at INTEGER,
  expires_at      INTEGER,
  plan_version    INTEGER NOT NULL DEFAULT 1,
  contract_mutations INTEGER NOT NULL DEFAULT 0,
  plan_frozen     INTEGER NOT NULL DEFAULT 0,
  plan_frozen_reason TEXT NOT NULL DEFAULT '',
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL,
  UNIQUE (workspace_id, id)
);

CREATE TABLE ticket_dependencies (
  workspace_id     TEXT NOT NULL,
  ticket_id        TEXT NOT NULL,
  depends_on_id    TEXT NOT NULL,
  PRIMARY KEY (workspace_id, ticket_id, depends_on_id),
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, depends_on_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE,
  CHECK (ticket_id <> depends_on_id)
);

CREATE TABLE ticket_locks (
  workspace_id TEXT NOT NULL,
  ticket_id    TEXT NOT NULL,
  path         TEXT NOT NULL,
  symbol       TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (workspace_id, path, symbol),
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

-- Kontrak simbol yang direncanakan tiket (nama, parameter, return, aturan).
CREATE TABLE ticket_contracts (
  workspace_id   TEXT NOT NULL,
  ticket_id      TEXT NOT NULL,
  symbol         TEXT NOT NULL,
  kind           TEXT NOT NULL CHECK (kind IN ('function','struct','enum','trait','module')),
  signature_json TEXT NOT NULL DEFAULT '{}',
  version        INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (workspace_id, ticket_id, symbol),
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

-- Referensi pemakaian: tiket ini MEMAKAI simbol dari tiket lain.
CREATE TABLE ticket_refs (
  workspace_id     TEXT NOT NULL,
  ticket_id        TEXT NOT NULL,
  ref_ticket_id    TEXT NOT NULL,
  symbol           TEXT NOT NULL,
  baseline_version INTEGER NOT NULL DEFAULT 1, -- versi kontrak saat deklarasi/di-ack
  note             TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (workspace_id, ticket_id, ref_ticket_id, symbol),
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, ref_ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

-- Read-edge dinamis: siapa yang pernah membaca tiket/plan lain (D23).
CREATE TABLE ticket_reads (
  workspace_id  TEXT NOT NULL,
  reader_ticket TEXT NOT NULL,
  read_ticket   TEXT NOT NULL,
  last_version  INTEGER NOT NULL,
  read_at       INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, reader_ticket, read_ticket),
  FOREIGN KEY (workspace_id, reader_ticket)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, read_ticket)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

-- Notice durable per tiket; dikirim ulang (piggyback/SSE) sampai di-ack.
CREATE TABLE ticket_notices (
  id           TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  ticket_id    TEXT NOT NULL,
  from_ticket  TEXT NOT NULL,
  symbol       TEXT NOT NULL DEFAULT '',
  kind         TEXT NOT NULL CHECK (kind IN ('plan_changed','stale_ref','unfinished_set','conflict_escalation')),
  message      TEXT NOT NULL,
  state        TEXT NOT NULL CHECK (state IN ('pending','acked')),
  created_at   INTEGER NOT NULL,
  FOREIGN KEY (workspace_id, ticket_id)
    REFERENCES tickets(workspace_id, id) ON DELETE CASCADE
);

CREATE TABLE tool_calls (
  id               TEXT PRIMARY KEY,
  workspace_id     TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  ticket_id        TEXT REFERENCES tickets(id) ON DELETE SET NULL,
  agent_id         TEXT,
  tool_name        TEXT NOT NULL,
  state            TEXT NOT NULL CHECK (state IN ('queued','running','succeeded','failed','timed_out','cancelled','expired')),
  idempotency_key  TEXT,
  deadline_at      INTEGER,
  created_at       INTEGER NOT NULL,
  started_at       INTEGER,
  finished_at      INTEGER,
  error_code       TEXT,
  UNIQUE (workspace_id, idempotency_key)
);

CREATE TABLE audit_log (
  id            TEXT PRIMARY KEY,
  actor_type    TEXT NOT NULL CHECK (actor_type IN ('user','cli','system','oauth')),
  actor_id      TEXT,
  action        TEXT NOT NULL,
  workspace_id  TEXT,
  target_type   TEXT,
  target_id     TEXT,
  ip            TEXT,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at    INTEGER NOT NULL
);

CREATE INDEX idx_contracts_symbol ON ticket_contracts(workspace_id, symbol);
CREATE INDEX idx_refs_symbol      ON ticket_refs(workspace_id, symbol);
CREATE INDEX idx_refs_target      ON ticket_refs(workspace_id, ref_ticket_id);
CREATE INDEX idx_reads_target     ON ticket_reads(workspace_id, read_ticket);
CREATE INDEX idx_notices_pending  ON ticket_notices(workspace_id, ticket_id, state);
CREATE INDEX idx_tickets_workspace_state ON tickets(workspace_id, state);
CREATE INDEX idx_tool_calls_workspace    ON tool_calls(workspace_id, created_at);
CREATE INDEX idx_audit_created           ON audit_log(created_at);
CREATE INDEX idx_audit_workspace         ON audit_log(workspace_id, created_at);
