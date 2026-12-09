# MCP Studio Operator Guide

This guide covers installation, configuration, operations, upgrades, and troubleshooting for running **MCP Studio** outside a development environment.

## 1. Installation, Release & Debug Modes

MCP Studio is compiled as a native Rust **single binary** with no Node.js runtime, no CDN, and with embedded SQLite (`rusqlite` bundled).

### Prebuilt Ubuntu/Debian `.deb` & Release Archive (GitHub Releases)

1. **Ubuntu / Debian (`.deb` recommended):** download the `.deb` matching your architecture (`mcp-studio_<ver>_amd64.deb` / `mcp-studio_<ver>_arm64.deb` for CLI/server, atau `mcp-studio-desktop_<ver>_amd64.deb` untuk desktop) dan pasang lewat `apt`:
   ```sh
   sudo apt install ./mcp-studio_<ver>_amd64.deb
   # atau untuk versi desktop:
   sudo apt install ./mcp-studio-desktop_<ver>_amd64.deb
   ```
2. **Archive lintas OS:** unduh arsip sesuai OS/arsitektur (`mcp-studio-linux-amd64.tar.gz`, `mcp-studio-linux-arm64.tar.gz`, `mcp-studio-macos-arm64.tar.gz`, `mcp-studio-macos-amd64.tar.gz`, `mcp-studio-windows-amd64.exe`, atau `mcp-studio-windows-amd64.zip`), verifikasi checksum dengan `sha256sum -c SHA256SUMS.txt`, ekstrak, lalu jalankan:

```sh
./mcp-studio --trusted-dir /path/to/projects
```

### Build Release from Source

```sh
cargo build --release --locked
./target/release/mcp-studio --data-dir ./data --trusted-dir /path/to/projects --help
```

### Run Debug Mode from Source

```sh
cargo run --bin mcp-studio --   --data-dir ./.dev-data   --host 127.0.0.1 --port 8787   --trusted-dir /path/to/projects   --log-level debug
```

## 2. Configuration Precedence Order

Instance config loads layers in order (rightmost overrides leftmost):

```
default → JSON file (--config) → environment variable → CLI flag
```

| Option | Env | Default | Description |
| --- | --- | --- | --- |
| `--host` / `--port` | `MCP_STUDIO_CONTROL_PLANE_HOST` / `MCP_STUDIO_CONTROL_PLANE_PORT` | `127.0.0.1:8787` | Dashboard & Control Plane |
| `--tls-mode` | `MCP_STUDIO_TLS_MODE` | `off` | Control Plane TLS mode: `off`, `file` (`rustls`), or `behind_proxy` |
| `--tls-cert` / `--tls-key` | `MCP_STUDIO_TLS_CERT_FILE` / `MCP_STUDIO_TLS_KEY_FILE` | — | PEM certificate chain and private key paths (required when `--tls-mode file`) |
| `--data-dir` | `MCP_STUDIO_DATA_DIR` | `~/.local/share/mcp-studio` | Location of SQLite, backups, buffer journal, master key, and per-workspace JSONL logs (`logs/<workspace_id>.jsonl`) |
| `--trusted-dir` | — | `[]` | Trusted project root directory for mutations (can be repeated; deny by default) |
| `--log-level` | `MCP_STUDIO_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `err` |
| `--symbol-info-budget` | — | `8192` | Max symbol query payload budget in bytes |
| `--max-tool-answer-chars` | — | `32768` | Max characters per MCP tool answer |
| `--line-ending` | — | `native` | Line-ending normalization when publishing files (`native`, `lf`, `crlf`) |

## 3. First-Run Setup & Operator Account

1. Run `mcp-studio`. On first run (no account exists yet), the server prints a one-time **setup token** (15-minute TTL) to the console log.
2. Open the control plane dashboard at the loopback address `127.0.0.1:8787` in a browser, enter the setup token, and create one operator account (minimum password length: 12 characters, not a common password).
3. After the account is created, the `/api/v1/setup` endpoint is permanently closed.

### CLI Maintenance Commands

```sh
# Reset an operator account password (revokes all active sessions & writes an audit entry)
mcp-studio --reset-password <username>

# Disable TOTP MFA and revoke all active dashboard sessions (for lost authenticator recovery)
mcp-studio --reset-mfa <username>

# Rotate the AEAD master key (atomically re-encrypts the entire secrets table + bumps key_version)
mcp-studio --rotate-master-key

# Delete all secrets if the master key is lost (operator must re-enter tokens/secrets)
mcp-studio --reset-secrets

# Headless TUI status snapshot (suitable for SSH/monitoring)
mcp-studio --status

# Create a consistent SQLite + non-secret config backup bundle (never includes master.key)
mcp-studio --backup /path/to/backup-bundle-2026

# Verify checksum, schema_epoch, key_version & master.key, then restore atomically
mcp-studio --restore /path/to/backup-bundle-2026
```

## 4. Master Key Security & SQLite Backup

- **Master Key:** read from the `MCP_STUDIO_MASTER_KEY` environment variable (64 hex characters / 32 bytes) or automatically created at `<data_dir>/master.key` with `0600` permissions. The master key is **never** stored in the SQLite database or in DB backups.
- **Pre-Migration Backup:** whenever a new binary version introduces a new schema migration, the SQLite backup API automatically creates a consistent copy in `<data_dir>/backups/` before the migration is applied.
- **Restore:** stop the `mcp-studio` process, replace the `.db` file with the desired backup file, make sure `master.key` matches, then start it again.

## 5. Multi-Workspace, Tunnel, TLS & Reverse Proxy

- **Multi-Port:** add a workspace through the dashboard (`Multi-Listener & Workspaces`) or `POST /api/v1/workspaces`. Each listener has an independent port, identity (`/` and `/health`), token, tickets, Policy DSL ruleset, and CORS policy.
- **Public Access & Tunnel:** supports `cloudflare`, `ngrok`, `tailscale`, `bore`, `generic`, and `external` providers. A workspace with `auth_mode = none` is **always rejected** for tunnel start (`422 public_requires_auth`). Enable `bearer` or `oauth` first.
- **Cloudflare Access Edge JWT (optional):** configure `cf_access_team_domain` and `cf_access_aud` on a workspace tunnel to require a valid `Cf-Access-Jwt-Assertion` JWT (verified against Cloudflare Access JWKS) as an extra edge layer before workspace bearer/OAuth auth.
- **Trusted Proxy CIDR:** populate `trusted_proxy_cidrs` only with internal reverse proxy/tunnel CIDRs. `X-Forwarded-*` headers from IPs outside the CIDR range are always ignored.
- **Upstream Proxy & SSRF Guard:** upstream URLs only accept public `http`/`https`; loopback, private, link-local, and cloud metadata addresses (`169.254.169.254`, `metadata.google.internal`, `fe80::/10`, `fd00:ec2::254`) are blocked (`422 unsafe_upstream`).

### Direct TLS (`rustls`, `control_plane.tls.mode = "file"`)

MCP Studio serves HTTPS directly using `rustls` (no OpenSSL dependency). When `tls.mode = "file"` is active, the Control Plane automatically sends `Strict-Transport-Security: max-age=31536000; includeSubDomains` and marks session cookies `Secure`.

```json
{
  "control_plane": {
    "host": "127.0.0.1",
    "port": 8787,
    "tls": {
      "mode": "file",
      "cert_file": "/etc/mcp-studio/fullchain.pem",
      "key_file": "/etc/mcp-studio/privkey.pem"
    }
  }
}
```

### Production Reverse Proxy with Automatic ACME

When terminating TLS at a reverse proxy, set `"tls": { "mode": "behind_proxy" }` and add the proxy IP to `control_plane.trusted_proxy_cidrs` (for example `["127.0.0.1/32"]`) so `X-Forwarded-Proto: https` enables HSTS and `Secure` cookies without allowing header spoofing.

#### Caddy (Automatic ACME / Let's Encrypt)

```caddyfile
studio.example.com {
    reverse_proxy 127.0.0.1:8787 {
        header_up Host {host}
        header_up X-Forwarded-Proto {scheme}
        header_up X-Forwarded-For {remote_host}
    }
}
```

#### Nginx (with Certbot / ACME)

```nginx
server {
    listen 443 ssl http2;
    server_name studio.example.com;

    ssl_certificate     /etc/letsencrypt/live/studio.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/studio.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header Connection        "";
        proxy_buffering off; # required for SSE (/api/v1/events)
    }
}
```

## 6. Quotas, Prometheus Scraping & Webhook Notifications

- **Workspace Quotas & Token Analytics:** configure per-workspace limits (`max_tool_calls_per_minute`, `max_execution_ms_per_hour`, `max_buffer_bytes`, `max_index_symbols`, `max_daily_tokens`, and optional `cost_per_1k_input_micros` / `cost_per_1k_output_micros`) via `PUT /api/v1/workspaces/{id}/quotas`. Exceeding any limit rejects requests before queue admission with `HTTP 429 quota_exceeded` + `Retry-After`. Per-agent and per-session token/cost/delta-savings summaries are exposed at `GET /api/v1/workspaces/{id}/metrics`.
- **Prometheus Metrics:** scrape `GET /api/v1/metrics/prometheus` (authenticated dashboard session, `text/plain; version=0.0.4`) for bounded-cardinality counters and gauges (`mcp_studio_workspaces_total`, `mcp_studio_workspaces_active`, `mcp_studio_queue_depth`, `mcp_studio_workspace_tool_calls_total`, `mcp_studio_workspace_quota_exceeded_total`, `mcp_studio_workspace_tokens_total`, `mcp_studio_workspace_delta_saved_tokens_total`).
- **HMAC-SHA256 Webhooks:** register webhooks via `POST /api/v1/webhooks` (`workspace.error`, `ticket.frozen`, `plan.promoted`, `quota.exceeded`, or `*`) and test with `POST /api/v1/webhooks/{id}/test`. Signing secrets are stored AEAD-encrypted (`owner_type = 'webhook'`). Every delivery includes `X-Mcp-Studio-Event`, `X-Mcp-Studio-Delivery`, and `X-Mcp-Studio-Signature-256: sha256=<hex>` computed as `HMAC-SHA256(secret, raw_json_body)` with SSRF protection and exponential backoff on 5xx errors.

## 7. Multi-Domain, Templates & Config-as-Code Sync (`F19`)

- **Multi-Domain per Workspace:** manage primary + alias domains via `GET/POST /api/v1/workspaces/{id}/domains`, `DELETE /api/v1/workspaces/{id}/domains/{domain_id}`, `POST .../primary`, `POST .../verify`, and `GET .../domains/history`. Active workspace domains are automatically included in `cors.mode = "auto"`.
- **Stack Auto-Detect & Workspace Templates:** call `POST /api/v1/fs/detect-stack` on a `project_dir` to inspect stack/package manager recommendations, list built-in templates at `GET /api/v1/workspace-templates` (`rust-service`, `web-ts`, `python-uv`, `godot-game`, `proxy-gateway`), and export/import cross-machine non-secret bundles via `GET /api/v1/workspaces/{id}/portable-bundle` and `POST /api/v1/workspaces/import-bundle`.
- **Config-as-Code (`mcp-studio.workspace.json`):**
  - Preview deterministic diff between DB and `<project_dir>/mcp-studio.workspace.json`: `GET /api/v1/workspaces/{id}/config-sync/diff`.
  - Export DB config to repo file: `POST /api/v1/workspaces/{id}/config-sync/export` or `mcp-studio --workspace-sync-export <slug>`.
  - Apply repo file back to DB: `POST /api/v1/workspaces/{id}/config-sync/apply` or `mcp-studio --workspace-sync-apply <slug>`.
  - Both API and CLI enforce `trusted_dir_projects`, reject symlink escapes (`422 symlink_escape`), and hard-reject any sensitive keys (`token`, `secret`, `password`, `master_key`, `client_secret`, `api_key`, `private_key`, etc. → `422 secret_field_forbidden`).

## 8. Durable Queue Replay, Project Memories (`FR-10`) & Semantic Merge (`F20`)

- **Durable Queue & Boot Replay (`T-20.1`):** configure boot recovery via `--replay-policy <none|idempotent_only>`, `MCP_STUDIO_REPLAY_POLICY`, or `replay_policy` in `config.json` (default `none`). In `idempotent_only` mode, only read-only/idempotent jobs within `max_attempts` are re-queued on restart; mutating jobs are always marked `abandoned_on_restart` and audited. Inspect status at `GET /api/v1/workspaces/{id}/queue`.
- **Project & Global Markdown Memories (`FR-10` / `T-20.2`):** manage persistent Markdown notes via MCP tools (`memory.list`, `memory.read`, `memory.write`, `memory.rename`, `memory.delete`, `memory.onboarding`) or Control Plane API (`GET/POST /api/v1/workspaces/{id}/memories`, `GET/PUT/DELETE .../memories/{name}`, `POST .../memories/{name}/rename`). Renaming a memory atomically rewrites `` `mem:<name>` `` references across mutable memories while skipping `read_only` entries.
- **Cross-Language Semantic Merge (`T-20.3`):** the commit pipeline automatically selects `stitch_semantic` for Rust, TypeScript/TSX/JavaScript, Python, Go, and GDScript files so disjoint additions to shared import/re-export blocks and distinct nested symbols merge deterministically without false conflicts, while conflicting edits to the same item still fail with a rebase delta.

## 9. Desktop Wrapper (`mcp-studio-desktop`) & Cross-Machine Replication (`F21`)

### Zero-Port Native Desktop Wrapper (`T-21.1`)
- `mcp-studio-desktop` embeds the Control Plane Dashboard **in-process** over the custom protocol `mcpstudio://localhost/` (`tao` + `wry` under `--features native-webview`) with a native system tray (`tray-icon`) and **zero open Control Plane TCP sockets**.
- Build locally with native webview enabled:
  ```sh
  cargo build --release --locked -p mcp-studio-desktop --features native-webview
  ./target/release/mcp-studio-desktop --data-dir ~/.local/share/mcp-studio --trusted-dir ~/projects
  ```
- **Per-OS Packaging (`.github/workflows/cd-prerelease.yml` & `.github/workflows/cd-release.yml`):**
  - **Triggers:** `cd-prerelease.yml` runs on prerelease tags (`v*-pre*`, `v*-prerelease*`, `v*-alpha*`, `v*-beta*`, `v*-rc*`, `prerelease*`) and publishes a GitHub Prerelease; `cd-release.yml` runs on stable tags (`v*` excluding prerelease suffixes, `release*`) and publishes a GitHub Release with `SHA256SUMS.txt`.
  - **Ubuntu / Debian (`.deb` / AppDir / CLI `tar.gz`):** installs `libgtk-3-dev`, `libwebkit2gtk-4.1-dev`, `libxdo-dev`, and `libayatana-appindicator3-dev`, packages standard Debian archives `mcp-studio_<ver>_amd64.deb`, `mcp-studio_<ver>_arm64.deb`, and `mcp-studio-desktop_<ver>_amd64.deb` via `dpkg-deb`, emits `mcp-studio-desktop-linux-amd64-AppDir.tar.gz`, and builds CLI archives `mcp-studio-linux-amd64.tar.gz` and `mcp-studio-linux-arm64.tar.gz`.
  - **macOS (`.dmg` / `.app` / CLI `tar.gz`):** builds `macos-arm64` and `macos-amd64` bundles (`MCP Studio.app` with `Info.plist`) packaged as `mcp-studio-desktop-<platform>.dmg` (via `hdiutil`), `mcp-studio-desktop-<platform>-app.tar.gz`, and `mcp-studio-<platform>.tar.gz`.
  - **Windows (`.exe` / `.zip`):** builds standalone `mcp-studio-desktop-windows-amd64.exe` and `mcp-studio-windows-amd64.exe` binaries alongside portable `.zip` bundles (`mcp-studio-desktop-windows-amd64.zip` and `mcp-studio-windows-amd64.zip`).

### Encrypted Cross-Machine State Replication (`T-21.2`)
- Synchronize non-secret workspace configurations, built-in template metadata, and project/global Markdown memories (`FR-10`) across machines using an AEAD-encrypted (`XChaCha20-Poly1305` + `Argon2id` KDF) `ReplicationEnvelope`. Local `master.key`, workspace secrets/tokens, and machine-local `project_dir` paths are **never** included.
- **Control Plane API (session + CSRF required):**
  - `POST /api/v1/system/replication/export` — body `{ "sync_key", "source_machine_id"?, "since_ts"? }` → returns `{ envelope, summary }`.
  - `POST /api/v1/system/replication/preview` — body `{ "sync_key", "envelope" }` → decrypts and classifies every entity as `unchanged`, `fast_forward`, or `conflict` without mutating SQLite.
  - `POST /api/v1/system/replication/apply` — body `{ "sync_key", "envelope", "strategy": "preview" | "prefer_local" | "prefer_remote" | "abort_on_conflict" }` → applies atomically in a single `BEGIN IMMEDIATE` transaction (returns `409 replication_conflict` on conflict under `abort_on_conflict`, `422 replication_auth_failed` on wrong key or tampered envelope).
- **CLI Commands:**
  ```sh
  # Machine A — export encrypted delta bundle
  MCP_STUDIO_REPLICATION_KEY="your-shared-passphrase"     mcp-studio --replication-export ./delta.enc.json --machine-id laptop-a --replication-since 0

  # Machine B — preview then apply with explicit conflict strategy
  MCP_STUDIO_REPLICATION_KEY="your-shared-passphrase"     mcp-studio --replication-apply ./delta.enc.json --strategy preview
  MCP_STUDIO_REPLICATION_KEY="your-shared-passphrase"     mcp-studio --replication-apply ./delta.enc.json --strategy prefer_remote
  ```

## 10. Upgrade & Troubleshooting

### Upgrade Procedure
1. Stop the old `mcp-studio` process gracefully (`SIGINT` / `SIGTERM`).
2. Replace the binary with the new version.
3. Run the new binary — the migration runner is forward-only & idempotent and automatically creates a pre-migration backup.
4. Check `mcp-studio --status` and `/healthz`.

### Common Issues
- **`master key file permissions too permissive`:** run `chmod 600 <data_dir>/master.key`.
- **`port_in_use` when starting a workspace:** enable `port_fallback: true` or change `preferred_port` through the dashboard.
- **`public_requires_auth` when starting a tunnel:** change the workspace `auth_mode` from `none` to `bearer` or `oauth`.
- **`unsafe_upstream` when adding an upstream:** make sure the URL does not point to an internal/metadata/link-local address.