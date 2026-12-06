# MCP Studio Operator Guide

This guide covers installation, configuration, operations, upgrades, and troubleshooting for running **MCP Studio** outside a development environment.

## 1. Installation, Release & Debug Modes

MCP Studio is compiled as a native Rust **single binary** with no Node.js runtime, no CDN, and with embedded SQLite (`rusqlite` bundled).

### Prebuilt Release Archive (GitHub Releases)

1. Download the archive matching your OS/architecture (`mcp-studio-x86_64-unknown-linux-gnu.tar.gz`, `mcp-studio-aarch64-apple-darwin.tar.gz`, `mcp-studio-x86_64-apple-darwin.tar.gz`, or `mcp-studio-x86_64-pc-windows-msvc.zip`).
2. Verify checksums with `sha256sum -c SHA256SUMS.txt`, extract, and run:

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
| `--no-control-plane` | `MCP_STUDIO_CONTROL_PLANE_ENABLED=false` | `true` | Headless mode (control plane off; auto-start workspace MCP listeners stay running) |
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

# Rotate the AEAD master key (atomically re-encrypts the entire secrets table + bumps key_version)
mcp-studio --rotate-master-key

# Delete all secrets if the master key is lost (operator must re-enter tokens/secrets)
mcp-studio --reset-secrets

# Headless TUI status snapshot (suitable for SSH/monitoring)
mcp-studio --status
```

## 4. Master Key Security & SQLite Backup

- **Master Key:** read from the `MCP_STUDIO_MASTER_KEY` environment variable (64 hex characters / 32 bytes) or automatically created at `<data_dir>/master.key` with `0600` permissions. The master key is **never** stored in the SQLite database or in DB backups.
- **Pre-Migration Backup:** whenever a new binary version introduces a new schema migration, the SQLite backup API automatically creates a consistent copy in `<data_dir>/backups/` before the migration is applied.
- **Restore:** stop the `mcp-studio` process, replace the `.db` file with the desired backup file, make sure `master.key` matches, then start it again.

## 5. Multi-Workspace, Tunnel & Reverse Proxy

- **Multi-Port:** add a workspace through the dashboard (`Multi-Listener & Workspaces`) or `POST /api/v1/workspaces`. Each listener has an independent port, identity (`/` and `/health`), token, tickets, and CORS policy.
- **Public Access & Tunnel:** a workspace with `auth_mode = none` is **always rejected** for tunnel start (`422 public_requires_auth`). Enable `bearer` or `oauth` first.
- **Trusted Proxy CIDR:** populate `trusted_proxy_cidrs` only with internal reverse proxy/tunnel CIDRs. `X-Forwarded-*` headers from IPs outside the CIDR range are always ignored.
- **Upstream Proxy & SSRF Guard:** upstream URLs only accept public `http`/`https`; loopback, private, link-local, and cloud metadata addresses (`169.254.169.254`, `metadata.google.internal`, `fe80::/10`, `fd00:ec2::254`) are blocked (`422 unsafe_upstream`).

## 6. Upgrade & Troubleshooting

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