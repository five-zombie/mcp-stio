# MCP Studio

MCP Studio is a native **Rust** MCP server (single binary, no Node.js runtime, no CDN, with bundled SQLite) for multi-agent AI collaboration on one or more projects:

- **Distributed Task Board:** atomic ticket claiming, dependency graph, live symbol contracts (D23/D24), ping-pong detection, and piggyback notices.
- **Zero-Conflict Virtual Editor (AST):** per-ticket copy-on-write buffers, Rust syntax preflight (`tree-sitter`), and an atomic stitcher.
- **Tool Call Queue & Background Jobs (A9):** a worker pool with explicit backpressure, timeouts, and background jobs (`job.start`, `job.status`, `job.wait`, `job.cancel`, `job.list`) with heartbeat and completion notices.
- **Single-User Control Plane Dashboard:** one-time setup token, cookie session + CSRF, workspace management, Bearer/OAuth2 + PKCE tokens, headers/CORS, diagnostics, and live observability (SSE + polling fallback + headless TUI `--status`).
- **Public Access & Optional Tunnel:** tunnel supervisor (`cloudflare`, `generic`, `external`), DNS verification, CORS engine, and trusted proxy CIDRs.
- **Proxy / Gateway & Multi-Port:** aggregation of multiple upstream MCP servers under the `<upstream>.<tool>` namespace with an SSRF guard, circuit breaker, failover, read-only cache, and multiple multi-project listeners in a single process.

Transport: **HTTP/streamable and HTTP+SSE** (`stdio` is not supported).

---

## Prerequisites & Build

Toolchain: **Rust stable** (pinned via `rust-toolchain.toml`).

```sh
# Build the release binary (single binary)
cargo build --release --locked

# Check CLI help
./target/release/mcp-studio --help
```

The built binary is located at `target/release/mcp-studio` (~6.4 MB).

---

## How to Run (Quick Start)

### 1. Start the server (default mode: Control Plane + MCP Listener)

```sh
./target/release/mcp-studio --trusted-dir /path/to/project-folder
```

Default local endpoints:
- **Control Plane Dashboard:** `127.0.0.1:8787` (open in a browser, local HTTP scheme)
- **Workspace MCP Listeners:** created and started per workspace from the dashboard (no built-in default MCP listener)
- **Data directory:** `~/.local/share/mcp-studio` (SQLite DB, pre-migration backups, buffer journal, `master.key`, per-workspace logs in `logs/<workspace_id>.jsonl`)

On **first run** (no account exists yet), the server prints a one-time **setup token** (valid for 15 minutes) to the console log. Open the dashboard at `127.0.0.1:8787`, enter the setup token, and create an operator account (minimum password length: 12 characters). After the account is created, the setup endpoint is permanently closed.

### 2. Run with a custom port and data directory

```sh
./target/release/mcp-studio \
  --data-dir ./data \
  --host 127.0.0.1 --port 8787 \
  --trusted-dir /home/user/projects \
  --log-level info
```

### 3. Headless mode (without the Control Plane Dashboard)

Suitable for servers/SSH environments where workspaces configured with `auto_start` keep serving MCP without running the dashboard:

```sh
./target/release/mcp-studio --no-control-plane --data-dir ./data
```

### 4. Example MCP Client Configuration

Use the client snippet provided directly in the dashboard (**Client snippet** tab), or configure your MCP client manually:

```json
{
  "mcpServers": {
    "mcp-studio": {
      "url": "http://<host>:<mcp-port>/mcp",
      "transport": "streamable-http",
      "headers": {
        "Authorization": "Bearer <workspace-token>"
      }
    }
  }
}
```

> Note: for the built-in loopback `dev` workspace (`auth_mode = none`), the `Authorization` header is optional. For public/tunnel access, enable `bearer` or `oauth` first.

---

## CLI Options & Environment Variables

Configuration precedence order (rightmost takes precedence over leftmost):
`default → JSON file (--config) → environment variable → CLI flag`

| CLI Option | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `--config <path>` | — | — | JSON configuration file |
| `--host <ip>` | `MCP_STUDIO_CONTROL_PLANE_HOST` | `127.0.0.1` | Control Plane Dashboard host |
| `--port <n>` | `MCP_STUDIO_CONTROL_PLANE_PORT` | `8787` | Control Plane Dashboard port |
| `--no-control-plane` | `MCP_STUDIO_CONTROL_PLANE_ENABLED=false` | `true` | Disable the control plane (headless mode; auto-start workspaces keep serving) |
| `--data-dir <path>` | `MCP_STUDIO_DATA_DIR` | `~/.local/share/mcp-studio` | Directory for SQLite, backups, journal, master key, and per-workspace logs (`logs/<workspace_id>.jsonl`) |
| `--trusted-dir <path>` | — | `[]` | Trusted project directory for mutations (can be repeated; deny by default) |
| `--log-level <level>` | `MCP_STUDIO_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `err` |
| — | `MCP_STUDIO_MCP_TIMEOUT_MS` | `60000` | MCP tool execution timeout (ms) |
| — | `MCP_STUDIO_MAX_BODY_BYTES` | `1048576` | Maximum incoming HTTP body size (bytes) |
| — | `MCP_STUDIO_MASTER_KEY` | `<data-dir>/master.key` | AEAD master key (64 hex characters / 32 bytes) |

---

## CLI Maintenance & Monitoring Commands

```sh
# Show a status summary for all workspaces (headless/SSH TUI)
./target/release/mcp-studio --data-dir ./data --status

# Reset an operator account password (revokes all active sessions + writes an audit entry)
./target/release/mcp-studio --data-dir ./data --reset-password <username>

# Rotate the AEAD master key (atomically re-encrypts the entire secrets table)
./target/release/mcp-studio --data-dir ./data --rotate-master-key

# Delete all unreadable secrets and create a new master key
./target/release/mcp-studio --data-dir ./data --reset-secrets
```

---

## Development & Quality Gate

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

All 215 tests (unit, integration, concurrency, security, fuzz/property, benchmark, load tests) run deterministically with no external network access.

---

## Project Structure

```text
crates/
  ast-engine/    parser & semantic contract hash based on tree-sitter (Rust)
  core/          queue, sessions, tickets, virtual editor, policy, CORS, proxy, background jobs
  storage/       bundled SQLite, migrations 0001–0009, AEAD secrets, accounts, workspaces, tunnels, upstreams
  server/        `mcp-studio` binary: CLI, HTTP/MCP listener, control plane API, embedded dashboard assets
docs/
  operator-guide.md   installation, backup/restore, upgrade, and troubleshooting guide
.knowledges/          full product documentation (PRD, architecture, data model, threat model, roadmap, audit)
```

---

## Further Documentation

- Operator & production guide: [`docs/operator-guide.md`](./docs/operator-guide.md)
- Full knowledge base: [`.knowledges/README.md`](./.knowledges/README.md)
- Roadmap & pre-release audit: [`.knowledges/roadmap/roadmap.md`](./.knowledges/roadmap/roadmap.md), [`.knowledges/roadmap/audit-roadmap.md`](./.knowledges/roadmap/audit-roadmap.md)
- Coding rules & audit: [`.knowledges/coding-rules.md`](./.knowledges/coding-rules.md), [`audit.md`](./audit.md)
