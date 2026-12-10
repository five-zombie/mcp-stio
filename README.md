# MCP Studio

MCP Studio is a native **Rust** MCP server (single binary, no Node.js runtime, no CDN, with bundled SQLite) for multi-agent AI collaboration on one or more projects:

- **Guided Workflow, Built-in MCP Skills & Sprint/Milestone Plans (D32, D36):** role-aware `workflow.status` orientation (`lead_planner` vs `worker`, `bootstrap_knowledge` → `planning` → `execution` → `review_and_sync`), full JSON Schemas on `tools/list`, built-in MCP Prompts (`mcp-studio-*`) & Resources (`mcp-studio://skills/*`), 3-tier `.knowledges/` scaffolding (`knowledge.scaffold`), and multi-ticket `Plan` creation, cross-ticket readiness validation, operator approval gate, and atomic batch promotion (`plan.create` → `plan.validate` → `plan.promote`).
- **Intent-Driven Task Board & Manifests (D23, D24, D27, D31):** declarative `ticket_type` (`feature` | `refactor` | `bugfix` | `cleanup`) and `files` manifest (`create` | `update` | `delete` + optional AST `symbol`), eager atomic locking on `ticket.claim`, dependency DAG, live symbol contracts, ping-pong detection, operator early-action notes, and automatic `.knowledges/` sync on deletion.
- **Zero-Conflict Virtual Editor (AST, D28, D30, D31):** multi-file `(ticket_id, path)` virtual sessions, Copy-on-Write (`CoW`) branches (`buffer.branch*`), `knl-view`-first optional symbol resolution with built-in `tree-sitter` fallback, Rust syntax preflight, atomic stitcher, and `QuiesceGate`-guarded atomic file deletion.
- **Tool Call Queue, Batch Composition & Background Jobs (A9, D30):** worker pool with explicit backpressure, `batch.exec` multi-step execution, output budgeting (`symbol_info_budget`, `default_max_tool_answer_chars`), `line_ending` normalization, and background jobs (`job.start`, `job.status`, `job.wait`, `job.cancel`, `job.list`) with heartbeat and completion notices.
- **Guarded Git & GitHub Actions Scopes (D33):** explicit `git:read`, `git:write`, `gh:read`, and `gh:write` scopes powering `git.*` (`status`, `diff`, `log`, `branch_list`, `add`, `commit`, `branch_create`, `checkout`, `push`) and `gh.*` (`actions_list`, `actions_view`, `actions_logs`, `pr_list`, `pr_view`, `actions_rerun`, `pr_create`, `pr_comment`) with safety guardrails and audit logging.
- **Single-User Control Plane Dashboard & OAuth 2.1 + DCR (D29):** one-time setup token, cookie session + CSRF, multi-port workspace lifecycle, Bearer + built-in OAuth 2.1 / PKCE / RFC 7591 DCR, per-session `session_id` UUID tracking & `knowledge.write` / `ticket.create` delegation, headers/CORS, request inspector, and live SSE + headless TUI (`--status`).
- **Public Access & Optional Tunnel / Proxy Gateway:** tunnel supervisor (`cloudflare`, `generic`, `external`), DNS verification, trusted proxy CIDRs, and upstream MCP aggregation (`<upstream>.<tool>`) with SSRF guard, circuit breaker, and failover.

Transport: **HTTP/streamable and HTTP+SSE** (`stdio` is not supported).

---

## How to Run

### Option A — Run Prebuilt Release Binary

Download the release archive for your platform from **GitHub Releases** (`five-zombie/mcp-stio`), verify the SHA-256 checksum, extract it, and run the `mcp-studio` binary:

| Platform / Target | Release Artifact | Binary |
| --- | --- | --- |
| Ubuntu / Debian (`amd64` / `arm64`) | `mcp-studio_<ver>_amd64.deb`, `mcp-studio_<ver>_arm64.deb` | `/usr/bin/mcp-studio` |
| Linux (`amd64` / `arm64`) | `mcp-studio-linux-amd64.tar.gz`, `mcp-studio-linux-arm64.tar.gz` | `mcp-studio` |
| macOS (`arm64` / `amd64`) | `mcp-studio-macos-arm64.tar.gz`, `mcp-studio-macos-amd64.tar.gz` | `mcp-studio` |
| Windows (`amd64`) | `mcp-studio-windows-amd64.exe`, `mcp-studio-windows-amd64.zip` | `mcp-studio.exe` |

```sh
# Ubuntu / Debian (.deb)
sudo apt install ./mcp-studio_<ver>_amd64.deb

# Optional: register & enable systemd --user autostart (see docs/operator-guide.md for headless linger & upgrades)
mcp-studio --install-service --trusted-dir /path/to/your/projects

# Or run from tarball archive (Linux / macOS)
sha256sum -c SHA256SUMS.txt
tar -xzf mcp-studio-linux-amd64.tar.gz
./mcp-studio --trusted-dir /path/to/your/projects
```

### Option B — Run via Container (`Dockerfile` / `compose.yaml` / Kubernetes)

Multi-arch container images (`linux/amd64`, `linux/arm64`) are published to `ghcr.io/five-zombie/mcp-stio`:

```sh
# Run with Docker Compose or Podman Compose (binds 127.0.0.1:8787, non-root 10001:10001)
docker compose up -d
# or: podman compose up -d

# Or build locally from source
podman build -t mcp-studio:local .

# Or deploy to Kubernetes (single-replica StatefulSet + ReadWriteOnce PVCs)
kubectl apply -k deploy/k8s/
```

See [`docs/operator-guide.md`](./docs/operator-guide.md) for environment variables, custom domain (`--public-origin`), and `MCP_STUDIO_MASTER_KEY` secret setup.

### Option C — Build & Run Release from Source

Requires the **Rust stable** toolchain (pinned in `rust-toolchain.toml`):

```sh
# Build optimized release binary (LTO + strip)
cargo build --release --locked

# Run release binary
./target/release/mcp-studio \
  --data-dir ./data \
  --host 127.0.0.1 --port 8787 \
  --trusted-dir /path/to/your/projects \
  --log-level info
```

### Option D — Debug / Development Mode from Source

Suitable when developing features or debugging with `debug` log level:

```sh
# Run directly via Cargo (debug build)
cargo run --bin mcp-studio -- \
  --data-dir ./.dev-data \
  --host 127.0.0.1 --port 8787 \
  --trusted-dir /path/to/your/projects \
  --log-level debug

# Or build the debug binary first and run it
cargo build --bin mcp-studio
./target/debug/mcp-studio --data-dir ./.dev-data --trusted-dir /path/to/your/projects --log-level debug
```

> Note: `.dev-data/` is ignored in `.gitignore` so local test state is never committed to the repository.

---

## Initial Setup & MCP Client Configuration

1. **First-Run Setup:** On first startup (when no account exists yet), the server prints a one-time **setup token** (valid for 15 minutes) to the console log. Open the Dashboard at `127.0.0.1:8787` (local HTTP), enter the setup token, and create an operator account (minimum 12-character password). Once the account is created, `/api/v1/setup` is permanently closed.
2. **Create a Workspace:** From the Dashboard, create a new workspace pointing to a project directory (inside `--trusted-dir`), select `auth_mode` (`bearer` / `oauth` / `none` for loopback), and start the workspace listener.
3. **Connect an MCP Client:** Copy the snippet from the **Client snippet** tab in the Dashboard (replace `<mcp-port>` and `<workspace-token>` with your workspace settings):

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

> **`knl-view` Integration (Optional / First Option):** MCP Studio works standalone with its built-in Rust `tree-sitter` parser. When the `knl-view` CLI is installed in `PATH`, workspaces with `symbol_source = "auto"` automatically prioritize `knl-view` first for symbol graph tracing and `.knowledges/` synchronization.

---

## CLI Options & Environment Variables

Configuration precedence order (right overrides left):
`default → JSON file (--config) → environment variable → CLI flag`

| CLI Option | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `--config <path>` | — | — | JSON configuration file path |
| `--host <ip>` | `MCP_STUDIO_CONTROL_PLANE_HOST` | `127.0.0.1` | Control Plane Dashboard bind host |
| `--port <n>` | `MCP_STUDIO_CONTROL_PLANE_PORT` | `8787` | Control Plane Dashboard bind port |
| `--tls-mode <mode>` | `MCP_STUDIO_TLS_MODE` | `off` | Control Plane TLS mode (`off`, `file`, `behind_proxy`) |
| `--trusted-proxy-cidr <c>` | `MCP_STUDIO_CONTROL_PLANE_TRUSTED_PROXY_CIDRS` | `[]` | Trusted reverse-proxy/tunnel CIDR for `X-Forwarded-Proto: https` |
| `--public-origin <url>` | `MCP_STUDIO_CONTROL_PLANE_PUBLIC_ORIGIN` | — | Public dashboard origin (`https://studio.example.com`) for `Host`/`Origin` validation and OAuth redirects |
| `--data-dir <path>` | `MCP_STUDIO_DATA_DIR` | `~/.local/share/mcp-studio` | Directory for SQLite DB, pre-migration backups, buffer journal, `master.key`, and `logs/<workspace_id>.jsonl` |
| `--trusted-dir <path>` | — | `[]` | Trusted project directory allowed for mutations (repeatable; *deny by default*) |
| `--log-level <level>` | `MCP_STUDIO_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `err` |
| `--symbol-info-budget <n>` | — | `8192` | Maximum symbol query payload size (bytes) |
| `--max-tool-answer-chars <n>` | — | `32768` | Maximum response characters per tool invocation |
| `--line-ending <mode>` | — | `native` | Line-ending convention when writing files to disk (`native`, `lf`, `crlf`) |
| — | `MCP_STUDIO_MCP_TIMEOUT_MS` | `60000` | MCP tool execution timeout (ms) |
| — | `MCP_STUDIO_MAX_BODY_BYTES` | `1048576` | Maximum inbound HTTP body size (bytes) |
| — | `MCP_STUDIO_MASTER_KEY` | `<data-dir>/master.key` | AEAD master key (64 hex chars / 32 bytes) |

### Changing Port & Custom Dashboard Domain (`cloudflared` / Reverse Proxy)

- **Change Control Plane port (default `http://localhost:8787`):** pass `--port <n>` (or `MCP_STUDIO_CONTROL_PLANE_PORT=<n>`). When using `systemd --user`, re-run `mcp-studio --install-service --port <n> --trusted-dir /path/to/projects` to update and restart the service.
- **Expose Dashboard via `cloudflared` tunnel or Nginx/Caddy:** set `--tls-mode behind_proxy`, `--trusted-proxy-cidr 127.0.0.1/32`, and `--public-origin https://studio.example.com` so `Host`/`Origin` checks, `Secure` cookies, and HSTS work behind the tunnel or proxy (full `cloudflared`, Caddy, and Nginx configs are in [`docs/operator-guide.md`](./docs/operator-guide.md)).

---

## CLI Maintenance & Monitoring Commands

```sh
# Summary status across all workspaces (headless / SSH TUI)
mcp-studio --data-dir ./data --status

# Reset operator account password (revokes all active sessions + records audit log)
mcp-studio --data-dir ./data --reset-password <username>

# Rotate AEAD master key (atomically re-encrypts the entire secrets table)
mcp-studio --data-dir ./data --rotate-master-key

# Purge unreadable secrets and generate a new master key
mcp-studio --data-dir ./data --reset-secrets
```

---

## Development & Build Quality Gate

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

All workspace tests (`ast-engine`, `core`, `storage`, `server`: unit, integration, concurrency, security, fuzz/property, benchmark, and load tests) run deterministically without external network access.

---

## Project Structure

```text
crates/
  ast-engine/    tree-sitter (Rust) parser & semantic contract hashing + optional knl-view-first adapter
  core/          queue, sessions, tickets, plans, virtual editor, policy, CORS, proxy, background jobs
  storage/       bundled SQLite, migrations 0001–0017, AEAD secrets, accounts, workspaces, plans, tickets, mcp_sessions, tunnels, upstreams
  server/        `mcp-studio` binary: CLI, HTTP/MCP listener, OAuth 2.1 + DCR, control plane API, git/gh ops, embedded dashboard assets
docs/
  operator-guide.md   installation, backup/restore, upgrade, and troubleshooting guide
.knowledges/          complete project knowledge base (PRD, architecture, data model, threat model, decisions D1–D36, features, roadmap)
```

---

## Further Documentation

- Operator & production guide: [`docs/operator-guide.md`](./docs/operator-guide.md)
- Full knowledge base: [`.knowledges/README.md`](./.knowledges/README.md)
- Roadmap & pre-release audit: [`.knowledges/roadmap/roadmap.md`](./.knowledges/roadmap/roadmap.md), [`.knowledges/roadmap/audit-roadmap.md`](./.knowledges/roadmap/audit-roadmap.md)
- Coding rules & audit: [`.knowledges/coding-rules.md`](./.knowledges/coding-rules.md), [`audit.md`](./audit.md)
