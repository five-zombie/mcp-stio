[![M8ven Score](https://m8ven.ai/badge/mcp/five-zombie/mcp-stio)](https://m8ven.ai/mcp/five-zombie/mcp-stio?s=readme)


# MCP Studio

MCP Studio is a native **Rust** MCP server (single binary, no Node.js runtime, no CDN, with bundled SQLite) for multi-agent AI collaboration on one or more projects:

- **Guided Workflow, Built-in MCP Skills & Sprint/Milestone Plans (D32, D36):** role-aware `workflow.status` orientation (`lead_planner` vs `worker`, `bootstrap_knowledge` → `planning` → `execution` → `review_and_sync`), full JSON Schemas on `tools/list`, built-in MCP Prompts (`mcp-studio-*`) & Resources (`mcp-studio://skills/*`), 3-tier `.knowledges/` scaffolding (`knowledge.scaffold`), and multi-ticket `Plan` creation, cross-ticket readiness validation, operator approval gate, and atomic batch promotion (`plan.create` → `plan.validate` → `plan.promote`).
- **Intent-Driven Task Board & Manifests (D23, D24, D27, D31):** declarative `ticket_type` (`feature` | `refactor` | `bugfix` | `cleanup`) and `files` manifest (`create` | `update` | `delete` + optional AST `symbol`), eager atomic locking on `ticket.claim`, dependency DAG, live symbol contracts, ping-pong detection, operator early-action notes, and automatic `.knowledges/` sync on deletion.
- **Guarded Refactor Splits (D40, FR-18.10):** emergency worker `refactor` requests enforce depth-1 splits, deterministic blocked-ticket scope expansion applied atomically only on verified `B -> Done` completion, file-level split locks, foreign-lock escalation guards, priority-preserving lock handoff, and a per-session sub-quota of `2` active emergency `refactor` tickets within the global `5`-ticket ceiling.
- **Zero-Conflict Virtual Editor (AST, D28, D30, D31):** multi-file `(ticket_id, path)` virtual sessions, Copy-on-Write (`CoW`) branches (`buffer.branch*`), `knl-view`-first optional symbol resolution with built-in `tree-sitter` fallback, Rust syntax preflight, atomic stitcher, commit-time public-contract preservation and dangling-module checks for active parallel tickets, and `QuiesceGate`-guarded atomic file deletion.
- **Tool Call Queue, Batch Composition & Background Jobs (A9, D30):** worker pool with explicit backpressure, `batch.exec` multi-step execution, output budgeting (`symbol_info_budget`, `default_max_tool_answer_chars`), `line_ending` normalization, and background jobs (`job.start`, `job.status`, `job.wait`, `job.cancel`, `job.list`) with heartbeat and completion notices.
- **Guarded Git & GitHub Actions Scopes (D33):** explicit `git:read`, `git:write`, `gh:read`, and `gh:write` scopes powering `git.*` (`status`, `diff`, `log`, `branch_list`, `add`, `commit`, `branch_create`, `checkout`, `push`) and `gh.*` (`actions_list`, `actions_view`, `actions_logs`, `pr_list`, `pr_view`, `actions_rerun`, `pr_create`, `pr_comment`) with safety guardrails and audit logging.
- **Single-User Control Plane Dashboard & OAuth 2.1 + DCR (D29):** one-time setup token, cookie session + CSRF, multi-port workspace lifecycle, Bearer + built-in OAuth 2.1 / PKCE / RFC 7591 DCR, per-session `session_id` UUID tracking & `knowledge.write` / `ticket.create` delegation, headers/CORS, request inspector, and live SSE + headless TUI (`--status`).
- **Public Access & Optional Tunnel / Proxy Gateway:** tunnel supervisor (`cloudflare`, `generic`, `external`), DNS verification, trusted proxy CIDRs, and upstream MCP aggregation (`<upstream>.<tool>`) with SSRF guard, circuit breaker, and failover.

Transport: **HTTP/streamable and HTTP+SSE** (`stdio` is not supported).

---

## Who MCP Studio Is Built For

MCP Studio is designed for **software engineers who use specification-driven, multi-agent execution**. It expects a clear PRD, documented architecture, and a well-decomposed plan (`plan.create` → `plan.validate` → `plan.promote`) before code is written. It also assumes that the operator can:

- **Write and refine a PRD** — define the problem, scope, constraints, and acceptance criteria clearly enough to guide implementation.
- **Build and validate a plan** — decompose the PRD into scoped tickets and promote them through `plan.create` → `plan.validate` → `plan.promote`.
- **Define the Definition of Done (DoD)** — decide which build, test, review, and contract checks are mandatory before a ticket can be marked done.
- **Own delegated decisions** — review or reject AI escalations, resolve appeals and disputes, and make the final call on product, architecture, scope, or risk decisions that remain the operator's responsibility, including issues the AI cannot or must not resolve autonomously.

Non-technical users are **not the primary audience**. Using MCP Studio safely and effectively generally requires understanding code, repository boundaries, and software delivery workflows; without that background, using the workflow would require substantial adaptation—potentially including learning to understand code itself.

When requirements and file/symbol boundaries are well-defined up front, multiple agents can execute in parallel with high precision and zero edit collisions.

## When to Use MCP Studio vs. a Solo Agent

### The Core Trade-Off (and MCP Studio's Biggest Pitfall)

- **Disorganized or half-baked plans produce messy results:** MCP Studio's hardest failure mode occurs when you start with an unclear, shifting, or half-formed plan. Because work is split across isolated tickets, strict `files`/`symbol` manifests, and separate agent sessions, an incomplete plan fragments context across workers and leads to far messier output than working with a single agent.
- **Why a solo agent is better for incremental discovery:** A solo agent keeps the entire working context inside one continuous session. You can explore the codebase, discover edge cases, and build up your knowledge and plan incrementally as you go. MCP Studio, by contrast, requires you to think through module boundaries, contracts, and file ownership up front.

### Decision Guide

| Use a Solo Agent when… | Use MCP Studio when… |
| --- | --- |
| **Requirements are still exploratory or half-formed** — you are still figuring out *what* to build or *how* components should fit together. | **You have a clear PRD and structured plan** — specs exist in `.knowledges/` (or a Lead Planner will write and validate them before workers begin). |
| **You want to build context incrementally** — prototyping, spiking unfamiliar APIs, or evolving the design step-by-step in one thread. | **You want parallel multi-agent execution** — multiple worker sessions tackling independent tickets on the same repo without overwriting each other. |
| **The change is small or tightly coupled** — quick fixes, single-file tweaks, or exploratory refactors where ticket/manifest setup adds unnecessary ceremony. | **You need deterministic guardrails & verification** — eager file/AST-symbol locks, syntax preflight, required build/test gates before `done`, and full audit trails. |

> **Practical Rule of Thumb:** Start **solo** while exploring and shaping your idea into a concrete PRD and plan. Once the design is settled and ready to be broken into well-scoped tickets, switch to **MCP Studio** for parallel, guarded execution.

---

## Supported Languages, Capabilities & Operational Limits

### Programming Languages Matrix

MCP Studio ships with **7 built-in `tree-sitter` grammars** compiled directly into the single binary (`mcp-studio-ast-engine`), plus optional `knl-view` graph tracing, optional stdio/loopback-TCP LSP sidecar delegation (`symbol_source = "lsp"` or `"auto"`), and structured compiler/linter checkers in `ticket.check`:

| Language | File Extensions | Built-in `tree-sitter` AST (`symbol.*` & `public_contract_hash`) | Commit Syntax Preflight | `ticket.check` Compiler / Linter | Default LSP Sidecar Discovery (`symbol_source = "lsp"` / `"auto"`) |
| --- | --- | --- | --- | --- | --- |
| **Rust** | `.rs` | Full (`fn`, `struct`, `enum`, `trait`, `mod`, `impl` methods, `use` references) | `tree-sitter-rust` (`0.24`) | `cargo check --message-format=json` | `rust-analyzer` |
| **TypeScript** | `.ts`, `.mts`, `.cts` | Full (functions, classes/methods, interfaces, types, enums, namespaces, imports/re-exports) | `tree-sitter-typescript` (`0.23`) | `tsc --noEmit` | `typescript-language-server --stdio` |
| **TSX (React)** | `.tsx` | Full (TS symbols + JSX element/component references) | `tree-sitter-typescript` TSX (`0.23`) | `tsc --noEmit` | `typescript-language-server --stdio` |
| **JavaScript** | `.js`, `.jsx`, `.mjs`, `.cjs` | Full (functions, classes/methods, arrow bindings, imports/exports) | `tree-sitter-javascript` (`0.25`) | `tsc --noEmit` (when `tsconfig.json` is present) | `typescript-language-server --stdio` |
| **Python** | `.py`, `.pyi` | Full (`def` / `async def`, nested `class` methods, `import` / `from ... import`) | `tree-sitter-python` (`0.25`) | `ruff check --output-format=json` | `pyright-langserver --stdio` / `pylsp` |
| **Go** | `.go` | Full (`func`, methods, `struct`, `interface`, grouped `import`, cross-package symbol mapping) | `tree-sitter-go` (`0.25`) + automatic `gofmt -e` fallback (`3s` timeout) | `go build ./...` + `go vet ./...` (including import-cycle detection) + optional `go test ./...` | `gopls` |
| **GDScript (Godot 4)** | `.gd` | Full (`func`, `class`, `class_name`, `signal`, `enum`, `preload` imports) | `tree-sitter-gdscript` (`6.1`) | Via registered Workspace Command (`cmd.exec`) | `gdscript-language-server --stdio`, or `godot`/`godot4` `--lsp-port` loopback TCP when `project.godot` exists (`MCP_STUDIO_LSP_GDSCRIPT_TCP` / `MCP_STUDIO_LSP_GDSCRIPT`) |
| **Other Text / Config / Markup** | `.md`, `.json`, `.toml`, `.yaml`, `.sql`, `.html`, `.css`, `.sh`, etc. | Not parsed as AST symbols (use `file.read`, `code.grep`, `buffer.patch`) | Non-empty & valid UTF-8 check | Via registered Workspace Command (`cmd.exec`) | — |

> **Note on AST-Scoped Edits:** `symbol.replace`, `symbol.insert`, `symbol.rename`, `symbol.delete`, and `symbol.transform` operate on files supported by the 7 built-in grammars above. All other UTF-8 text files can still be edited atomically with eager ticket locks via `buffer.open` → `buffer.patch` → `buffer.commit`.

### Built-in Guardrails, Quotas & Operational Limits

To prevent context bloat, runaway processes, memory exhaustion, and multi-agent collisions, MCP Studio enforces the following hard and configurable limits:

| Category | Limit / Constraint | Default | Notes / Configuration |
| --- | --- | --- | --- |
| **Transport** | HTTP/streamable & HTTP+SSE only | — | `stdio` transport is unsupported; single-user web dashboard + multi-port workspace listeners |
| **Inbound HTTP Payload** | Max request body size | `1 MiB` (`1,048,576` B) | Configurable via `MCP_STUDIO_MAX_BODY_BYTES` |
| **Tool Exposure (`tools/list`)** | Grouped vs. Flat mode | `grouped` (**12** built-in tools) | 10 domain `group.*` facades + `batch.exec` + `tools.schema` (+ optional `group.upstream`); switchable to `flat` per workspace |
| **Tool Output & Symbol Budget** | Max response / symbol payload | `32,768` chars / `8,192` B | Configurable via `--max-tool-answer-chars` & `--symbol-info-budget`; `file.read` supports `range` & `chunk` paging |
| **Batch Execution (`batch.exec`)** | Max steps & `for_each` fan-out | `16` steps / `64` items | Sequential execution with `$step.<id>` piping; nested `batch.exec` or `group.*` steps are rejected |
| **Virtual Buffer & RAM Governor** | Buffer lease TTL & RAM ceiling | `10 min` TTL (`30 min` max) / `75%` soft, `80%` hard RAM | Auto-renews on active tool calls; `256 MiB` default buffer budget with SSD delta-journal reload (`MIN_SQLITE_CACHE_KB = 2 MiB`) |
| **Claim Window & Grace Hold** | Ticket claim lease & extension | `1x` extend (`+10 min` max) | Paused automatically while `buffer.commit`, `ticket.check`, or `job.wait` is in flight |
| **Worker Emergency Requests** | Active emergency cap, refactor sub-quota & review window | `5` active / session (`2` active emergency `refactor` max) · `3 min` review | Auto-escalates to `emergency` after 3 minutes unless paused via `ticket.review_request` (`under_review`); refactor splits require file-level locks and preserve active parallel public contracts/re-exports |
| **LSP Sidecar Pool** | Concurrent warm LSP processes & timeout | `4` sessions · `2.5s` RPC timeout (`120s` idle TTL) | Requires `symbol_source = "lsp"` (or `"auto"`) plus per-session **Delegate LSP** (`lsp_exec`) in Dashboard |
| **Background Jobs (`job.start`)** | Command execution & log paging | Default-deny binary policy · `32 KiB` log page | Requires `tools:job` + `cmd:<program>` scope; interactive shells/interpreters (`sh`, `bash`, `python`, `node`, etc.) are blocked |
| **Workspace Quotas** | Rate, CPU time, buffer, index & token caps | Unlimited (`0`) by default | Configurable per workspace (`max_tool_calls_per_minute`, `max_execution_ms_per_hour`, `max_buffer_bytes`, `max_index_symbols`, `max_daily_tokens`) |
| **Security & Filesystem** | Path, symlink, SSRF & session isolation | Strict deny-by-default | Mutations restricted to `--trusted-dir`; symlinks escaping root and private/metadata IPs (SSRF) are blocked |

> **Hard-locked security & integrity invariants (cannot be disabled via Dashboard, API, config, or MCP):** Auth/Scope/Delegation (`D44`, `knowledge.write`, `ticket.create`), Workspace Isolation (`D21`), Path/Symlink Guard, `QuiesceGate`, `publish_atomic`, `syntax_preflight`, Secret Redaction, Mandatory Commit Comment (`commit_comment_required`, `D56`), and Path-Scoped Auto `git commit` (`auto_git_commit`, `D56`; `git add -- <paths>`, never `git add -A` or `git push`). Changing these requires modifying the source code directly.

---

## How to Run

### Quick Install & Update (`sh`)

For faster installs and upgrades on Linux, use the POSIX `sh` installer (`scripts/install.sh` or the `stiosh` worker endpoint):

```sh
# Interactive install / update (local script or worker endpoint)
sh scripts/install.sh
curl -fsSL https://stiosh.fivezombies.org | sh

# Non-interactive, stable-only, dry-run
curl -fsSL https://stiosh.fivezombies.org | sh -s -- --yes --stable-only --dry-run

# Pin a specific version and install into a user prefix via tarball
curl -fsSL https://stiosh.fivezombies.org | sh -s -- --yes --version v0.3.6 --method tar --prefix "$HOME/.local/bin"
```

> **Notes:** `install.sh` reads release metadata from `release-index/releases.json` on `raw.githubusercontent.com` (falling back to `releases.atom` on `404`) and verifies archives against `SHA256SUMS.txt`. For WAL-safe SQLite backups and `.prev` rollbacks during upgrades, run `mcp-studio update --help`.

### Option A — Download, Verify SHA-256 & Install from GitHub Releases

Download from GitHub Releases (`five-zombie/mcp-stio` → `releases/tag/<version>`):

| Platform / Target | Release Artifact (`<ver>` = tag without `v`, `-` → `~` in `.deb`) | Installed Binary |
| --- | --- | --- |
| Ubuntu / Debian (`amd64` / `arm64`) | `mcp-studio_<ver>_amd64.deb`, `mcp-studio_<ver>_arm64.deb` | `/usr/bin/mcp-studio` |
| Linux (`amd64` / `arm64`) | `mcp-studio-linux-amd64.tar.gz`, `mcp-studio-linux-arm64.tar.gz` | `/usr/local/bin/mcp-studio` |
| Windows (`amd64`) | `mcp-studio-windows-amd64.exe`, `mcp-studio-windows-amd64.zip` | `mcp-studio.exe` |

#### 1. Ubuntu / Debian (`.deb` — Recommended)

```sh
REPO="five-zombie/mcp-stio"
VERSION="v0.1.0"                    # replace with release tag (e.g. v0.1.0 or v0.1.0-pre)
DEB_VER="${VERSION#v}"
DEB_VER="${DEB_VER//-/\~}"          # Debian version converts '-' to '~' (e.g. 0.1.0~pre)
ARCH="$(dpkg --print-architecture)" # amd64 or arm64
FILE="mcp-studio_${DEB_VER}_${ARCH}.deb"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

# 1. Download .deb & SHA256SUMS.txt
curl -fL -O "${BASE_URL}/${FILE}" -O "${BASE_URL}/SHA256SUMS.txt"

# 2. Verify SHA-256 checksum
grep " ${FILE}\$" SHA256SUMS.txt | sha256sum -c -

# 3. Install package & run
sudo apt install "./${FILE}"
mcp-studio --trusted-dir /path/to/your/projects

# Optional: enable systemd --user autostart (see docs/operator-guide.md for headless linger & upgrades)
mcp-studio --install-service --trusted-dir /path/to/your/projects
```

#### 2. Linux Tarball (`tar.gz`)

```sh
REPO="five-zombie/mcp-stio"
VERSION="v0.1.0"                    # replace with release tag
TARGET="linux-amd64"                # linux-amd64 | linux-arm64
FILE="mcp-studio-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

# 1. Download archive & SHA256SUMS.txt
curl -fL -O "${BASE_URL}/${FILE}" -O "${BASE_URL}/SHA256SUMS.txt"

# 2. Verify SHA-256 checksum
grep " ${FILE}\$" SHA256SUMS.txt | sha256sum -c -

# 3. Extract & install binary
tar -xzf "${FILE}"
sudo install -m 0755 mcp-studio /usr/local/bin/mcp-studio
mcp-studio --trusted-dir /path/to/your/projects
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
