// MCP Studio Control Plane UI — Documentation Blog Content (English — Default Locale).
window.MCP_STUDIO_DOCS_I18N = window.MCP_STUDIO_DOCS_I18N || {};

window.MCP_STUDIO_DOCS_I18N.en = {
  ui: {
    pageTitle: "Documentation",
    pageSubtitle: "In-depth architecture guides, security boundaries, and operational playbooks for MCP Studio.",
    searchPlaceholder: "Search articles, commands, APIs, or concepts...",
    allCategories: "All Topics",
    onThisPage: "On this page",
    readTimeSuffix: "min read",
    updatedLabel: "Updated",
    copyCode: "Copy",
    copiedCode: "Copied",
    prevArticle: "Previous",
    nextArticle: "Next",
    emptyTitle: "No matching articles",
    emptyDesc: "Try clearing the search query or switching back to All Topics.",
    resetFilters: "Reset Filters",
    articleCountLabel: "articles",
    languageLabel: "Language",
    tocEmpty: "No subsections in this guide.",
    calloutLabels: {
      note: "Note",
      tip: "Best Practice",
      warning: "Security Guardrail",
    },
  },
  articles: [
    {
      slug: "getting-started",
      category: "Getting Started",
      title: "Getting Started: Workspace, Cloudflare Tunnel & OAuth 2.1",
      lead: "Configure shared Cloudflare Tunnel credentials, create and start your workspace listener, publish a public /mcp endpoint with OAuth 2.1 + cmd:<alias> scopes, and launch your first AI coding session.",
      readTime: 7,
      updated: "2026-12-15",
      tags: ["quickstart", "cloudflare", "tunnel", "workspace", "oauth", "cors", "getting-started"],
      sections: [
        {
          id: "dashboard-prerequisite",
          heading: "Before You Start (Dashboard Control Plane)",
          blocks: [
            {
              type: "callout",
              variant: "note",
              text: "This quickstart assumes you have already started `mcp-studio` cleanly and signed in to the **Web Dashboard Control Plane** (`http://127.0.0.1:8787`). If you have not completed installation or first-run operator setup yet, see [First-Run Operator Setup & CLI](#docs/getting-started?section=first-run-setup) further down this page.",
            },
            {
              type: "p",
              text: "Follow the three-stage onboarding sequence below to expose an isolated workspace over HTTPS (`/mcp`) for cloud AI connectors such as Gemini Web Connector without opening inbound firewall ports.",
            },
          ],
        },
        {
          id: "global-cloudflare-setup",
          heading: "Step 1 — Global Settings: Cloudflare Tunnel Credentials",
          blocks: [
            {
              type: "p",
              text: "Open **Global Settings -> Cloudflare Tunnel** (`#settings`) first so your Cloudflare credentials are stored once and shared across all workspaces and standalone proxies:",
            },
            {
              type: "ol",
              items: [
                "**Account ID & Tunnel ID:** Enter your Cloudflare **Account ID** and the target remotely-managed **Tunnel ID** (`cfd_tunnel`).",
                "**Cloudflare API Token (Least-Privilege):** Paste an API token scoped strictly to `Account -> Cloudflare Tunnel -> Edit`, `Zone -> Zone -> Read`, and `Zone -> DNS -> Edit`. Overprivileged tokens (such as User API Tokens or Account IAM) are rejected with `422 overprivileged_api_token`.",
                "**Save & Verify:** Save the global Cloudflare settings and confirm the token status badge verifies cleanly before configuring individual workspaces.",
              ],
            },
          ],
        },
        {
          id: "create-workspace-listen-first",
          heading: "Step 2 — Create Workspace & Listener & Path (Start Listener First)",
          blocks: [
            {
              type: "p",
              text: "Navigate to **Workspaces** (`#workspaces`), create a new workspace for your repository, and configure the **Listener & Path** tab:",
            },
            {
              type: "ol",
              items: [
                "**Project Folder (`project_dir`):** Select your repository folder inside a configured `trusted_dir_projects` root (with automatic stack detection and `.knowledges/` scaffolding).",
                "**Listener Port:** Leave **Listener Port** blank for automatic OS port assignment or enter a preferred port (for example `19450`), then click **Save Settings**.",
                "**Mandatory — Click `Listen` First:** Click **Listen** in the workspace hero bar and verify the status badge switches to `running` on `127.0.0.1:<port>` **before** opening **Access & Network**. Cloudflare port auto-sync and public `/health` checks require an active local listener.",
              ],
            },
            {
              type: "callout",
              variant: "warning",
              text: "Always click **Listen** and confirm the workspace listener is `running` before setting up Cloudflare Remote Tunnel or OAuth 2.1 in **Access & Network**.",
            },
          ],
        },
        {
          id: "access-and-network-setup",
          heading: "Step 3 — Access & Network: Tunnel, Timeouts, CORS & OAuth 2.1",
          blocks: [
            {
              type: "p",
              text: "Once the workspace listener is active, open the **Access & Network** tab and complete the setup from top to bottom:",
            },
            {
              type: "ol",
              items: [
                "**Cloudflare Remote Tunnel API:** Confirm your global Account ID, Tunnel ID, and Token badge appear at the top of the card, click **Load Domains**, select your authorized domain, and enter a single-label **Subdomain** (for example `mcp`). Saving remote settings automatically fills **Hostname Settings** (`[subdomain].[domain]`) and runs DNS/healthcheck verification.",
                "**Local Origin Scheme, Host & Port:** Choose `http` + loopback host `127.0.0.1`, and leave **Port Override** blank (`Auto`) so ingress automatically follows the active listener port (keep **Auto-sync active listener port** checked).",
                "**Origin Timeouts & Keep-Alive:** Expand **Origin Timeouts & Keep-Alive** and configure `connectTimeout`, `tlsTimeout`, `tcpKeepAlive`, `keepAliveTimeout`, and `keepAliveConnections` so long-running builds, tests, or AST operations finish without premature gateway timeouts while keep-alive heartbeats remain steady.",
                "**Tunnel Connection (`cloudflared`):** Ensure the `cloudflare (cloudflared)` tunnel connection is started (`running`), click **Sync to Cloudflare Now** (which syncs ingress/CNAME and automatically runs DNS resolution plus `/health` verification via `data.verify`), and confirm both checks pass.",
                "**CORS Policy:** Set **Mode** to `auto` (automatically allows loopback and your active tunnel domain) or `custom` if additional browser origins are required.",
                "**MCP Authentication (OAuth 2.1 & Scopes):** Click **+ Add Auth** -> select **OAuth2 / OIDC Provider** (`OAuth 2.1`) for cloud connectors such as **Gemini Web Connector** (using default MCP path `/mcp`). Enable the required **Scopes** (`tools:read`, `virtual:write`, `tickets:read`, `tickets:write`, `knowledges:read`, `knowledges:write`, `tools:job`) and add project-specific `cmd:<alias>` scopes matching your stack (for example `cmd:bun`, `cmd:cargo`, `cmd:npm`), then click **Save OAuth**.",
              ],
            },
          ],
        },
        {
          id: "next-recommendations",
          heading: "Next Recommendations (Jump Directly to Topic)",
          blocks: [
            {
              type: "p",
              text: "With your workspace tunnel and OAuth 2.1 endpoint live, continue directly to any of the next operational guides below (your active language selection is preserved automatically):",
            },
            {
              type: "recommendations",
              items: [
                {
                  badge: "Step 4 · Commands",
                  title: "Commands",
                  description: "Register safe workspace command aliases (dev, test, build, clippy) and run or stop process groups via cmd.exec and cmd.kill.",
                  href: "#docs/commands-resources-and-ops?section=workspace-commands",
                },
                {
                  badge: "Step 5 · Live & Sessions",
                  title: "Live & Sessions (Delegation)",
                  description: "Inspect connected MCP sessions, delegate knowledges:write and ticket/plan lifecycle permissions, and monitor live HTTP traces.",
                  href: "#docs/tickets-plans-and-virtual-editor?section=guided-workflow",
                },
                {
                  badge: "Step 6 · Coding Workflow",
                  title: "Start Coding Session",
                  description: "Configure Gemini Web OAuth or local agent Bearer tokens, delegate sessions, run user/project profiling, draft PRDs & tickets, and scale parallel workers.",
                  href: "#docs/coding-start",
                },
              ],
            },
            {
              type: "ul",
              items: [
                "[Commands — Dashboard-Curated Workspace Commands (cmd.*)]( #docs/commands-resources-and-ops?section=workspace-commands )",
                "[Live & Sessions (Delegation) — Guided 4-Stage Workflow & Session Roles]( #docs/tickets-plans-and-virtual-editor?section=guided-workflow )",
                "[Start Coding Session — Client Setup, Profiling, PRD, Planning & Parallel Workers]( #docs/coding-start )",
              ],
            },
          ],
        },
        {
          id: "architecture-overview",
          heading: "Reference: Control Plane vs. Data Plane Separation",
          blocks: [
            {
              type: "p",
              text: "MCP Studio compiles into a single self-contained Rust binary with zero external Node.js, Python, or reverse-proxy dependencies required at runtime. Every server instance runs two strictly separated planes:",
            },
            {
              type: "table",
              headers: ["Plane", "Default Bind", "Authentication", "Primary Responsibility"],
              rows: [
                [
                  "Control Plane (Web Dashboard & REST API)",
                  "127.0.0.1:8787",
                  "Single operator Argon2id account, HttpOnly session cookie, X-CSRF-Token, optional TOTP MFA",
                  "Manage workspaces, proxy instances, API tokens, OAuth2/OIDC providers, tunnels, commands, and live audit logs.",
                ],
                [
                  "Workspace MCP Data Plane",
                  "127.0.0.1:<workspace_port>",
                  "Per-workspace Bearer tokens (mcs_*), OAuth 2.1 + PKCE, or loopback-only none",
                  "Serve MCP Streamable HTTP (/mcp) and HTTP+SSE (/sse) sessions, task boards, AST virtual editing, and tool queues.",
                ],
                [
                  "Standalone Proxy Hub Data Plane",
                  "127.0.0.1:<proxy_port>",
                  "Passthrough (upstream-handled) or Edge Multi-Auth (Bearer / OAuth 2.1)",
                  "Transparently forward HTTP Streamable and SSE traffic to external MCP servers such as Serena or Tessel MCP.",
                ],
              ],
            },
            {
              type: "callout",
              variant: "warning",
              text: "Control Plane session cookies are never sent to MCP listeners, and MCP listeners never expose administrative endpoints. Even when a workspace or proxy is exposed publicly through a tunnel, the Control Plane remains bound to loopback unless explicitly placed behind an authenticated reverse proxy.",
            },
          ],
        },
        {
          id: "first-run-setup",
          heading: "Reference: First-Run Operator Setup & CLI",
          blocks: [
            {
              type: "p",
              text: "When starting MCP Studio against a fresh data directory, the server generates a one-time setup token in stderr and locks the setup endpoint to loopback connections only.",
            },
            {
              type: "code",
              lang: "bash",
              code: "# Start MCP Studio with a trusted project root\nmcp-studio --data-dir ~/.local/share/mcp-studio \\\n  --trusted-dir ~/projects\n\n# Look for the one-time setup token printed at boot:\n# [INFO] first-run setup required; open http://127.0.0.1:8787 and paste token: <setup_token>",
            },
            {
              type: "ol",
              items: [
                "Open **http://127.0.0.1:8787** from the same machine (non-loopback setup requests are rejected with `403`).",
                "Paste the console **Setup Token**, choose a username, and set a strong password (minimum **12 characters**; weak or common passwords are rejected).",
                "Once the single operator account is created, `/api/v1/setup` closes permanently. If you ever forget your password, recover locally via `mcp-studio --reset-password <username>`.",
              ],
            },
          ],
        },
        {
          id: "configuration-precedence",
          heading: "Reference: Layered Configuration Precedence",
          blocks: [
            {
              type: "p",
              text: "Startup configuration resolves deterministically in four layers from lowest to highest priority: **Built-in Defaults -> JSON Config File -> Environment Variables (`MCP_STUDIO_*`) -> CLI Flags**. Invalid configuration keys, malformed CIDR blocks, or unsafe resource ceilings fail fast at boot with exit code `2`.",
            },
            {
              type: "code",
              lang: "json",
              code: "{\n  \"control_plane\": {\n    \"host\": \"127.0.0.1\",\n    \"port\": 8787,\n    \"public_origin\": \"https://studio.example.com\"\n  },\n  \"storage\": {\n    \"data_dir\": \"/var/lib/mcp-studio\"\n  },\n  \"security\": {\n    \"trusted_dir_projects\": [\"/home/dev/projects\"],\n    \"trusted_proxy_cidrs\": [\"127.0.0.1/32\", \"::1/128\"]\n  },\n  \"resource_governor\": {\n    \"soft_ram_pct\": 75,\n    \"hard_ram_pct\": 80,\n    \"min_ram_floor_mb\": 32\n  }\n}",
            },
          ],
        },
        {
          id: "systemd-service",
          heading: "Reference: Running as a Linux systemd User Service",
          blocks: [
            {
              type: "p",
              text: "For continuous background availability across terminal sessions, install MCP Studio as a `systemd --user` unit with memory pressure thresholds and glibc arena tuning aligned with the Adaptive Resource Governor.",
            },
            {
              type: "code",
              lang: "ini",
              code: "[Unit]\nDescription=MCP Studio Control Plane & Multi-Workspace Server\nAfter=network-online.target\n\n[Service]\nType=simple\nExecStart=%h/.local/bin/mcp-studio --config %h/.config/mcp-studio/config.json\nRestart=on-failure\nRestartSec=3\nMemoryLow=64M\nMemoryHigh=512M\nEnvironment=MALLOC_ARENA_MAX=2\nEnvironment=MALLOC_TRIM_THRESHOLD_=131072\n\n[Install]\nWantedBy=default.target",
            },
            {
              type: "callout",
              variant: "tip",
              text: "Enable lingering (`loginctl enable-linger $USER`) so your user service starts automatically at boot and keeps workspace listeners alive after SSH logout.",
            },
          ],
        },
      ],
    },
    {
      slug: "coding-start",
      category: "Getting Started",
      title: "Start Coding Session: Client Setup, Profiling, PRD, Planning & Parallel Workers",
      lead: "Connect Gemini Web (OAuth 2.1) or local coding agents (Bearer token / OAuth), delegate session roles in Live & Sessions, persist session_id rotation in mcp-stio.config.yaml, complete user/project profiling, draft PRDs, and scale parallel worker sessions.",
      readTime: 8,
      updated: "2026-12-15",
      tags: ["coding-start", "gemini-web", "oauth", "bearer", "profiling", "prd", "planning", "tickets", "workers", "mcp-stio.config.yaml"],
      sections: [
        {
          id: "client-mcp-configuration",
          heading: "Step 1 — Configure MCP on the Client Side",
          blocks: [
            {
              type: "p",
              text: "Before starting any profiling or code edits, connect your AI client to your workspace's `/mcp` endpoint using the authentication method suited for that client:",
            },
            {
              type: "table",
              headers: ["Client Type", "Recommended Auth", "Endpoint & Setup Path"],
              rows: [
                [
                  "Gemini Web (Cloud)",
                  "OAuth 2.1 + PKCE",
                  "Settings -> Artificial Intelligence -> Connected Apps -> Connector tab -> Custom -> paste public `https://<subdomain>.<domain>/mcp` URL -> Next -> complete OAuth consent handshake.",
                ],
                [
                  "Local Agents (`agy` / Antigravity, `opencode`, Claude CLI, Gemini CLI)",
                  "Bearer API Token (`mcs_*`) — or OAuth 2.1 if supported by the client",
                  "Check each agent's MCP config file (`mcp.json` / `opencode.json` / CLI MCP config) and pass `Authorization: Bearer mcs_...` (or OAuth 2.1 URL) pointing to `http://127.0.0.1:<workspace_port>/mcp`.",
                ],
              ],
            },
            {
              type: "ol",
              items: [
                "**Gemini Web (Cloud — OAuth 2.1):** Open **Settings -> Artificial Intelligence -> Connected Apps -> Connector** tab, click **Custom**, paste your workspace's public MCP URL ending with `/mcp` (only the URL is required—click **Next**), and complete the OAuth 2.1 consent handshake in the popup.",
                "**Local AI Agents (`agy`, `opencode`, Claude CLI, etc.):** Add your workspace `/mcp` endpoint to the client's MCP config using a **Bearer API Token** (`mcs_*`) generated in **Access & Network** (or OAuth 2.1 where natively supported):",
              ],
            },
            {
              type: "code",
              lang: "json",
              code: "// 1. Antigravity (agy) — ~/.gemini/antigravity/mcp_config.json\n{\n  \"mcpServers\": {\n    \"mcp-studio\": {\n      \"serverUrl\": \"http://127.0.0.1:<workspace_port>/mcp\",\n      \"headers\": {\n        \"Authorization\": \"Bearer mcs_<prefix>_<secret>\"\n      }\n    }\n  }\n}\n\n// 2. OpenCode (opencode) — opencode.json\n{\n  \"$schema\": \"https://opencode.ai/config.json\",\n  \"mcp\": {\n    \"mcp-studio\": {\n      \"type\": \"remote\",\n      \"url\": \"http://127.0.0.1:<workspace_port>/mcp\",\n      \"enabled\": true,\n      \"headers\": {\n        \"Authorization\": \"Bearer mcs_<prefix>_<secret>\"\n      }\n    }\n  }\n}\n\n// 3. Claude CLI (.mcp.json) — or run: claude mcp add --transport http mcp-studio http://127.0.0.1:<workspace_port>/mcp --header \"Authorization: Bearer mcs_<prefix>_<secret>\"\n{\n  \"mcpServers\": {\n    \"mcp-studio\": {\n      \"type\": \"http\",\n      \"url\": \"http://127.0.0.1:<workspace_port>/mcp\",\n      \"headers\": {\n        \"Authorization\": \"Bearer mcs_<prefix>_<secret>\"\n      }\n    }\n  }\n}",
            },
          ],
        },
        {
          id: "connection-check-and-delegation",
          heading: "Step 2 — Connection Check & Live Session Delegation",
          blocks: [
            {
              type: "p",
              text: "Once the client is connected, verify tool visibility and delegate planning/knowledge capabilities from the Control Plane:",
            },
            {
              type: "ol",
              items: [
                "**Ask the AI Agent to Check Connection:** Prompt the connected AI agent to check its MCP connection (for example by listing MCP tools or calling `workflow.status`).",
                "**Open Live & Sessions in MCP Studio Web:** Go to **MCP Studio Web Dashboard -> select your Workspace -> `Live & Sessions` tab**.",
                "**Delegate Planner, Tickets & Knowledge Capabilities:** Locate the active session and delegate **Planner**, **Tickets** (`tickets:write` / `ticket_create_delegated`), and **Knowledge** (`knowledges:write` / `knowledge_write_delegated`) permissions. Choose an AI agent model/client that excels at architectural reasoning and task decomposition for your Lead Planner role.",
              ],
            },
            {
              type: "callout",
              variant: "note",
              text: "Baseline scopes in **Access & Network** authorize the token/grant, while **Live & Sessions** delegates write authority (`knowledges:write`, `ticket.create`, `plan.create`, `plan.promote`) to a specific active `session_id`.",
            },
          ],
        },
        {
          id: "session-init-and-rotation",
          heading: "Step 3 — Session Initialization & Rotation (`mcp-stio.config.yaml` & `AGENTS.md`)",
          blocks: [
            {
              type: "p",
              text: "Return to your AI agent and ask it to initialize its workspace session (`workflow.status`). For local CLI and IDE agents (`agy`, `opencode`, Claude CLI, etc.), persist the active UUID `session_id` in **`mcp-stio.config.yaml`** (and add `mcp-stio.config.yaml` to `.gitignore`) so the agent retains session continuity across context compactions and can rotate sessions cleanly:",
            },
            {
              type: "code",
              lang: "yaml",
              code: "# mcp-stio.config.yaml (keep local & gitignored per worker path)\nworkspace:\n  endpoint: \"http://127.0.0.1:<workspace_port>/mcp\"\n  session_id: \"550e8400-e29b-41d4-a716-446655440000\"\n  alias: \"lead-planner\" # optional human-readable label via session.alias\n  role: \"lead_planner\" # lead_planner | worker\nrotation:\n  idle_ttl_seconds: 3600\n  rotated_at: \"2026-12-15T10:00:00Z\"\n  previous_session_ids: []",
            },
            {
              type: "p",
              text: "Add a standard MCP session section to **`AGENTS.md`** (and mirror or link it from `GEMINI.md` / `CLAUDE.md`) so every local agent follows the exact same lookup and rotation procedure:",
            },
            {
              type: "code",
              lang: "markdown",
              code: "## MCP Studio Session & Rotation Policy\n\n1. **Startup Lookup:** Read `workspace.session_id` from `./mcp-stio.config.yaml` before calling any MCP tool. Pass `session_id` explicitly on `workflow.status`, `ticket.*`, `buffer.*`, `plan.*`, and `knowledge.*` calls.\n2. **When to Reuse `session_id`:** Reuse the stored `session_id` across turns, after IDE restarts, or after context compaction while your claimed tickets/buffers are still active within the 1-hour UUID idle TTL.\n3. **When to Rotate `session_id`:** Rotate immediately if (a) the session expired or returned `session_expired`, (b) you are switching roles (`lead_planner` <-> `worker`), or (c) you are starting a separate parallel worker.\n4. **Rotation Procedure:**\n   - Release or commit any open work on the old session (`buffer.commit` / `ticket.release`) if still valid.\n   - Generate a fresh UUID v4/v7, call `workflow.status(session_id=\"<new_uuid>\")` (and `session.alias` if desired), append the old ID to `rotation.previous_session_ids`, and update `workspace.session_id` + `rotation.rotated_at` in `mcp-stio.config.yaml`.\n   - If the rotated session requires Lead Planner or `knowledges:write` authority, ask the operator to re-delegate it in **Dashboard -> Live & Sessions**.",
            },
            {
              type: "ul",
              items: [
                "**Reference Across All Instruction Files (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`):** Keep the canonical rule in `AGENTS.md` and reference it in `GEMINI.md` and `CLAUDE.md` so every CLI/IDE agent reads `mcp-stio.config.yaml` on startup.",
                "**Keep `mcp-stio.config.yaml` Gitignored:** Because each parallel worker maintains its own `session_id` and rotation history, ignore `mcp-stio.config.yaml` in `.gitignore` so local session state is never committed.",
              ],
            },
          ],
        },
        {
          id: "profiling-prd-planning-tickets",
          heading: "Step 4 — User Profiling, Project Profiling, PRD, Planning & Ticketing",
          blocks: [
            {
              type: "p",
              text: "With your Lead Planner session initialized and delegated, guide the AI agent sequentially through specification and task breakdown:",
            },
            {
              type: "ol",
              items: [
                "**User Profiling (One Question at a Time):** Ask the AI agent to run **user profiling one question at a time** so you can answer sequentially without cognitive overload—capturing coding style, language/framework preferences, review expectations, and operational constraints.",
                "**Project Profiling:** Ask the AI agent to perform **project profiling**—inspecting the repository layout, build manifests, architecture boundaries, and recording `.knowledges/project-profile.md`.",
                "**PRD & Project Blueprint:** Discuss your requirements interactively with the AI agent to draft a complete **Project PRD** and architectural blueprint (`docs/`, `features/<name>_prd.md`, and `roadmap.md` inside `.knowledges/`).",
                "**Planning:** Ask the AI agent to generate a structured implementation plan (`features/<name>_plan.md` and `plan.create` -> `plan.validate` -> `plan.promote`).",
                "**Ticketing:** Ask the AI agent to create scoped, dependency-ordered tickets (`ticket.create`) with explicit `files` manifests and `knowledge_refs` ready for execution.",
              ],
            },
          ],
        },
        {
          id: "parallel-worker-sessions",
          heading: "Step 5 — Scaling Out with Parallel Worker Sessions",
          blocks: [
            {
              type: "p",
              text: "Once tickets are open on the Task Board, you can launch additional **worker sessions** (`agy`, `claude`, `opencode`, or secondary cloud connectors) to claim and execute tickets concurrently:",
            },
            {
              type: "ul",
              items: [
                "**OAuth Single-Session vs. Multi-Session Rule:** If your workers authenticate via **OAuth 2.1**, ensure **Single session** is **unchecked** (disabled) on the OAuth consent screen so each worker receives its own distinct `mcp_session_id`. If **Single session** is enabled, sign in with a **different OAuth account** per concurrent worker so sessions do not collide.",
                "**Isolate Local Agent Paths (`agy`, `claude`, `opencode`, etc.):** When running multiple local CLI/IDE workers in parallel, separate each worker's working path/directory (for example separate directory paths or isolated `mcp-stio.config.yaml` files per worker) so local agent state and stored `session_id` values never overwrite each other.",
                "**Parallel Ticket Claiming & Lock Safety:** Workers call `ticket.claim` on unblocked tickets and work in parallel. Eager file/AST-symbol locks and isolated RAM virtual buffers prevent conflicting edits, while `buffer.commit` applies changes atomically.",
              ],
            },
            {
              type: "callout",
              variant: "tip",
              text: "Keep your Lead Planner session focused on PRD updates, plan reviews, and emergency bug triage while parallel workers claim and execute scoped implementation tickets.",
            },
          ],
        },
      ],
    },
    {
      slug: "workspaces-and-listeners",
      category: "Core Platform",
      title: "Workspaces, Path Security & Multi-Port Listeners",
      lead: "Isolate each codebase into its own workspace with dedicated listener ports, canonical symlink guards, stack auto-detection, and repo-synced config-as-code.",
      readTime: 6,
      updated: "2026-12-15",
      tags: ["workspaces", "ports", "trusted-dirs", "ignored-paths", "config-as-code"],
      sections: [
        {
          id: "workspace-isolation",
          heading: "Strict Per-Workspace Isolation",
          blocks: [
            {
              type: "p",
              text: "Every workspace has its own SQLite scope (`workspace_id`), API tokens, OAuth issuer configuration, virtual edit buffers, task board tickets, metrics, and HTTP listener port. Tokens minted for Workspace A cannot access Workspace B, and cross-workspace tool policies default to read-only inspection only when explicitly enabled.",
            },
            {
              type: "ul",
              items: [
                "**Trusted Directory Containment:** A workspace `project_dir` must resolve inside one of the configured `trusted_dir_projects` roots. Both lexical `..` traversal and filesystem symlinks pointing outside the trusted root are rejected before any read or write occurs.",
                "**Read Exclusions (`ignored_paths`):** Configure glob or directory exclusions (such as `node_modules`, `target`, `dist`, `.venv`, `.env*`) in the **Listener & Path** tab. Exclusions are enforced consistently across `file.read`, `file.list`, `code.grep`, and the background AST symbol indexer.",
                "**Dedicated Knowledge Directory:** By default, project specifications and ticket logs live in `.knowledges/` (customizable per workspace to any safe dot-prefixed directory). AI coding tools (`virtual:write`) are blocked from mutating `.knowledges/` directly—only `knowledge.*` tools can write there.",
              ],
            },
          ],
        },
        {
          id: "port-management",
          heading: "Listener Ports, Fallback & Safe Restart Policies",
          blocks: [
            {
              type: "p",
              text: "You can leave **Preferred Port** empty for automatic OS port assignment, or pin a specific port (for example `19450`). When starting or restarting a listener, MCP Studio handles port conflicts gracefully:",
            },
            {
              type: "table",
              headers: ["Restart Policy", "Behavior", "When to Use"],
              rows: [
                [
                  "Keep the current port",
                  "Rebinds to the exact `actual_port` currently in use.",
                  "Reloading headers, auth rules, or instructions without breaking local client URLs.",
                ],
                [
                  "Follow Preferred Port",
                  "Attempts `preferred_port` first and falls back to a free port if `port_fallback` is enabled.",
                  "Recovering a pinned port after another temporary process releases it.",
                ],
                [
                  "Reset Port (switch to new)",
                  "Releases the old port and binds a fresh OS-assigned free port.",
                  "Resolving persistent port contention with another local service.",
                ],
              ],
            },
            {
              type: "callout",
              variant: "note",
              text: "If Cloudflare Remote Tunnel `auto_sync_port` is enabled on the workspace, any change to `actual_port` immediately triggers a background update to Cloudflare Tunnel ingress without restarting `cloudflared`.",
            },
          ],
        },
        {
          id: "stack-detect-and-config-as-code",
          heading: "Stack Auto-Detection & Config-as-Code",
          blocks: [
            {
              type: "p",
              text: "When browsing or creating a project folder in the Dashboard folder picker, MCP Studio inspects manifest markers (`Cargo.toml`, `package.json`, `pyproject.toml`, `go.mod`, `project.godot`) to recommend `ignored_paths` and AST symbol settings. Empty folders can bootstrap a `.knowledges/` skeleton (`README.md`, `map.json`) in one click, while `.git` initialization and local identity (`user.name`, `user.email`, optional `mcp-studio.organisation`) are managed exclusively in **Workspace Settings -> Save Settings** (stored directly in `.git/config`, zero DB copy).",
            },
            {
              type: "code",
              lang: "json",
              code: "// Optional repo-checked file: mcp-studio.workspace.json (never stores secrets)\n{\n  \"slug\": \"backend-api\",\n  \"title\": \"Backend API Service\",\n  \"preferred_port\": 19450,\n  \"symbol_source\": \"auto\",\n  \"tool_list_mode\": \"grouped\",\n  \"ignored_paths\": [\"target\", \"node_modules\", \".env*\"],\n  \"cors\": { \"mode\": \"auto\" }\n}",
            },
          ],
        },
      ],
    },
    {
      slug: "tickets-plans-and-virtual-editor",
      category: "AI Collaboration",
      title: "Tickets, Plans & Zero-Conflict Virtual Editor",
      lead: "Coordinate multiple AI agents in parallel on the same repository using intent-driven manifests, eager symbol locks, AST-aware virtual buffers, and atomic commits.",
      readTime: 8,
      updated: "2026-12-15",
      tags: ["tickets", "plans", "virtual-editor", "ast", "batch-exec", "tool-groups", "tools-schema", "knowledges"],
      sections: [
        {
          id: "mcp-tool-groups",
          heading: "MCP Tool Groups & On-Demand Schema (Default)",
          blocks: [
            {
              type: "p",
              text: "By default (`tool_list_mode: \"grouped\"`), `tools/list` exposes **14 built-in tools**—12 domain group facades (`group.*`), `batch.exec`, and `tools.schema`—plus conditional `group.upstream` when upstream MCP servers are connected. This shrinks `tools/list` by ~88% compared to listing all 116 tools individually while keeping 100% of capabilities callable.",
            },
            {
              type: "table",
              headers: ["Tool / Group", "Domain Scope", "Canonical Actions"],
              rows: [
                ["group.workflow", "Workflow, sessions & profiling", "`workflow.status`, `session.alias`, `profile.*`"],
                ["group.plans", "Multi-ticket Plan DAG", "`plan.create`, `plan.update`, `plan.list`, `plan.read`, `plan.validate`, `plan.promote`"],
                ["group.tickets", "Task board, claims & bugfix requests", "`ticket.*`, `escalate_to_architect`"],
                ["group.files", "Read-only file inspection", "`file.read`, `file.list`, `code.grep`"],
                ["group.editor", "Virtual Editor buffers & CoW branches", "`buffer.*`, `virtual.merge`"],
                ["group.symbols", "AST symbol queries & codemods", "`symbol.*`"],
                ["group.knowledge", "Knowledge docs & project memories", "`knowledge.*`, `memory.*`"],
                ["group.assets", "Raw assets inspection & one-way copy", "`asset.list`, `asset.meta`, `asset.read`, `asset.extract`, `asset.video_frames`, `asset.copy`"],
                ["group.jobs", "Background jobs & command aliases", "`job.*`, `cmd.*`"],
                ["group.git", "Local workspace Git operations", "`git.*`"],
                ["group.github", "GitHub Actions, PRs & Agent Support Bot", "`gh.*`, `agent_support.create_issue`"],
                ["group.web", "In-memory external HTTP(S) fetch & crawl (`tools:job`; no `batch.exec`)", "`web.fetch`, `web.crawl`"],
                ["batch.exec", "Multi-step pipeline", "Runs canonical tool names sequentially (rejects nested `group.*`)."],
                ["tools.schema", "On-demand schema lookup", "Returns exact `inputSchema` & `required_scope` for one `tool` or one `group`."],
                ["group.upstream", "Connected upstream MCP tools (conditional)", "Appears only when workspace has >= 1 permitted `<upstream>.<tool>`."],
              ],
            },
            {
              type: "code",
              lang: "json",
              code: "// Call any canonical tool via its owning group\n{\n  \"jsonrpc\": \"2.0\",\n  \"id\": 10,\n  \"method\": \"tools/call\",\n  \"params\": {\n    \"name\": \"group.tickets\",\n    \"arguments\": {\n      \"session_id\": \"550e8400-e29b-41d4-a716-446655440000\",\n      \"action\": \"ticket.claim\",\n      \"arguments\": { \"ticket_id\": \"t_abc123\" }\n    }\n  }\n}\n\n// Inspect exact fields on demand via tools.schema\n{\n  \"name\": \"tools.schema\",\n  \"arguments\": { \"session_id\": \"550e8400-e29b-41d4-a716-446655440000\", \"group\": \"editor\" }\n}",
            },
            {
              type: "callout",
              variant: "info",
              text: "Security parity is strict: every `group.*` call unwraps to its canonical tool before scope, workspace tool policy, Policy DSL, quota, session delegation (`knowledge_write`, `ticket_create`, `lsp_exec`), and `job.start` binary checks. Cross-group calls or nested `group.*` fail with JSON-RPC `-32602`. Switch between **Grouped (Recommended)** and **Flat (All Tools)** anytime in **Workspace -> Listener & Path -> MCP Tool List Mode** or via `tool_list_mode` in `mcp-studio.workspace.json`.",
            },
          ],
        },
        {
          id: "guided-workflow",
          heading: "Guided 4-Stage Workflow & Session Roles",
          blocks: [
            {
              type: "p",
              text: "Every AI session begins by calling `workflow.status`. MCP Studio inspects the workspace's `.knowledges/` completeness, active plans, open tickets, and session delegation flags to return an explicit `session_role` (`lead_planner` vs `worker`) and `next_recommended_action`.",
            },
            {
              type: "ol",
              items: [
                "**Stage 1 — `profile_onboarding` (Greenfield Projects):** Captures architectural principles and Definition of Done in `.knowledges/project-profile.md` (Tier 0). Can be skipped anytime via `profile.skip`.",
                "**Stage 2 — `bootstrap_knowledge`:** Organizes general technical docs under `docs/`, per-feature PRDs under `features/<name>_prd.md`, implementation plans under `features/<name>_plan.md`, and the global roadmap at `roadmap.md`.",
                "**Stage 3 — `planning`:** A delegated Lead Planner groups 1–50 draft tickets into a DAG (`plan.create`), runs `plan.validate` (dry-run AST & manifest check), and promotes them atomically via `plan.promote`.",
                "**Stage 4 — `execution` & `review_and_sync`:** Workers claim unblocked tickets (`ticket.claim`), edit inside isolated virtual buffers, run `ticket.check`, commit atomically (`buffer.commit`), and synchronize `.knowledges/`.",
              ],
            },
          ],
        },
        {
          id: "intent-manifests-and-locking",
          heading: "Intent-Driven Manifests & Eager Locking",
          blocks: [
            {
              type: "p",
              text: "Tickets declare an explicit `files` manifest (`[{ \"op\": \"create\" | \"update\" | \"delete\", \"path\": \"...\", \"symbol\": \"...\" }]`) backed by at least one `.knowledges/` reference (`knowledge_refs`). When an agent calls `ticket.claim`, MCP Studio acquires granular file or AST-symbol locks upfront—preventing mid-task collisions before any code is written.",
            },
            {
              type: "code",
              lang: "json",
              code: "{\n  \"title\": \"Add rate-limit retry header to auth middleware\",\n  \"ticket_type\": \"feature\",\n  \"knowledge_refs\": [\".knowledges/features/auth_plan.md\"],\n  \"files\": [\n    { \"op\": \"update\", \"path\": \"crates/server/src/auth.rs\", \"symbol\": \"enforce_rate_limit\" }\n  ]\n}",
            },
            {
              type: "callout",
              variant: "tip",
              text: "Virtual edit sessions expire after a bounded TTL (default 10 minutes, max 30 minutes, auto-renewed on active tool calls). If an agent stalls past its lease, the background janitor transitions the ticket to `pending`, freezes the virtual buffer, and releases locks so other agents are never deadlocked.",
            },
          ],
        },
        {
          id: "ast-virtual-editor",
          heading: "AST Symbol Editing, CoW Branches & Batch Piping",
          blocks: [
            {
              type: "p",
              text: "All mutations happen inside RAM-backed virtual buffers paired with append-only SSD delta journals (`data_dir/buffers/`), leaving the working tree untouched until `buffer.commit` passes syntax/AST preflight and `QuiesceGate` atomic file replacement.",
            },
            {
              type: "ul",
              items: [
                "**Multi-Language Tree-Sitter & LSP:** Supports Rust, TypeScript/TSX, JavaScript, Python, Go, and GDScript natively, with optional session-delegated LSP sidecar resolution (`lsp_exec_delegated`).",
                "**Reference-Aware Symbol Tools:** `symbol.replace`, `symbol.insert`, `symbol.rename` (with cross-file impact preview), `symbol.delete` (blocked if still referenced), and `symbol.transform` (tree-sitter S-expression codemods).",
                "**Copy-on-Write Virtual Branches:** Agents can test risky refactors inside `buffer.branch`, inspect diffs, and either `buffer.branch_promote` or `buffer.branch_drop` with zero disk residue.",
                "**`batch.exec` Variable Piping:** Chain multiple read/search/edit calls in a single MCP round-trip using `$step.<id>.<field_path>`, `filter`, `aggregate`, and `return_only_final: true` to cut token usage dramatically.",
              ],
            },
          ],
        },
        {
          id: "workspace-raw-assets",
          heading: "Workspace Raw Assets (`raw-assets/`) & One-Way `asset.copy`",
          blocks: [
            {
              type: "p",
              text: "Store non-code reference assets (images, SVGs, HTML mockups, videos, and reference documents) under `<knowledge_dir>/raw-assets/{images,svgs,html,videos,raws}/` using the **Raw Assets** tab in the workspace detail view. Storage is purely filesystem-backed (**no SQLite migration**; `SCHEMA_EPOCH` stays `v1-clean-8`), and `knowledge.list` skips `raw-assets/` so planning docs stay clean.",
            },
            {
              type: "table",
              headers: ["Category", "Allowed Extensions", "Max Size", "Dashboard Preview & AI Read Mode"],
              rows: [
                ["`images`", "`.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`", "`5 MiB`", "`<img>` preview; native MCP `image` content block (`asset.read`)."],
                ["`svgs`", "`.svg`", "`2 MiB`", "Non-inline `<img>` + Raw XML toggle; UTF-8 text (`asset.read`)."],
                ["`html`", "`.html`, `.htm`", "`5 MiB`", "Source + `<iframe sandbox=\"\">` (scripts & same-origin disabled); UTF-8 text."],
                ["`videos`", "`.mp4`, `.webm`, `.mov`", "`50 MiB`", "`<video controls>` with HTTP `Range` `206`; optional `ffprobe`/`ffmpeg` frames."],
                ["`raws`", "`.pdf`, `.docx`, `.pptx`, `.xlsx`, `.odt`, `.odp`, `.ods`, `.glb` (`15 MiB`); `.rtf`, `.txt`, `.md`, `.csv` (`10 MiB`); plus operator-configured `extra_raw_extensions` (`<knowledge_dir>/raw-assets-config.json`)", "`10–15 MiB`", "Safe attachment download for Office/ODF/RTF/GLB and custom extensions; paginated text (`asset.extract`) for PDF/Office/ODF/RTF."],
              ],
            },
            {
              type: "ul",
              items: [
                "**Operator-Only Writes & Lean Quotas:** Total quota defaults to **`250 MiB`** per workspace with default conflict handling **`409 duplicate_asset`** (explicit `overwrite` or `rename` options). Executable binaries, general archives (`.zip`/`.tar.gz`), legacy Office (`.doc`/`.ppt`/`.xls`), macro-enabled Office (`.docm`/`.xlsm`/`.pptm`), and zip bombs are rejected.",
                "**No MCP Write/Delete:** AI agents only receive `group.assets` read tools (`knowledges:read`) and one-way **`asset.copy`** (requires **both** `virtual:write` and `knowledges:read`). Native MCP `image` blocks bypass `default_max_tool_answer_chars` truncation.",
                "**Safe Binary Copy (`asset.copy`):** Copies files streaming-only under `QuiesceGate` (`CommitPipeline::copy_file_streaming`), requires an active ticket manifest entry for `dest_path`, enforces matching file extensions (`extension_mismatch`), blocks `<knowledge_dir>/` (via `is_knowledges_path_in`), forbidden dirs, and `ignored_paths`, and logs `edit_provenance` (`op = 'published'`) + `audit_log` (`raw_asset.copy`).",
                "**Smart Caching & Git Helper (`F42b`):** Expensive document extractions and video-frame thumbnails are cached in bounded workspace-scoped SHA-256 LRU RAM caches (`16 MiB` each; invalidated automatically on overwrite), and the Raw Assets toolbar provides idempotent marker-bounded `.gitignore` and `.gitattributes` (Git LFS) helpers.",
              ],
            },
          ],
        },
        {
          id: "commit-parity-gate",
          heading: "Native Commit Parity Gate & Human Review Escalation",
          blocks: [
            {
              type: "p",
              text: "Before `buffer.commit` or `virtual.merge` publishes virtual buffers to disk, MCP Studio enforces a three-layer native Rust **Commit Parity Gate** powered by `tree-sitter` AST analysis (6 languages) and JSON schema/key parity checks:",
            },
            {
              type: "ol",
              items: [
                "**Mandatory Technical Comment (`comment`):** Every `buffer.commit` (and per-ticket `virtual.merge`) requires a concrete technical comment (`>= 15` chars and `>= 3` distinct non-generic tokens). Generic phrases like `\"done\"` or `\"fix bug\"` are rejected before touching disk.",
                "**Layer 1 — Split-Aware AST & JSON Parity:** Evaluates the union of all `update`, `create`, and `delete` files in the ticket. Moving symbols across split files with identical contract hashes and valid re-exports (`pub use`, TS/JS barrel exports, Python `__init__.py`, same Go package) passes with `0%` false loss, while partial split commits missing declared `op: \"create\"` targets are rejected (`partial_split_commit`).",
                "**Layer 2 — AI Explanation Evaluator (`parity_explanations`):** Vague justifications or fictional replacements are rejected back to the ticket. Only machine-verified false positives or uncalled private symbols may auto-approve; any public contract removal, visibility narrowing, or JSON schema narrowing always escalates to human review.",
                "**Layer 3 — Human Intervention & Single-Use `bundle_sha256` Binding:** Escalated tickets and their virtual buffers freeze to `pending` (`awaiting human commit parity review`), protected from janitor `expires_at` and idle-session cleanup, and emit SSE `ticket.parity_review_requested`. Operators inspect the **Commit Parity Human Review** panel alongside the **Unified Diff Inspector** and call `POST /api/v1/workspaces/{id}/tickets/{ticket_id}/parity-review` (`approve` or `reject`). Approvals bind a single-use token strictly to the verified `bundle_sha256`—modifying even 1 byte invalidates the approval fail-closed.",
                "**Mandatory Path-Scoped Auto `git commit` (`auto_git_commit`, hard-locked per `D56`):** Every successful `buffer.commit` and `virtual.merge` runs `git add -- <committed_paths>` and `git commit --only -m <comment> -- <committed_paths>` strictly after `publish_atomic` succeeds and outside all server locks. It cannot be disabled via Dashboard Settings, API, config files, or MCP tools. Unrelated user edits stay untouched, pre-existing staged changes on the same paths fail safe without `git add -A` or `git push`, and every attempt returns explicit `git_committed` / `git_commit_sha` / `git_commit_error` plus `audit_log` (`commit_parity.git_committed` / `commit_parity.git_commit_failed`).",
                "**Unified Workspace Quality Gates (`workspace.gates`, Operator-Only):** Configure per-workspace toggles in **Workspace Settings** or `mcp-studio.workspace.json` (stored in `<knowledge_dir>/workspace-gates.json`, never auto-creating `project-profile.md`, zero DB migration): default-`ON` quality gates (`srp_gate`, `commit_parity_gate`, `lsp_diagnostic_gate`, `verification_gate`). Security and integrity invariants—including Auth/Scope/Delegation `D44`, Workspace Isolation `D21`, Path/Symlink Guard, `QuiesceGate`, `publish_atomic`, `syntax_preflight`, Secret Redaction, Mandatory Commit Comment (`commit_comment_required`), and Path-Scoped Auto `git commit` (`auto_git_commit`)—are permanently hard-locked (`D56`). No MCP tool can disable gates (`knowledge.write` cannot overwrite `workspace-gates.json`, `raw-assets-config.json`, or `project-profile.md`); every Control Plane update requires CSRF, writes `workspace.gates_updated` (`before -> after`) to `audit_log`, surfaces a warning banner when any primary gate is `OFF`, and reports active/disabled gates in `initialize.instructions` and `workflow.status`.",
              ],
            },
          ],
        },
        {
          id: "worker-bug-escalation",
          heading: "Worker Bug Requests & 1-Minute Emergency Escalation",
          blocks: [
            {
              type: "p",
              text: "Workers without `ticket_create_delegated` can still report real blockers via `ticket.request` (`ticket_type: \"bugfix\"`). Normal requests notify the Lead Planner for review, while `urgency: \"emergency\"` (capped at 5 active per session) automatically escalates to `emergency` state after **60 seconds** if unreviewed—pausing `blocked_ticket_id` so the reporting worker can fix the bug immediately without self-locking.",
            },
          ],
        },
      ],
    },
    {
      slug: "authentication-and-oauth",
      category: "Security",
      title: "Multi-Auth, Scopes, OAuth 2.1 + PKCE & MFA",
      lead: "Protect both local and public MCP endpoints with layered Bearer tokens, built-in OAuth 2.1 + PKCE S256, 24-hour Single Sessions, TOTP MFA, and Policy DSL rules.",
      readTime: 7,
      updated: "2026-12-15",
      tags: ["auth", "bearer", "oauth", "pkce", "scopes", "mfa", "policy-dsl"],
      sections: [
        {
          id: "multi-auth-applies-to",
          heading: "Multi-Auth (+ Add Auth) & Context Routing",
          blocks: [
            {
              type: "p",
              text: "Instead of forcing a single global auth mode, each workspace and proxy instance supports multiple simultaneous authentication methods (`+ Add Auth`), each scoped by `Applies To` (`all`, `local_only`, or `public_only`):",
            },
            {
              type: "table",
              headers: ["Method", "Token Format", "Allowed Contexts", "Key Properties"],
              rows: [
                [
                  "Bearer API Tokens",
                  "mcs_<prefix>_<secret>",
                  "all, local_only, public_only",
                  "Stored as SHA-256 + pepper hash; show-once plaintext; default 365-day expiry; instant revoke & rotate.",
                ],
                [
                  "OAuth 2.1 / OIDC Provider",
                  "3-segment JWT (RS256/ES256)",
                  "all, local_only, public_only",
                  "Built-in Authorization Server + RFC 9728 Protected Resource Metadata + mandatory PKCE S256.",
                ],
                [
                  "No Auth (Loopback Only)",
                  "None",
                  "local_only (enforced)",
                  "Strictly rejected on public/tunneled requests (`422 public_requires_auth`).",
                ],
              ],
            },
          ],
        },
        {
          id: "official-scopes",
          heading: "Least-Privilege Scope Matrix",
          blocks: [
            {
              type: "p",
              text: "Every API token and OAuth grant carries an explicit allowlist of scopes checked before a request ever enters the tool queue:",
            },
            {
              type: "table",
              headers: ["Scope", "Permitted Operations"],
              rows: [
                ["tools:read", "Read-only inspection (`file.read`, `file.list`, `code.grep`, `symbol.list/find/references`, `workflow.status`, `cmd.list/status`) and read-only upstream tools."],
                ["virtual:write", "Virtual buffer & AST mutations (`buffer.*`, `symbol.replace/insert/rename/delete/transform`, `virtual.merge`). Inherits `tools:read`."],
                ["tickets:read / tickets:write", "Inspect task board & plans (`tickets:read`) vs claim, transition, request, or promote tickets (`tickets:write`)."],
                ["knowledges:read / knowledges:write", "Read `.knowledges/` & memories (`knowledges:read`) vs scaffold or write docs/memories (`knowledges:write` + session delegation)."],
                ["tools:job & cmd:<alias>", "Execute background commands (`job.start`, `cmd.exec`, `cmd.kill`, `session.run_probe`) and in-memory outbound web tools (`web.fetch`, `web.crawl`). Requires matching `cmd:<alias>` scope for workspace commands."],
                ["git:read / git:write / gh:read / gh:write", "Structured Git status/diff/commit/push, GitHub Actions/PR tools, and `agent_support.create_issue` bot issue reporting with destructive-flag blocks."],
                ["proxy:write", "Invoke non-read-only tools on connected upstream MCP servers."],
              ],
            },
          ],
        },
        {
          id: "oauth-single-session",
          heading: "OAuth 2.1 Consent, Single Session (24h) & Refresh",
          blocks: [
            {
              type: "p",
              text: "Cloud AI connectors such as Gemini Web or Claude frequently reconnect across turns. On the OAuth consent screen (`#view-consent`), operators can enable **Single session** and **Remember in SQLite**:",
            },
            {
              type: "ul",
              items: [
                "**24-Hour Session Continuity:** A `single_session` grant binds all reconnects from that client to one canonical `mcp_session_id` with a 24-hour TTL, preserving ticket ownership and session delegations.",
                "**5-Hour Active Refresh:** While work is active (claimed tickets, running operations, or active jobs/commands), the session TTL extends every 5 hours. Idle disconnected sessions expire cleanly after 24 hours and automatically reopen abandoned tickets.",
                "**Atomic Refresh Rotation:** Refresh tokens rotate in a single SQLite transaction with a short grace window for parallel retries and full family revocation on replay attacks.",
              ],
            },
          ],
        },
        {
          id: "mfa-and-policy-dsl",
          heading: "Operator TOTP MFA & Workspace Policy DSL",
          blocks: [
            {
              type: "p",
              text: "Operators can enroll a 6-digit TOTP authenticator app plus one-time recovery codes under **Global Settings -> Account & Security** (recoverable locally via `mcp-studio --reset-mfa`). Inside each workspace, **Policy DSL** rules allow fine-grained allow/deny policies matching `agent_id`, `session_source`, `tool`, `path`, `branch`, or UTC time windows.",
            },
          ],
        },
      ],
    },
    {
      slug: "standalone-proxy-hub",
      category: "Gateway",
      title: "Standalone MCP Proxy Hub (#proxy-hub)",
      lead: "Expose external local or remote MCP servers (such as Serena or Tessel MCP) through dedicated reverse proxy listeners with encrypted header injection and optional Edge Auth.",
      readTime: 6,
      updated: "2026-12-16",
      tags: ["proxy-hub", "reverse-proxy", "serena", "ssrf", "passthrough", "edge-auth", "coordinated", "agent-support"],
      sections: [
        {
          id: "why-standalone-proxy",
          heading: "Transparent Reverse Proxy Architecture",
          blocks: [
            {
              type: "p",
              text: "Unlike workspace upstream aggregation (which prefixes tool names as `<upstream>.<tool>`), each instance in **MCP Proxy** (`#proxy-hub`) is a standalone transparent gateway. It forwards HTTP Streamable (`POST/GET/DELETE /mcp`) and HTTP+SSE (`/sse`) traffic directly to your target MCP server while preserving original `serverInfo`, capabilities, and tool schemas.",
            },
            {
              type: "ul",
              items: [
                "**Multi-Instance Isolation:** Run separate proxy listeners for Serena, Tessel MCP, or remote SaaS MCP endpoints—each with its own port, tunnel hostname, CORS policy, request trace inspector, and auth rules.",
                "**Loopback Target Support with SSRF Guard:** Enable **Allow localhost target** to proxy local MCP servers (`http://127.0.0.1:<port>/mcp`). Even when loopback targets are allowed, the SSRF guard always blocks link-local/cloud metadata addresses (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`) and strips sensitive headers across cross-origin redirects.",
              ],
            },
          ],
        },
        {
          id: "forwarded-headers-and-auth",
          heading: "AEAD Forwarded Headers & Passthrough vs. Edge Auth",
          blocks: [
            {
              type: "p",
              text: "In **Tab 3 — Target MCP & Headers**, you can configure custom headers injected into every upstream request (for example `X-API-Key` or upstream `Authorization`). Sensitive values are encrypted with XChaCha20-Poly1305 AEAD in `secrets` and masked in the UI.",
            },
            {
              type: "table",
              headers: ["Edge Auth Mode", "Inbound Client Token", "Upstream Authorization Header"],
              rows: [
                [
                  "Passthrough (Default)",
                  "Not validated by proxy edge.",
                  "Forwarded intact to the target MCP server unless overridden by an injected header.",
                ],
                [
                  "Edge Bearer / OAuth 2.1",
                  "Validated at proxy edge (`401` + RFC 9728 metadata if invalid).",
                  "Client `Authorization` header is stripped before forwarding so edge credentials never leak upstream.",
                ],
              ],
            },
            {
              type: "callout",
              variant: "warning",
              text: "When exposing a `passthrough` proxy over a public tunnel, MCP Studio requires explicit confirmation (`confirm_target_handles_auth`) so an unauthenticated local MCP server cannot be exposed accidentally.",
            },
          ],
        },
        {
          id: "proxy-mcp-mode-coordinated",
          heading: "MCP Mode: Transparent vs. Coordinated MCP",
          blocks: [
            {
              type: "p",
              text: "In **Proxy & Target -> Upstream Target**, each standalone proxy chooses an **MCP Mode** (`mcp_mode`):",
            },
            {
              type: "table",
              headers: ["MCP Mode", "JSON-RPC Handling", "Public Exposure Guard"],
              rows: [
                [
                  "`transparent` (Forward Only — Default)",
                  "Forwards all HTTP/SSE and JSON-RPC traffic untouched to `target_url` with zero MCP payload inspection.",
                  "Allows Edge Auth (`bearer`/`oauth`) or `passthrough` with `confirm_target_handles_auth`.",
                ],
                [
                  "`coordinated` (Drive / Coordinated MCP)",
                  "Merges local `agent_support.create_issue` into upstream `tools/list` (JSON and Streamable SSE) and executes `tools/call` for `agent_support.create_issue` locally without forwarding to `target_url`. All other tools, `initialize`, and SSE streams pass through unchanged.",
                  "Strictly requires Edge Auth (`bearer` or `oauth`) with public `passthrough` disabled (`confirm_target_handles_auth` cannot bypass Edge Auth).",
                ],
              ],
            },
            {
              type: "ul",
              items: [
                "**Scope Separation:** In `coordinated` mode, Edge Bearer tokens (`mcs_*`) and OAuth 2.1 JWTs must hold `gh:write` or `agent_support:write` to see or invoke `agent_support.create_issue`; tokens without that scope continue forwarding all upstream MCP tools normally.",
                "**Explicit Repo & Per-Proxy Isolation:** Coordinated `agent_support.create_issue` calls require an explicit `repo` (`owner/repo`) matching `allowed_repos`, enforce an isolated rate limit per `proxy:{proxy_id}`, append proxy attribution metadata, and record secret-free audit logs.",
              ],
            },
          ],
        },
      ],
    },
    {
      slug: "cloudflare-remote-tunnel",
      category: "Networking",
      title: "Cloudflare Remote Tunnel Sync, Guards & CORS",
      lead: "Provision Cloudflare Tunnel ingress rules and Zone DNS CNAME records directly from the Dashboard with least-privilege token verification and anti-wipe/anti-hijack guards.",
      readTime: 8,
      updated: "2026-12-19",
      tags: ["cloudflare", "tunnel", "dns", "cname", "cors", "anti-wipe", "security"],
      sections: [
        {
          id: "cloudflare-token-policy",
          heading: "Least-Privilege Cloudflare API Token Policy",
          blocks: [
            {
              type: "p",
              text: "MCP Studio communicates directly with `https://api.cloudflare.com/client/v4` to manage remotely-managed tunnels (`config_src == \"cloudflare\"`) and `CNAME` records. Before saving or using any Cloudflare API token, MCP Studio runs active verification plus negative capability probes:",
            },
            {
              type: "table",
              headers: ["Permission Scope", "Requirement", "Reason"],
              rows: [
                ["Account -> Cloudflare Tunnel -> Edit", "Required", "Read and update `cfd_tunnel/{tunnel_id}/configurations` ingress rules."],
                ["Zone -> Zone -> Read", "Required", "List authorized active domains (`GET /zones?status=active`) for the domain dropdown."],
                ["Zone -> DNS -> Edit", "Required", "Create, update, and delete owned `CNAME` records (`<tunnel_id>.cfargotunnel.com`)."],
                ["User API Tokens / Account IAM / Workers", "Forbidden (422)", "Rejected with `422 overprivileged_api_token` and never stored in SQLite."],
              ],
            },
          ],
        },
        {
          id: "anti-wipe-and-anti-hijack",
          heading: "Four Anti-Wipe & Anti-Hijack Safeguards",
          blocks: [
            {
              type: "p",
              text: "A single Cloudflare Tunnel often routes traffic for multiple applications on your server. MCP Studio enforces four structural safeguards so syncing or deleting a workspace/proxy never disrupts sibling applications:",
            },
            {
              type: "ol",
              items: [
                "**Strict DNS Ownership Tagging (No Auto-Adopt):** Every DNS `CNAME` created by MCP Studio carries `comment: \"managed-by:mcp-studio:<owner_type>:<owner_id>\"` (`<= 100` chars). Existing DNS records or ingress hostnames without this exact owner tag—including manual CNAMEs pointing to the same tunnel—are classified as `external` and rejected with `409 external_resource_protected`.",
                "**Anti-Wipe Config Guard (`ensure_tunnel_config_safe_to_mutate`):** Before sending `PUT .../configurations`, MCP Studio verifies that `GET .../configurations` returned a valid `config.ingress` array whenever existing routes are expected. If Cloudflare returns `config: null` or an unreadable payload, mutation aborts with `409 tunnel_config_unreadable`.",
                "**Safe Shared-Ingress Merge:** Updates only the target hostname's ingress rule in-place while preserving all sibling hostnames, path-scoped rules, top-level settings (such as `warp-routing`), and the mandatory trailing `{ \"service\": \"http_status:404\" }` catch-all.",
                "**Strict DNS-Verified Cleanup Gate:** When deleting a proxy or cleaning orphaned routes, `PUT .../configurations` to remove the ingress rule runs **only** after the owned DNS `CNAME` record is positively verified and deleted (`dns_action == \"deleted\"`).",
              ],
            },
          ],
        },
        {
          id: "subdomain-loopback-and-cors",
          heading: "Subdomain Allowlist, Loopback Lock & Per-Workspace CORS",
          blocks: [
            {
              type: "p",
              text: "Public hostnames are composed strictly as `[single-label subdomain] . [authorized zone]` (blocking root apex `@`, wildcards `*`, multi-level dots, and infrastructure labels such as `www`, `mail`, `smtp`, `ns1`–`ns4`). Clicking **Save Remote Settings** or **Sync to Cloudflare Now** automatically propagates `[subdomain].[domain]` to **Hostname Settings** (no need to re-enter it manually) and runs DNS resolution + `/health` verification (`POST .../tunnel/cloudflare/sync` returns `data.verify`). Local origin targets are locked at both the API and SQLite `CHECK` layers to loopback (`127.0.0.1`, `localhost`, `::1`).",
            },
            {
              type: "callout",
              variant: "tip",
              text: "Set CORS mode to `auto` on your workspace or proxy so browser-based MCP clients on your configured public domain automatically receive `Access-Control-Allow-Origin`, `Vary: Origin`, and exposed `Mcp-Session-Id` headers without opening wildcard origins.",
            },
          ],
        },
        {
          id: "standalone-tunnel-hosts",
          heading: "Global Menu: Standalone Tunnel Host (`#tunnel-hosts`)",
          blocks: [
            {
              type: "p",
              text: "Use the global **Tunnel Host** menu in the sidebar to publish local loopback services without attaching them to a workspace or proxy instance. Every entry reuses the shared global Cloudflare credentials, requires an explicit manual `origin_port` (`1..=65535`), keeps `origin_host` locked to loopback (`127.0.0.1`, `localhost`, `::1`, `[::1]`), and tags its DNS `CNAME` record with `comment: \"managed-by:mcp-studio:tunnel_host:<id>\"`.",
            },
            {
              type: "ul",
              items: [
                "**Filtered Route Inventory:** Defaults to **Tunnel Host only** (`?scope=tunnel_host`). Switch the dropdown to **All (MCP Studio managed)** (`?scope=all_managed`) to inspect Tunnel Host, Workspace, and Proxy routes together without showing external DNS/ingress records.",
                "**Orphan Cleanup & Verified Delete:** Deleting a Tunnel Host or clicking **Check Orphans** removes the ingress rule only after verifying and deleting its owned DNS `CNAME` record (`dns_action == \"deleted\"`).",
                "**Cross-Menu Ownership:** Workspace and Proxy Hub route inventories recognize Tunnel Host entries as `MCP Studio (Tunnel Host: <label>)` and reject subdomain collisions with `409 external_resource_protected`.",
              ],
            },
          ],
        },
      ],
    },
    {
      slug: "agent-support-github-app",
      category: "Agent Workflow",
      title: "Agent Support Bot & GitHub Issue Reporting (GitHub App)",
      lead: "Let connected MCP agents file GitHub issues on allowlisted repositories under a dedicated bot identity (<app-slug>[bot]) using agent_support.create_issue instead of personal user tokens.",
      readTime: 5,
      updated: "2026-12-16",
      tags: ["agent-support", "github-app", "create_issue", "bot", "gh:write", "audit"],
      sections: [
        {
          id: "agent-support-overview",
          heading: "Why Use a GitHub App Bot Identity",
          blocks: [
            {
              type: "p",
              text: "When AI coding agents encounter upstream bugs or operational blockers, `agent_support.create_issue` files GitHub issues under your configured GitHub App installation (`<app-slug>[bot]`) rather than a personal developer account. MCP Studio signs short-lived `RS256` JWTs (`<= 10 min`), exchanges them for cached Installation Access Tokens, and keeps the `.pem` private key AEAD-encrypted (`XChaCha20-Poly1305`) at rest.",
            },
            {
              type: "callout",
              variant: "tip",
              text: "Configure the GitHub App once in **Global Settings -> Agent Support Bot** (`#settings`) so every workspace can share the same allowlisted bot integration without storing GitHub keys inside project files.",
            },
          ],
        },
        {
          id: "github-app-installation-setup",
          heading: "GitHub App Installation Setup & Dashboard Configuration",
          blocks: [
            {
              type: "ol",
              items: [
                "**Create the GitHub App:** In GitHub, open **Settings -> Developer settings -> GitHub Apps -> New GitHub App** and grant **Repository permissions -> Issues: Read & write** (`Metadata: Read-only` is selected automatically).",
                "**Generate Private Key (.pem):** Under **Private keys**, click **Generate a private key** to download the `.pem` file and record the **App ID**.",
                "**Install on Target Repositories:** Click **Install App**, select **Only select repositories** (recommended), choose the target repositories, and copy the numeric **Installation ID** from the installation URL (`/settings/installations/<id>`).",
                "**Save in MCP Studio:** Open **Global Settings -> Agent Support Bot**, enable the tool, enter **App ID**, **Installation ID**, paste the **Private Key (.pem)**, list **Allowed Repositories** (`owner/repo`), optionally set **Default Labels**, and click **Save Agent Support**.",
                "**Verify Connection:** Click **Test Connection** to confirm the bot login (`<app-slug>[bot]`), installation account, `issues:write` permission, and token issuance succeed before granting agents `gh:write`.",
              ],
            },
            {
              type: "callout",
              variant: "warning",
              text: "The stored `.pem` private key is write-only: Control Plane responses (`GET /api/control/agent-support`) return only `has_private_key` and a masked label (`•••••••• (PEM configured)`), never plaintext or ciphertext key bytes.",
            },
          ],
        },
        {
          id: "agent-support-create-issue-tool",
          heading: "MCP Tool Reference: `agent_support.create_issue`",
          blocks: [
            {
              type: "p",
              text: "Callers on a Workspace `/mcp` endpoint must authenticate with a workspace Bearer token or OAuth 2.1 grant that includes the `gh:write` scope and must have `agent_support.create_issue` allowed by workspace tool policy. On a **Standalone Proxy Hub** instance set to **MCP Mode: Coordinated MCP** (`mcp_mode: \"coordinated\"`), callers need `gh:write` or `agent_support:write` (or loopback dev passthrough) and must always pass an explicit `repo`.",
            },
            {
              type: "table",
              headers: ["Parameter", "Type", "Required", "Description & Constraints"],
              rows: [
                ["`agent_name`", "string", "Yes", "Reporting AI agent name (e.g. `Antigravity`). Single line, no control characters, max 100 chars."],
                ["`agent_model`", "string", "Yes", "Reporting model identifier (e.g. `Gemini 4 Hydrogen`). Single line, no control characters, max 120 chars."],
                ["`title`", "string", "Yes", "Concise single-line GitHub issue title. No control characters, max 256 chars."],
                ["`body`", "string", "Yes", "Markdown issue description (max 32 KiB). Structured attribution metadata is appended automatically."],
                ["`repo`", "string", "No", "Target `owner/repo`. Defaults to the active workspace `git remote get-url origin` if omitted; must be in `allowed_repos`."],
                ["`labels`", "string[]", "No", "Optional extra GitHub labels merged case-insensitively with `default_labels` (max 20 labels, 50 bytes each)."],
                ["`session_id`", "string | null", "No", "Persistent MCP session UUID (if using session-bound requests)."],
              ],
            },
            {
              type: "code",
              lang: "json",
              code: "{\n  \"jsonrpc\": \"2.0\",\n  \"id\": 1,\n  \"method\": \"tools/call\",\n  \"params\": {\n    \"name\": \"agent_support.create_issue\",\n    \"arguments\": {\n      \"agent_name\": \"Antigravity\",\n      \"agent_model\": \"Gemini 4 Hydrogen\",\n      \"repo\": \"five-zombie/mcp-stio\",\n      \"title\": \"Fix SSE reconnect backoff on tunnel timeout\",\n      \"body\": \"## Summary\\nObserved stalled reconnect after 30s idle window.\\n\\n## Reproduction\\n1. Start workspace tunnel...\",\n      \"labels\": [\"bug\", \"tunnel\"]\n    }\n  }\n}",
            },
            {
              type: "p",
              text: "On success, the tool returns `{ repo, issue_number, html_url, author_login, labels }`, where `author_login` reflects `<app-slug>[bot]`.",
            },
          ],
        },
        {
          id: "agent-support-guardrails",
          heading: "Security Guardrails, Rate Limits & Attribution",
          blocks: [
            {
              type: "ul",
              items: [
                "**Strict Repository Allowlist:** Requests targeting any repository outside `allowed_repos` (or workspaces with an empty allowlist) fail immediately with `repo_not_allowed`.",
                "**Per-Workspace Rate Limit:** Capped at **10 issues per 5-minute sliding window** per workspace (`rate_limited` with `retry_after_ms`) to prevent runaway loops.",
                "**Automatic Attribution Footer:** MCP Studio appends a structured metadata section (`Agent Name`, `Agent Model`, `Workspace`, and UTC `Timestamp`) to every issue body.",
                "**Secret-Free Audit Trail:** Both successful (`agent_support.create_issue`) and failed (`agent_support.create_issue.failed`) calls are logged to the audit table without tokens or private keys.",
              ],
            },
          ],
        },
      ],
    },
    {
      slug: "commands-resources-and-ops",
      category: "Operations",
      title: "Workspace Commands, Resource Governor & Operations",
      lead: "Run curated project services safely, cap RAM usage at 75%–80% with graceful degradation, inspect live SSE traces, and back up or replicate instance state.",
      readTime: 6,
      updated: "2026-12-15",
      tags: ["commands", "resource-governor", "memory", "prometheus", "webhooks", "backup"],
      sections: [
        {
          id: "workspace-commands",
          heading: "Dashboard-Curated Workspace Commands (cmd.*)",
          blocks: [
            {
              type: "p",
              text: "Arbitrary shell binaries (`sh`, `bash`, `rm`, `git`) are blocked in `job.start`. Instead, operators register named commands (`service` or `oneshot`) per workspace in the **Commands** tab—such as `dev`, `test`, or `clippy`—and grant agents scoped access via `tools:job` + `cmd:<alias>`.",
            },
            {
              type: "ul",
              items: [
                "**Process-Group Isolation:** Each command runs in its own OS process group (`pgid`) with sensitive environment variables stripped and a bounded `32 KiB` `VecDeque` output ring buffer. Calling `cmd.kill` terminates the entire child process tree cleanly so ports are never left orphaned.",
                "**Auto-Start at Boot:** Commands marked `auto_start` and `enabled` start automatically alongside their workspace listener.",
              ],
            },
          ],
        },
        {
          id: "adaptive-resource-governor",
          heading: "Adaptive Resource Governor (75%–80% RAM Ceiling)",
          blocks: [
            {
              type: "p",
              text: "MCP Studio continuously samples `/proc/meminfo` (`MemAvailable`), Linux PSI (`/proc/pressure/{memory,cpu}`), `/proc/self/statm`, and cgroup v2 limits to enforce a **75% soft ceiling** and **80% hard ceiling** of effective available RAM while guaranteeing non-zero survival floors (`>= 32 MiB` RAM, `>= 2` interactive workers).",
            },
            {
              type: "table",
              headers: ["Pressure Tier", "Trigger Condition", "Cooperative Shedding Actions"],
              rows: [
                ["L0 — Normal", "RAM < 75% soft ceiling & low PSI", "Full worker concurrency, normal SQLite cache (`8 MiB`), full trace & read caching."],
                ["L1 — Tight", "RAM >= 75% or mild memory/CPU pressure", "Evicts expired/cold HTTP traces, read cache entries, and idle workspace summary cache."],
                ["L2 — Contention", "Sustained pressure approaching 80% hard cap", "Evicts cold virtual buffers to SSD delta journals, runs `PRAGMA shrink_memory`, and scales down background workers."],
                ["L3 — Survival Floor", "At or above 80% hard ceiling", "Reserves 15% floor capacity for release/commit paths (`buffer.commit`, `ticket.release`, `cmd.kill`) and returns `503` + `Retry-After` on heavy allocations."],
              ],
            },
          ],
        },
        {
          id: "srp-by-default-gate",
          heading: "SRP-by-Default Enforcement Gate (FR-18)",
          blocks: [
            {
              type: "p",
              text: "MCP Studio enforces Single Responsibility Principle (SRP) and reuse-first discipline natively in Rust via tree-sitter AST analysis across 6 languages (Rust, TypeScript/TSX, JavaScript, Python, Go, GDScript) with zero SQLite migrations. Configure `workspace.gates.srp_gate` (`srp_gate_mode`) per workspace in **Workspace Settings** or `mcp-studio.workspace.json` (`balanced` default, `strict`, `warn`, `off`).",
            },
            {
              type: "ul",
              items: [
                "**Upstream (`ticket.create`):** Blocks generic grab-bag files (`utils.*`, `helpers.*`, `misc.*`, `common.*`, `shared.*`), evaluates blast-radius vs `effort_estimate` and multi-verb scope, and proactively returns `reuse_candidates` from `workspace_symbols`.",
                "**Midstream (`buffer.patch` / `symbol.insert` / `symbol.replace`):** Piggybacks non-blocking `srp_hints` including AST duplicate warnings, flag-parameter growth, and non-test production `srp_file_size_advisory` (`soft_warn = 600`, `hard_warn = 1,000`, legacy ratchet `+50`).",
                "**Downstream (`buffer.commit`):** Reuses syntax-preflight AST trees and a workspace-isolated, `ResourceGovernor`-aware bounded LRU fingerprint cache to enforce `srp_exact_duplicate`, `srp_same_name_duplicate`, and diff-only ratchet `srp_god_function`. Scoped `srp_waivers` require concrete technical reasons (`>= 20` chars, `>= 3` technical tokens), are audited in `audit_log` (`srp.waiver_applied`), and appear as badges in the Ticket Diff Inspector.",
                "**Emergency SRP Split (`FR-18.10`):** Workers without `ticket.create` can request `ticket.request(ticket_type=\"refactor\")` linked to `blocked_ticket_id`, surfacing an `SRP Split` badge and `Blocks: <ticket_id>` relation in the Task Board and Diff Inspector.",
              ],
            },
          ],
        },
        {
          id: "versioning-and-self-update",
          heading: "Versioning, 3-Tier Breaking Changes & CLI Self-Update (FR-20)",
          blocks: [
            {
              type: "p",
              text: "MCP Studio derives versions directly from Git Tags and public GitHub Releases (`five-zombie/mcp-stio`) with no static manifest file in Git. Operators can inspect versions, multi-hop diffs, and breaking-change tiers from both **Global Settings -> Updates & Versions** (backed by a 15-minute bounded in-memory cache) and the `mcp-studio update` CLI command.",
            },
            {
              type: "table",
              headers: ["Tier", "Release Body Marker (Line 1)", "Default SemVer Rule", "CLI Gate & Data Protection"],
              rows: [
                ["`safe`", "`<!-- mcp-studio-update: safe -->`", "Patch (`0.2.5 -> 0.2.6` or `1.2 -> 1.3`)", "Proceeds after SHA-256 verify & `--help` smoke test; saves `mcp-studio.prev`."],
                ["`minor-breaking`", "`<!-- mcp-studio-update: minor-breaking -->`", "Minor on `0.x` (`0.2.x -> 0.3.x`)", "Halts with exit `10`; creates WAL-safe `data_dir/backups/pre-update-*.db` snapshot; requires `--allow-minor-breaking`."],
                ["`major-breaking`", "`<!-- mcp-studio-update: major-breaking -->`", "Major (`1.x -> 2.x`)", "Hard block with exit `10` even with `--yes`; override (`--allow-major-breaking`) archives `data_dir.bak-<old>`."],
              ],
            },
            {
              type: "code",
              lang: "bash",
              code: "# List non-draft releases (default limit 10, valid range 1..=100)\nmcp-studio update --list --limit 20 --page 1\n\n# Inspect commit diff, accumulated strictest tier & merged Migration Notes\nmcp-studio update --diff-to v0.3.0 --files\n\n# Self-update with checksum verification, smoke test & rollback backup\nmcp-studio update --version v0.3.0 --allow-minor-breaking\n\n# Roll back to mcp-studio.prev\nmcp-studio update --rollback",
            },
          ],
        },
        {
          id: "observability-backup-replication",
          heading: "Live Telemetry, Webhooks, Backup & Replication",
          blocks: [
            {
              type: "code",
              lang: "bash",
              code: "# Create an encrypted backup bundle (database + config, separate from master.key)\nmcp-studio --backup /var/backups/mcp-studio-2026-12-15.bundle\n\n# Export encrypted cross-machine replication delta\nmcp-studio --replication-export /tmp/studio-sync.delta\n\n# Inspect headless TUI status snapshot over SSH\nmcp-studio --status",
            },
            {
              type: "p",
              text: "Real-time logs, deferred HTTP request traces (with automatic secret redaction), Prometheus metrics (`/api/v1/metrics/prometheus`), and HMAC-SHA256 signed webhooks (`workspace.error`, `ticket.frozen`, `ticket.emergency`, `quota.exceeded`) are available directly under **Observability** and **Global Settings**.",
            },
          ],
        },
      ],
    },
  ],
};
