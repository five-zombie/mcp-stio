Got it. We'll add operational metrics and transparent analytics directly into that vision document so that the **MCP Studio Code** server is not only smart at agent management, but also has sharp *observability* (telemetry)—considering how important *metrics tracking* is for debugging multi-agent systems.

Below is the updated markdown file **`mcp-studio-code-vision.md`** with the addition of **Tools Usage by Count**, **Execution Queue**, and other important telemetry metrics:

```markdown
# MCP Studio Code: Vision, Goals, & Architectural Blueprint

This document captures the full intent, aspirations, and architectural blueprint for the development of **MCP Studio Code**—a built-in MCP server ecosystem designed for parallel multi-agent AI collaboration on the same project with high efficiency and zero conflict.

---

## 1. Core Vision & Unique Differentiators
*   **Multi-Agent Swarm Collaboration:** Enables multiple AI agents (from different platforms/clients) to "swarm" a single project at the same time without stepping on or overwriting one another's work.
*   **Built-in Architecture (Zero External Proxy Dependencies):** Integrates all authentication, ticket management, and virtual editor needs directly into the server core runtime, without relying on external sidecar proxies such as `mcp-auth-proxy`.
*   **Efficient by Default:** Conserves token usage and system resources through semantic context separation, minimal payloads, and tight memory management.
*   **Built with Rust:** The core runtime is implemented in Rust for memory safety without a garbage collector, zero-cost abstractions, and deterministic native performance.
*   **knl-view First (Optional if Installed):** mcp-studio does not embed or duplicate `knl-view`'s graph engine. When `knl-view` is installed in the environment, mcp-studio prioritizes `knl-view` first for symbol/graph queries and `.knowledges/` graph synchronization—leveraging its mature DAG graph and native `.knowledges/` integration; if `knl-view` is not installed, mcp-studio runs independently with built-in `tree-sitter` and direct `.knowledges/` file operations.

---

## 2. Core Features & Architecture Design

### A. MCP Tickets (Distributed Agent Task Board)
*   **Native State Machine:** A task queue system based on local SQLite/Key-Value storage inside the MCP server.
*   **Atomic Task Claiming:** Agents call a tool to claim a ticket atomically (`SELECT ... FOR UPDATE`), preventing two agents from working on the same task.
*   **Dependency & Scope Locking:** Tickets are linked to file/module boundaries, ensuring agents only focus on and have access to the code areas they are responsible for.

### B. Virtual Editor & File-Splitting (Zero-Conflict Editing)
*   **AST-Aware Slicing:** Large files are not split crudely by line, but by logical or AST (Abstract Syntax Tree) structure such as functions, structs, or modules.
*   **In-Memory Ephemeral Buffers:** When an agent edits a piece of code, changes happen in an isolated RAM-based virtual buffer, not by writing directly to the physical file on disk.
*   **Smart AST Stitcher (Merge Engine):** 
    *   If agents work on different AST blocks, changes are merged automatically (concat) into the main trunk atomically.
    *   If there is a collision in the same block, the server rejects the commit and asks the agent to *re-base* using a delta diff.

### C. Built-in Authentication & Multi-Tenant Routing
*   **Native Token Verifier:** Bearer Token (JWT/PASETO) validation directly during the initial SSE/HTTP MCP handshake.
*   **Scoped Permissions per Agent:** Mapping token claims directly to the agent ID and the ticket it holds, ensuring function/file-level access security.

### D. Ephemeral Copy-on-Write (CoW) Virtual Branching & Pre-flight
*   **Virtual Branching:** Ultra-lightweight memory-based branches per agent ticket for code experiments. If they fail, they are *dropped* in milliseconds without leaving garbage in the physical repo.
*   **In-Memory Sandboxed Linting:** Fast syntax/compiler checks run automatically as soon as an agent commits to the virtual buffer, ensuring only clean code enters the main project.

### E. Programming Language & Runtime: Rust
*   **Rust as the Core Language:** All server components—from the ticket state machine and virtual editor to the AST merge engine—are written in Rust to produce a lightweight, fast, memory-safe native binary.
*   **Deterministic Memory Management:** Uses Rust's ownership model and per-ticket buffer arenas so memory lifecycles are explicit, allowing virtual buffers to be discarded instantly without garbage collector overhead.
*   **Fearless Deterministic Concurrency:** Uses `tokio` async tasks, threads, and safe synchronization primitives to serve many agents in parallel with stable latency.
*   **Native Ecosystem & C ABI Interop:** Integrates directly with mature native bindings such as SQLite (`rusqlite`), `tree-sitter` AST parsers, `axum`, `rmcp`, and RustCrypto without a heavy FFI layer.

### F. MCP Tool Call Queue & Scheduler
*   **Centralized Queue:** Every MCP tool call enters a single queue before execution, so no tool runs outside the scheduler's control.
*   **Concurrency & Fairness:** Global and per-agent parallel limits, with fair scheduling (round-robin/weighted) so a single agent cannot monopolize workers.
*   **Priority & Backpressure:** Critical operations (`claim_ticket`, `commit_virtual_buffer`) are prioritized; when the queue is full, the server applies backpressure/explicit rejection instead of silently dropping requests.
*   **Lifecycle & Timeout:** Statuses `queued → running → done | failed | timeout | cancelled`, with per-tool deadlines and cancellation support.
*   **Idempotency & Ordering:** Every call carries an idempotency key; file mutations run in order through a single commit path so there are no races.
*   **Failure Isolation:** A single tool failure does not bring down the queue; limited retries and a per-tool circuit breaker are used.

---

## 3. Telemetry, Observability, & Analytics (Built-in Metrics)
To monitor swarm agent performance in *real time* and detect agents stuck in *infinite loops* or going off-target, MCP Studio includes a built-in metrics module:

### A. Tools Usage by Count (`mcp_metrics_tools`)
*   **Call Frequency Tracking:** Records statistics on how many times each MCP tool is called (for example: `read_file`, `commit_virtual_buffer`, `claim_ticket`) globally and per `agent_id`.
*   **Bottleneck Identification:** Helps detect whether a particular agent is repeatedly calling the same read tool too often (an indication of context exhaustion or hallucination).

### B. Execution Queue & Latency Tracking (`mcp_metrics_queue`)
*   **Real-time Queue State:** Monitors task queue status (`pending`, `running`, `waiting_merge`, `failed`).
*   **Execution Time Profiling:** Measures execution duration for each *pre-flight check*, *AST stitcher* wait time, and per-agent response latency.

### C. Agent Activity & Conflict Hotspots (`mcp_metrics_conflicts`)
*   **Collision Rate:** Tracks how often two agents try to edit the same AST block or file at the same time.
*   **Token & Delta Efficiency:** Records the average patch (diff) size sent by agents to measure bandwidth and token efficiency.

### D. Tool Call Queue Telemetry (`mcp_metrics_toolqueue`)
*   **Queue Depth & Wait Time:** Queue length and wait time per tool and per `agent_id`.
*   **Throughput & Saturation:** Number of tools completed per second, worker utilization, and the longest queue wait as a bottleneck indicator.
*   **Failure Breakdown:** The ratio of `failed`, `timeout`, `cancelled` statuses, and retry counts per tool, so a stuck queue is visible before it becomes a global failure.

---

## 4. Good Intentions & Long-Term Impact
1.  **Eliminating the AI Coding Bottleneck:** Solves the classic problem where AI agents often damage each other's files because they work sequentially or contend for whole files.
2.  **Maximum Token Efficiency:** Cuts LLM token waste by sending only the AST fragments relevant to the active ticket (Smart Semantic Router).
3.  **A New Standard for Agentic Collaboration:** Creates an autonomous software engineering work environment that is clean, structured, transparent, and ready for both production-scale and indie projects (such as engine and game development).

---

## 5. Symbol Integration: Optional knl-view + Tree-sitter Fallback

**Architectural decision:** mcp-studio **does not embed knl-view** and **does not maintain knl-view graph features**. Tracing, module trace, PRD, decisions, roasted, change-decision, AnchorDB, and SQLite are not in scope for mcp-studio—that remains knl-view's domain when it is used. What mcp-studio needs is only **symbol information** to support code understanding and AST-aware slicing.

### A. Two Symbol Sources

*   **knl-view first when installed:** When `knl-view` is detected in the environment (`PATH` or configured endpoint), mcp-studio prioritizes `knl-view` first for symbol/dependency queries and `.knowledges/` graph sync (`knl-view sources sync`), taking advantage of its mature graph engine and `.knowledges/` integration. No fork, no vendoring, no build dependency.
*   **Tree-sitter as a standalone fallback:** If `knl-view` is not available or cannot be reached, mcp-studio continues to run fully by extracting symbols itself via tree-sitter (Rust grammar first, other languages loaded on demand).
*   **Thin adapter:** Both sources are accessed through a single internal `symbolSource` interface with two implementations—`knlview` and `treesitter`—so MCP tools and other callers do not need to know the source.

### B. Boundaries

*   Tree-sitter output is only for internal session needs: symbol definitions, positions/ranges, and AST boundaries—not graph persistence, not a replacement for knl-view.
*   There is no hard failure when knl-view is absent; a fallback is always available.
*   No Node.js runtime, no mandatory external binary, and no new database schema for symbols are added.
*   knl-view availability is *best-effort*: if its results are incomplete, mcp-studio uses the tree-sitter fallback for symbols that are not covered.

---

## 6. Agent Interface & Configuration

The configuration surface for agent interaction and tool usage limits. These values become direct inputs to the **Tool Call Queue** (2F) and **Tool Call Queue Telemetry** (3D).

| Key | Value / Default | Function |
| --- | --- | --- |
| `agent_interface` | `REPL` | Agent interface mode; `REPL` as the interactive default. |
| `agent_logs` | enabled | Records agent activity and tool calls for audit/debug. |
| `line_ending` | `native` | Line-ending convention when writing files: `lf`, `crlf`, or `native`. |
| `trace_lsp_communication` | `false` | Traces LSP traffic; opt-in because it is expensive and noisy. |
| `trusted_dir_projects` | list | Trusted project directories for write/execute operations. |
| `ignored_paths` | list | Paths excluded from scanning, indexing, and symbol tracing. |
| `registered_external_tool` | list | External tools that are registered and may be called by the scheduler. |
| `symbol_info_budget` | limit | Maximum symbol information budget sent per query. |
| `default_max_tool_answer_chars` | limit | Default limit for tool answer length so context does not bloat. |
| `mcp_timeout` | duration | Default MCP call timeout before it is considered `timeout`. |

*   **Safe by default:** `trace_lsp_communication` defaults to `false`, and only `trusted_dir_projects` may receive mutation operations.
*   **Context-efficient:** `symbol_info_budget` and `default_max_tool_answer_chars` limit output upstream, before it enters the queue and telemetry.

---

## 7. Core Capability Requirements

This list states product requirements independently—it is not a copy of code, configuration, or third-party documentation. The focus is on the most impactful capabilities.

1.  **Symbol-based editing:** Changes are directed at symbol units (functions, structs, methods), not line numbers. This includes replacing a symbol's body and inserting code before/after it.
2.  **Reference-based safety:** Before rename or delete, the system checks all references. Destructive operations are rejected if the symbol is still in use.
3.  **Operation composition in a single request:** Multiple steps can be executed at once, and only the final result enters the agent's context. This reduces the number of tool calls and queue load.
4.  **Progressive disclosure and output limiting:** The list of capabilities is available up front; details are fetched as needed. Symbol information size and tool answer length are limited so context stays lean.
5.  **Project memory:** Human-readable Markdown notes, with project and global scope, cross-note references that remain consistent, and a one-time per-project onboarding step to record structure, build, and tests.

---

## 8. Potential as an MCP Proxy/Gateway

MCP Studio has the potential to become a **single entry point** for multiple MCP servers, so clients do not need to know the topology behind it. This is different from the *zero external proxy dependency* principle: mcp-studio does not require an external proxy, but it can act as that gateway itself.

*   **Aggregation & routing:** Combines multiple upstream MCP servers into a single endpoint, with routing based on agent, tenant, ticket, or scope.
*   **Edge auth & policy:** Token verification, tool allowlist/denylist, scope restrictions, and secret redaction before requests are forwarded upstream.
*   **Traffic control:** Uses the Tool Call Queue for rate limiting, priority, fairness, backpressure, and quotas per agent and per upstream.
*   **Centralized observability:** Metrics, logs, and audit trails per upstream—latency, error rate, retries, and tool call volume.
*   **Resilience:** Timeouts, limited retries, circuit breaker, health checks, and failover/fallback across upstreams.
*   **Protocol compatibility:** Bridges stdio, SSE, and HTTP/streamable, while normalizing tool schemas and namespaces.
*   **Efficiency & isolation:** Safe caching for read-only calls, idempotency to prevent double effects, and access limits per upstream/agent.

---

## 9. Multi-Port, Multi-Project

A single mcp-studio instance can open **more than one port**, each bound to a different project and identity.

*   **Multiple listeners in one process:** Each listener has its own `port`, `host`, and `project path`; the default remains a single listener for compatibility.
*   **Per-listener configuration:** Title/branding, auth token and scope, upstream list, queue limits, symbol backend, and `ignored_paths` are configured separately per listener.
*   **State isolation:** Queue, metrics, memory, virtual buffers, and trusted directories per listener do not leak into one another.
*   **Clear identity:** The root/health endpoint displays the title and active project, so clients know which project they are connected to.
*   **Independent lifecycle:** Start/stop/reload per listener; port conflicts are detected and can fall back to a free port.
*   **Operational:** Health checks, logs, and audit per listener; the dashboard can display all listeners along with their status.

---

## 10. GUI & Dashboard

*   **Local web dashboard:** The main GUI is a web app served directly by the Rust server. Assets are embedded into the binary, so there is no Node.js runtime and no CDN.
*   **Lightweight frontend:** HTML/CSS/JS with lightweight components (vanilla/Web Components or Preact). The build happens at compile time; the final result is static assets.
*   **Live updates:** Metrics, queue, and logs are updated via SSE, with polling as a fallback.
*   **Core pages:** Queue & tool calls, telemetry, logs, listeners/projects, configuration, and upstream status.
*   **Optional TUI:** For headless/SSH environments without a browser.
*   **Optional desktop:** A webview wrapper if a native app is ever needed, without changing the server core.

```
