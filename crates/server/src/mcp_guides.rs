//! Built-in MCP tool JSON Schemas, Prompts (callable workflow skills), and Resources
//! (readable runbooks) so any connected AI coding agent immediately knows:
//! 1. Exact parameter schemas for every tool (`tools/list` `inputSchema`).
//! 2. How to create valid tickets (`ticket.create`) and sprint/milestone plans (`plan.create`).
//! 3. Session roles (`lead_planner` vs `worker`), when to start immediately, and when to wait.
//! 4. The complete end-to-end coding lifecycle (when coding is forbidden vs allowed, and the
//!    exact virtual editor loop from `ticket.claim` to `buffer.commit` and `ticket.update(done)`).

use serde_json::{Value, json};

pub struct PromptSpec {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub body: &'static str,
}

pub struct ResourceSpec {
    pub uri: &'static str,
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub mime_type: &'static str,
    pub text: &'static str,
}

pub const PROMPTS: &[PromptSpec] = &[
    PromptSpec {
        name: "mcp-studio-workflow",
        title: "MCP Studio: End-to-End Workflow & Coding Lifecycle",
        description: "Complete step-by-step skill covering session handshake, role detection (Lead Planner vs Worker), when to wait vs start, <knowledge_dir>/ docs, Plan/Ticket creation, and safe AST coding.",
        body: "# MCP Studio End-to-End Agent Workflow & Coding Skill\n\n\
Follow this exact sequence every time you connect to an MCP Studio workspace:\n\n\
## Tool Invocation Format (Grouped Mode & `tools.schema`)\n\
- By default (`tool_list_mode = \"grouped\"`), `tools/list` publishes **11 domain group tools** (`group.workflow`, `group.plans`, `group.tickets`, `group.files`, `group.editor`, `group.symbols`, `group.knowledge`, `group.assets`, `group.jobs`, `group.git`, `group.github`) plus standalone `batch.exec`, `tools.schema`, and conditional `group.upstream`.\n\
- Invoke any tool through its owning group using `action` (canonical tool name) + `arguments` + `session_id`:\n\
  `{\"name\": \"group.workflow\", \"arguments\": {\"session_id\": null, \"action\": \"workflow.status\", \"arguments\": {}}}`\n\
- Need exact field names or enums before calling? Call `tools.schema` on demand with `{\"session_id\": \"<uuid>\", \"tool\": \"ticket.create\"}` or `{\"session_id\": \"<uuid>\", \"group\": \"editor\"}`.\n\
- Direct canonical calls and `batch.exec` `steps[].name` continue to use canonical tool names (never nest `group.*` inside `group.*` or `batch.exec`).\n\n\
## Phase 1 — Handshake & Role Orientation (Mandatory First Step)\n\
1. **Claim/reuse your session:** Pass `\"session_id\": null` ONLY on your very first `tools/call`. Save the returned `session_id` UUID and pass that exact UUID on every subsequent tool call. Optionally call `session.alias` (e.g. `{\"alias\": \"Planner\"}` or `{\"alias\": \"Coder-1\"}`) so the operator sees your name in the Dashboard.\n\
2. **Call `workflow.status` immediately:** Inspect `session_role`, `current_stage`, `tickets.ready_to_claim`, and `next_recommended_action`.\n\
   - **`session_role.role == \"lead_planner\"` (`can_manage_tickets: true`):** You are delegated in the Dashboard to create/validate/promote Plans (`plan.*`) and create/freeze/delete Tickets (`ticket.create`, `ticket.freeze`, `ticket.delete`).\n\
   - **`session_role.role == \"worker\"` (`can_manage_tickets: false`):** You are a coding/execution worker. You CANNOT create, delete, or freeze tickets/plans.\n\
   - **LSP sidecar execution (`session_role.can_exec_lsp`):** Only sessions delegated with **Delegate LSP** in Dashboard -> Connected Sessions may execute LSP (`lsp_exec_delegated == true`); otherwise LSP execution is denied (`lsp_not_delegated`).\n\n\
## Phase 2 — Decide: Start Immediately vs Wait\n\
- **If `tickets.requested` is non-empty and `session_role.role == \"lead_planner\"`:** Inspect via `ticket.read` and review with `ticket.approve_request` or `ticket.reject_request` first.\n\
- **Else if `tickets.my_priority` is non-empty:** Call `ticket.claim` on your approved/emergency bugfix ticket immediately.\n\
- **Else if `session_role.my_active_tickets` is non-empty:** You already own an active ticket. Jump directly to **Phase 4 (Coding Loop)** on that ticket.\n\
- **Else if `tickets.ready_to_claim` is non-empty:** Call `ticket.claim` on an unblocked open ticket immediately, then proceed to **Phase 4 (Coding Loop)**.\n\
- **Else if `session_role.role == \"worker\"` (`can_manage_tickets == false`):**\n\
  - **WAIT — DO NOT GUESS OR CALL `ticket.create` / `plan.create` (it will return 403 `ticket_create_not_delegated`).**\n\
  - If you discover a real bug outside active ticket scope, submit `ticket.request` (`bugfix`, `reason`, `knowledge_refs`, `files`, `urgency: \"normal\" | \"emergency\"`).\n\
  - Poll `workflow.status` or `ticket.list` every ~15 seconds until the Lead Planner or Operator creates/promotes tickets into `ready_to_claim` (or ask the operator to click **Delegate ticket.create** for your session in Dashboard -> Connected Sessions).\n\
- **Else (`session_role.role == \"lead_planner\"`):**\n\
  - Automatic profiling (`profile_onboarding`) applies ONLY to **greenfield** workspaces, and the user may always decline/skip via `profile.skip`.\n\
  - For **brownfield** workspaces, tickets remain mandatory: audit the existing codebase / follow the user's prompt, write `<knowledge_dir>/` docs first (`docs/` for general/technical docs, `features/{feature_name}_prd.md`, `features/{feature_name}_plan.md`, and `<knowledge_dir>/roadmap.md`), then create tickets.\n\
  - If `knowledge.tier1_ready == false` (`bootstrap_knowledge` stage): write `<knowledge_dir>/` docs first via `knowledge.scaffold` / `knowledge.write` (requires `can_write_knowledge: true` in Dashboard).\n\
  - Once `<knowledge_dir>/` docs exist (`planning` stage): create a Plan (`plan.create` -> `plan.validate` -> `plan.promote`) for >= 2 tickets, or `ticket.create` for 1 isolated task.\n\n\
## Phase 3 — How to Create Valid Tickets & Plans (Lead Planner Only)\n\
- **Never create tickets before relevant `<knowledge_dir>/` documentation exists.**\n\
- `<knowledge_dir>/` structure rules: `docs/` (general/technical docs), `features/{feature_name}_prd.md` (per-feature PRD), `features/{feature_name}_plan.md` (per-feature plan), `<knowledge_dir>/roadmap.md` (global roadmap referencing `features/`).\n\
- Every `ticket.create` MUST include:\n\
  1. `title`: clear, concise task summary.\n\
  2. `ticket_type`: `\"feature\"` | `\"refactor\"` | `\"bugfix\"` | `\"cleanup\"`.\n\
  3. `knowledge_refs`: non-empty array of existing `<knowledge_dir>/...` relative paths (e.g. `[\"<knowledge_dir>/features/auth_prd.md\", \"<knowledge_dir>/docs/architecture.md\"]`).\n\
  4. `files`: non-empty array of target objects `{\"op\": \"create\" | \"update\" | \"delete\", \"path\": \"src/...\", \"symbol\": \"optional_symbol\"}`. Never put `<knowledge_dir>/` paths in `files`.\n\
- For multi-ticket work (>= 2 tickets or dependent tasks): use `plan.create` -> `plan.validate` -> `plan.promote` so all tickets and `depends_on` edges are created atomically.\n\n\
## Phase 4 — When Coding Starts & The Exact Coding Loop (Strictly Enforced)\n\
**CRITICAL RULE: NEVER edit or create source files before claiming a ticket (`ticket.claim`).**\n\
Coding starts ONLY after `ticket.claim` succeeds for your `session_id`:\n\
1. **Claim:** `ticket.claim({\"session_id\": \"<uuid>\", \"ticket_id\": \"<id>\"})` (atomically locks your manifest `files` / `symbol`s).\n\
2. **Mark In-Progress:** `ticket.update({\"session_id\": \"<uuid>\", \"ticket_id\": \"<id>\", \"state\": \"in_progress\"})`.\n\
3. **Open Virtual Buffer:** `buffer.open({\"session_id\": \"<uuid>\", \"ticket_id\": \"<id>\", \"path\": \"<file-from-manifest>\", \"expires_in_ms\": 120000})` (`expires_in_ms` is optional, default 600000 ms / max 1800000 ms = 30 minutes, auto-renews on active tool calls).\n\
4. **Edit via AST or Patch:**\n\
   - Prefer AST tools on Rust symbols: `symbol.replace`, `symbol.insert`, `symbol.rename`, `symbol.delete` (or byte-range `buffer.patch`).\n\
   - Use `buffer.preview` to verify materialized code before committing.\n\
5. **Check Contracts & Notices:** Call `ticket.check({\"session_id\": \"<uuid>\"})` to ensure no upstream contract references are stale and no operator notes are pending.\n\
6. **Commit Atomically to Disk:** Call `buffer.commit({\"session_id\": \"<uuid>\", \"ticket_id\": \"<id>\"})` (runs syntax preflight, normalizes line endings, writes atomically to disk, and releases file/symbol locks).\n\
7. **Complete Ticket:** Transition `ticket.update(..., \"state\": \"review\")` and then `ticket.update(..., \"state\": \"done\")` (or run verification tests first via `job.start` / `job.wait`).\n",
    },
    PromptSpec {
        name: "mcp-studio-ticket-rules",
        title: "MCP Studio: Ticket & Plan Creation Rules",
        description: "Exact JSON format, required fields, validation rules, and delegation requirements for ticket.create and plan.create.",
        body: "# MCP Studio Ticket & Plan Creation Rules\n\n\
## 1. Prerequisites\n\
1. Your session MUST have `ticket.create` delegation enabled in Dashboard -> Workspace -> **Connected Sessions** (`session_role.can_manage_tickets == true`).\n\
2. Relevant specification documents MUST already exist under `<knowledge_dir>/` (check with `workflow.status` or `knowledge.list`).\n\n\
## 2. When to Use `plan.create` vs `ticket.create` (via `group.plans` / `group.tickets`)\n\
- In grouped mode, call `plan.*` via `group.plans` and `ticket.*` via `group.tickets` (`{\"session_id\": \"<uuid>\", \"action\": \"ticket.create\", \"arguments\": {...}}`). Call `tools.schema({\"group\": \"tickets\"})` if you need exact parameter schemas.\n\\
- **2 or more tickets / sprint / milestone / dependent tasks:** Use `plan.create` -> `plan.validate` -> `plan.promote`.\n\
- **1 isolated bugfix or cleanup on an already-documented feature:** Use `ticket.create` directly.\n\
- **If `tickets.ready_to_claim` already has matching open tickets:** Do NOT create duplicates — call `ticket.claim` instead.\n\n\
## 3. Exact `ticket.create` Payload Rules\n\
```json\n\
{\n\
  \"session_id\": \"<your-session-uuid>\",\n\
  \"title\": \"Implement JWT token validation middleware\",\n\
  \"description\": \"Validate Bearer JWT signature and exp claim before routing.\",\n\
  \"ticket_type\": \"feature\",\n\
  \"knowledge_refs\": [\"<knowledge_dir>/features/auth.md\"],\n\
  \"files\": [\n\
    { \"op\": \"create\", \"path\": \"src/auth/jwt.rs\" },\n\
    { \"op\": \"update\", \"path\": \"src/router.rs\", \"symbol\": \"build_router\" }\n\
  ],\n\
  \"depends_on\": []\n\
}\n\
```\n\
- `knowledge_refs` (REQUIRED, >= 1 item): Must start with `<knowledge_dir>/`, contain no `..`, and point to an existing file on disk.\n\
- `files` (REQUIRED, >= 1 item):\n\
  - `op`: `\"create\"` (file must NOT exist on disk yet; omit `symbol`), `\"update\"` (file must exist on disk or be created by a `depends_on` ticket; optional Rust `symbol`), or `\"delete\"` (file must exist on disk; no dangling Rust `mod`/`use` references outside this ticket).\n\
  - `path`: Relative to workspace project root. **Forbidden:** paths inside `<knowledge_dir>/` (use `knowledge.write` instead).\n\
  - `symbol` (optional): Rust item name (`fn`, `struct`, `enum`, `trait`, `mod`). Locking at symbol granularity allows another agent to edit a different symbol in the same file concurrently!\n\n\
## 4. Worker Bug Requests (`ticket.request`) & Lead Review (`D40`)\n\
- Workers without `ticket_create_delegated` may file bugfixes via `ticket.request` (`reason`, `knowledge_refs`, `files`, optional `evidence`/`blocked_ticket_id`, `urgency: \"normal\" | \"emergency\"`).\n\
- `normal` requests have no per-session cap and wait for Lead review (`ticket.approve_request` / `ticket.reject_request`).\n\
- `emergency` requests are capped at **5 active per `created_by_session_id`** and auto-escalate to `emergency` after **3 minutes (`180_000 ms`)** if unreviewed (calling `ticket.review_request` moves it to `under_review` and stops the timer while evaluating).\n\
- `ticket.approve_request` handles `requested`, `under_review`, and `emergency` tickets; creator-owned and `emergency` tickets stay bound to `created_by_session_id` unless `open_to_others=true` or Lead calls `ticket.release_ownership`.\n",
    },
    PromptSpec {
        name: "mcp-studio-coding-loop",
        title: "MCP Studio: Safe Virtual Editor Coding Playbook",
        description: "Step-by-step rules for when coding is permitted and how to edit, verify, and commit code safely without conflicts.",
        body: "# MCP Studio Coding Lifecycle & Virtual Editor Playbook\n\n\
## 1. Hard Gate: When Coding Begins\n\
- **FORBIDDEN before `ticket.claim`:** You may read files/symbols (`symbol.list`, `symbol.find`, `symbol.references`, `knowledge.read`) at any time, but you CANNOT open buffers or mutate code until you have claimed a ticket (`ticket.claim`).\n\
- **ALLOWED immediately after `ticket.claim`:** Once a ticket is claimed by your `session_id` (state `claimed`, `in_progress`, or `unfinished`), coding is unlocked for the exact `files` / `symbol` entries declared in that ticket's manifest.\n\n\
## 2. Step-by-Step Coding Loop\n\
- In grouped mode, invoke `ticket.*` through `group.tickets`, `buffer.*`/`virtual.merge` through `group.editor`, and `symbol.*` through `group.symbols` (`{\"session_id\": \"<uuid>\", \"action\": \"<tool>\", \"arguments\": {...}}`). Use `tools.schema` to inspect exact fields on demand.\n\\
1. `ticket.claim` -> claims the ticket and eagerly locks its manifest `files`/`symbol`s.\n\
2. `ticket.update` (`state: \"in_progress\"`) -> signals to the Dashboard and other agents that active coding has started.\n\
3. `buffer.open` (`ticket_id`, `path`, optional `expires_in_ms`) -> opens an isolated RAM+journal virtual buffer (default 10 min, max 30 min / `1800000` ms); active tool calls automatically renew your lease.\n\
4. Edit code in virtual memory (nothing touches disk yet):\n\
   - `symbol.replace` / `symbol.insert` / `symbol.rename` / `symbol.delete` for AST-safe Rust edits.\n\
   - `buffer.patch` for exact byte-range edits on any text/code file.\n\
   - Optional: `buffer.branch` -> experiment -> `buffer.branch_promote` or `buffer.branch_drop`.\n\
   - `buffer.preview` to inspect the full materialized file.\n\
5. `ticket.check` -> verifies that no referenced symbol contracts (`ticket_refs`) became stale and checks pending notices.\n\
6. `buffer.commit` -> runs syntax preflight, atomically writes all changes (and any `op: \"delete\"` files) to disk, and releases `ticket_locks`.\n\
7. `ticket.update` (`state: \"review\"`) -> `ticket.update` (`state: \"done\"`).\n\n\
## 3. Handling Interruptions\n\
- **`_operator_notes` in tool responses:** An operator sent an early-action note from the Dashboard. Call `ticket.read` immediately to acknowledge and read the guidance before your next edit or commit.\n\
- **`stale_reference` on commit:** Another ticket updated a symbol contract you depend on. Call `ticket.read` on the upstream ticket, update your buffer to match the new contract, and pass updated `base_versions` to `buffer.commit`.\n",
    },
    PromptSpec {
        name: "mcp-studio-worker-sync",
        title: "MCP Studio: Worker Session Coordination & Waiting Rules",
        description: "How a non-delegated worker session coordinates with a Lead Planner, when to wait, and when to start coding.",
        body: "# MCP Studio Worker Coordination & Waiting Rules\n\n\
1. **Check your role via `workflow.status`:**\n\
   - Look at `session_role.role` and `session_role.can_manage_tickets`.\n\
   - If `can_manage_tickets == false`, you are a **Worker** session.\n\
2. **When to WAIT:**\n\
   - If `session_role.my_active_tickets` is empty AND `tickets.ready_to_claim` is empty:\n\
     - **Wait** (do NOT call `ticket.create`, `ticket.delete`, `ticket.freeze`, or `plan.*` — those require Dashboard delegation and will return `403 ticket_create_not_delegated`).\n\
     - If you encounter a concrete bug blocking work outside your active ticket scope, submit `ticket.request` (`reason`, `knowledge_refs`, `files`, `urgency: \"normal\" | \"emergency\"`; `emergency` max 5 active/session with 1-minute Lead review timeout).\n\
     - Poll `workflow.status` (or `ticket.list`) every ~15 seconds until tickets appear in `tickets.ready_to_claim` or `tickets.my_priority`.\n\
     - If no planner session is active, inform the user/operator that your `session_id` needs **Delegate ticket.create** enabled in Dashboard -> Workspace -> **Connected Sessions**.\n\
3. **When to START:**\n\
   - As soon as `tickets.my_priority` or `tickets.ready_to_claim` contains an unblocked ticket, call `ticket.claim`, transition to `in_progress`, and execute the Virtual Editor coding loop (`buffer.open` -> `symbol.*`/`buffer.patch` -> `ticket.check` -> `buffer.commit` -> `ticket.update(review)` -> `ticket.update(done)`).\n",
    },
    PromptSpec {
        name: "mcp-studio-profile-onboarding",
        title: "MCP Studio: 7-Step User & Project Profile Onboarding",
        description: "Structured 7-step English interview (greenfield vs brownfield aware) to capture Global User Profile (SQLite) and Tier 0 <knowledge_dir>/project-profile.md constitution, audit cadence, skills, and DoD.",
        body: "# MCP Studio User & Project Profile Onboarding (7-Step Interview)\n\n\
First call `profile.get` to inspect `project_mode` (`greenfield` vs `brownfield`), `user_profile_skipped`, `profiling_skipped`, and what is already set. Automatic profiling applies ONLY to **greenfield** projects, and planning/knowledge tools are **hard-blocked** until profiling is completed OR the user explicitly confirms skipping.\n\n\
## Mandatory Gatekeeper Rules (Do NOT Skip Silently & Do NOT Bulk-Dump Questions)\n\
1. **Ask ONE question at a time.** Never dump all profile fields into a single form-like message.\n\
1b. **Never pre-fill from external memory or assumptions.** Even if you have external memory or instructions about the user from outside MCP Studio, do NOT present a pre-filled draft profile before interviewing the user. Ask one question per turn first, and only present the summary draft after completing the interview.\n\
2. **Act as a critical gatekeeper.** If an answer is vague, generic, or contradicts an earlier preference (e.g. wanting fast shipping while demanding heavy abstractions, or choosing `execute_first` while asking to approve every file edit), challenge it with a concrete scenario and clarify the trade-off BEFORE moving to the next question.\n\
3. **Summarize & confirm before saving.** Present the distilled profile in plain language + structured values, ask the user to confirm, and only then call `profile.set_user` / `profile.set_project`.\n\
4. **Explicit confirmation is REQUIRED to skip.** Never call `profile.skip` on your own. If the user asks to skip (e.g. \"Could we skip user profiling?\"), reply explicitly:\n\
   > \"Yes, you can. Please press **'yes, skip user-profiling'** or type `yes, skip user-profiling` to confirm skipping your profiling.\"\n\
   Only AFTER the user confirms with that exact phrase, call `profile.skip(scope=\"user\", confirmation=\"yes, skip user-profiling\")` (or `\"yes, skip project-profiling\"` for `scope=\"project\"`, `\"yes, skip profiling\"` for `scope=\"all\"`).\n\n\
## Layer 1 — Global User Profile (AI-Led Interview -> SQLite via `profile.set_user`)\n\
If `user_profile` is null and `user_profile_skipped` is false, interview the user **one question per turn** to establish:\n\
- **Q1 (Role & Context):** What is your day-to-day role (`solo_dev` | `tech_lead` | `team_engineer` | `founder` | `learner`) and engineering depth (`engineering_maturity`)?\n\
- **Q2 (Autonomy & Decision Boundaries):** How should AI collaborate (`execute_first` | `ask_on_architecture` | `strict_gate`)? Probe with a real trade-off example if ambiguous.\n\
- **Q3 (Trade-off Bias & Pushback):** When speed vs. purity collide (`tradeoff_bias`), which wins, and how strongly should AI push back (`pushback_level`, `communication_style`)?\n\
- **Q4 (Hard Pet Peeves / Negative Constraints):** What AI habits do you hate and want strictly forbidden (`negative_constraints`)?\n\
Confirm the summary with the user, then save via `profile.set_user`.\n\n\
## Layer 2 — Project Profile & Constitution (80% Alignment Gate -> `profile.set_project`)\n\
**Hard Gate:** `profile.set_project` REQUIRES `user_confirmed: true` AND `confidence_score >= 80` (at least 80% shared definition alignment between AI and user). Do NOT call `profile.set_project` until the user explicitly confirms the draft.\n\n\
### Mode A — Fresh Project (`project_mode == \"greenfield\"`): MANDATORY Initial Profiling\n\
Initial project profiling CANNOT be skipped on fresh projects. Interview the user **one question at a time** as a gatekeeper:\n\
1. **Vision & Core Flow:** \"What are you building, and how do you picture the core workflow working from start to finish?\"\n\
2. **Value Now vs. Future Potential:** \"What does a successful v1 look like, and what future expansions do you want to keep the door open for—without building them yet?\"\n\
3. **Hard Constraints & Non-Goals:** \"Are there any hard constraints or things explicitly out of scope (e.g., single binary, offline-first, specific stack)?\"\n\
4. **Idea Optimization & Structure Proposal (AI-led checkpoint):** Challenge vague scope or over-engineering and propose simpler alternatives before locking.\n\
5. **Stack Familiarity & Principles Constitution:** Confirm stack familiarity and priority-ordered engineering principles (`KISS`, `YAGNI`, `SRP`, etc.).\n\
6. **Audit Cadence & Audit Skills (`{default_audit_skills_repo}`):** Pick cadence (`every_change` | `every_n_turns` | `per_feature` | `per_release`) and optional audit skills.\n\
7. **Definition of Done (DoD):** Pick `prototype`, `strict_dev`, or `custom` checklist.\n\
Present the complete draft, ask the user to confirm accuracy and fill any gaps, then call `profile.set_project(..., user_confirmed=true, confidence_score=<80..100>)`.\n\n\
### Mode B — Existing Project (`project_mode == \"brownfield\"`): Study -> Ask Permission -> Verify & Confirm\n\
1. **Study `<knowledge_dir>/` first (if present):** Call `knowledge.list` and `knowledge.read` to extract existing architecture, conventions, and goals.\n\
2. **Ask explicit permission to study source code:** Before deep-scanning source files, ask the user for permission to inspect the codebase (`file.list`, `file.read`, `code.grep`, `symbol.*`) to ensure the project profile is accurate.\n\
3. **Draft + Gap Check BEFORE writing:** Present the inferred draft project profile to the user, explicitly ask **whether the profiling is accurate**, AND **ask about every item that is missing or unclear** (e.g. lifecycle phase, stack familiarity, principles, audit cadence, DoD, non-goals).\n\
4. **80% Alignment Gate:** Clarify gaps one question at a time until shared definition confidence is `>= 80%` and the user confirms, then call `profile.set_project(..., user_confirmed=true, confidence_score=<80..100>)`.\n",
    },
];

pub const RESOURCES: &[ResourceSpec] = &[
    ResourceSpec {
        uri: "mcp-studio://profile/active",
        name: "active-profile",
        title: "Active User & Project Profile Constitution",
        description: "Live combined Global User Profile (SQLite), Project Profile (<knowledge_dir>/project-profile.md), compact constitution digest, and audit_due status for this workspace.",
        mime_type: "application/json",
        text: "{\"note\": \"Read via workspace MCP endpoint for live profile state.\"}",
    },
    ResourceSpec {
        uri: "mcp-studio://skills/workflow-and-coding",
        name: "workflow-and-coding",
        title: "End-to-End Multi-Agent Workflow & Coding Lifecycle",
        description: "Complete guide from session handshake and role check to ticket creation, virtual editing, and commit.",
        mime_type: "text/markdown",
        text: PROMPTS[0].body,
    },
    ResourceSpec {
        uri: "mcp-studio://skills/ticket-creation-rules",
        name: "ticket-creation-rules",
        title: "Ticket & Plan Creation Contract",
        description: "Required fields, files manifest syntax, knowledge_refs validation, and delegation rules.",
        mime_type: "text/markdown",
        text: PROMPTS[1].body,
    },
    ResourceSpec {
        uri: "mcp-studio://skills/coding-lifecycle",
        name: "coding-lifecycle",
        title: "Safe Virtual Editor Coding Playbook",
        description: "When coding is allowed to start, buffer TTL rules, AST symbol editing, and atomic commit.",
        mime_type: "text/markdown",
        text: PROMPTS[2].body,
    },
    ResourceSpec {
        uri: "mcp-studio://skills/session-roles-and-waiting",
        name: "session-roles-and-waiting",
        title: "Session Roles (Lead Planner vs Worker) & Waiting Rules",
        description: "How to tell whether your session should plan/create tickets, claim work, or wait for tickets.",
        mime_type: "text/markdown",
        text: PROMPTS[3].body,
    },
];

pub fn prompts_list_json() -> Value {
    json!({
        "prompts": PROMPTS.iter().map(|p| json!({
            "name": p.name,
            "title": p.title,
            "description": p.description,
            "arguments": [
                {
                    "name": "context",
                    "description": "Optional current task or question to tailor the workflow guidance.",
                    "required": false
                }
            ]
        })).collect::<Vec<_>>()
    })
}

pub fn prompt_get_json(name: &str, arguments: Option<&Value>) -> Result<Value, String> {
    let Some(spec) = PROMPTS.iter().find(|p| p.name == name) else {
        return Err(format!("unknown prompt '{name}'"));
    };
    let extra = arguments
        .and_then(|a| a.get("context"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let rendered_body = spec.body.replace(
        "{default_audit_skills_repo}",
        mcp_studio_core::profile::DEFAULT_AUDIT_SKILLS_REPO,
    );
    let text = match extra {
        Some(ctx) => format!("{rendered_body}\n\n---\nCurrent context: {ctx}"),
        None => rendered_body,
    };
    Ok(json!({
        "description": spec.description,
        "messages": [
            {
                "role": "user",
                "content": {
                    "type": "text",
                    "text": text
                }
            }
        ]
    }))
}

pub fn resources_list_json() -> Value {
    json!({
        "resources": RESOURCES.iter().map(|r| json!({
            "uri": r.uri,
            "name": r.name,
            "title": r.title,
            "description": r.description,
            "mimeType": r.mime_type,
        })).collect::<Vec<_>>()
    })
}

pub fn resource_read_json(uri: &str) -> Result<Value, String> {
    let Some(spec) = RESOURCES.iter().find(|r| r.uri == uri) else {
        return Err(format!("unknown resource '{uri}'"));
    };
    Ok(json!({
        "contents": [
            {
                "uri": spec.uri,
                "mimeType": spec.mime_type,
                "text": spec.text,
            }
        ]
    }))
}

fn schema_with(
    session_prop: Value,
    extra_props: Vec<(&str, Value)>,
    extra_required: &[&str],
) -> Value {
    let mut props = serde_json::Map::new();
    props.insert("session_id".to_string(), session_prop);
    for (k, v) in extra_props {
        props.insert(k.to_string(), v);
    }
    let mut req: Vec<Value> = vec![json!("session_id")];
    for r in extra_required {
        req.push(json!(r));
    }
    json!({
        "type": "object",
        "properties": Value::Object(props),
        "required": req,
        "additionalProperties": true
    })
}

fn file_target_item_schema() -> Value {
    json!({
        "type": "object",
        "description": "Target file/symbol mutation entry. Paths under <knowledge_dir>/ are forbidden (use knowledge.* tools).",
        "properties": {
            "op": {
                "type": "string",
                "enum": ["create", "update", "delete"],
                "description": "'create' (new file, must not exist on disk), 'update' (existing file or created by upstream depends_on ticket), or 'delete' (remove file on commit)."
            },
            "path": {
                "type": "string",
                "description": "Relative path from workspace project_dir (e.g. 'src/auth/jwt.rs')."
            },
            "symbol": {
                "type": "string",
                "description": "Optional Rust symbol name (fn, struct, enum, trait, mod) for granular symbol-level locking and parallel editing."
            }
        },
        "required": ["op", "path"]
    })
}

/// Complete JSON Schema for every built-in MCP tool so AI agents never have to guess parameters.
pub fn tool_input_schema(tool: &str, session_prop: Value) -> Value {
    let s = |desc: &str| json!({ "type": "string", "description": desc });
    let i = |desc: &str| json!({ "type": "integer", "description": desc });
    let b = |desc: &str| json!({ "type": "boolean", "description": desc });
    let str_arr =
        |desc: &str| json!({ "type": "array", "items": { "type": "string" }, "description": desc });

    match tool {
        "workflow.status" => schema_with(session_prop, vec![], &[]),
        "profile.get" => schema_with(
            session_prop,
            vec![(
                "stack",
                s(
                    "Optional stack hint (e.g. 'rust', 'typescript', 'godot') to tailor offline-safe audit skill recommendations.",
                ),
            )],
            &[],
        ),
        "profile.set_user" => schema_with(
            session_prop,
            vec![
                (
                    "role",
                    s("User role (e.g. solo_dev, tech_lead, team_engineer, founder, learner)."),
                ),
                (
                    "engineering_maturity",
                    s("Overall software engineering maturity, independent of this repo's stack."),
                ),
                (
                    "autonomy_level",
                    json!({ "type": "string", "enum": ["execute_first", "ask_on_architecture", "strict_gate"], "description": "How autonomously AI agents should act." }),
                ),
                (
                    "tradeoff_bias",
                    s(
                        "Decision bias when principles collide (e.g. pragmatic_value_first, exhaustive_hardening).",
                    ),
                ),
                (
                    "communication_style",
                    s("Preferred response style (e.g. concise_direct, analytical)."),
                ),
                (
                    "pushback_level",
                    s(
                        "How strongly AI should challenge over-engineering or risky designs (e.g. sparring_partner, compliant).",
                    ),
                ),
                (
                    "negative_constraints",
                    str_arr("Explicit list of behaviors AI agents must avoid."),
                ),
            ],
            &[],
        ),
        "profile.set_project" => schema_with(
            session_prop,
            vec![
                (
                    "project_type",
                    s("Project type (e.g. backend_service, cli, game, library, web_app)."),
                ),
                (
                    "phase",
                    json!({ "type": "string", "enum": ["prototype", "dev", "production"], "description": "Current project lifecycle phase." }),
                ),
                (
                    "stack_familiarity",
                    s("User's familiarity with this specific project's stack."),
                ),
                (
                    "principles",
                    str_arr(
                        "Selected engineering principles in priority order (e.g. ['KISS', 'YAGNI', 'SRP']).",
                    ),
                ),
                (
                    "audit_cadence",
                    json!({ "type": "string", "enum": ["every_change", "every_n_turns", "per_feature", "per_release"], "description": "Server-tracked audit cadence." }),
                ),
                (
                    "audit_every_n",
                    i("Threshold N when audit_cadence is 'every_n_turns' (1..=100)."),
                ),
                (
                    "audit_skills_source",
                    s(&format!(
                        "Audit skill catalog URL (default {}), 'local', or 'none'.",
                        mcp_studio_core::profile::DEFAULT_AUDIT_SKILLS_REPO
                    )),
                ),
                (
                    "audit_skills",
                    str_arr(
                        "Selected audit skill names to record in skills-lock.json (offline-safe).",
                    ),
                ),
                (
                    "install_audit_skills",
                    b(
                        "If true (default when audit_skills is non-empty), sync selected skills offline-safe into skills-lock.json.",
                    ),
                ),
                (
                    "dod_preset",
                    json!({ "type": "string", "enum": ["prototype", "strict_dev", "custom"], "description": "Definition of Done baseline preset." }),
                ),
                (
                    "dod_items",
                    str_arr("Explicit Definition of Done checklist items."),
                ),
                ("vision", s("Project vision and core workflow summary.")),
                ("v1_target", s("What a successful v1 looks like.")),
                (
                    "future_potential",
                    s("Future expansions to keep the door open for without building now."),
                ),
                (
                    "hard_constraints",
                    str_arr("Non-negotiable technical or product constraints."),
                ),
                ("non_goals", str_arr("Explicit out-of-scope items.")),
                (
                    "project_constraints",
                    str_arr("Additional repo-specific negative rules."),
                ),
                (
                    "user_confirmed",
                    b(
                        "REQUIRED (must be true): confirms the user reviewed the draft project profile and missing items and approved saving.",
                    ),
                ),
                (
                    "confidence_score",
                    json!({ "type": "integer", "minimum": 80, "maximum": 100, "description": "REQUIRED (0..=100, minimum 80): shared definition alignment confidence score between AI and user before saving." }),
                ),
            ],
            &["user_confirmed", "confidence_score"],
        ),
        "profile.skip" => schema_with(
            session_prop,
            vec![
                (
                    "scope",
                    json!({ "type": "string", "enum": ["user", "project", "all"], "default": "all", "description": "'user' skips Global User Profile globally, 'project' skips workspace Project Profile, 'all' skips both." }),
                ),
                (
                    "skipped",
                    b(
                        "Set true (default) to persistently skip/decline profiling (requires exact confirmation phrase), or false to re-enable.",
                    ),
                ),
                (
                    "confirmation",
                    s(
                        "REQUIRED when skipped=true. Exact phrase confirmed by the user: 'yes, skip user-profiling' (scope='user'), 'yes, skip project-profiling' (scope='project'), or 'yes, skip profiling' (scope='all').",
                    ),
                ),
            ],
            &[],
        ),
        "profile.mark_audit_done" => schema_with(session_prop, vec![], &[]),
        "profile.defer_audit" => schema_with(
            session_prop,
            vec![
                (
                    "defer_for_changes",
                    i("Number of additional changes to defer audit_due for (1..=25, default 5)."),
                ),
                (
                    "reason",
                    s("Lead-acknowledged reason for deferring (e.g. 'active fix wave')."),
                ),
                (
                    "clear",
                    b("If true, clear any active audit deferral immediately (default false)."),
                ),
            ],
            &[],
        ),
        "plan.create" => schema_with(
            session_prop,
            vec![
                (
                    "title",
                    s("Short title for the sprint, milestone, epic, or hotfix plan."),
                ),
                (
                    "goal",
                    s(
                        "Clear objective and acceptance goal for the plan (required before plan.validate/plan.promote).",
                    ),
                ),
                (
                    "kind",
                    json!({ "type": "string", "enum": ["sprint", "milestone", "epic", "hotfix"], "default": "sprint", "description": "Plan category." }),
                ),
                (
                    "knowledge_refs",
                    str_arr(
                        "Existing <knowledge_dir>/ document paths backing this plan (e.g. ['<knowledge_dir>/docs/prd.md']).",
                    ),
                ),
                (
                    "milestones",
                    json!({
                        "type": "array",
                        "description": "Optional milestones with exit_criteria.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": s("Milestone ID, e.g. 'M1'."),
                                "title": s("Milestone title."),
                                "exit_criteria": str_arr("Verification criteria required to finish this milestone.")
                            },
                            "required": ["id", "title", "exit_criteria"]
                        }
                    }),
                ),
                (
                    "draft_tickets",
                    json!({
                        "type": "array",
                        "description": "1..=50 draft tickets to be validated and promoted atomically into real Task Board tickets.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "ref_key": s("Unique local key within this plan (e.g. 'T1', 'T2') used in depends_on_keys."),
                                "milestone": s("Optional milestone ID matching milestones[].id."),
                                "title": s("Ticket title."),
                                "description": s("Detailed implementation notes."),
                                "ticket_type": json!({ "type": "string", "enum": ["feature", "refactor", "bugfix", "cleanup"] }),
                                "files": { "type": "array", "items": file_target_item_schema(), "description": "Declarative files manifest for this ticket." },
                                "depends_on_keys": str_arr("Local ref_key dependencies within this plan (must form a DAG)."),
                                "depends_on_tickets": str_arr("Optional existing workspace ticket_id dependencies."),
                                "knowledge_refs": str_arr("Optional <knowledge_dir>/ paths (falls back to plan.knowledge_refs if empty).")
                            },
                            "required": ["ref_key", "title", "files"]
                        }
                    }),
                ),
            ],
            &["title"],
        ),
        "plan.update" => schema_with(
            session_prop,
            vec![
                ("plan_id", s("ID of a draft or ready Plan to update.")),
                ("title", s("Updated plan title.")),
                ("goal", s("Updated plan goal.")),
                (
                    "kind",
                    json!({ "type": "string", "enum": ["sprint", "milestone", "epic", "hotfix"] }),
                ),
                ("knowledge_refs", str_arr("Updated <knowledge_dir>/ paths.")),
                (
                    "milestones",
                    json!({ "type": "array", "description": "Updated milestones list." }),
                ),
                (
                    "draft_tickets",
                    json!({ "type": "array", "description": "Updated draft_tickets list." }),
                ),
            ],
            &["plan_id"],
        ),
        "plan.list" => schema_with(
            session_prop,
            vec![
                (
                    "status",
                    json!({ "type": "string", "enum": ["all", "draft", "ready", "promoted", "completed", "cancelled"], "description": "Optional status filter." }),
                ),
                (
                    "kind",
                    json!({ "type": "string", "enum": ["all", "sprint", "milestone", "epic", "hotfix"], "description": "Optional kind filter." }),
                ),
            ],
            &[],
        ),
        "plan.read" | "plan.validate" | "plan.promote" => schema_with(
            session_prop,
            vec![("plan_id", s("Target Plan ID."))],
            &["plan_id"],
        ),
        "ticket.create" => schema_with(
            session_prop,
            vec![
                ("title", s("Concise, action-oriented ticket title.")),
                (
                    "description",
                    s("Detailed technical requirements and acceptance criteria."),
                ),
                (
                    "ticket_type",
                    json!({ "type": "string", "enum": ["feature", "refactor", "bugfix", "cleanup"], "default": "feature", "description": "Ticket category badge in the Task Board." }),
                ),
                (
                    "files",
                    json!({ "type": "array", "minItems": 1, "items": file_target_item_schema(), "description": "REQUIRED declarative manifest of file/symbol operations [{op, path, symbol}]. Must not include <knowledge_dir>/." }),
                ),
                (
                    "knowledge_refs",
                    str_arr(
                        "REQUIRED (>= 1) existing relative paths under <knowledge_dir>/ (e.g. ['<knowledge_dir>/docs/prd.md']).",
                    ),
                ),
                (
                    "depends_on",
                    str_arr(
                        "Optional list of existing ticket_id values that must reach 'done' before this ticket can be claimed.",
                    ),
                ),
                (
                    "idempotency_key",
                    s("Optional idempotency key to prevent duplicate ticket creation on retry."),
                ),
                (
                    "effort_estimate",
                    json!({ "type": "string", "enum": ["xs", "s", "m", "l"], "default": "xs", "description": "Claim-window effort estimate: xs (3m), s (30m), m (30m segments with budgeted hold/extend), l (planner-assigned only)." }),
                ),
                (
                    "min_context",
                    i("Minimum model context window (tokens) required to claim (default 0 = any)."),
                ),
                (
                    "min_reasoning",
                    json!({ "type": "string", "enum": ["low", "medium", "high", "xhigh"], "default": "low", "description": "Minimum normalized reasoning effort required to claim." }),
                ),
                (
                    "provider_policy",
                    json!({ "type": "string", "enum": ["any", "on_prem_only"], "default": "any", "description": "Data-residency routing constraint; on_prem_only requires server-verified allowlist match." }),
                ),
                (
                    "expertise_refs",
                    str_arr(
                        "Optional <knowledge_dir>/ paths the claiming session must have read beforehand via knowledge.read or file.read.",
                    ),
                ),
                (
                    "env_requirements",
                    str_arr(
                        "Optional environment capability keys required to claim (e.g. ['mlock', 'credentials:vault']).",
                    ),
                ),
                (
                    "completion_proof",
                    s("Optional description or command defining completion proof for this ticket."),
                ),
                (
                    "min_track_record",
                    json!({ "type": "number", "minimum": 0.0, "maximum": 1.0, "default": 0.0, "description": "Optional minimum empirical acceptance rate (0.0..=1.0) required on the claiming model manifest entry (F38)." }),
                ),
                (
                    "require_probe",
                    b(
                        "Optional high-stakes flag requiring a valid passing session capability probe or qualifying reputation bypass before ticket.claim (F40).",
                    ),
                ),
                (
                    "probe_id",
                    s(
                        "Optional capability probe ID bound to a Dashboard workspace command required when require_probe=true (F40).",
                    ),
                ),
                (
                    "expires_at_ms",
                    i("Optional Unix timestamp (ms) when an unclaimed open ticket expires."),
                ),
            ],
            &["title", "files", "knowledge_refs"],
        ),
        "ticket.request" => schema_with(
            session_prop,
            vec![
                ("title", s("Concise bugfix ticket title.")),
                (
                    "reason",
                    s(
                        "REQUIRED clear explanation of the bug root cause, symptoms, and why it cannot be fixed inside the active ticket.",
                    ),
                ),
                (
                    "description",
                    s("Optional additional technical context or reproduction steps."),
                ),
                (
                    "evidence",
                    s(
                        "Optional structured bug evidence (compiler diagnostics, failing test output, or error snippet) for fast Lead review.",
                    ),
                ),
                (
                    "ticket_type",
                    json!({ "type": "string", "enum": ["bugfix"], "default": "bugfix", "description": "Optional; strictly locked to 'bugfix'." }),
                ),
                (
                    "urgency",
                    json!({ "type": "string", "enum": ["normal", "emergency"], "default": "normal", "description": "'normal' (unlimited, waits for Lead review) or 'emergency' (max 5 active per session, auto-escalates after 1 minute if unreviewed)." }),
                ),
                (
                    "files",
                    json!({ "type": "array", "minItems": 1, "items": file_target_item_schema(), "description": "REQUIRED declarative manifest [{op, path, symbol}] of files/symbols to fix." }),
                ),
                (
                    "knowledge_refs",
                    str_arr(
                        "REQUIRED (>= 1) existing relative paths under <knowledge_dir>/ relevant to this bug.",
                    ),
                ),
                (
                    "blocked_ticket_id",
                    s(
                        "Optional active ticket_id owned by this session that is blocked by this bug (auto-paused when claiming the bugfix to avoid self-locking).",
                    ),
                ),
            ],
            &["title", "reason", "files", "knowledge_refs"],
        ),
        "ticket.review_request" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s(
                        "ID of the 'requested' ticket to mark 'under_review' (or 'under_review' ticket when resume=true).",
                    ),
                ),
                (
                    "resume",
                    b(
                        "If true, return 'under_review' back to 'requested' and resume the remaining escalation timer (default false).",
                    ),
                ),
            ],
            &["ticket_id"],
        ),
        "ticket.approve_request" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("ID of the 'requested', 'under_review', or 'emergency' ticket to approve."),
                ),
                (
                    "open_to_others",
                    json!({ "type": "boolean", "default": false, "description": "If true, clears created_by_session_id so any worker can claim; if false, keeps ownership bound to the creator session." }),
                ),
                (
                    "files",
                    json!({ "type": "array", "items": file_target_item_schema(), "description": "Optional revised files manifest." }),
                ),
                (
                    "knowledge_refs",
                    str_arr("Optional revised <knowledge_dir>/ references."),
                ),
            ],
            &["ticket_id"],
        ),
        "ticket.reject_request" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("ID of the 'requested' or 'under_review' ticket to reject."),
                ),
                (
                    "reason",
                    s("REQUIRED explanation for rejecting the request."),
                ),
                (
                    "duplicate_of_ticket_id",
                    s(
                        "Optional completed ticket ID when rejecting as duplicate_resolved (verified against applied provenance on disk).",
                    ),
                ),
            ],
            &["ticket_id", "reason"],
        ),
        "ticket.release_ownership" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s(
                        "ID of the requested/under_review/emergency/creator-locked ticket to open to all workers.",
                    ),
                ),
                (
                    "reason",
                    s("Optional reason for releasing creator ownership."),
                ),
            ],
            &["ticket_id"],
        ),
        "ticket.extend_claim" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("ID of the held or active claimed/in_progress ticket to extend."),
                ),
                (
                    "extend_ms",
                    i(
                        "Additional time in milliseconds (1..=600000, default 600000 = 10 minutes). Workers may extend once per claim.",
                    ),
                ),
            ],
            &["ticket_id"],
        ),
        "ticket.set_priority" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("ID of the open/unclaimed ticket to steer.")),
                (
                    "priority_session_id",
                    s(
                        "Target worker session UUID to prioritize (omit or pass empty string to clear).",
                    ),
                ),
            ],
            &["ticket_id"],
        ),
        "ticket.claim" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("ID of an open, unblocked ticket to claim for this session."),
                ),
                (
                    "model_override",
                    s(
                        "Optional model_entry_key from this session's manifest to select instead of auto-picking the cheapest eligible model.",
                    ),
                ),
            ],
            &["ticket_id"],
        ),
        "ticket.release" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("ID of your claimed ticket to release back to 'open'."),
                ),
                ("reason", s("Reason for releasing the claim.")),
            ],
            &["ticket_id"],
        ),
        "ticket.update" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("ID of the ticket to transition.")),
                (
                    "state",
                    json!({ "type": "string", "enum": ["in_progress", "review", "done", "blocked", "cancelled", "open"], "description": "Target lifecycle state (claimed -> in_progress -> review -> done)." }),
                ),
                ("reason", s("Optional transition reason or summary.")),
                (
                    "base_versions",
                    json!({ "type": "object", "additionalProperties": { "type": "integer" }, "description": "Map of {ticket_id: contract_version} verified before moving to 'review'." }),
                ),
            ],
            &["ticket_id", "state"],
        ),
        "ticket.list" => schema_with(
            session_prop,
            vec![(
                "state",
                json!({ "type": "string", "enum": ["open", "requested", "emergency", "claimed", "in_progress", "review", "done", "blocked", "pending", "unfinished", "cancelled"], "description": "Optional state filter." }),
            )],
            &[],
        ),
        "ticket.history" | "ticket.read" => schema_with(
            session_prop,
            vec![("ticket_id", s("Target ticket ID."))],
            &["ticket_id"],
        ),
        "dispute.open" => schema_with(
            session_prop,
            vec![
                (
                    "subject_ticket_id",
                    s(
                        "ID of the ticket being disputed (freezes only this ticket via claim_hold_at).",
                    ),
                ),
                (
                    "scope_kind",
                    json!({
                        "type": "string",
                        "enum": ["test_result", "spec_compliance", "api_consistency", "verification_gate", "review_decision", "claim_decision"],
                        "description": "Verifiable claim category eligible for dispute voting (strategic/architectural taste is excluded).",
                    }),
                ),
                (
                    "wave_key",
                    s("Optional wave/plan grouping key used to enforce disputes_per_wave_cap."),
                ),
                (
                    "issue_fingerprint",
                    s("Optional issue identifier used for finality deduplication."),
                ),
                (
                    "position_a",
                    json!({
                        "type": "object",
                        "required": ["summary", "evidence_refs"],
                        "properties": {
                            "summary": { "type": "string" },
                            "rationale": { "type": "string" },
                            "evidence_refs": { "type": "array", "items": { "type": "string" }, "minItems": 1 }
                        },
                        "description": "Opening position with at least one server-verifiable evidence ref (knowledge:<path>, spec:<path>:<line>, verification:<alias>, provenance:<id>).",
                    }),
                ),
                (
                    "position_b",
                    json!({
                        "type": "object",
                        "properties": {
                            "summary": { "type": "string" },
                            "rationale": { "type": "string" },
                            "evidence_refs": { "type": "array", "items": { "type": "string" } }
                        },
                        "description": "Optional opposing position.",
                    }),
                ),
            ],
            &["subject_ticket_id", "scope_kind", "position_a"],
        ),
        "dispute.vote" => schema_with(
            session_prop,
            vec![
                ("dispute_id", s("ID of an open or voting dispute.")),
                (
                    "vote",
                    json!({ "type": "string", "enum": ["up", "down"], "description": "'up' supports position A, 'down' supports position B." }),
                ),
                ("rationale", s("Required reasoning explaining the ballot.")),
                (
                    "evidence_refs",
                    str_arr(
                        "Server-verifiable evidence refs (votes without verified evidence are recorded with weight 0).",
                    ),
                ),
            ],
            &["dispute_id", "vote", "rationale"],
        ),
        "dispute.list" => schema_with(
            session_prop,
            vec![
                (
                    "state",
                    json!({ "type": "string", "enum": ["open", "voting", "resolved", "escalated"], "description": "Optional dispute state filter." }),
                ),
                (
                    "subject_ticket_id",
                    s("Optional filter by disputed ticket ID."),
                ),
                (
                    "since_ts",
                    i("Optional Unix timestamp (ms) catch-up cursor lower bound (R5)."),
                ),
                (
                    "last_seen_id",
                    s("Optional last seen governance event ID catch-up cursor (R5)."),
                ),
                (
                    "limit",
                    i("Maximum disputes/events to return (default 50, max 200)."),
                ),
            ],
            &[],
        ),
        "dispute.resolve" => schema_with(
            session_prop,
            vec![
                (
                    "dispute_id",
                    s("ID of the dispute to evaluate or finalize (lead-delegated only)."),
                ),
                (
                    "resolution",
                    json!({ "type": "string", "enum": ["approve", "reject", "split", "escalated_to_human", "disagree_and_commit"], "description": "Optional explicit resolution (omitted triggers server-side tally evaluation after voting window closes)." }),
                ),
                ("reason", s("Justification recorded in audit_log.")),
            ],
            &["dispute_id"],
        ),
        "dispute.disagree_and_commit" => schema_with(
            session_prop,
            vec![
                (
                    "dispute_id",
                    s(
                        "ID of the dispute to unblock immediately (lead-delegated only, final=false).",
                    ),
                ),
                (
                    "rationale",
                    s(
                        "Required rationale recorded in audit_log; reopenable if new contradicting evidence emerges.",
                    ),
                ),
            ],
            &["dispute_id", "rationale"],
        ),
        "ticket.notices" => schema_with(session_prop, vec![], &[]),
        "ticket.check" => schema_with(
            session_prop,
            vec![
                (
                    "run_check",
                    b(
                        "Run workspace compiler/linter check (cargo, tsc, ruff, or go) and return structured diagnostics mapped to (file, line, symbol).",
                    ),
                ),
                (
                    "checker",
                    json!({ "type": "string", "enum": ["auto", "cargo", "tsc", "ruff", "go"], "description": "Optional checker tool override ('auto' detects Cargo.toml, tsconfig.json, pyproject.toml/ruff.toml, or go.mod)." }),
                ),
                (
                    "raw_output",
                    s(
                        "Optional raw compiler/linter output (cargo JSON, tsc text, ruff JSON, or go build/vet text) to parse into structured diagnostics without spawning a subprocess.",
                    ),
                ),
                (
                    "paths",
                    json!({ "type": "array", "items": { "type": "string" }, "description": "Optional workspace-relative file paths to filter diagnostics." }),
                ),
                (
                    "scope_to_ticket",
                    b(
                        "Filter structured diagnostics to files listed in the caller's owned tickets.",
                    ),
                ),
                (
                    "max_diagnostics",
                    json!({ "type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum structured diagnostics returned (default 50)." }),
                ),
                (
                    "run_tests",
                    b(
                        "When true with the Go checker (and zero build errors), runs `go test ./...` as a background job (job.start/job.wait) subject to workspace job command policy.",
                    ),
                ),
                (
                    "wait_for_tests",
                    b(
                        "When true (default when run_tests=true), waits up to max_wait_ms for the background `go test ./...` job and returns its snapshot; set false to return job_id immediately.",
                    ),
                ),
                (
                    "max_wait_ms",
                    json!({ "type": "integer", "minimum": 100, "maximum": 120000, "description": "Maximum milliseconds to wait when run_tests=true and wait_for_tests=true (default 15000)." }),
                ),
            ],
            &[],
        ),
        "ticket.delete" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("ID of the ticket to delete/archive.")),
                (
                    "reason",
                    s(
                        "REQUIRED non-empty completion or deletion reason (automatically appended to referenced <knowledge_dir>/ docs and ticket-history.md).",
                    ),
                ),
            ],
            &["ticket_id", "reason"],
        ),
        "ticket.freeze" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("ID of the ticket whose plan/contract should be frozen."),
                ),
                ("reason", s("Reason for freezing.")),
            ],
            &["ticket_id"],
        ),
        "ticket.contract" | "ticket.propose_contract_change" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("ID of the ticket owning the symbol contract."),
                ),
                (
                    "symbol",
                    s("Public symbol name (e.g. 'add' or 'Service::greet')."),
                ),
                ("kind", s("Symbol kind (default 'function').")),
                (
                    "signature",
                    json!({ "type": "object", "description": "Structured signature/behavior contract JSON." }),
                ),
                (
                    "path",
                    s(
                        "Optional relative file path used to detect language grammar (Rust, TS/TSX, JS, Python, Go, GDScript; defaults to Rust).",
                    ),
                ),
                (
                    "source",
                    s(
                        "Optional source snippet containing the symbol so AST public_contract_hash is computed automatically.",
                    ),
                ),
            ],
            &["ticket_id", "symbol"],
        ),
        "ticket.ref" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Consumer ticket ID (your ticket).")),
                (
                    "ref_ticket_id",
                    s("Producer ticket ID that owns the referenced symbol."),
                ),
                ("symbol", s("Referenced symbol name.")),
                ("note", s("Optional usage note.")),
            ],
            &["ticket_id", "ref_ticket_id", "symbol"],
        ),
        "escalate_to_architect" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("Ticket ID encountering a contract conflict."),
                ),
                ("summary", s("Conflict summary for the architect/planner.")),
            ],
            &["ticket_id", "summary"],
        ),
        "file.read" => schema_with(
            session_prop,
            vec![
                (
                    "path",
                    s(
                        "Relative file path inside the workspace project_dir (respects read exclusions & .gitignore).",
                    ),
                ),
                (
                    "mode",
                    json!({ "type": "string", "enum": ["full", "range", "chunk"], "default": "full", "description": "'full' reads the whole file (up to max_bytes), 'range' reads 1-based inclusive start_line..end_line, 'chunk' streams by byte cursor/chunk_bytes." }),
                ),
                (
                    "start_line",
                    i("1-based inclusive start line (for mode='range')."),
                ),
                (
                    "end_line",
                    i("1-based inclusive end line (for mode='range')."),
                ),
                (
                    "cursor",
                    i("0-based UTF-8 byte offset cursor (for mode='chunk')."),
                ),
                (
                    "chunk_bytes",
                    i("Chunk size in bytes for mode='chunk' (default 16384, max 131072)."),
                ),
                (
                    "max_bytes",
                    i("Max bytes to return in mode='full' (default 65536, max 262144)."),
                ),
                (
                    "respect_gitignore",
                    b(
                        "When true (default), enforce .gitignore in addition to workspace read exclusions.",
                    ),
                ),
            ],
            &["path"],
        ),
        "file.list" => schema_with(
            session_prop,
            vec![
                (
                    "path",
                    s("Optional relative subdirectory to list (defaults to workspace root)."),
                ),
                (
                    "recursive",
                    b("When true (default), recurse into subdirectories."),
                ),
                (
                    "max_depth",
                    i("Optional maximum recursion depth (default 6, max 20)."),
                ),
                (
                    "limit",
                    i("Maximum entries to return (default 200, max 2000)."),
                ),
                ("offset", i("Pagination offset for entries (default 0).")),
                (
                    "include_dirs",
                    b("Include directory entries alongside files (default false)."),
                ),
                (
                    "glob",
                    s("Optional substring or suffix filter (e.g. '.ts', 'src/api')."),
                ),
                (
                    "respect_gitignore",
                    b(
                        "When true (default), enforce .gitignore in addition to workspace read exclusions.",
                    ),
                ),
            ],
            &[],
        ),
        "code.grep" => schema_with(
            session_prop,
            vec![
                ("pattern", s("Search string or regular expression pattern.")),
                ("path", s("Optional relative file or subdirectory scope.")),
                (
                    "regex",
                    b("Treat pattern as a regular expression (default false = literal match)."),
                ),
                ("case_sensitive", b("Case-sensitive match (default true).")),
                (
                    "limit",
                    i("Maximum matching lines to return (default 100, max 500)."),
                ),
                (
                    "context_lines",
                    i("Optional lines of before/after context per match (0..=5, default 0)."),
                ),
                (
                    "respect_gitignore",
                    b(
                        "When true (default), enforce .gitignore in addition to workspace read exclusions.",
                    ),
                ),
            ],
            &["pattern"],
        ),
        "buffer.open" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Claimed ticket ID authorizing this edit.")),
                (
                    "path",
                    s(
                        "Relative file path declared in the ticket's files manifest (never <knowledge_dir>/).",
                    ),
                ),
                (
                    "expires_in_ms",
                    json!({ "type": "integer", "minimum": 1000, "maximum": 1800000, "default": 600000, "description": "Optional virtual session TTL in milliseconds (default 600000 = 10 min, max 1800000 = 30 min; auto-renews on active tool calls)." }),
                ),
                (
                    "symbol",
                    s("Optional AST symbol name when the ticket locks a specific symbol."),
                ),
            ],
            &["ticket_id", "path"],
        ),
        "buffer.patch" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Claimed ticket ID.")),
                ("path", s("Open virtual buffer file path.")),
                (
                    "mode",
                    json!({
                        "type": "string",
                        "enum": ["range", "snippet", "replace"],
                        "description": "Patch mode: 'range' (byte offsets start..end), 'snippet' (exact target anchor), or 'replace' (explicit whole-file replacement). Omitting mode, target, start, and end defaults to whole-file replacement."
                    }),
                ),
                (
                    "start",
                    i(
                        "0-based UTF-8 byte start offset in the current buffer (required for mode='range').",
                    ),
                ),
                (
                    "end",
                    i(
                        "0-based UTF-8 byte end offset in the current buffer (required for mode='range'). On non-empty update buffers, start=0 and end=0 is rejected unless allow_prepend=true.",
                    ),
                ),
                (
                    "allow_prepend",
                    b(
                        "Explicit confirmation flag required to insert at start=0, end=0 on a non-empty update buffer (default false; use mode='replace' to replace the entire file).",
                    ),
                ),
                (
                    "target",
                    s(
                        "Optional exact snippet anchor to replace instead of byte offsets; emits nearest_match line hints on miss.",
                    ),
                ),
                (
                    "expected_hash",
                    s(
                        "Optional SHA-256 hex digest of the current buffer for optimistic hash verification.",
                    ),
                ),
                ("replacement", s("Replacement text.")),
                ("branch", s("Optional CoW branch name.")),
            ],
            &["ticket_id", "path", "replacement"],
        ),
        "buffer.preview" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Claimed ticket ID.")),
                ("path", s("Open virtual buffer file path.")),
                (
                    "mode",
                    json!({ "type": "string", "enum": ["full", "skeleton"], "default": "full", "description": "'skeleton' prunes function bodies to '{ /* ... */ }' via tree-sitter to save ~75% tokens." }),
                ),
                ("branch", s("Optional CoW branch name.")),
            ],
            &["ticket_id", "path"],
        ),
        "buffer.discard" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Claimed ticket ID.")),
                (
                    "path",
                    s(
                        "Optional open virtual buffer file path to discard individually (omit to discard all open buffers for the ticket).",
                    ),
                ),
                ("branch", s("Optional CoW branch name.")),
            ],
            &["ticket_id"],
        ),
        "buffer.commit" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s(
                        "Claimed ticket ID whose open buffers/deletes will be atomically committed to disk.",
                    ),
                ),
                (
                    "base_versions",
                    json!({ "type": "object", "additionalProperties": { "type": "integer" }, "description": "Optional {ticket_id: version} map for optimistic contract locking." }),
                ),
                (
                    "format",
                    b(
                        "When true, runs in-memory language formatting (rustfmt, gofmt, prettier, ruff) before atomic publish.",
                    ),
                ),
                (
                    "check_diagnostics",
                    b(
                        "When true, runs warm LSP overlay diagnostics before publish and rejects new compiler errors. Controls LSP/checker diagnostics only; does not bypass syntax preflight.",
                    ),
                ),
                (
                    "skip_syntax_preflight",
                    b(
                        "When true, explicitly bypasses the tree-sitter syntax preflight gate before publish (independent of check_diagnostics; default false).",
                    ),
                ),
            ],
            &["ticket_id"],
        ),
        "buffer.provenance" => schema_with(
            session_prop,
            vec![
                (
                    "action",
                    json!({ "type": "string", "enum": ["list", "revert"], "default": "list" }),
                ),
                ("path", s("Optional file path filter for action='list'.")),
                (
                    "ticket_id",
                    s("Optional ticket ID filter for action='list'."),
                ),
                (
                    "edit_id",
                    i("Provenance entry ID to revert when action='revert'."),
                ),
                (
                    "force",
                    b("Force revert even if the file changed after commit."),
                ),
                (
                    "limit",
                    i("Maximum provenance records to return (1..=200)."),
                ),
            ],
            &[],
        ),
        "buffer.branch" | "buffer.branch_drop" | "buffer.branch_promote" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Claimed ticket ID.")),
                ("path", s("Open virtual buffer file path.")),
                (
                    "branch",
                    s("Copy-on-Write branch identifier (e.g. 'attempt-1')."),
                ),
            ],
            &["ticket_id", "path", "branch"],
        ),
        "virtual.merge" => schema_with(
            session_prop,
            vec![(
                "ticket_ids",
                str_arr(
                    "Optional list of specific ticket IDs to merge (defaults to all ready active ticket buffers).",
                ),
            )],
            &[],
        ),
        "symbol.list" => schema_with(
            session_prop,
            vec![(
                "path",
                s(
                    "Relative file path in the workspace project_dir (Rust, TS/TSX, JS, Python, Go, GDScript).",
                ),
            )],
            &["path"],
        ),
        "symbol.find" => schema_with(
            session_prop,
            vec![
                (
                    "name",
                    s("Symbol name to find (e.g. 'add' or 'Service::greet')."),
                ),
                (
                    "path",
                    s(
                        "Optional relative file path; when omitted, searches across the entire workspace symbol index.",
                    ),
                ),
            ],
            &["name"],
        ),
        "symbol.references" => schema_with(
            session_prop,
            vec![
                ("name", s("Symbol name to trace references for.")),
                (
                    "path",
                    s(
                        "Optional relative file path; when omitted (or scope='workspace'), queries cross-file references across the entire workspace.",
                    ),
                ),
                (
                    "scope",
                    json!({ "type": "string", "enum": ["file", "workspace"], "description": "Optional lookup scope ('workspace' searches all indexed files)." }),
                ),
            ],
            &["name"],
        ),
        "symbol.hover" => schema_with(
            session_prop,
            vec![
                ("path", s("Relative file path inside the workspace.")),
                (
                    "name",
                    s("Optional symbol name to hover over (used when line/column are omitted)."),
                ),
                (
                    "line",
                    json!({ "type": "integer", "minimum": 0, "description": "Optional 0-based line number for hover position." }),
                ),
                (
                    "column",
                    json!({ "type": "integer", "minimum": 0, "description": "Optional 0-based UTF-16 column offset for hover position." }),
                ),
            ],
            &["path"],
        ),
        "symbol.workspace_symbols" => schema_with(
            session_prop,
            vec![
                (
                    "query",
                    s("Symbol search query string (may be empty to list workspace symbols)."),
                ),
                (
                    "path",
                    s(
                        "Optional relative file path used to select the language server (defaults to workspace root detection).",
                    ),
                ),
                (
                    "limit",
                    json!({ "type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum number of symbols to return (default 50, bounded by symbol_info_budget)." }),
                ),
            ],
            &["query"],
        ),
        "symbol.replace" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Claimed ticket ID.")),
                (
                    "path",
                    s("Open virtual buffer file path (Rust, TS/TSX, JS, Python, Go, GDScript)."),
                ),
                ("symbol", s("Target AST symbol name to replace.")),
                ("content", s("Complete replacement item code.")),
                ("branch", s("Optional CoW branch name.")),
            ],
            &["ticket_id", "path", "symbol", "content"],
        ),
        "symbol.insert" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Claimed ticket ID.")),
                (
                    "path",
                    s("Open virtual buffer file path (Rust, TS/TSX, JS, Python, Go, GDScript)."),
                ),
                ("symbol", s("Anchor AST symbol name.")),
                (
                    "position",
                    json!({ "type": "string", "enum": ["before", "after"], "default": "after" }),
                ),
                (
                    "text",
                    s("Code to insert before or after the anchor symbol."),
                ),
                ("branch", s("Optional CoW branch name.")),
            ],
            &["ticket_id", "path", "symbol", "text"],
        ),
        "symbol.rename" => schema_with(
            session_prop,
            vec![
                ("old_name", s("Current AST symbol name.")),
                ("new_name", s("New valid identifier.")),
                (
                    "ticket_id",
                    s(
                        "Claimed ticket ID (required when preview is false; optional in preview=true to check manifest coverage).",
                    ),
                ),
                (
                    "path",
                    s("Open virtual buffer file path (required when preview is false)."),
                ),
                (
                    "preview",
                    b(
                        "When true, inspects cross-file impact across the workspace index and reports out_of_manifest_files without mutating buffers.",
                    ),
                ),
                ("branch", s("Optional CoW branch name.")),
            ],
            &["old_name", "new_name"],
        ),
        "symbol.delete" => schema_with(
            session_prop,
            vec![
                ("ticket_id", s("Claimed ticket ID.")),
                (
                    "path",
                    s("Open virtual buffer file path (Rust, TS/TSX, JS, Python, Go, GDScript)."),
                ),
                ("symbol", s("Target AST symbol name to delete.")),
                (
                    "force",
                    b("Force deletion even if references exist (default false)."),
                ),
                ("branch", s("Optional CoW branch name.")),
            ],
            &["ticket_id", "path", "symbol"],
        ),
        "symbol.transform" => schema_with(
            session_prop,
            vec![
                (
                    "query",
                    s(
                        "Tree-sitter S-expression query with named captures (e.g. '(function_item (visibility_modifier) name: (identifier) @name) @target').",
                    ),
                ),
                (
                    "replacement",
                    s("Replacement template supporting @capture, @{capture}, and @@ (literal @)."),
                ),
                (
                    "target_capture",
                    s(
                        "Optional capture name whose span is replaced (default 'target', single capture, or outermost match span).",
                    ),
                ),
                (
                    "where",
                    json!({
                        "type": "object",
                        "description": "Optional capture predicate map ({ capture_name: literal | { eq, ne, contains, regex, in, gt, gte, lt, lte, exists } })."
                    }),
                ),
                (
                    "preview",
                    b(
                        "When true, performs a dry-run across `path` or all matching workspace files (reporting preflight_ok & out_of_manifest_files) without mutating buffers.",
                    ),
                ),
                (
                    "ticket_id",
                    s(
                        "Claimed ticket ID (required when preview is false; optional in preview=true to check manifest coverage).",
                    ),
                ),
                (
                    "path",
                    s(
                        "File path (required when preview is false; optional in preview=true to scope preview to one file).",
                    ),
                ),
                (
                    "language",
                    s(
                        "Optional language filter for workspace-wide preview (rust, typescript, tsx, javascript, python, go, gdscript).",
                    ),
                ),
                (
                    "path_prefix",
                    s(
                        "Optional relative path prefix filter for workspace-wide preview (e.g. 'src/').",
                    ),
                ),
                (
                    "max_matches",
                    json!({ "type": "integer", "minimum": 1, "maximum": 256, "description": "Optional cap on applied/previewed matches per file (default 128)." }),
                ),
                ("branch", s("Optional CoW branch name.")),
            ],
            &["query", "replacement"],
        ),
        "batch.exec" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("Optional default ticket_id inherited by steps that omit ticket_id."),
                ),
                (
                    "return_only_final",
                    b(
                        "If true (default), return only the final step's result to save context tokens.",
                    ),
                ),
                (
                    "stop_on_error",
                    b("Stop immediately on the first failing step (default true)."),
                ),
                (
                    "project",
                    json!({ "type": "array", "items": { "type": "string" }, "description": "Optional field paths (e.g. ['definitions[].path', 'total']) to project from the final result." }),
                ),
                (
                    "aggregate",
                    json!({
                        "type": "object",
                        "description": "Optional server-side aggregation ({ field, op: 'count'|'group_by'|'distinct'|'sort_by'|'pluck', by, order, mode, limit }) applied to the final result.",
                        "properties": {
                            "field": s("Array field path when the input result is an object."),
                            "op": json!({ "type": "string", "enum": ["count", "group_by", "distinct", "sort_by", "pluck"] }),
                            "by": s("Field path (supports nested dot-paths) used by group_by, distinct, sort_by, or pluck."),
                            "order": json!({ "type": "string", "enum": ["asc", "desc"] }),
                            "mode": json!({ "type": "string", "enum": ["count", "items"] }),
                            "limit": json!({ "type": "integer", "minimum": 1 })
                        }
                    }),
                ),
                (
                    "steps",
                    json!({
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 16,
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": s("Optional step identifier referenced by later steps as $step.<id>.<field_path>."),
                                "name": s("Canonical MCP tool name to invoke (group.* facades are not allowed inside batch.exec)."),
                                "when": json!({
                                    "type": "object",
                                    "description": "Optional conditional predicate ({ ref, eq, ne, gt, gte, lt, lte, contains, regex, in, exists, truthy, all, any, not }). Skips step when false."
                                }),
                                "for_each": json!({
                                    "description": "Optional array or $step.<id>.<path> / $prev reference (max 64 items) to fan out this step across each item via $item / $index."
                                }),
                                "as": s("Optional loop item variable name for for_each (default 'item', referenced as $item.<path>)."),
                                "arguments": json!({ "type": "object", "description": "Tool arguments object; supports $step.<id>.<field_path>, $prev.<field_path>, $item.<field_path>, and ${...} interpolation." }),
                                "filter": json!({
                                    "type": "object",
                                    "description": "Optional array filter ({ field, where, limit }) supporting nested dot-paths and operators eq, ne, contains, regex, in, gt, gte, lt, lte, exists.",
                                    "properties": {
                                        "field": s("Array field name in step output."),
                                        "where": json!({ "type": "object", "description": "Map of field path to literal value or operator object ({ eq, ne, contains, regex, in, gt, gte, lt, lte, exists })." }),
                                        "limit": json!({ "type": "integer", "minimum": 1 })
                                    }
                                }),
                                "project": json!({ "type": "array", "items": { "type": "string" }, "description": "Optional field paths to project from this step's output before piping/returning." }),
                                "aggregate": json!({
                                    "type": "object",
                                    "description": "Optional server-side aggregation ({ field, op: 'count'|'group_by'|'distinct'|'sort_by'|'pluck', by, order, mode, limit }) to compact step output."
                                })
                            },
                            "required": ["name"]
                        }
                    }),
                ),
            ],
            &["steps"],
        ),
        "tools.schema" => schema_with(
            session_prop,
            vec![
                (
                    "group",
                    s(
                        "Group whose callable tools to describe (e.g. 'group.editor' or 'editor'). Mutually exclusive with 'tool'.",
                    ),
                ),
                (
                    "tool",
                    s(
                        "Single canonical tool name to describe (e.g. 'ticket.create'). Mutually exclusive with 'group'.",
                    ),
                ),
            ],
            &[],
        ),
        "memory.list" => schema_with(
            session_prop,
            vec![
                (
                    "scope",
                    json!({ "type": "string", "enum": ["project", "global"] }),
                ),
                (
                    "topic",
                    s("Optional topic prefix filter (e.g. 'frontend')."),
                ),
                (
                    "include_ignored",
                    b("Include memories marked ignored (default false)."),
                ),
            ],
            &[],
        ),
        "memory.read" => schema_with(
            session_prop,
            vec![
                (
                    "name",
                    s(
                        "Memory name (prefix with 'global/' or set scope='global' for global memory).",
                    ),
                ),
                (
                    "scope",
                    json!({ "type": "string", "enum": ["project", "global"] }),
                ),
            ],
            &["name"],
        ),
        "memory.write" => schema_with(
            session_prop,
            vec![
                (
                    "name",
                    s("Memory name (no '..', no control chars; optional 'topic/name' hierarchy)."),
                ),
                ("content", s("UTF-8 Markdown content.")),
                (
                    "scope",
                    json!({ "type": "string", "enum": ["project", "global"] }),
                ),
            ],
            &["name", "content"],
        ),
        "memory.rename" => schema_with(
            session_prop,
            vec![
                ("old_name", s("Current memory name.")),
                (
                    "new_name",
                    s("New memory name (atomically updates `mem:...` links in mutable memories)."),
                ),
                (
                    "old_scope",
                    json!({ "type": "string", "enum": ["project", "global"] }),
                ),
                (
                    "new_scope",
                    json!({ "type": "string", "enum": ["project", "global"] }),
                ),
            ],
            &["old_name", "new_name"],
        ),
        "memory.delete" => schema_with(
            session_prop,
            vec![
                ("name", s("Memory name to delete.")),
                (
                    "scope",
                    json!({ "type": "string", "enum": ["project", "global"] }),
                ),
            ],
            &["name"],
        ),
        "memory.onboarding" => schema_with(
            session_prop,
            vec![(
                "summary",
                s(
                    "Optional build/test onboarding Markdown notes (recorded idempotently once per workspace).",
                ),
            )],
            &[],
        ),
        "knowledge.list" => schema_with(session_prop, vec![], &[]),
        "knowledge.read" => schema_with(
            session_prop,
            vec![(
                "path",
                s("Relative path under <knowledge_dir>/ (e.g. '<knowledge_dir>/docs/prd.md')."),
            )],
            &["path"],
        ),
        "knowledge.write" => schema_with(
            session_prop,
            vec![
                (
                    "path",
                    s(
                        "Relative path under <knowledge_dir>/ (requires Dashboard knowledge.write delegation).",
                    ),
                ),
                ("content", s("Markdown or JSON content to write.")),
                (
                    "append",
                    b("Append to existing file instead of overwriting (default false)."),
                ),
            ],
            &["path", "content"],
        ),
        "knowledge.scaffold" => schema_with(
            session_prop,
            vec![
                (
                    "preset",
                    json!({ "type": "string", "enum": ["minimal", "full", "feature"], "default": "minimal" }),
                ),
                (
                    "feature_slug",
                    s("Required kebab-case slug when preset is 'feature' (e.g. 'jwt-auth')."),
                ),
                (
                    "project_name",
                    s("Optional project display name for template headers."),
                ),
                (
                    "overwrite",
                    b("Overwrite existing files if true (default false)."),
                ),
            ],
            &["preset"],
        ),
        "asset.list" => schema_with(
            session_prop,
            vec![
                (
                    "category",
                    json!({
                        "type": "string",
                        "enum": ["images", "svgs", "html", "videos", "raws"],
                        "description": "Optional category filter."
                    }),
                ),
                (
                    "query",
                    s("Optional case-insensitive filename/category search substring."),
                ),
                (
                    "limit",
                    i("Optional maximum items to return (1..=500, default 200)."),
                ),
            ],
            &[],
        ),
        "asset.meta" => schema_with(
            session_prop,
            vec![(
                "path",
                s("Relative raw asset path (e.g. '<knowledge_dir>/raw-assets/images/logo.png')."),
            )],
            &["path"],
        ),
        "asset.read" => schema_with(
            session_prop,
            vec![
                (
                    "path",
                    s("Relative raw asset path under <knowledge_dir>/raw-assets/."),
                ),
                (
                    "offset",
                    i("Optional byte offset for UTF-8 text assets (default 0)."),
                ),
                (
                    "limit",
                    i("Optional byte limit for UTF-8 text assets (default 32768, max 131072)."),
                ),
            ],
            &["path"],
        ),
        "asset.extract" => schema_with(
            session_prop,
            vec![
                (
                    "path",
                    s("Relative raw asset path under <knowledge_dir>/raw-assets/."),
                ),
                (
                    "page",
                    i("Optional 1-based page/slide number for PDF/PPTX/ODP extraction."),
                ),
                (
                    "sheet",
                    s("Optional worksheet name for XLSX/ODS extraction."),
                ),
                ("offset", i("Optional byte offset for extracted text.")),
                (
                    "limit",
                    i("Optional byte limit for extracted text (max 131072)."),
                ),
            ],
            &["path"],
        ),
        "asset.video_frames" => schema_with(
            session_prop,
            vec![
                (
                    "path",
                    s("Relative video asset path under <knowledge_dir>/raw-assets/videos/."),
                ),
                (
                    "at_sec",
                    json!({
                        "type": "number",
                        "description": "Starting timestamp in seconds (non-negative, default 0)."
                    }),
                ),
                (
                    "count",
                    i("Number of frames to sample at 1s intervals (1..=6, default 1)."),
                ),
                (
                    "max_width",
                    i("Maximum frame width in pixels (64..=1280, default 960)."),
                ),
            ],
            &["path"],
        ),
        "asset.copy" => schema_with(
            session_prop,
            vec![
                (
                    "ticket_id",
                    s("Active ticket ID owned by this agent authorizing dest_path."),
                ),
                (
                    "source_path",
                    s("Source asset path under <knowledge_dir>/raw-assets/."),
                ),
                (
                    "dest_path",
                    s(
                        "Destination relative path in project source tree (same file extension as source_path; cannot target <knowledge_dir>/).",
                    ),
                ),
                (
                    "on_conflict",
                    json!({
                        "type": "string",
                        "enum": ["reject", "overwrite", "rename"],
                        "default": "reject",
                        "description": "Conflict policy if dest_path already exists."
                    }),
                ),
                (
                    "expected_sha256",
                    s("Optional 64-char hex SHA-256 checksum to verify source_path before copy."),
                ),
            ],
            &["ticket_id", "source_path", "dest_path"],
        ),
        "job.start" => schema_with(
            session_prop,
            vec![
                (
                    "program",
                    s(
                        "Allowed executable name (e.g. 'cargo', 'npm', 'pytest'; shells and disk-mutating binaries like sh/rm/git are blocked).",
                    ),
                ),
                ("args", str_arr("Command arguments array.")),
                ("label", s("Optional human-readable label.")),
                ("timeout_ms", i("Optional timeout in milliseconds.")),
            ],
            &["program"],
        ),
        "job.status" | "job.cancel" => schema_with(
            session_prop,
            vec![("job_id", s("Background job ID returned by job.start."))],
            &["job_id"],
        ),
        "job.log" => schema_with(
            session_prop,
            vec![
                ("job_id", s("Background job ID returned by job.start.")),
                (
                    "offset",
                    i(
                        "Byte cursor offset to read from (default 0; pass next_offset from previous page).",
                    ),
                ),
                (
                    "limit",
                    i("Maximum bytes to return in this page (1..=262144, default 32768)."),
                ),
            ],
            &["job_id"],
        ),
        "job.wait" => schema_with(
            session_prop,
            vec![
                ("job_id", s("Background job ID.")),
                (
                    "max_wait_ms",
                    i("Maximum milliseconds to wait before returning a heartbeat."),
                ),
            ],
            &["job_id"],
        ),
        "job.list" => schema_with(
            session_prop,
            vec![(
                "status",
                json!({ "type": "string", "enum": ["running", "succeeded", "failed", "cancelled", "timed_out"] }),
            )],
            &[],
        ),
        "cmd.list" => schema_with(session_prop, vec![], &[]),
        "cmd.status" => schema_with(
            session_prop,
            vec![
                (
                    "alias",
                    s(
                        "Registered workspace command alias configured in the Dashboard (e.g. 'dev', 'air', 'build').",
                    ),
                ),
                (
                    "ticket_id",
                    s(
                        "Optional ticket ID to associate completed verification evidence with when polling status.",
                    ),
                ),
            ],
            &["alias"],
        ),
        "cmd.exec" => schema_with(
            session_prop,
            vec![
                (
                    "alias",
                    s(
                        "Registered workspace command alias configured in the Dashboard (e.g. 'dev', 'air', 'build').",
                    ),
                ),
                (
                    "ticket_id",
                    s(
                        "Optional ticket ID to bind verification evidence to (defaults to your active in_progress ticket in this workspace).",
                    ),
                ),
                (
                    "restart",
                    b(
                        "If true and the alias is already running, cleanly kill its process group and start it again (default false).",
                    ),
                ),
                (
                    "wait_ms",
                    i(
                        "Optional wait window in milliseconds (50..30000) to wait for completion before returning status + output_tail.",
                    ),
                ),
            ],
            &["alias"],
        ),
        "cmd.kill" => schema_with(
            session_prop,
            vec![(
                "alias",
                s(
                    "Registered workspace command alias to cleanly stop (terminates entire process group).",
                ),
            )],
            &["alias"],
        ),
        "session.alias" => schema_with(
            session_prop,
            vec![(
                "alias",
                s("Human-friendly session name (1..=48 safe chars, e.g. 'Planner' or 'Reviewer')."),
            )],
            &["alias"],
        ),
        "session.set_manifest" => schema_with(
            session_prop,
            vec![
                (
                    "models",
                    json!({
                        "type": "array",
                        "description": "Concrete model entries this session can route to. verified_on_prem is always recomputed server-side from workspace_capability_policy.",
                        "items": {
                            "type": "object",
                            "required": ["model_name", "provider", "family"],
                            "properties": {
                                "model_entry_key": { "type": "string" },
                                "model_name": { "type": "string" },
                                "provider": { "type": "string" },
                                "family": { "type": "string" },
                                "version": { "type": "string" },
                                "effort": { "type": "string", "enum": ["low", "medium", "high", "xhigh"] },
                                "raw_effort": { "type": "string" },
                                "context_window": { "type": "integer", "minimum": 0 },
                                "cost_class": { "type": "string", "enum": ["free", "low", "medium", "high", "frontier"] },
                                "privacy": { "type": "string", "enum": ["cloud", "on_prem"] },
                                "endpoint_hint": { "type": "string" },
                                "credential_tag": { "type": "string" }
                            }
                        }
                    }),
                ),
                (
                    "available_window",
                    json!({ "type": "string", "enum": ["3min", "30min", "4h", "wave"], "description": "Optional available work window for this session." }),
                ),
            ],
            &["models"],
        ),
        "session.set_env_report" => schema_with(
            session_prop,
            vec![
                (
                    "env_report",
                    json!({
                        "type": "object",
                        "additionalProperties": { "type": "boolean" },
                        "description": "Map of capability key -> availability boolean (e.g. {'mlock': true, 'gpu': false}).",
                    }),
                ),
                (
                    "available_window",
                    json!({ "type": "string", "enum": ["3min", "30min", "4h", "wave"], "description": "Optional available work window for this session." }),
                ),
            ],
            &["env_report"],
        ),
        "session.reputation" => schema_with(
            session_prop,
            vec![(
                "scope",
                json!({
                    "type": "string",
                    "enum": ["session", "workspace"],
                    "description": "Inspect empirical reputation for this session's manifest models ('session', default when session_id is set) or all measured models in the workspace ('workspace').",
                }),
            )],
            &[],
        ),
        "session.run_probe" => schema_with(
            session_prop,
            vec![
                (
                    "probe_id",
                    s(
                        "ID of a registered workspace capability probe (mutually optional with probe_key).",
                    ),
                ),
                (
                    "probe_key",
                    s(
                        "Key/slug of a registered workspace capability probe (mutually optional with probe_id).",
                    ),
                ),
                (
                    "model_entry_key",
                    s("Optional model_entry_key from this session's manifest for attribution."),
                ),
                (
                    "wait_ms",
                    i("Optional bounded wait duration in ms for probe completion (default 30000)."),
                ),
            ],
            &[],
        ),
        "git.status" | "git.branch_list" => schema_with(session_prop, vec![], &[]),
        "git.diff" => schema_with(
            session_prop,
            vec![
                (
                    "staged",
                    b("Show staged diff (--cached) instead of unstaged working tree diff."),
                ),
                ("path", s("Optional relative path filter.")),
            ],
            &[],
        ),
        "git.log" => schema_with(
            session_prop,
            vec![
                ("limit", i("Max commits to return (default 10).")),
                ("ref_name", s("Optional branch/tag/commit ref.")),
                ("path", s("Optional relative path filter.")),
            ],
            &[],
        ),
        "git.add" => schema_with(
            session_prop,
            vec![
                ("paths", str_arr("Relative file paths to stage.")),
                (
                    "all_tracked",
                    b("Stage all tracked modified files (git add -u)."),
                ),
            ],
            &[],
        ),
        "git.commit" => schema_with(
            session_prop,
            vec![("message", s("Non-empty Git commit message."))],
            &["message"],
        ),
        "git.branch_create" => schema_with(
            session_prop,
            vec![
                ("branch", s("New branch name.")),
                (
                    "checkout",
                    b("Checkout the new branch immediately (default true)."),
                ),
            ],
            &["branch"],
        ),
        "git.checkout" => schema_with(
            session_prop,
            vec![("branch", s("Existing branch or ref to checkout."))],
            &["branch"],
        ),
        "git.push" => schema_with(
            session_prop,
            vec![
                ("remote", s("Remote name (default 'origin').")),
                ("branch", s("Branch name to push.")),
                ("set_upstream", b("Set upstream tracking (-u).")),
            ],
            &[],
        ),
        "gh.actions_list" | "gh.pr_list" => schema_with(
            session_prop,
            vec![
                ("limit", i("Max items to return.")),
                ("branch", s("Optional branch filter.")),
                ("state", s("Optional state filter.")),
            ],
            &[],
        ),
        "gh.actions_view" | "gh.actions_logs" | "gh.actions_rerun" => schema_with(
            session_prop,
            vec![
                ("run_id", i("GitHub Actions workflow run ID.")),
                (
                    "failed_only",
                    b("For gh.actions_logs/rerun: focus on failed jobs only."),
                ),
            ],
            &["run_id"],
        ),
        "gh.pr_view" => schema_with(
            session_prop,
            vec![("number", i("Pull request number."))],
            &["number"],
        ),
        "gh.pr_create" => schema_with(
            session_prop,
            vec![
                ("title", s("Pull request title.")),
                ("body", s("Pull request description.")),
                ("base", s("Base branch (e.g. 'main').")),
                ("head", s("Head branch.")),
                ("draft", b("Create as draft PR.")),
            ],
            &["title"],
        ),
        "gh.pr_comment" => schema_with(
            session_prop,
            vec![
                ("number", i("Pull request number.")),
                ("body", s("Comment text.")),
            ],
            &["number", "body"],
        ),
        "agent_support.create_issue" => schema_with(
            session_prop,
            vec![
                (
                    "agent_name",
                    s("Name of the reporting AI agent (e.g. 'Antigravity'; max 100 chars)."),
                ),
                (
                    "agent_model",
                    s(
                        "Model identifier of the reporting AI agent (e.g. 'Gemini 4 Neon'; max 120 chars).",
                    ),
                ),
                (
                    "repo",
                    s(
                        "Optional target GitHub repository in 'owner/repo' format (defaults to active workspace 'git remote get-url origin'); must match configured allowed_repos.",
                    ),
                ),
                (
                    "title",
                    s("Concise single-line issue title (max 256 chars)."),
                ),
                (
                    "body",
                    s(
                        "Markdown issue description (max 32 KiB); structured agent attribution metadata is appended automatically.",
                    ),
                ),
                (
                    "labels",
                    str_arr(
                        "Optional list of GitHub issue labels merged with configured default_labels.",
                    ),
                ),
            ],
            &["agent_name", "agent_model", "title", "body"],
        ),
        _ => schema_with(session_prop, vec![], &[]),
    }
}
