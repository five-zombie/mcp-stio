//! MCP prompt specifications and `prompts/list` / `prompts/get` handlers.

use serde_json::{Value, json};

pub struct PromptSpec {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub body: &'static str,
}

pub const PROMPTS: &[PromptSpec] = &[
    PromptSpec {
        name: "mcp-studio-workflow",
        title: "MCP Studio: End-to-End Workflow & Coding Lifecycle",
        description: "Complete step-by-step skill covering session handshake, role detection (Lead Planner vs Worker), when to wait vs start, <knowledge_dir>/ docs, Plan/Ticket creation, and safe AST coding.",
        body: "# MCP Studio End-to-End Agent Workflow & Coding Skill\n\n\
Follow this exact sequence every time you connect to an MCP Studio workspace:\n\n\
## Tool Invocation Format (Grouped Mode & `tools.schema`)\n\
- By default (`tool_list_mode = \"grouped\"`), `tools/list` publishes **12 domain group tools** (`group.workflow`, `group.plans`, `group.tickets`, `group.files`, `group.editor`, `group.symbols`, `group.knowledge`, `group.assets`, `group.jobs`, `group.git`, `group.github`, `group.web`) plus standalone `batch.exec`, `tools.schema`, and conditional `group.upstream`.\n\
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
     - If you encounter a concrete bug or SRP split blocker outside your active ticket scope, submit `ticket.request` (`ticket_type: \"bugfix\" | \"refactor\"`, `reason`, `knowledge_refs`, `files`, `urgency: \"normal\" | \"emergency\"`; `emergency` max 5 active/session with 3-minute Lead review timeout).\n\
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
