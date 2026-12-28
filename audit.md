# Audit Checklist

- **Status:** Accepted
- **Related documents:** `AGENTS.md`, `.knowledges/coding-rules.md`, `.knowledges/docs/testing-strategy.md`, `.knowledges/docs/threat-model.md`
- **When to run:** (1) before closing each sub-phase, (2) before a large commit, (3) when rules change.

This document defines the audit procedure for verifying work against project rules. All checks are
**automatic or semi-automatic** (explicit commands) — "it looks clean" is not evidence.
An audit that finds violations → fix first → re-audit.
Gaps that are not fixed must be **recorded with a plan** (which sub-phase will address them),
not left half-done.

## 1. Build Quality Gate (automatic)

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

| Command | Enforces |
| --- | --- |
| `fmt --check` | consistent formatting |
| `clippy -D warnings` | no warnings + compliance lints (unwrap/expect denied in non-test code) |
| `test --workspace` | all behavior is tested |

## 2. Static Scan (semi-automatic)

```sh
# a. unwrap/expect in production code — MUST BE EMPTY (the lint also rejects it)
for f in $(find crates -type f -path '*/src/*.rs' ! -name 'tests.rs' | sort); do
  awk '
    /#\[cfg\(test\)\]/ { pending=1; next }
    pending {
      if (/^[[:space:]]*($|#|\/\/)/) next
      if (/mod[[:space:]]+[A-Za-z0-9_]+[[:space:]]*;/) { pending=0; next }
      exit
    }
    /(\.unwrap\(\)|\.expect\()/ { print FILENAME":"NR }
  ' "$f"
done | grep -v unwrap_or

# b. panic!/todo!/unimplemented! in production — MUST BE EMPTY
for f in $(find crates -type f -path '*/src/*.rs' ! -name 'tests.rs' | sort); do
  awk '
    /#\[cfg\(test\)\]/ { pending=1; next }
    pending {
      if (/^[[:space:]]*($|#|\/\/)/) next
      if (/mod[[:space:]]+[A-Za-z0-9_]+[[:space:]]*;/) { pending=0; next }
      exit
    }
    /(panic!|todo!|unimplemented!)/ { print FILENAME":"NR }
  ' "$f"
done

# c. unsafe — MUST BE EMPTY unless there is a written decision (decisions.md)
grep -rn "unsafe" crates/*/src --include="*.rs"

# d. let _ = — error-handling bypass scan (strictly forbidden without user-authored justification)
grep -rn "let _ =" crates/*/src --include="*.rs"

# e. Hardcoded values — scan for hardcoded paths, URLs, hosts, ports, or magic literals in production code
grep -rnE '\.knowledges|https?://|127\.0\.0\.1|localhost' crates/*/src --include="*.rs"
```

### 2.1 Mandatory Error Handling, Cascading Failure Prevention & Strict Prohibition of `_` Bypasses

- **Handle errors properly first; logging is strictly a last resort.** Do not take the easy path by swallowing an error and logging it when the error can be handled properly. Propagate (`?`), return a typed/structured error, reject invalid state/params, or take a real corrective action whenever possible. Logging is allowed **only** when there is genuinely no other way to handle the error after exhausting proper handling paths.
- **Stop instead of causing a cascading failure:** When a silent or ignored error should halt an operation, **stop immediately** (propagate/return `Err` or fail fast) rather than continuing with broken/missing prerequisites.
  - *Example — missing or undefined knowledge path / env:* If a knowledge directory path (default `.knowledges` or workspace-configured `knowledge_dir`) or a required environment variable/path is missing or undefined and downstream functions depend on it, silently ignoring the error lets execution continue with an uninitialized or implicit path and causes silent cascading failures across dependent steps. Fail explicitly or resolve/enforce the required path instead of ignoring it silently.
- **Hard-to-know / non-obvious failures — do NOT ignore:** Silent or subtle failures that are **hard to know** (hidden path assumptions, missing env/path configuration, background/async/IO/DB/token errors, or non-obvious state mismatches) **must never be ignored**. Surface them explicitly via error propagation, state transitions, counters/metrics, or non-silent handling — never hide them behind `_` or `catch { /* ignore */ }`.
- **Handling blocking or lock/IO/async contention safely without breaking behavior:** When an operation blocks or encounters lock/IO/backpressure/async contention, solve the blocking cleanly without corrupting state or breaking callers: use bounded timeouts/leases, release/avoid nested locks, off-load/isolate blocking work properly, propagate cancellation/timeout errors, or degrade explicitly — never swallow errors with `_` just to make a blocking call compile or pass.
- **Bypassing errors with `_` (e.g. `let _ = ...`, `.ok()`, or empty `catch {}`) is strictly forbidden without an explicit justification.**
- **User-Only Justification Rule:** Every justification/exception for bypassing an error with `_` **MUST be written or explicitly approved by the user**. **AI agents are strictly forbidden from inventing, assuming, or supplying justifications on their own.** If an AI agent encounters a `let _ =` or believes an exception is needed, it must flag it in the audit report and ask the user to decide whether to fix it or provide an explicit approved reason (tagged in code with the user-approved justification).

### 2.2 Zero Hardcoding Policy

- **Hardcoding is prohibited** in production code (paths such as `.knowledges`, URLs, domains, hosts, ports, credentials, magic limits/timeouts, or environment-specific strings) **unless there is an acceptable, documented reason** (e.g., protocol-mandated constants, RFC/spec literals, or explicitly documented fallback defaults backed by configuration/SQLite).
- Any hardcoded value found during an audit without an acceptable reason must be refactored into configuration, workspace/DB settings, or a named protocol constant — or escalated to the user for explicit approval.

### 2.3 Optimization & Non-Degrading Performance Policy

- **Non-degrading improvement:** Optimizations are expected and must demonstrably improve efficiency (CPU, memory, latency, lock contention, or I/O) without degrading performance, capability, correctness, or security invariants.
- **Best-path verification:** Confirm that better architectural/algorithmic alternatives were evaluated (e.g., ring buffers, SQL `JOIN` vs. N+1, event-driven wakeups, subscriber-gated lazy work, reduced lock scope) rather than accepting lossy shortcuts.
- **Full parity & test coverage:** Fast paths must preserve identical security/redaction/validation guarantees and be backed by deterministic tests preventing performance or functional regressions.

## 3. Security (semi-automatic)

```sh
# secrets must not enter logs — sensitive variables must not appear in log calls
grep -rn "master_key.key\|plaintext\|secret_value\|token_value" crates/server/src
```

| Check | Reference |
| --- | --- |
| Secrets in logs/errors/responses | threat-model T3 |
| Host/Origin validation | T1 |
| Upstream SSRF guard | T2 |
| Workspace isolation (cross-workspace writes rejected) | D21, T6 |

Behavioral security checks (not static) are covered by the test suites in
`.knowledges/docs/testing-strategy.md` §3.3/§3.8 — the audit only ensures those suites run.

## 4. Skill Audit — Deep Audit by Domain

The installed skills (`.agents/skills/`, locked in `skills-lock.json`) are
**domain audit tools**. Each skill has a specific audit function and trigger;
run them according to the area touched by the sub-phase, not all of them every time.

| Skill | Audit function | Trigger (when to run) |
| --- | --- | --- |
| **knl-view** | Architecture navigation without grep: trace-before-edit, symbol connectivity verification (anti-dead-code), dependency coupling/circular detection, `sources sync` after edits | *Removed (`D57`, 2026-12-28; `e149321..c9799dd`)* — use Serena/LSP or built-in `tree-sitter` navigation |
| **architecture-and-config-hygiene** | SRP module boundaries, circular dependencies, dead code, logic duplication, unsafe config defaults, startup validation | After every sub-phase is completed; mandatory when touching `config/`, crate boundaries, or new module structure |
| **business-logic-and-input-validation** | Domain correctness: ticket state transitions, boundary conditions (empty scope = deny), boundary input validation, calculations (deadlines, contract budgets) | When touching the task board, queue semantics, scope/enforcement, or live planning (D23/D24) |
| **data-integrity-and-lifecycle** | Schema integrity (constraints, composite FKs), transaction safety (atomic claims), idempotent mutations, retention/lifecycle (janitor, expires_at) | When touching migrations, schema, SQL queries, or ticket/tool_call CRUD |
| **application-security-and-isolation** | Authn/authz, workspace isolation (D21), injection, SSRF, path traversal, secret exposure, log/error disclosure, dependency CVEs | When touching auth, routing, tunnel, upstream, or the secret service; mandatory per release |
| **evidence-led-concurrency-and-delivery** | Async reliability: cancellation, failure isolation, ownership, durability, idempotency, backpressure, fairness, graceful shutdown | When touching the queue, workers, quiesce (D17), buffer journal (D18), or sessions |
| **resilience-and-error-handling** | Silent errors (`let _ =` audit), skip/retry/fallback/propagate decisions, retry/timeout budgets, failure isolation | When touching error paths, upstream proxy, tunnel reconnect, or drain/stop |
| **observability-and-audit-trail** | Structured logging, metric cardinality, health/liveness, **append-only audit trail**, alarms (persist_errors) | When touching metrics, logging, healthz, audit_log, or adding a new alarm |
| **api-contracts-and-integrations** | MCP contract parity (`tools/list` schema), protocol version compatibility, JSON-RPC serialization fidelity, versioning | When touching `mcp-protocol.md`, MCP handlers, tool schemas, or upstream integrations |
| **performance-and-resource-efficiency** | NFR evidence: queue latency (NFR-1), startup/RSS (NFR-2), throughput (NFR-3), buffer RAM budget (D18), hot-path allocation | End-of-sub-phase benchmark; mandatory before release |
| **commit-parity-push-gate** | Enforces per-action unique git commits, calculates functional/schema reduction with mandatory concrete explanations (`scripts/gate_check.py`), requires 99% verified confidence + live checks before pushing to `main`, and diverts speculative/unconfirmed work to an `emergency/*` branch | Before committing/pushing to `main`/`master`, or when refactoring, grouping, compressing, or optimizing code/APIs/schemas where functionality could be reduced |
| **regex-last-resort-gate** | Enforces regex as a strict last resort after evaluating simpler string methods, stdlib parsers, AST/grammar tools, and lexers; validates approved regexes against false confirmations, ReDoS backtracking, Unicode/encoding traps, and a >= 90% multi-case test gate (`scripts/regex_gate.py`) | Whenever writing, editing, reviewing, or proposing any regular expression, pattern matcher, input validator, log extractor, or code/schema scraper |
| **hardcode-approval-gate** | Gates hardcoded environment-shaped values (ports, hosts/URLs, IPs, absolute paths, timeouts, retry/limit counts, secrets, emails) behind config sourcing or explicit `hardcode-approved(<approver>:<date>): <why>` provenance (`scripts/hardcode_gate.py`) | When introducing or reviewing ports, endpoints, timeouts, retries, credentials, or file paths, and during hardcoding audits (§2.2) |
| **prompt-confidence-gate** | Evaluates every user prompt against a configured minimum confidence threshold (`AGENTS.md` / `GEMINI.md` or session setting) and scores ambiguous candidate intents before acting (`scripts/score_prompt.py`) | Per-turn before executing actions, tool calls, or code changes when ambiguity exists or a threshold is configured |
| **srp-reuse-gate** | Enforces single-responsibility and reuse-first discipline: declares one responsibility, documents reuse searches, and detects duplicate or near-duplicate function bodies (`scripts/srp_gate.py`) | When writing, editing, refactoring, or reviewing new functions, modules, helpers, or shared libraries |

Environment skills (outside the project):

| Skill | Audit function | Trigger |
| --- | --- | --- |
| **graphify** | Deep graph analysis (e.g., cross-document relationships in `.knowledges`) | Only upon explicit request |
| **skill-creator** | Audits & optimizes skills themselves (trigger accuracy, evals) | When audit/skill rules change so the checklist remains accurate |

**Usage rule:** a single change usually touches 1–3 skills — run the audit for
those skills, not all of them. A full audit (all skills) is only performed at the
end of a major sub-phase and before release. Skill audit results are recorded in the
report format in §6; structural findings → `decisions.md`, domain findings → new tests
in `testing-strategy.md`.

## 5. Documentation Synchronization (manual, required)

- Behavior changes → the related documents in `.knowledges/` must change as well.
- New decisions → `docs/decisions.md` (Context/Decision/Consequences format).
- `map.json` + `README.md` are updated when documents are added/removed.
- `knl-view sources sync` is no longer required (`knl-view` integration removed per `D57`, 2026-12-28).

## 6. Audit Report Format

Every audit is closed with the following table:

| # | Rule | Method | Result |
| --- | --- | --- | --- |
| 1 | Build gate | 3 commands | ✅/❌ |
| 2 | Zero unwrap/expect | static scan | ✅/❌ |
| 3 | Panic/unsafe/`let _ =` (no unapproved `_` bypasses) | scan + user-only justification check | ✅/❌ |
| 4 | Zero hardcoding (no unapproved hardcoded values) | static scan + config review | ✅/❌ |
| 5 | No secrets in logs | grep + review | ✅/❌ |
| 6 | Docs in sync | file check | ✅/❌ |
| 7 | Relevant domain skills | per-skill audit (§4) | ✅/❌ + findings |

Gaps found: **record them in the table with a plan** (which sub-phase will fix them),
then do not forget the commit (`knl-view` removed per `D57`).

## Acceptance criteria

- [ ] An audit is run before closing each sub-phase and its results are reported.
- [ ] No audit step is "manual and easy to forget": anything that can be automated
      goes into the gate/CI, and the rest is an explicit command in this document.
- [ ] Every gap has a remediation plan with a target sub-phase.
- [ ] Zero unapproved `let _ =` error bypasses: every exception has an explicit **user-authored/user-approved** justification in code (never invented by an AI agent), proper handling/stopping is used ahead of logging (logging is a last resort only), blocking is resolved cleanly without breaking behavior, and hard-to-know failures are never ignored.
- [ ] Zero unapproved hardcoded values in production code; all remaining literals have an acceptable documented reason.