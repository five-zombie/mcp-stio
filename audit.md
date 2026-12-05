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
for f in crates/core/src/*.rs crates/storage/src/*.rs \
         crates/server/src/*.rs crates/ast-engine/src/*.rs; do
  awk '/#\[cfg\(test\)\]/{exit} /(\.unwrap\(\)|\.expect\()/{print FILENAME":"NR}' "$f"
done | grep -v unwrap_or

# b. panic!/todo!/unimplemented! in production — MUST BE EMPTY
for f in crates/core/src/*.rs crates/storage/src/*.rs \
         crates/server/src/*.rs crates/ast-engine/src/*.rs; do
  awk '/#\[cfg\(test\)\]/{exit} /(panic!|todo!|unimplemented!)/{print FILENAME":"NR}' "$f"
done

# c. unsafe — MUST BE EMPTY unless there is a written decision (decisions.md)
grep -rn "unsafe" crates/*/src --include="*.rs"

# d. let _ = — manually classify each occurrence:
#    by-design (with a justification comment) vs swallowing a failure (fix it)
grep -rn "let _ =" crates/*/src --include="*.rs"
```

Classifications of `let _ =` that are **acceptable** (a justification comment is required in the code):
- best-effort rollback on a transaction that has already failed;
- a oneshot send to a receiver that is already gone (the executor still records the result);
- startup `OnceLock::set` (failure = wiring bug, clearly visible in the usage path).

Classifications that are **not acceptable**: persistence failures for history/audit —
see NFR-4; these must be visible (metrics/error), for example: `persist_errors`.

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
| **knl-view** | Architecture navigation without grep: trace-before-edit, symbol connectivity verification (anti-dead-code), dependency coupling/circular detection, `sources sync` after edits | **Mandatory** before & after every edit (AGENTS.md protocol) |
| **architecture-and-config-hygiene** | SRP module boundaries, circular dependencies, dead code, logic duplication, unsafe config defaults, startup validation | After every sub-phase is completed; mandatory when touching `config/`, crate boundaries, or new module structure |
| **business-logic-and-input-validation** | Domain correctness: ticket state transitions, boundary conditions (empty scope = deny), boundary input validation, calculations (deadlines, contract budgets) | When touching the task board, queue semantics, scope/enforcement, or live planning (D23/D24) |
| **data-integrity-and-lifecycle** | Schema integrity (constraints, composite FKs), transaction safety (atomic claims), idempotent mutations, retention/lifecycle (janitor, expires_at) | When touching migrations, schema, SQL queries, or ticket/tool_call CRUD |
| **application-security-and-isolation** | Authn/authz, workspace isolation (D21), injection, SSRF, path traversal, secret exposure, log/error disclosure, dependency CVEs | When touching auth, routing, tunnel, upstream, or the secret service; mandatory per release |
| **evidence-led-concurrency-and-delivery** | Async reliability: cancellation, failure isolation, ownership, durability, idempotency, backpressure, fairness, graceful shutdown | When touching the queue, workers, quiesce (D17), buffer journal (D18), or sessions |
| **resilience-and-error-handling** | Silent errors (`let _ =` audit), skip/retry/fallback/propagate decisions, retry/timeout budgets, failure isolation | When touching error paths, upstream proxy, tunnel reconnect, or drain/stop |
| **observability-and-audit-trail** | Structured logging, metric cardinality, health/liveness, **append-only audit trail**, alarms (persist_errors) | When touching metrics, logging, healthz, audit_log, or adding a new alarm |
| **api-contracts-and-integrations** | MCP contract parity (`tools/list` schema), protocol version compatibility, JSON-RPC serialization fidelity, versioning | When touching `mcp-protocol.md`, MCP handlers, tool schemas, or upstream integrations |
| **performance-and-resource-efficiency** | NFR evidence: queue latency (NFR-1), startup/RSS (NFR-2), throughput (NFR-3), buffer RAM budget (D18), hot-path allocation | End-of-sub-phase benchmark; mandatory before release |

Environment skills (outside the project):

| Skill | Audit function | Trigger |
| --- | --- | --- |
| **graphify** | Deep graph analysis as a fallback when knl-view cannot answer (e.g., cross-document relationships in `.knowledges`) | Only upon explicit request (AGENTS.md rule) |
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
- `knl-view sources sync` is run after all edits.

## 6. Audit Report Format

Every audit is closed with the following table:

| # | Rule | Method | Result |
| --- | --- | --- | --- |
| 1 | Build gate | 3 commands | ✅/❌ |
| 2 | Zero unwrap/expect | static scan | ✅/❌ |
| 3 | Panic/unsafe/`let _ =` | scan + classification | ✅/❌ |
| 4 | No secrets in logs | grep + review | ✅/❌ |
| 5 | Docs in sync | file check | ✅/❌ |
| 6 | Relevant domain skills | per-skill audit (§4) | ✅/❌ + findings |

Gaps found: **record them in the table with a plan** (which sub-phase will fix them),
then do not forget `knl-view sources sync` and the commit.

## Acceptance criteria

- [ ] An audit is run before closing each sub-phase and its results are reported.
- [ ] No audit step is "manual and easy to forget": anything that can be automated
      goes into the gate/CI, and the rest is an explicit command in this document.
- [ ] Every gap has a remediation plan with a target sub-phase.
- [ ] Justifications for `let _ =`/`#[allow]` are always present in code, not only in the report.