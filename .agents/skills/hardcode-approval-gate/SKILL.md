---
name: hardcode-approval-gate
description: "Gate hardcoded environment-shaped values—ports, hosts and URLs, IP addresses, absolute paths, timeouts, retry/limit counts, secrets, emails—behind explicit user approval and provenance. Every literal must be sourced from configuration, or carry a hardcode-approved(<approver>:<date>): <why> comment, or it blocks until the user approves. Use whenever writing or reviewing constants such as ports, endpoints, timeouts, retries, credentials, or file paths, and when auditing codebases for unexplained hardcoded values."
metadata:
  short-description: Approve hardcodes with provenance or route them to config
---

# Hardcode Approval Gate

A write-time gate for **hardcoded values with provenance**. AI agents (and
humans under deadline) sprinkle ports, hosts, timeouts, and credentials
directly into code: unasked, unexplained, and untraceable. This gate forces
the opposite order — **the value comes from configuration, or the user
approves it and the approval stays in the code**, with an approver, a date,
and a reason.

This gate complements—and does not replace—the repository's adjacent skills:

- Use `architecture-and-config-hygiene` for the config-loading audit:
  fail-fast on missing config, unsafe silent defaults, unit mismatches, and
  startup schema validation. That skill checks how configuration is *loaded*;
  this one gates how literals are *introduced*.
- Use `srp-reuse-gate` for duplicate-function discipline.

## When to Use

- Writing any constant that names an environment or deployment detail: ports,
  hosts, URLs, IPs, absolute paths, timeouts, retry counts, pool sizes,
  secrets, emails.
- Reviewing AI-generated code that introduces such literals silently.
- Auditing an existing codebase for unexplained hardcoded values (legacy
  triage with `--report-only`).

## Step 1: Prefer Configuration

The sanctioned home for environment-shaped values is configuration. Before
hardcoding anything, check whether the value belongs in config/env:

```python
port = int(os.environ["APP_PORT"])        # config-sourced: no gate hit
timeout = float(config["request_timeout"])
```

The scanner recognizes common access patterns (`os.environ`, `getenv`,
`process.env`, `config.*`, `cfg.*`, `settings.*`, typed getters) on the same
statement and skips those lines.

## Step 2: If It Must Be Hardcoded, Get Approval First

Some values are legitimately fixed: a vendor SDK bound to a port, a protocol
constant, a legacy device address. The flow is:

1. **Ask the user.** Never decide alone. The gate exists because agents skip
   this step.
2. **Record the approval in the manifest** (`--init-manifest` scaffold):
   value, category, reason, `approved_by` (the human — never the agent),
   and where the comment was added.
3. **Attach the provenance comment** in code, same line or the line above:

   ```python
   # hardcode-approved(<approver>:<YYYY-MM-DD>): vendor SDK binds to a fixed port
   PORT = 8080
   ```

   Format: `hardcode-approved(<approver>:<YYYY-MM-DD>): <why>` with a reason
   of at least 10 characters. A malformed or vague comment blocks (`20`) —
   an approval without a reason is not an approval.

## Step 3: Run the Gate

Locate the gate script (local copy under
`.agents/skills/hardcode-approval-gate/scripts/hardcode_gate.py`, or
materialize it to `/tmp/hardcode_gate.py`):

```bash
HARDGATE=.agents/skills/hardcode-approval-gate/scripts/hardcode_gate.py
python3 "$HARDGATE" --scan-root .                # strict: blocks on unapproved hits
python3 "$HARDGATE" --scan-root . --report-only  # legacy triage: report, never block
python3 "$HARDGATE" --init-manifest /tmp/hardcode_manifest.json
python3 "$HARDGATE" --manifest /tmp/hardcode_manifest.json
```

- Test files are excluded by default (`--include-tests` to scan them).
- Config file formats (YAML/TOML/JSON/INI) are **never scanned** — they are
  the sanctioned home for values.
- `--allow VALUE` or `--allow NAME` skips an exact literal or identifier.

## Exit Codes

| Exit Code | Decision | Required Action |
| :--- | :--- | :--- |
| `0` | `PASS_HARDCODE` | All hits config-sourced or approved; manifest complete. |
| `1` | `ERROR` | Fix invalid CLI flags, malformed JSON, or schema violations. |
| `10` | `BLOCK_UNAPPROVED` | Environment-shaped literals without config sourcing or approval. Ask the user; then add the comment and manifest entry. |
| `20` | `BLOCK_MALFORMED` | `hardcode-approved` comment present but malformed or too vague. Fix the format and the reason. |
| `30` | `BLOCK_MANIFEST` | Approval manifest missing fields or containing vague reasons. Complete it. |

## What Counts as a Hardcode

Six categories, detected by name-shaped assignments and literal shapes:
`network` (URLs, hosts, IPs), `port`, `path` (absolute paths), `time`
(timeout/ttl/delay names), `count` (retry/max/limit/size names), and
`identifier` (secrets, emails). Trivial values (`0`, `1`, `-1`, `true`,
`false`, `utf-8`, `json`, HTTP method names) never trigger. Full tables and
false-positive controls: [references/hardcode-categories.md](references/hardcode-categories.md).

## Verification Tests

Run the bundled unit test script directly:

```bash
python3 .agents/skills/hardcode-approval-gate/scripts/test_hardcode_gate.py -v
```

## Gotchas

- Never write an approver name that is not the human who actually approved;
  fabricating provenance is worse than asking again.
- Never "fix" a block by deleting the scanner's visibility — moving a value
  into an obfuscated form (concatenated strings, base64) violates the gate's
  intent even when the pattern misses it.
- Recurring approved values should graduate to configuration; an approval
  comment is a recorded exception, not a parking lot.
- Place temporary manifest JSON files in `/tmp` so they do not dirty the
  repository working tree.
- Cross-validator helper duplication (`GateError`, file iteration, manifest
  scaffolding) across this repository's gate scripts is intentional:
  standalone per-skill installs cannot share a library. See the repository
  README.
