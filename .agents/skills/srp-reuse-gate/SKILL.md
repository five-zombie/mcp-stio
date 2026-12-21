---
name: srp-reuse-gate
description: Enforce single-responsibility and reuse-first discipline at write time—every new function, class, or module must declare one responsibility, show a reuse-first search with evidence before creation, and justify extraction into a shared library against language-appropriate project structure. Detects the same function duplicated across files. Use whenever writing, editing, refactoring, or reviewing new functions, classes, modules, helpers, or shared libraries, or when AI-generated code repeats identical logic in multiple files.
metadata:
  short-description: Enforce SRP, reuse-first search, and lib extraction timing
---

# SRP and Reuse Gate

A write-time gate for **single-responsibility** and **reuse-first** discipline.
AI-generated code tends to re-implement the same helper in every file it
touches, never searching for what already exists, and never extracting shared
logic into a proper library until duplication has already spread. This gate
forces the opposite order: **declare one responsibility, prove you searched,
then decide reuse, extend, extract, or create** — with evidence recorded in a
manifest and checked by `scripts/srp_gate.py`.

This gate complements—and does not replace—the repository's adjacent skills:

- Use `architecture-and-config-hygiene` for repo-wide structural audits
  (import cycles, coupling, dead code) **after** changes exist.
- Use `business-logic-and-input-validation` when duplicated logic violates
  domain rules or invariants.
- Use `evidence-led-concurrency-and-delivery` for async lifecycle and delivery
  durability decisions.

## When to Use

- Writing any new function, method, class, module, or shared library.
- Refactoring code that mixes responsibilities or duplicates existing logic.
- Reviewing AI-generated code that re-implements the same helper in multiple
  files or ignores existing project utilities.
- Deciding whether shared logic should move into a library and where that
  library belongs in the project's language-specific structure.

## Step 1: Map the Project First (Language-Aware)

Before writing or extracting anything, observe the project's language and
structure:

1. Identify the ecosystem from its manifest files: `go.mod` (Go),
   `package.json`/`workspaces` (TypeScript/JavaScript), `pyproject.toml` or
   `setup.py` (Python), `Cargo.toml` (Rust), `pom.xml`/`build.gradle` (Java).
2. Identify where shared code already lives (`internal/`, `pkg/`, `lib/`,
   `common/`, `core/`, `packages/`, `src/<pkg>/`) and follow that convention
   instead of inventing a new one.
3. Never create a new top-level grab-bag (`utils.*`, `helpers.*`, `misc.*`)
   when the existing structure has a domain-shaped home for the logic.

Recording `language` and `structure_observed` in the manifest is **required
when the decision is `extract_shared`** (the extraction target must match the
observed convention) and recommended — but not enforced — for every other
change.

## Step 2: Declare Single Responsibility

For every new function, method, class, or module, state its responsibility in
**one sentence** before writing it. The gate enforces this phrasing strictly:

- One verb on one domain at one abstraction level.
- No coordinating markers: `and then`, `and also`, `as well as`,
  `additionally`, `;`-joined clauses, or a bare `and` joining two verb
  phrases. "Validate input and return errors" fails the gate — validation
  returning errors is *one* responsibility; "validate input and persist it"
  is *two*.
- Size in lines is a weak proxy. The gate measures declared responsibility
  structure, not line counts.

If the statement cannot be written within these rules, the decision is
**split first** (exit code `10`): split the work into separate
single-responsibility units, then gate each unit.

## Step 3: Reuse-First Search (Mandatory Evidence)

Before creating any new symbol, perform and record a real search:

- `queries`: the literal search terms used (at least one, non-trivial).
- `files_inspected`: the files actually opened and checked.
- `finding`: `existing_symbol` | `coincidental_similarity` | `none_found`.

Vague evidence ("I searched", no queries listed) fails the gate. To catch the
opposite failure — the same helper already duplicated across files — run the
bundled scanner before writing:

```bash
python3 scripts/srp_gate.py --scan-root . --extensions py,ts,js,go,rs
```

The scanner reports symbol names defined in more than one file (exit `30`).
It also compares function **bodies**: functions with different names but
near-identical bodies — renamed duplicates — are reported in the same block.
This is a heuristic net (restructured implementations still slip through),
which is why the search evidence above remains mandatory. If your "new"
function's name or body already exists elsewhere, reuse or extend it instead
of adding another copy.

## Step 4: Decide — Reuse, Extend, Extract to Lib, or Create Local

| Finding | Decision | Requirement |
| :--- | :--- | :--- |
| Identical rule already exists | `reuse_existing` | Reference the found symbol; call it, do not copy it. |
| Exists but needs new behavior | `extend_existing` | Extend in place, keeping its single responsibility intact. |
| Same identical rule needed in >= 2 places | `extract_shared` | Full `lib_extraction` block (see below). |
| Nothing exists and it belongs to this module only | `create_local` | Allowed only when `finding` is `none_found` or backed by `duplicate_candidates`. |

### When to extract a shared library

Extract only when **all** hold:

1. The rule is **identical** at every usage site (not merely similar).
2. There are **>= 2 distinct usage files** (`usage_sites` in the manifest).
3. The contract is stable enough to name: the extracted module gets a
   domain-shaped name, and a test plan exists.

Otherwise keep it local and extract on the third occurrence. Extracting early
on coincidental similarity creates boolean-flag mega-modules (`isAdmin`,
`skipValidation`, `mode`) — worse duplication than copy-paste.

### Where the library goes (placement by language)

| Language | Project-private shared code | Public/shared package |
| :--- | :--- | :--- |
| Go | `internal/<domain>/` | `pkg/<domain>/` or its own module |
| Python | `src/<pkg>/<domain>.py` or `<pkg>/<domain>/` | separate distribution package |
| TypeScript/JS | `packages/<domain>/src` (workspaces) or `src/lib/<domain>` | workspace package |
| Rust | `crates/<domain>` in the workspace | published crate |
| Java | `<artifact>-common` module, package by domain | versioned library artifact |

Follow the structure observed in Step 1; do not import a new convention.

## Step 5: Guard Against Overengineering

Forcing SRP naively creates a second disease: abstraction spaghetti. The
`overengineering` manifest block is **optional and only belongs there when a
flag actually applies** — an absent block claims nothing, and boilerplate
`present: false` entries are forbidden noise. Every `present: true` flag
requires a written justification or the gate blocks (`50`):

- `single_implementation_interface`: an interface with one implementation is
  allowed only for a layering, testability, or extension reason.
- `pass_through_wrapper`: wrappers that only forward arguments add indirection,
  not structure.
- `flag_parameter_growth`: boolean/mode parameters that make one function serve
  two masters are hidden SRP violations.
- `single_use_helper_extraction`: a helper with exactly one caller is
  indirection, not reuse.

## Step 6: Build the Manifest and Run the Gate

Locate the gate script (local copy under
`.agents/skills/srp-reuse-gate/scripts/srp_gate.py`, or materialize it to
`/tmp/srp_gate.py`):

```bash
SRP_GATE=.agents/skills/srp-reuse-gate/scripts/srp_gate.py
python3 "$SRP_GATE" --init-manifest /tmp/srp_manifest.json
```

Complete `/tmp/srp_manifest.json` with the always-required fields — `target`,
`responsibility`, `reuse_search`, `decision`, `decision_reason`, and
`verification` — plus the blocks that apply to the decision:

- `reuse_search.existing_symbol` when the finding is `existing_symbol`.
- `duplicate_candidates` when the finding is `coincidental_similarity`.
- `lib_extraction` (including `language` and `structure_observed`) when the
  decision is `extract_shared`.
- `overengineering` only when a counterbalance flag is actually present.

Field-level requirements are documented in the scaffold and enforced by the
script.

Run the gate:

```bash
python3 "$SRP_GATE" --manifest /tmp/srp_manifest.json
```

## Exit Codes

| Exit Code | Decision | Required Action |
| :--- | :--- | :--- |
| `0` | `PASS_SRP_REUSE` | Approved: single responsibility declared, reuse-first search evidenced, decision consistent, verification recorded. Review non-blocking warnings. |
| `1` | `ERROR` | Fix invalid CLI flags, malformed manifest JSON, or schema violations. |
| `10` | `BLOCK_SPLIT` | Responsibility statement declares multiple responsibilities. Split into single-responsibility units and gate each. |
| `20` | `BLOCK_REUSE_SEARCH` | Search evidence missing, vague, or inconsistent with the decision (e.g., `create_local` despite an existing symbol). |
| `30` | `BLOCK_DUPLICATE` | Scanner found the same symbol defined in multiple files, or near-identical function bodies with different names (renamed duplicates). Reuse/extend one definition or justify each copy. |
| `40` | `BLOCK_LIB_EXTRACTION` | `extract_shared` without >= 2 usage sites, a single-source-of-truth statement, a placement target, or a test plan. |
| `50` | `BLOCK_OVERENGINEERING` | Overengineering flag marked `present` without justification. Remove the abstraction or justify it. |
| `60` | `BLOCK_VERIFICATION` | Build/tests were not run or the verification note is missing. |

## Verification Tests

Run the bundled unit test script directly:

```bash
python3 .agents/skills/srp-reuse-gate/scripts/test_srp_gate.py -v
```

## Gotchas

- Never fabricate search evidence; list the actual queries and files.
- Never pass the single-responsibility check by rephrasing two jobs into one
  longer sentence with a semicolon — the gate splits on it.
- Never unify code across bounded contexts merely because it looks similar;
  record it as `coincidental_similarity` with `duplicate_candidates` instead.
- Never pad the manifest with boilerplate `present: false` overengineering
  flags; include the block only when a flag genuinely applies.
- Place temporary manifest JSON files in `/tmp` so they do not dirty the
  repository working tree.
- Cross-validator helper duplication (`GateError`, file iteration, manifest
  scaffolding) across this repository's gate scripts is intentional:
  standalone per-skill installs cannot share a library. See the repository
  README.
