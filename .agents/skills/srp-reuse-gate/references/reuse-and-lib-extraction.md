# Reuse-First Search and Library Extraction

## The reuse-first protocol

The failure mode this gate exists for: the same function re-implemented in
every file the agent touches, because the agent never searched. The protocol
is mandatory **before creating any new symbol**:

1. **Search by name and by concept.** Search for the symbol name you intend
   to create *and* for the concepts it implements ("normalize phone number",
   "retry with backoff", "slugify"). Record the literal queries.
2. **Inspect what you find.** Open candidate files; record which ones you
   actually inspected. A search result you never opened is not evidence.
3. **Classify the finding**:
   - `existing_symbol` — an implementation of the same rule exists.
   - `coincidental_similarity` — something similar exists but implements a
     different rule in a different bounded context.
   - `none_found` — nothing relevant in scope.
4. **Decide** per the matrix in `SKILL.md` Step 4, with a concrete reason.

## Duplicating an existing symbol is never a valid decision

If `reuse_search.finding` is `existing_symbol`, the only valid decisions are
`reuse_existing` or `extend_existing`. Choosing `create_local` alongside an
existing symbol fails the gate (`20`) — including the disguised versions:

- "similar but slightly different" → extend with a parameter at the source,
  or record `coincidental_similarity` with concrete rule differences;
- "I need it async" → extend or add a separate unit, not a parallel copy;
- "the existing one is messy" → extend or fix the source; copying propagates
  the mess.

## When to extract a shared library

Extract when **all** of the following hold — and not before:

1. **Identical rule.** The logic is the same rule at every usage site, not
   similar-looking code. Test: diff the rule, not the syntax. If serving both
   sites requires boolean flags, they are different rules.
2. **Two-plus usage files.** The same rule is needed in at least two distinct
   files (`usage_sites` >= 2). Between the first and second use, keep it
   local. Between two and the threshold, duplication is cheaper than the
   wrong abstraction.
3. **Stable, nameable contract.** You can name the module after its domain
   (`textops`, `retry`, `money`, `slug`) — not after its contents' history
   (`utils`, `helpers`, `common`, `misc`).
4. **A test plan.** The extracted unit gets tests of its own; callers'
   behavior is preserved by the existing suite.

**Rule of three, refined:** extract at the second occurrence when the rule is
identical and crosses a bounded-context boundary; otherwise extract at the
third. When in doubt, wait one more occurrence — premature extraction is
harder to undo than duplication.

## Naming and placement (language-aware)

Follow the structure the project already has; detect it from ecosystem
manifests (`go.mod`, `package.json`, `pyproject.toml`, `Cargo.toml`,
`pom.xml`, `build.gradle`). The placement table lives in `SKILL.md` Step 4.

Rules that hold in every language:

- **Domain-shaped names, never grab-bags.** A new `utils.py`/`helpers.ts` is
  a coupling hub in disguise. If the module's name cannot state its domain,
  the extraction is not ready.
- **One bounded context per module.** Shared code serves one rule, not
  "whatever two callers happen to need".
- **Direction of dependency.** Callers depend on the shared module; the
  shared module depends on nothing project-specific (leaf contract). A shared
  module that imports application layers is a hub, not a leaf.
- **Private before public.** Prefer the language's project-private location
  (`internal/`, workspace package, `src/` module) until an external consumer
  genuinely needs it.

## Language notes

- **Go:** `internal/` for app-private packages; one package per domain; no
  `utils` package — name it `strutil`, `timeutil` only if the domain really
  is string/time utilities.
- **Python:** prefer a module per domain (`<pkg>/textops.py`); a `common/`
  package must still have domain-shaped submodules.
- **TypeScript/JavaScript:** monorepo workspaces (`packages/<domain>`); in a
  single app, `src/lib/<domain>`; never a global `utils` with thirty exports.
- **Rust:** workspace crates for cross-binary reuse; keep the crate's public
  API narrow.
- **Java:** Maven/Gradle multi-module with a `-common` module; package by
  domain, not by layer-type dumping grounds.

## Duplication traps

- **Fix drift:** a bug is fixed in one copy; the others silently keep it.
  Before creating a copy, grep the invariant; before editing a copy, grep the
  rule to find its siblings.
- **Renamed duplicates:** the same logic under different names
  (`formatDate` / `fmtDate` / `format_date`) evades name-based search. The
  scanner's similar-body pass compares normalized function bodies; treat a
  reported pair like any duplicate — reuse, extend, or justify the copy.
  Bodies *contained* inside a larger function (nested helpers) only pair at
  lowered thresholds: a containment pair's ratio is roughly
  `2 x shorter / total`, so the default 0.85 filters them out.
- **Escape-hatch copies:** "just this once" copies that outlive the deadline.
  The gate records the decision so the next agent sees why the copy exists.
- **Wrapper sprawl:** each file wraps the same function with trivial
  differences (a log line, a default). Extract the variation as a parameter
  into the shared unit, or accept intentional duplication explicitly.
