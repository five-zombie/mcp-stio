# Evidence and Assumption Control for SRP and Reuse Claims

Use this reference before claiming a symbol has one responsibility, that no
reusable implementation exists, that duplicated code is "just similar", or
that a shared library extraction is safe.

## Claim statuses

| Status | Meaning |
| --- | --- |
| `VERIFIED_IN_SCOPE` | The claim is supported by recorded search queries, inspected files, scanner output, or build/test results within the stated boundary. |
| `CONTRADICTED_IN_SCOPE` | Direct evidence refutes the claim: a scanner hit, an existing symbol the search missed, or a failing build/test after the refactor. |
| `PARTIAL` | The property holds only for named files, packages, or languages in scope. |
| `NOT_FOUND_IN_SCOPE` | The named search was performed and nothing was found there. This does not prove global absence. |
| `UNKNOWN` | The search, structure, or verification was not performed. Never presented as a pass. |

Never upgrade `UNKNOWN` to `VERIFIED_IN_SCOPE` because a file "looks like it
has no helpers". Keep observed evidence, proposed refactors, and inference
visibly separate.

## Claim ledger

| Claim | Evidence | Status | Validation |
| --- | --- | --- | --- |
| Responsibility / reuse / extraction claim and its scope | Search queries, files inspected, `srp_gate.py` output, build/test run | One status above | Gate exit code, build, or tests |

## Assumption ledger

Record assumptions separately and never invent project conventions:

| Assumption | Impact if false | Validation | Fallback |
| --- | --- | --- | --- |
| Assumed shared code location or language convention | Library lands outside the project's structure, splits conventions | Inspect ecosystem manifest files (`go.mod`, `package.json`, `pyproject.toml`, `Cargo.toml`, `pom.xml`) and existing directories | Follow the observed convention |
| Assumed two similar functions share one rule | Boolean-flag mega-module or divergent behavior | Diff the rule at every usage site | Keep decoupled copies separate |
| Assumed a symbol is unused or local-only | Broken external or dynamic callers | Scanner plus call-site and dynamic-dispatch inspection | Reuse or extend instead of forking |

An assumption is not a fact. If it materially affects placement, extraction,
or deletion, obtain evidence or label the finding conditional.

## Completion gate

Before saying "no reusable implementation exists", "single responsibility",
"extracted to a shared library", or "no duplication introduced", require:

1. recorded search queries and inspected files for every new symbol;
2. scanner output for the affected directories (or a stated reason it was not
   run);
3. usage-site evidence when `extract_shared` was chosen;
4. build, lint, or unit tests run after any extraction or split;
5. uninspected languages, generated-code directories, and dynamic dispatch
   disclosed as `UNKNOWN`.

If any item is missing, use "proposed", "partially verified", "not observed",
or "requires validation".
