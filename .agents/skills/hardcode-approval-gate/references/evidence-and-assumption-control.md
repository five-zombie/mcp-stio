# Evidence and Assumption Control for Hardcode Claims

Use this reference before claiming a value "comes from config", that a user
approved a hardcoded literal, or that a scanner hit is a false positive.

## Claim statuses

| Status | Meaning |
| --- | --- |
| `VERIFIED_IN_SCOPE` | The claim is supported by the statement text (config access on the same line), an approval manifest entry, an explicit user statement in conversation, or scanner output. |
| `CONTRADICTED_IN_SCOPE` | Direct evidence refutes the claim: the config access is in a comment, the approver name is the agent itself, the manifest entry is incomplete, or the value appears unapproved elsewhere. |
| `PARTIAL` | The property holds only for named files, lines, or environments. |
| `NOT_FOUND_IN_SCOPE` | The named scan was performed and nothing was found there. This does not prove global absence. |
| `UNKNOWN` | The line, approval, or deployment environment was not inspected. Never presented as a pass. |

Never upgrade `UNKNOWN` to `VERIFIED_IN_SCOPE` because a value "looks
standard" (well-known ports and public URLs still need provenance). Keep
observed evidence, proposed changes, and inference visibly separate.

## Claim ledger

| Claim | Evidence | Status | Validation |
| --- | --- | --- | --- |
| Hardcode / approval claim and its scope | Statement text, comment format, manifest entry, user statement | One status above | `hardcode_gate.py` exit code, grep across files |

## Assumption ledger

Record assumptions separately and never invent approvals:

| Assumption | Impact if false | Validation | Fallback |
| --- | --- | --- | --- |
| Assumed the user approved a value | Fabricated provenance; untraceable decisions | The user stated it in this conversation, or the manifest carries their name | Ask again before writing the literal |
| Assumed the value is deployment-invariant | Breaks in other environments | Value used identically in every inspected environment | Move it to configuration |
| Assumed a hit is a false positive | Real unapproved literals slip through | Line inspected; category does not apply | Allow-list it explicitly with `--allow` |

An assumption is not a fact. If it materially affects approval or placement,
obtain evidence or label the finding conditional.

## Completion gate

Before saying "no unapproved hardcodes", "the user approved this", or "this
value comes from configuration", require:

1. the scanner was run on the affected paths (or a stated reason it was not);
2. every hit resolves to config sourcing, a formatted approval comment, or an
   explicit user statement;
3. the approval manifest entries are complete (value, category, reason,
   human approver, comment location);
4. recurring or duplicated values were flagged for graduation into
   configuration rather than approved repeatedly;
5. uninspected files, generated code, and config formats are disclosed as
   scope limits.

If any item is missing, use "proposed", "partially verified", "not observed",
or "requires validation".
