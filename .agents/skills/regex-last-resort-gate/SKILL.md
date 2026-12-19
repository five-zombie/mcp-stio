---
name: regex-last-resort-gate
description: Enforce regex as a strict last resort after evaluating simpler string methods, stdlib parsers, AST/grammar tools, and state-machine lexers, then validate approved regexes against false confirmations, ReDoS backtracking, encoding/Unicode traps, portability limits, and a >= 90% multi-case test gate. Use whenever writing, editing, reviewing, or proposing a regular expression, pattern matcher, input validator, log extractor, or code/schema scraper.
metadata:
  short-description: Use regex last; validate >= 90% and trap false confirmations
---

# Regex Last Resort Gate

A validation gate that treats regular expressions as the **last resort**. Because regex patterns are rigid and prone to silent false confirmations, every task must evaluate simpler and safer alternatives first. When a regex is genuinely necessary, it must pass static AST hazard linting, empirical ReDoS timing probes, and a multi-case test suite (minimum 10 diverse tests including adversarial false-confirmation traps) at `>= 90%` accuracy before approval.

## When to Use

- Writing, reviewing, or refactoring any regex (`re`, `RegExp`, `regex` crate, `regexp`, `sed`/`grep -E`).
- Validating formatted strings (IDs, versions, URLs, emails, paths, dates, IPs, JSON/TOML/XML, code syntax).
- Extracting structured tokens from source code, schemas, diffs, logs, or markdown.
- Auditing an existing regex that might falsely confirm invalid inputs, silently truncate captures, or hang on crafted inputs.

## Step 1: Climb the Alternatives Ladder First

Try these levels in strict order and stop at the first viable tool. Document concrete reasons before descending to Level 5.

1. **Exact / built-in string methods (`exact_string`):** `==`, `in`, `startswith`, `endswith`, `split`, `partition`, `strip`, `removeprefix`, `removesuffix`, `replace`. Fast, linear-time, and free of escaping or backtracking bugs.
2. **Format-specific standard parsers (`stdlib_parser`):** `json`, `tomllib`, `csv`, `xml.etree.ElementTree`, `html.parser`, `urllib.parse`, `ipaddress`, `email.utils`, `pathlib`, `datetime.fromisoformat`, `shlex.split`, `configparser`.
3. **AST, grammar, or LSP tools (`ast_or_grammar`):** Python `ast`, Rust `syn` / `rust-analyzer`, Tree-sitter, TypeScript compiler API, structured JSON Schema comparison. Use these for source code, APIs, and schemas.
4. **Tokenizer, lexer, or state machine (`lexer_or_state_machine`):** Required for nested brackets/braces (`()`, `{}`, `[]`, `<>`), comments plus string literals with escapes, multi-line context, and streaming protocols.
5. **Anchored, bounded, validated regex (last resort):** Allowed only when Levels 1 to 4 are genuinely unsuitable or unavailable, and the pattern passes `scripts/regex_gate.py`.

## Step 2: Check Common Regex Hazards Before Testing

Review every candidate pattern for these failure modes:

- **False confirmation (false positive):** Unanchored `search` matching substrings (`admin` in `badminton`), missing start/end anchors, or `match` anchoring only the start.
- **Trailing newline `$` trap:** In Python, `$` matches immediately before a trailing `\n`. Use `\A` and `\Z` with `fullmatch`.
- **Unescaped dot `.` wildcard:** `v1.2` matches `v1X2`. Escape literal dots as `\.`.
- **Unicode character-class trap:** `\d` and `\w` match non-ASCII Unicode digits/letters (such as Arabic-Indic `١٢٣`) in Python 3 unless `ASCII` (`re.A`) is set.
- **Catastrophic backtracking (ReDoS):** Nested quantifiers like `(a+)+` or overlapping alternations like `(a|aa)+` can stall CPU exponentially on mismatched input.
- **Multiple unbounded `.*` / `.+`:** Greedy or repeated wildcards bleed across delimiters and trigger quadratic backtracking.
- **Alternation prefix shadowing:** In `(foo|foobar)`, `foo` matches first and can truncate `foobar`. Put the longest, most specific branch first.
- **Capture-group truncation:** Quantified capture groups keep only the last iteration (or capture a prefix instead of the full identifier). Verify exact group values in tests, not just match booleans.
- **Encoding, CRLF, and invisible chars:** Check `\r\n` vs `\n`, BOM `\ufeff`, zero-width spaces `\u200b`, and NFC vs NFD normalization.
- **Cross-engine portability:** Rust `regex`, Go `regexp`, and RE2 forbid lookarounds (`(?=...)`, `(?<=...)`) and backreferences (`\1`) to preserve linear-time guarantees.
- **Escaping/injection risk:** Escape dynamic user text with `re.escape()` instead of interpolating raw strings into patterns.
- **Readability debt:** For patterns longer than 60 characters, use `VERBOSE` (`re.X`) with named groups `(?P<name>...)` and inline comments, or reconsider a parser.

## Step 3: Build a Multi-Case Manifest and Run the Gate

Locate the gate script (local copy under `.agents/skills/regex-last-resort-gate/scripts/regex_gate.py`, or materialize it to `/tmp/regex_gate.py`):

```bash
REGEX_GATE=.agents/skills/regex-last-resort-gate/scripts/regex_gate.py
python3 "$REGEX_GATE" --init-manifest /tmp/regex_manifest.json
```

Generate adversarial false-confirmation trap candidates from valid positive samples:

```bash
python3 "$REGEX_GATE" --suggest-traps --pattern '\A[A-Z]{2,4}-[0-9]{3,5}\Z' --sample 'AB-123' # optional: --flags VERBOSE,ASCII
```

Complete `/tmp/regex_manifest.json` with:

- `alternatives_evaluated`: All 4 levels (`exact_string`, `stdlib_parser`, `ast_or_grammar`, `lexer_or_state_machine`), each with boolean `viable` and concrete `rejected_reason` (>= 15 chars, >= 3 distinct non-vague technical tokens) when `viable` is `false`.
- `pattern`, `flags`, `mode` (`fullmatch`, `match`, or `search`), `purpose` (`validation`, `extraction`, or `search`), `target_engine` (`python`, `rust`, `re2`, `go`, `js`, `pcre`), and `ascii_only`.
- `tests`: Minimum **10 unique tests** (no duplicate `input` or `id` values across the suite) covering all required categories:
  - `true_positive` (>= 3 unique cases; `expected_match` must be `true`)
  - `true_negative` (>= 3 unique cases; `expected_match` must be `false`)
  - `false_confirmation_trap` (>= 3 unique adversarial near-misses such as embedded substrings, trailing `\n`, Unicode digits, unescaped dot swaps, comments/quotes; `expected_match` must be `false`)
  - `edge_case` (>= 1 unique case such as empty string `""`, whitespace, CRLF, or BOM; `expected_match` may be `true` or `false`)
  - `expected_groups` dict (only valid when `expected_match` is `true`) to catch truncated/misaligned captures; mandatory on at least one positive test (covering all named groups) when `purpose` is `extraction` and the pattern defines capture groups.
- `redos_probes`: Optional extra stress strings combined with auto-generated probes.

Run the gate calculator:

```bash
python3 "$REGEX_GATE" --manifest /tmp/regex_manifest.json
```

## Step 4: Act on the Exit Code and Decision

| Exit Code | Decision | Required Action |
| :--- | :--- | :--- |
| `0` | `PASS_REGEX` | Approved as last resort: all 4 alternatives ruled out, non-trivial pattern, >= 10 unique diverse tests, >= 90% accuracy, 0 false confirmations, 0 capture mismatches, 0 critical/ReDoS hazards. Review any non-blocking warnings before shipping. |
| `1` | `ERROR` | Fix invalid CLI flags, malformed manifest JSON, category/`expected_match` mismatch, `expected_groups` on negative tests, or regex compile errors. |
| `10` | `USE_ALTERNATIVE` | Stop using regex. Switch to the viable non-regex alternative, document concrete technical rejection reasons for all 4 levels, or replace trivial literal-only patterns (`==` / `in {...}`) with `exact_string`. |
| `20` | `BLOCK_TESTS` | Add unique tests to reach >= 10 unique inputs across all 4 required categories (`true_positive`, `true_negative`, `false_confirmation_trap`, `edge_case`), remove duplicate inputs/IDs, and cover `expected_groups` for extraction capture groups. |
| `21` | `BLOCK_FALSE_CONFIRM` | Any false positive (`fp > 0`, including `false_confirmation_trap`, `true_negative`, or `edge_case`) matched falsely or capture groups were truncated/mismatched. Tighten anchors/classes/branches or switch to a parser, then re-run. |
| `22` | `BLOCK_ACCURACY` | Overall accuracy is below 90% (due to false rejections). Fix pattern defects or replace with a non-regex approach, then re-run. |
| `23` | `BLOCK_HAZARD_REDOS` | Critical static hazard (nested quantifier including inside `ATOMIC_GROUP`, overlapping repeated branch, polynomial adjacent/unanchored overlap, `MULTILINE` or `$` unanchored validation, or non-portable engine syntax such as JS `\A`/`\Z`/`\z`/`(?P<...>`) or empirical ReDoS exponential/quadratic probe failure. Rewrite linearly or switch to a state machine/parser. |

## Verification Tests

Run the bundled unit test script directly:

```bash
python3 .agents/skills/regex-last-resort-gate/scripts/test_regex_gate.py -v
```

## Gotchas

- Never claim an alternative is non-viable with vague excuses like `"regex is easier"` or `"simpler"`; explain the concrete structural reason why the simpler tool cannot satisfy the requirement.
- Never omit `false_confirmation_trap` cases or rely on a single positive test; adversarial near-misses are where rigid regexes fail in production.
- Place temporary manifest JSON files in `/tmp` so they do not dirty the repository working tree.
