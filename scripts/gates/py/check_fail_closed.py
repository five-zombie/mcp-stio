#!/usr/bin/env python3
"""Zero-dependency static anti-regression gate for fail-closed Rust production code (T-SH.13)."""

from __future__ import annotations

import glob
import os
import re
import sys


CFG_TEST_RE = re.compile(
    r"#\[cfg\(test\)\](?:\s*#\[[^\]]*\])*\s*(?:pub(?:\([^)]*\))?\s+)?(?:mod|fn|impl)\b"
)
OK_CALL_RE = re.compile(r"\.\s*ok\s*\(\s*\)")
OK_FLATTEN_RE = re.compile(r"\.ok\(\s*\)\s*\.flatten\(\s*\)")
ROWS_FLATTEN_RE = re.compile(r"\brows\s*\.\s*flatten\s*\(\s*\)")
QUERY_MAP_CALL_RE = re.compile(r"\.\s*query_map\s*\(")
FLATTEN_HEAD_RE = re.compile(r"\s*\.\s*flatten\s*\(\s*\)")
LET_OK_SQL_RE = re.compile(
    r"\b(?:if\s+)?let\s+Ok\s*\([^)]*\)\s*=\s*[^;{}]*?\.(?:prepare|query_map)\s*\(",
    re.DOTALL,
)
COMBINATOR_RE = re.compile(r"\.\s*(and_then|filter_map|or_else)\s*\(")
METHOD_HEAD_RE = re.compile(r"\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*")
UNWRAP_OR_METHODS = frozenset({"unwrap_or", "unwrap_or_else", "unwrap_or_default"})

CRITICAL_CALL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "has_*_delegate + unwrap_or*",
        re.compile(
            r"\bhas_[a-z0-9_]*_delegate\s*\([^;{}]*?\)\s*\.unwrap_or(?:_else|_default)?\s*\(",
            re.DOTALL,
        ),
    ),
    (
        "get_policy_dsl + unwrap_or*",
        re.compile(
            r"\bget_policy_dsl\s*\([^;{}]*?\)\s*\.unwrap_or(?:_else|_default)?\s*\(",
            re.DOTALL,
        ),
    ),
    (
        "get_quotas + unwrap_or*",
        re.compile(
            r"\bget_quotas\s*\([^;{}]*?\)\s*\.unwrap_or(?:_else|_default)?\s*\(",
            re.DOTALL,
        ),
    ),
    (
        "secrets::get_secret + unwrap_or*",
        re.compile(
            r"\bsecrets::get_secret\s*\([^;{}]*?\)\s*\.unwrap_or(?:_else|_default)?\s*\(",
            re.DOTALL,
        ),
    ),
    (
        "proxy_allows_public_tunnel + unwrap_or*",
        re.compile(
            r"\bproxy_allows_public_tunnel\s*\([^;{}]*?\)\s*\.unwrap_or(?:_else|_default)?\s*\(",
            re.DOTALL,
        ),
    ),
    (
        "workspace_allows_public_auth + unwrap_or*",
        re.compile(
            r"\bworkspace_allows_public_auth\s*\([^;{}]*?\)\s*\.unwrap_or(?:_else|_default)?\s*\(",
            re.DOTALL,
        ),
    ),
    (
        "PlanStatus::parse + unwrap_or*",
        re.compile(
            r"\bPlanStatus::parse\s*\([^;{}]*?\)\s*\.unwrap_or(?:_else|_default)?\s*\(",
            re.DOTALL,
        ),
    ),
    (
        "plans json + unwrap_or*",
        re.compile(
            r"\bserde_json::from_str\s*::\s*<\s*Vec\s*<\s*(?:MilestoneSpec|DraftTicketSpec)\s*>\s*>\s*\([^;{}]*?\)\s*\.unwrap_or(?:_else|_default)?\s*\(",
            re.DOTALL,
        ),
    ),
    (
        "CorsConfig::from_json + unwrap_or*",
        re.compile(
            r"\bCorsConfig::from_json\s*\([^;{}]*?\)\s*\.unwrap_or(?:_else|_default)?\s*\(",
            re.DOTALL,
        ),
    ),
    (
        "CorsConfig json + unwrap_or*",
        re.compile(
            r"\bserde_json::from_str\s*::\s*<\s*(?:[A-Za-z0-9_]+::)*CorsConfig\s*>\s*\([^;{}]*?\)\s*\.unwrap_or(?:_else|_default)?\s*\(",
            re.DOTALL,
        ),
    ),
    (
        "cors_json parse + unwrap_or*",
        re.compile(
            r"\bserde_json::from_str\s*\([^;{}]*?cors_json[^;{}]*?\)\s*\.unwrap_or(?:_else|_default)?\s*\(",
            re.DOTALL,
        ),
    ),
]


def strip_comments_and_strings(text: str) -> str:
    """Replace Rust comments, strings, raw strings, and char literals with spaces.

    Preserves exact character length and newline positions so line numbers stay accurate.
    """
    n = len(text)
    out = list(text)
    i = 0
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        # Line comment: // ...
        if c == "/" and nxt == "/":
            j = text.find("\n", i)
            end = n if j == -1 else j
            for k in range(i, end):
                out[k] = " "
            i = end
            continue

        # Nested block comment: /* ... */
        if c == "/" and nxt == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                pair = text[j : j + 2]
                if pair == "/*":
                    depth += 1
                    j += 2
                elif pair == "*/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
            continue

        # Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        prev_is_ident = i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_")
        if not prev_is_ident and c in ("r", "b", "c"):
            r_idx = i + 1 if (c in ("b", "c") and nxt == "r") else i
            if r_idx < n and text[r_idx] == "r":
                j = r_idx + 1
                hashes = 0
                while j < n and text[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and text[j] == '"':
                    end_delim = '"' + ("#" * hashes)
                    end_pos = text.find(end_delim, j + 1)
                    end = n if end_pos == -1 else end_pos + len(end_delim)
                    for k in range(i, end):
                        if out[k] != "\n":
                            out[k] = " "
                    i = end
                    continue

        # Normal / byte / C string literal
        is_str_start = c == '"' or (
            not prev_is_ident and c in ("b", "c") and nxt == '"'
        )
        if is_str_start:
            j = i + (2 if c in ("b", "c") else 1)
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                j += 1
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
            continue

        # Char literal ('a', '\n', '\'', '\u{...}') without touching lifetimes ('a, 'static)
        if c == "'" and i + 1 < n:
            if text[i + 1] == "\\":
                j = i + 1
                while j < n and text[j] != "\n":
                    if text[j] == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if text[j] == "'":
                        j += 1
                        for k in range(i, j):
                            out[k] = " "
                        i = j
                        break
                    j += 1
                else:
                    i += 1
                continue
            if i + 2 < n and text[i + 2] == "'":
                for k in range(i, i + 3):
                    out[k] = " "
                i += 3
                continue

        i += 1
    return "".join(out)


def mask_cfg_test(cleaned: str) -> str:
    """Replace `#[cfg(test)]` mod/fn/impl bodies with spaces while preserving line numbers."""
    chars = list(cleaned)
    i = 0
    n = len(cleaned)
    while i < n:
        match = CFG_TEST_RE.search(cleaned, i)
        if not match:
            break
        start = match.start()
        end_hdr = match.end()
        brace = cleaned.find("{", end_hdr)
        semi = cleaned.find(";", end_hdr)
        if semi != -1 and (brace == -1 or semi < brace):
            i = semi + 1
            continue
        if brace == -1:
            break
        depth = 0
        j = brace
        while j < n:
            ch = cleaned[j]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    j += 1
                    break
            j += 1
        for k in range(start, j):
            if chars[k] != "\n":
                chars[k] = " "
        i = j
    return "".join(chars)


def _skip_balanced(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    n = len(text)
    depth = 0
    j = open_idx
    while j < n:
        ch = text[j]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return n


def _match_method_call(text: str, pos: int) -> tuple[str, int] | None:
    """Match `.ident(::<...>)?(` at `pos`, returning `(method_name, open_paren_idx)`."""
    m = METHOD_HEAD_RE.match(text, pos)
    if not m:
        return None
    method = m.group(1)
    idx = m.end()
    n = len(text)
    if text[idx : idx + 2] == "::":
        idx += 2
        while idx < n and text[idx].isspace():
            idx += 1
        if idx >= n or text[idx] != "<":
            return None
        idx = _skip_balanced(text, idx, "<", ">")
        while idx < n and text[idx].isspace():
            idx += 1
    if idx >= n or text[idx] != "(":
        return None
    return method, idx


def _walk_to_unwrap_or(text: str, start_pos: int) -> tuple[str, int] | None:
    """Follow chained method calls from `start_pos` until an `unwrap_or*` call is found."""
    pos = start_pos
    while True:
        matched = _match_method_call(text, pos)
        if matched is None:
            return None
        method, open_paren = matched
        if method in UNWRAP_OR_METHODS:
            return method, open_paren
        pos = _skip_balanced(text, open_paren, "(", ")")


def scan_source(path: str, text: str) -> list[tuple[str, int, str]]:
    """Return sorted list of `(rule, line_number, path)` violations in a single Rust source file."""
    cleaned = strip_comments_and_strings(text)
    masked = mask_cfg_test(cleaned)
    findings: list[tuple[str, int, str]] = []

    for m in OK_FLATTEN_RE.finditer(masked):
        line_no = masked.count("\n", 0, m.start()) + 1
        findings.append((".ok().flatten()", line_no, path))

    for m in ROWS_FLATTEN_RE.finditer(masked):
        line_no = masked.count("\n", 0, m.start()) + 1
        findings.append(("rows.flatten()", line_no, path))

    for m in QUERY_MAP_CALL_RE.finditer(masked):
        open_paren = m.end() - 1
        close_paren = _skip_balanced(masked, open_paren, "(", ")")
        if FLATTEN_HEAD_RE.match(masked, close_paren):
            line_no = masked.count("\n", 0, m.start()) + 1
            findings.append((".query_map(...).flatten()", line_no, path))

    for m in LET_OK_SQL_RE.finditer(masked):
        line_no = masked.count("\n", 0, m.start()) + 1
        findings.append(("let Ok(...) = *.prepare/query_map()", line_no, path))

    # Deduplicate by the terminal `unwrap_or*` open-paren offset so a nested chain
    # like `a.ok().and_then(|x| b(x).ok()).unwrap_or(0)` is reported once at the outermost `.ok()`.
    seen_unwrap_or_positions: set[int] = set()

    for m in OK_CALL_RE.finditer(masked):
        hit = _walk_to_unwrap_or(masked, m.end())
        if hit is None:
            continue
        _, uw_pos = hit
        if uw_pos in seen_unwrap_or_positions:
            continue
        seen_unwrap_or_positions.add(uw_pos)
        line_no = masked.count("\n", 0, m.start()) + 1
        findings.append((".ok()...unwrap_or*", line_no, path))

    for m in COMBINATOR_RE.finditer(masked):
        combinator = m.group(1)
        open_paren = m.end() - 1
        close_paren = _skip_balanced(masked, open_paren, "(", ")")
        body = masked[open_paren:close_paren]
        if not OK_CALL_RE.search(body):
            continue
        hit = _walk_to_unwrap_or(masked, close_paren)
        if hit is None:
            continue
        _, uw_pos = hit
        if uw_pos in seen_unwrap_or_positions:
            continue
        seen_unwrap_or_positions.add(uw_pos)
        line_no = masked.count("\n", 0, m.start()) + 1
        findings.append((f".{combinator}(... .ok() ...)...unwrap_or*", line_no, path))

    for rule_name, pattern in CRITICAL_CALL_PATTERNS:
        for m in pattern.finditer(masked):
            line_no = masked.count("\n", 0, m.start()) + 1
            findings.append((rule_name, line_no, path))

    findings.sort(key=lambda item: (item[1], item[0]))
    return findings


def main(argv: list[str] | None = None) -> int:
    root = argv[0] if argv else os.getcwd()
    pattern = os.path.join(root, "crates", "*", "src", "**", "*.rs")
    files = sorted(glob.glob(pattern, recursive=True))
    violations: list[tuple[str, int, str]] = []
    scanned = 0

    for full_path in files:
        rel_path = os.path.relpath(full_path, root)
        if rel_path.endswith("/tests.rs") or rel_path.endswith("\\tests.rs"):
            continue
        with open(full_path, "r", encoding="utf-8") as fh:
            text = fh.read()
        scanned += 1
        violations.extend(scan_source(rel_path, text))

    if violations:
        print(
            f"FAIL-CLOSED GATE FAILED: {len(violations)} violation(s) across {scanned} files:",
            file=sys.stderr,
        )
        for rule, line_no, path in violations:
            print(f"  - {path}:{line_no}: {rule}", file=sys.stderr)
        return 1

    print(
        f"OK: fail-closed static gate passed ({scanned} production Rust files scanned, 0 violations)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
