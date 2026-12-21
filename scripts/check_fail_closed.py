#!/usr/bin/env python3
"""Zero-dependency static anti-regression gate for fail-closed Rust production code (T-SH.13)."""

from __future__ import annotations

import glob
import os
import re
import sys


CFG_TEST_RE = re.compile(r"#\[cfg\(test\)\]\s*(?:pub(?:\([^)]*\))?\s+)?(?:mod|fn|impl)\b")
OK_FLATTEN_RE = re.compile(r"\.ok\(\s*\)\s*\.flatten\(\s*\)")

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
]


def mask_cfg_test(text: str) -> str:
    """Replace `#[cfg(test)]` mod/fn/impl bodies with spaces while preserving line numbers."""
    chars = list(text)
    i = 0
    n = len(text)
    while i < n:
        match = CFG_TEST_RE.search(text[i:])
        if not match:
            break
        start = i + match.start()
        end_hdr = i + match.end()
        brace = text.find("{", end_hdr)
        semi = text.find(";", end_hdr)
        if semi != -1 and (brace == -1 or semi < brace):
            i = semi + 1
            continue
        if brace == -1:
            break
        depth = 0
        j = brace
        while j < n:
            ch = text[j]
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


def scan_source(path: str, text: str) -> list[tuple[str, int, str]]:
    """Return list of `(rule, line_number, path)` violations in a single Rust source file."""
    masked = mask_cfg_test(text)
    findings: list[tuple[str, int, str]] = []
    for m in OK_FLATTEN_RE.finditer(masked):
        line_no = masked.count("\n", 0, m.start()) + 1
        findings.append((".ok().flatten()", line_no, path))
    for rule_name, pattern in CRITICAL_CALL_PATTERNS:
        for m in pattern.finditer(masked):
            line_no = masked.count("\n", 0, m.start()) + 1
            findings.append((rule_name, line_no, path))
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

