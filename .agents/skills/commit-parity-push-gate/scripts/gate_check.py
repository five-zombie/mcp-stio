#!/usr/bin/env python3
"""Commit, Functional-Reduction, Schema-Parity, and Push Confidence Gate Calculator.

Zero-dependency Python 3 script for the `commit-parity-push-gate` skill.
Inspects real git commit hygiene (including auto-detected `origin/<branch>..HEAD`),
computes functional reduction against full baseline file snapshots (and optional
JSON/MCP schemas), validates non-vague explanations with concrete caller impact,
optionally executes live verification checks, computes a deterministic 0-100 push
confidence score, and routes changes:

Exit codes:
  0  = PUSH_MAIN         (>= 99.0% verified confidence, clean on main/master)
  1  = ERROR             (invalid CLI args, unreadable files, or malformed manifest)
  10 = EMERGENCY_BRANCH  (< 99.0%, unconfirmed assumptions, unapproved reductions,
                          unlocked intent, missing checks, or non-main branch)
  20 = BLOCK_COMMIT      (dirty working tree, uncommitted/unverified/duplicate/
                          uncovered commits, or 0-commit repo)
  21 = BLOCK_EXPLAIN     (reduced capability missing valid non-vague reason or impact)
  22 = BLOCK_VERIFY      (verification check failed, or --require-executed-checks unmet)
"""

from __future__ import annotations

import argparse
import ast
import datetime as dt
import json
import os
import re
import shlex
import stat
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

MAX_JSON_BYTES = 16 * 1024 * 1024  # hardcode-approved(rachmanzz:2026-12-21): internal safety cap, unit-tested


EXIT_CODES = {
    "PUSH_MAIN": 0,
    "ERROR": 1,
    "EMERGENCY_BRANCH": 10,
    "BLOCK_COMMIT": 20,
    "BLOCK_EXPLAIN": 21,
    "BLOCK_VERIFY": 22,
}

MAIN_BRANCH_NAMES = {"main", "master"}
SOURCE_EXTENSIONS = {".rs", ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".go"}
IDENT_PART = r"(?:r\#)?[A-Za-z_][A-Za-z0-9_]*"

RUST_ITEM_RE = re.compile(
    rf"""
    ^\s*pub(\s*\([^)]*\))?\s+                # visibility (restricted if group 1 present)
    (?:async\s+)?(?:unsafe\s+)?(?:const\s+)? # optional qualifiers
    (?:extern\s+(?:"[^"]*"\s+)?)?            # optional extern ABI
    (fn|struct|enum|trait|type|mod|static|const)\s+
    ({IDENT_PART})                           # item identifier
    """,
    re.VERBOSE,
)
RUST_MOD_OPEN_RE = re.compile(
    rf"""
    ^\s*
    (pub(\s*\([^)]*\))?\s+)? # optional pub / pub(...)
    mod\s+({IDENT_PART})\s*\{{
    """,
    re.VERBOSE,
)
RUST_TRAIT_FN_RE = re.compile(
    rf"""
    ^\s*
    (?:async\s+)?(?:unsafe\s+)?(?:const\s+)?
    (?:extern\s+(?:"[^"]*"\s+)?)?
    fn\s+({IDENT_PART})\b
    """,
    re.VERBOSE,
)
RUST_TRAIT_ASSOC_RE = re.compile(rf"^\s*(type|const)\s+({IDENT_PART})\b")
RUST_FIELD_RE = re.compile(
    rf"""
    ^\s*pub(\s*\([^)]*\))?\s+ # pub or pub(...)
    ({IDENT_PART})\s*:        # field identifier followed by colon
    """,
    re.VERBOSE,
)
RUST_TUPLE_PUB_RE = re.compile(r"^\s*pub(\s*\([^)]*\))?\s+")
RUST_LEADING_ATTR_RE = re.compile(r"^\s*#!?\[[^\]]*\]\s*")

TS_EXPORT_DECL_RE = re.compile(
    r"""
    ^\s*export\s+(?:default\s+)?(?:async\s+)?(?:declare\s+)?
    (function|class|const|let|var|type|interface|enum)\s+
    ([A-Za-z_$][A-Za-z0-9_$]*)
    """,
    re.VERBOSE,
)
TS_EXPORT_STAR_AS_RE = re.compile(
    r"^\s*export\s+\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+from\b"
)
TS_EXPORT_STAR_RE = re.compile(r"^\s*export\s+\*\s+from\s+[\"']([^\"']+)[\"']")
TS_EXPORT_BRACE_RE = re.compile(r"^\s*export\s+(?:type\s+)?\{([^}]*)\}")
TS_RESERVED_METHODS = {
    "constructor",
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "return",
    "throw",
    "typeof",
    "super",
    "new",
    "function",
}
TS_METHOD_MODIFIERS = {
    "public",
    "static",
    "async",
    "readonly",
    "override",
    "abstract",
    "get",
    "set",
}

GO_METHOD_RE = re.compile(
    r"""
    ^\s*func\s*\(([^)]*)\)\s*  # receiver
    ([A-Z][A-Za-z0-9_]*)       # exported method name
    (?:\[[^\]]*\])?\s*\(       # optional type params + args
    """,
    re.VERBOSE,
)
GO_FUNC_RE = re.compile(r"^\s*func\s+([A-Z][A-Za-z0-9_]*)(?:\[[^\]]*\])?\s*\(")
GO_DECL_RE = re.compile(r"^\s*(type|var|const)\s+([A-Z][A-Za-z0-9_]*)\b")
GO_GROUP_OPEN_RE = re.compile(r"^\s*(type|var|const)\s*\(\s*\Z")
GO_GROUP_ITEM_RE = re.compile(r"^\s*([A-Z][A-Za-z0-9_]*)\b")
PY_FALLBACK_RE = re.compile(r"^(?:async\s+)?(?:def|class)\s+([A-Za-z][A-Za-z0-9_]*)")

# English and Indonesian vague words rejected as sole justification.
VAGUE_REASON_TOKENS = {
    "cleanup",
    "clean",
    "optimization",
    "optimize",
    "optimise",
    "refactor",
    "refactoring",
    "misc",
    "wip",
    "unused",
    "deprecated",
    "removed",
    "remove",
    "simplify",
    "simplified",
    "todo",
    "tbd",
    "fix",
    "fixed",
    "update",
    "updated",
    "updates",
    "change",
    "changed",
    "changes",
    "minor",
    "general",
    "better",
    "test",
    "testing",
    "temp",
    "temporary",
    "stuff",
    "housekeeping",
    "dead",
    "none",
    # Indonesian
    "pembersihan",
    "bersihkan",
    "bersih",
    "rapikan",
    "merapikan",
    "rapi",
    "optimasi",
    "optimalisasi",
    "refaktor",
    "perbaikan",
    "perbaiki",
    "perbarui",
    "perubahan",
    "ubah",
    "hapus",
    "dihapus",
    "menghapus",
    "sementara",
    "kecil",
    "umum",
    "lainnya",
    "biasa",
    "standar",
    "kosong",
    "dipakai",
    "terpakai",
    "coba",
    "tes",
    "nanti",
    "belakangan",
    "baik",
    "lama",
    "baru",
}
FILLER_TOKENS = {
    "a",
    "an",
    "and",
    "api",
    "as",
    "at",
    "be",
    "by",
    "code",
    "file",
    "files",
    "for",
    "from",
    "function",
    "in",
    "is",
    "it",
    "just",
    "less",
    "more",
    "not",
    "now",
    "of",
    "on",
    "or",
    "some",
    "that",
    "the",
    "this",
    "to",
    "was",
    "were",
    "with",
    # Indonesian
    "dan",
    "yang",
    "yg",
    "untuk",
    "utk",
    "dengan",
    "dgn",
    "pada",
    "dari",
    "ke",
    "di",
    "ini",
    "itu",
    "saja",
    "biar",
    "agar",
    "supaya",
    "lebih",
    "tidak",
    "tak",
    "ada",
    "dampak",
    "kode",
    "fungsi",
    "sudah",
    "belum",
    "tanpa",
    "apa",
    "karena",
    "krn",
}
VAGUE_IMPACT_VALUES = {
    "",
    "none",
    "n/a",
    "na",
    "tbd",
    "todo",
    "unknown",
    "minimal",
    "low",
    "nothing",
    "no impact",
    "zero impact",
    "tidak ada",
    "tidak ada dampak",
    "aman",
    "sama saja",
}
NO_IMPACT_PHRASE_RE = re.compile(
    r"""
    \b(?:
        (?:no|zero)\s+
        (?:(?:real|known|caller|user|visible|breaking)\s+)?
        (?:impacts?|effects?|changes?)
        | nothing\s+changes?
        | (?:doesn't|does\s+not|won't|will\s+not)\s+(?:affect|impact|break)
        | tidak\s+(?:ada\s+(?:dampak|pengaruh|efek|perubahan)|berpengaruh|berdampak|memengaruhi|mempengaruhi)
    )\b
    """,
    re.IGNORECASE | re.VERBOSE,
)

SAMPLE_MANIFEST: dict[str, Any] = {
    "slug": "change-topic",
    "user_intent_locked": False,
    "completed_actions": [
        {
            "id": "ACT-1",
            "summary": "Describe one discrete completed action",
            "committed": True,
            "commit_sha": "<replace-with-real-git-commit-sha>",
        }
    ],
    "before_capabilities": [
        "example_function_a",
        "example_function_b",
    ],
    "after_capabilities": [
        "example_function_a",
        "example_function_b",
    ],
    "removed_explanations": {
        # "example_function_b": {
        #     "reason": "Concrete technical reason why this capability was removed or replaced",
        #     "impact": "Exact caller or user-visible impact after this change",
        #     "replacement": "New equivalent capability or 'none'",
        #     "approved_by_user": False
        # }
    },
    "verification_checks": [
        {"name": "format", "passed": True},
        {"name": "lint", "passed": True},
        {"name": "tests", "passed": True},
    ],
    "assumptions": [
        # {
        #     "description": "State any assumption made",
        #     "severity": "medium",
        #     "user_confirmed": False
        # }
    ],
}


class GateError(ValueError):
    """Raised when CLI inputs or manifest JSON violate the gate contract."""


def run_git(repo: Path, args: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def run_git_raw(repo: Path, args: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr.strip()


def _parse_porcelain_z(raw: str) -> list[str]:
    entries: list[str] = []
    tokens = raw.split("\0")
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if not tok:
            i += 1
            continue
        status = tok[:2]
        entries.append(tok)
        if "R" in status or "C" in status:
            i += 2
        else:
            i += 1
    return entries


def inspect_git_state(repo: Path) -> dict[str, Any]:
    rc_wt, inside, err_wt = run_git(repo, ["rev-parse", "--is-inside-work-tree"])
    if rc_wt != 0 or inside != "true":
        return {
            "is_git_repo": False,
            "has_commits": False,
            "error": err_wt or "not a git repository",
            "branch": "",
            "dirty_files": [],
            "head_sha": "",
            "head_full_sha": "",
            "remote_tracking_exists": False,
            "ahead_of_remote": 0,
            "recent_commits": [],
        }

    _, porcelain_raw, _ = run_git_raw(
        repo, ["-c", "core.quotepath=false", "status", "--porcelain", "-z"]
    )
    dirty_files = _parse_porcelain_z(porcelain_raw)

    rc_head, head_full_sha, _ = run_git(repo, ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
    has_commits = rc_head == 0 and bool(head_full_sha)
    if not has_commits:
        rc_sym, sym_branch, _ = run_git(repo, ["symbolic-ref", "--short", "HEAD"])
        branch = sym_branch if rc_sym == 0 else "HEAD"
        return {
            "is_git_repo": True,
            "has_commits": False,
            "branch": branch,
            "dirty_files": dirty_files,
            "head_sha": "",
            "head_full_sha": "",
            "remote_tracking_exists": False,
            "ahead_of_remote": 0,
            "recent_commits": [],
        }

    _, branch, _ = run_git(repo, ["rev-parse", "--abbrev-ref", "HEAD"])
    _, head_sha, _ = run_git(repo, ["rev-parse", "--short", "HEAD"])
    _, log_out, _ = run_git(repo, ["log", "-n", "10", "--oneline"])
    recent_commits = [line for line in log_out.splitlines() if line.strip()]

    remote_tracking_exists = False
    ahead_of_remote = 0
    if branch and branch != "HEAD":
        rc_rem, _, _ = run_git(
            repo, ["rev-parse", "--verify", "--quiet", f"origin/{branch}^{{commit}}"]
        )
        if rc_rem == 0:
            remote_tracking_exists = True
            rc_cnt, cnt_out, _ = run_git(repo, ["rev-list", "--count", f"origin/{branch}..HEAD"])
            if rc_cnt == 0 and cnt_out.isdigit():
                ahead_of_remote = int(cnt_out)

    return {
        "is_git_repo": True,
        "has_commits": True,
        "branch": branch,
        "dirty_files": dirty_files,
        "head_sha": head_sha,
        "head_full_sha": head_full_sha,
        "remote_tracking_exists": remote_tracking_exists,
        "ahead_of_remote": ahead_of_remote,
        "recent_commits": recent_commits,
    }


def strip_rust_comments_and_strings(source: str) -> str:
    """Replaces Rust comments and string literal bodies while preserving newlines and `r#ident`."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue

        if ch == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if source[i] == "\n":
                        out.append("\n")
                    i += 1
            continue

        # Raw / byte-raw / c-raw strings: r#"..."#, br#"..."#, cr#"..."#
        is_raw_start = (
            (ch == "r" and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_")))
            or (
                ch in ("b", "c")
                and nxt == "r"
                and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_"))
            )
        )
        if is_raw_start:
            j = i + (2 if ch in ("b", "c") else 1)
            hashes = 0
            while j < n and source[j] == "#":
                hashes += 1
                j += 1
            if j < n and source[j] == '"':
                i = j + 1
                out.append('""')
                close_seq = '"' + ("#" * hashes)
                end_idx = source.find(close_seq, i)
                if end_idx == -1:
                    out.append("\n" * source.count("\n", i))
                    break
                out.append("\n" * source.count("\n", i, end_idx))
                i = end_idx + len(close_seq)
                continue

        if ch == '"':
            out.append('""')
            i += 1
            while i < n:
                if source[i] == "\\" and i + 1 < n:
                    if source[i + 1] == "\n":
                        out.append("\n")
                    i += 2
                    continue
                if source[i] == "\n":
                    out.append("\n")
                if source[i] == '"':
                    i += 1
                    break
                i += 1
            continue

        if ch == "'":
            m_char = re.match(r"'(?:\\.|[^'\\])'", source[i : i + 8])
            if m_char:
                out.append("''")
                i += len(m_char.group(0))
                continue

        out.append(ch)
        i += 1
    return "".join(out)


def strip_c_comments_and_strings(source: str, go_raw_backtick: bool = False) -> str:
    """Strips `//`, `/* ... */`, `'...'`, `\"...\"`, and backtick strings for TS/JS and Go."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue

        if ch == "/" and nxt == "*":
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    i += 2
                    break
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            continue

        if ch in ('"', "'", "`"):
            quote = ch
            out.append(quote + quote)
            i += 1
            while i < n:
                if quote == "`" and go_raw_backtick:
                    if source[i] == "\n":
                        out.append("\n")
                    if source[i] == "`":
                        i += 1
                        break
                    i += 1
                    continue
                if source[i] == "\\" and i + 1 < n:
                    if source[i + 1] == "\n":
                        out.append("\n")
                    i += 2
                    continue
                if source[i] == "\n":
                    out.append("\n")
                if source[i] == quote:
                    i += 1
                    break
                i += 1
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def _split_top_level_commas(buf: str) -> list[str]:
    """Splits a string on top-level commas, ignoring nested `()`, `{}`, `[]`, and `<>`."""
    tokens: list[str] = []
    p_d = b_d = a_d = sq_d = 0
    cur: list[str] = []
    for ch in buf:
        if ch == "[":
            sq_d += 1
            continue
        if ch == "]":
            sq_d = max(0, sq_d - 1)
            continue
        if sq_d > 0:
            continue
        if ch == "(":
            p_d += 1
        elif ch == ")":
            p_d = max(0, p_d - 1)
        elif ch == "{":
            b_d += 1
        elif ch == "}":
            b_d = max(0, b_d - 1)
        elif ch == "<":
            a_d += 1
        elif ch == ">":
            a_d = max(0, a_d - 1)
        elif ch == "," and p_d == 0 and b_d == 0 and a_d == 0:
            tok = "".join(cur).strip()
            if tok:
                tokens.append(tok)
            cur = []
            continue
        if p_d == 0 and b_d == 0 and a_d == 0:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        tokens.append(tail)
    return tokens


def _expand_rust_use_tree(tree: str, prefix: str = "") -> list[str]:
    """Expands a Rust `pub use ...;` tree into exported identifier names."""
    tree = tree.strip().rstrip(";").strip()
    if not tree:
        return []

    out: list[str] = []
    # Split top-level commas respecting braces.
    items: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in tree:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            items.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        items.append(tail)

    for item in items:
        if not item:
            continue
        if "{" in item and item.endswith("}"):
            head, rest = item.split("{", 1)
            inner = rest[:-1]
            head_clean = head.strip().rstrip(":").strip()
            next_prefix = f"{prefix}::{head_clean}" if (prefix and head_clean) else (head_clean or prefix)
            out.extend(_expand_rust_use_tree(inner, next_prefix))
            continue
        m_as = re.match(rf"^(.+?)\s+as\s+({IDENT_PART})$", item)
        if m_as:
            alias = m_as.group(2)
            if alias != "_":
                out.append(alias)
            continue
        if item == "self":
            if prefix:
                out.append(prefix.split("::")[-1].strip())
            continue
        if item == "*":
            out.append(f"{prefix}::*" if prefix else "*")
            continue
        leaf = item.split("::")[-1].strip()
        if re.match(rf"^{IDENT_PART}$", leaf):
            out.append(leaf)
    return out


def _parse_rust_impl_target(line: str) -> str | None:
    """Extracts the target type identifier from a Rust `impl` header (handles `impl Trait for Type<T>`)."""
    m = re.match(r"^\s*(?:unsafe\s+)?impl\b", line)
    if not m:
        return None
    rest = line[m.end() :].lstrip()
    if rest.startswith("<"):
        depth = 0
        idx = 0
        while idx < len(rest):
            if rest[idx] == "<":
                depth += 1
            elif rest[idx] == ">":
                depth -= 1
                if depth == 0:
                    rest = rest[idx + 1 :].lstrip()
                    break
            idx += 1

    # Cut at top-level `{`, `;`, or `where`.
    body = re.split(r"[{;]", rest, maxsplit=1)[0].strip()
    if not body:
        return None

    # Find top-level `for` outside `<>`, `()`, `[]`.
    angle = paren = bracket = 0
    for_idx: int | None = None
    i = 0
    while i < len(body):
        ch = body[i]
        if ch == "<":
            angle += 1
        elif ch == ">":
            angle = max(0, angle - 1)
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif angle == 0 and paren == 0 and bracket == 0:
            if body[i : i + 3] == "for" and (i == 0 or not (body[i - 1].isalnum() or body[i - 1] == "_")):
                end = i + 3
                if end == len(body) or not (body[end].isalnum() or body[end] == "_"):
                    for_idx = end
            elif body[i : i + 5] == "where" and (i == 0 or not (body[i - 1].isalnum() or body[i - 1] == "_")):
                end = i + 5
                if end == len(body) or not (body[end].isalnum() or body[end] == "_"):
                    body = body[:i].strip()
                    break
        i += 1

    target_part = body[for_idx:].strip() if for_idx is not None else body
    # Strip generic args and leading `&`/`'a`/`mut`.
    target_part = re.sub(r"^(?:&\s*(?:'[A-Za-z_][A-Za-z0-9_]*\s*)?(?:mut\s+)?)+", "", target_part)
    target_part = re.split(r"[<\s]", target_part, maxsplit=1)[0].strip()
    if not target_part:
        return None
    leaf = target_part.split("::")[-1].strip()
    return leaf if re.match(rf"^{IDENT_PART}$", leaf) else None


def _normalize_rust_lines(cleaned: str) -> list[str]:
    """Breaks inline `{` / `}` / `;` boundaries onto separate lines outside `use` and attributes."""
    lines: list[str] = []
    cur: list[str] = []
    attr_depth = 0
    in_use = False
    use_brace_depth = 0

    def flush() -> None:
        seg = "".join(cur).strip()
        if seg:
            lines.append(seg)
        cur.clear()

    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if ch == "\n":
            if attr_depth == 0 and not in_use:
                flush()
            else:
                cur.append(" ")
            i += 1
            continue

        if attr_depth > 0:
            cur.append(ch)
            if ch == "[":
                attr_depth += 1
            elif ch == "]":
                attr_depth -= 1
                if attr_depth == 0:
                    flush()
            i += 1
            continue

        if ch == "#" and i + 1 < n and (cleaned[i + 1] == "[" or cleaned[i + 1 : i + 3] == "!["):
            # Only start attribute capture when at start of a statement chunk.
            prefix_so_far = "".join(cur).strip()
            if not prefix_so_far:
                cur.append(ch)
                attr_depth = 0
                if cleaned[i + 1] == "[":
                    cur.append("[")
                    attr_depth = 1
                    i += 2
                else:
                    cur.append("![")
                    attr_depth = 1
                    i += 3
                continue

        if not in_use:
            cur_txt = "".join(cur).strip()
            if re.match(r"^(?:pub(?:\s*\([^)]*\))?\s+)?use\b", cur_txt):
                in_use = True
                use_brace_depth = cur_txt.count("{") - cur_txt.count("}")

        if in_use:
            cur.append(ch)
            if ch == "{":
                use_brace_depth += 1
            elif ch == "}":
                use_brace_depth = max(0, use_brace_depth - 1)
            elif ch == ";" and use_brace_depth == 0:
                flush()
                in_use = False
            i += 1
            continue

        if ch == "{":
            cur.append("{")
            flush()
        elif ch == "}":
            flush()
            lines.append("}")
        elif ch == ";":
            cur.append(";")
            flush()
        else:
            cur.append(ch)
        i += 1

    flush()
    return lines


def _is_rust_cfg_test_attr(attr: str) -> bool:
    """Returns True for `#[cfg(test)]`, `#[cfg(any(test, ...))]`, `#[cfg(all(test, ...))]` (not `not(test)`)."""
    idx = attr.find("cfg")
    if idx == -1:
        return False
    if idx > 0 and (attr[idx - 1].isalnum() or attr[idx - 1] == "_"):
        return False
    j = idx + 3
    while j < len(attr) and attr[j].isspace():
        j += 1
    if j >= len(attr) or attr[j] != "(":
        return False
    # Extract balanced cfg(...) body.
    depth = 0
    start = j + 1
    end = len(attr)
    for k in range(j, len(attr)):
        if attr[k] == "(":
            depth += 1
        elif attr[k] == ")":
            depth -= 1
            if depth == 0:
                end = k
                break
    expr = attr[start:end]
    # Remove any `not(...)` balanced sub-expressions so `#[cfg(not(test))]` is never treated as test-only.
    cleaned_chars: list[str] = []
    p = 0
    en = len(expr)
    while p < en:
        if (
            expr[p : p + 3] == "not"
            and (p == 0 or not (expr[p - 1].isalnum() or expr[p - 1] == "_"))
        ):
            q = p + 3
            while q < en and expr[q].isspace():
                q += 1
            if q < en and expr[q] == "(":
                nd = 0
                while q < en:
                    if expr[q] == "(":
                        nd += 1
                    elif expr[q] == ")":
                        nd -= 1
                        if nd == 0:
                            q += 1
                            break
                    q += 1
                p = q
                continue
        cleaned_chars.append(expr[p])
        p += 1
    positive_expr = "".join(cleaned_chars)
    # Tokenize identifiers and check for standalone `test` predicate (not `key = test`).
    tok_buf: list[str] = []
    for ch in positive_expr:
        tok_buf.append(ch if (ch.isalnum() or ch == "_" or ch == "=") else " ")
    tokens = "".join(tok_buf).split()
    for ti, tok in enumerate(tokens):
        if tok == "test" and (ti == 0 or tokens[ti - 1] != "="):
            return True
    return False


def _extract_rust_tuple_struct_fields(line: str, item_name: str) -> list[int]:
    """Extracts 0-based indices of unrestricted `pub` fields in `pub struct Name<...>(pub T, ...);`."""
    idx = line.find(item_name)
    if idx == -1:
        return []
    rest = line[idx + len(item_name) :].lstrip()
    # Skip optional generic parameter block `<...>`.
    if rest.startswith("<"):
        depth = 0
        pos = 0
        while pos < len(rest):
            if rest[pos] == "<":
                depth += 1
            elif rest[pos] == ">":
                depth -= 1
                if depth == 0:
                    rest = rest[pos + 1 :].lstrip()
                    break
            pos += 1
    if not rest.startswith("("):
        return []
    depth = 0
    end = -1
    for pos, ch in enumerate(rest):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                end = pos
                break
    if end == -1:
        return []
    inner = rest[1:end]
    pub_indices: list[int] = []
    for fidx, tok in enumerate(_split_top_level_commas(inner)):
        t = tok.strip()
        while True:
            m_attr = RUST_LEADING_ATTR_RE.match(t)
            if not m_attr:
                break
            t = t[m_attr.end() :]
        m_pub = RUST_TUPLE_PUB_RE.match(t)
        if m_pub and m_pub.group(1) is None:
            pub_indices.append(fidx)
    return pub_indices


def _extract_rust_symbols(path: str, source: str) -> Counter[str]:
    """Extracts unrestricted Rust public API: items, re-exports, impl/trait methods, fields, enum variants."""
    cleaned = strip_rust_comments_and_strings(source)
    norm_lines = _normalize_rust_lines(cleaned)
    counts: Counter[str] = Counter()

    # Stack entries: (kind, label, brace_depth_when_opened, is_public)
    # kind in {"mod", "test_mod", "test_item", "impl", "trait", "struct", "enum"}
    scopes: list[tuple[str, str, int, bool]] = []
    brace_depth = 0
    pending_cfg_test = False
    pending_struct_buf: list[str] = []
    pending_enum_buf: list[str] = []
    pending_impl_lines: list[str] = []
    pending_impl_cfg = False

    def in_hidden_scope() -> bool:
        return any(
            (k in ("mod", "test_mod") and not is_pub) or k == "test_item"
            for k, _, _, is_pub in scopes
        )

    def mod_prefix(exclude_last: bool = False) -> str:
        active = scopes[:-1] if exclude_last else scopes
        parts = [label for k, label, _, is_pub in active if k == "mod" and is_pub and label]
        return ("::".join(parts) + "::") if parts else ""

    def current_scope(kinds: tuple[str, ...]) -> tuple[str, str, int, bool] | None:
        for entry in reversed(scopes):
            if entry[0] in kinds:
                return entry
        return None

    def flush_struct_fields(struct_name: str, prefix: str, buf: str) -> None:
        for tok in _split_top_level_commas(buf):
            t = tok.strip()
            while True:
                m_attr = RUST_LEADING_ATTR_RE.match(t)
                if not m_attr:
                    break
                t = t[m_attr.end() :]
            m = RUST_FIELD_RE.match(t)
            if m and m.group(1) is None:
                counts[f"{path}::{prefix}{struct_name}::{m.group(2)}"] += 1

    def flush_enum_variants(enum_name: str, prefix: str, buf: str) -> None:
        for tok in _split_top_level_commas(buf):
            t = tok.strip()
            while True:
                m_attr = RUST_LEADING_ATTR_RE.match(t)
                if not m_attr:
                    break
                t = t[m_attr.end() :]
            m = re.match(rf"^({IDENT_PART})\b", t)
            if m:
                counts[f"{path}::{prefix}{enum_name}::{m.group(1)}"] += 1

    for line in norm_lines:
        # Handle complete attribute lines first (and consume #[cfg(test)] / #[cfg(any(test, ...))]).
        if line.startswith("#[") or line.startswith("#!["):
            if _is_rust_cfg_test_attr(line):
                pending_cfg_test = True
            continue

        # Peel any remaining inline leading attributes just in case.
        while True:
            m_attr = RUST_LEADING_ATTR_RE.match(line)
            if not m_attr:
                break
            if _is_rust_cfg_test_attr(m_attr.group(0)):
                pending_cfg_test = True
            line = line[m_attr.end() :]
        if not line:
            continue

        # Continue accumulating multiline `impl<T> Type<T>\nwhere ... {` header (`CPG3-05`).
        if pending_impl_lines:
            pending_impl_lines.append(line)
            if line.endswith("{"):
                full_impl = " ".join(pending_impl_lines)
                pending_impl_lines.clear()
                impl_target = _parse_rust_impl_target(full_impl)
                if pending_impl_cfg:
                    scopes.append(("test_item", "", brace_depth, False))
                elif impl_target:
                    scopes.append(("impl", impl_target, brace_depth, True))
                pending_impl_cfg = False
                brace_depth += 1
            elif line.endswith(";"):
                pending_impl_lines.clear()
                pending_impl_cfg = False
            continue

        # Inside a pub enum body, collect tokens until matching closing brace.
        active_enum = scopes[-1] if scopes and scopes[-1][0] == "enum" else None
        if active_enum is not None:
            if line == "}" and brace_depth == active_enum[2] + 1:
                if active_enum[3] and not any(
                    (k in ("mod", "test_mod") and not p) or k == "test_item"
                    for k, _, _, p in scopes[:-1]
                ):
                    flush_enum_variants(active_enum[1], mod_prefix(exclude_last=True), "\n".join(pending_enum_buf))
                pending_enum_buf.clear()
                scopes.pop()
                brace_depth = max(0, brace_depth - 1)
                continue
            pending_enum_buf.append(line)
            brace_depth = max(0, brace_depth + line.count("{") - line.count("}"))
            continue

        # Inside a pub struct body, collect tokens until matching closing brace.
        active_struct = scopes[-1] if scopes and scopes[-1][0] == "struct" else None
        if active_struct is not None:
            if line == "}" and brace_depth == active_struct[2] + 1:
                if active_struct[3] and not any(
                    (k in ("mod", "test_mod") and not p) or k == "test_item"
                    for k, _, _, p in scopes[:-1]
                ):
                    flush_struct_fields(active_struct[1], mod_prefix(exclude_last=True), "\n".join(pending_struct_buf))
                pending_struct_buf.clear()
                scopes.pop()
                brace_depth = max(0, brace_depth - 1)
                continue
            pending_struct_buf.append(line)
            brace_depth = max(0, brace_depth + line.count("{") - line.count("}"))
            continue

        if line == "}":
            brace_depth = max(0, brace_depth - 1)
            while scopes and brace_depth <= scopes[-1][2]:
                scopes.pop()
            continue

        # `pub use ...;` re-exports
        m_use = re.match(r"^pub(\s*\([^)]*\))?\s+use\s+(.*);$", line)
        if m_use:
            is_cfg = pending_cfg_test
            pending_cfg_test = False
            if m_use.group(1) is None and not is_cfg and not in_hidden_scope():
                mp = mod_prefix()
                for sym in _expand_rust_use_tree(m_use.group(2)):
                    counts[f"{path}::{mp}reexport::{sym}"] += 1
            continue

        # Inline `mod foo {`
        m_mod = RUST_MOD_OPEN_RE.match(line)
        if m_mod:
            is_pub_mod = bool(m_mod.group(1)) and m_mod.group(2) is None
            mod_name = m_mod.group(3)
            kind = "test_mod" if pending_cfg_test else "mod"
            pending_cfg_test = False
            if is_pub_mod and kind == "mod" and not in_hidden_scope():
                counts[f"{path}::{mod_prefix()}{mod_name}"] += 1
            scopes.append((kind, mod_name, brace_depth, is_pub_mod and kind == "mod"))
            brace_depth += 1
            continue

        # `impl ... {` (single-line or multiline with `where` clause)
        if re.match(r"^(?:unsafe\s+)?impl\b", line):
            if line.endswith("{"):
                is_cfg = pending_cfg_test
                pending_cfg_test = False
                impl_target = _parse_rust_impl_target(line)
                if is_cfg:
                    scopes.append(("test_item", "", brace_depth, False))
                elif impl_target:
                    scopes.append(("impl", impl_target, brace_depth, True))
                brace_depth += 1
            elif not line.endswith(";"):
                pending_impl_lines = [line]
                pending_impl_cfg = pending_cfg_test
                pending_cfg_test = False
            else:
                pending_cfg_test = False
            continue

        # Public trait methods / associated items inherit the trait's visibility.
        trait_scope = current_scope(("trait",))
        if trait_scope is not None and brace_depth == trait_scope[2] + 1 and trait_scope[3] and not in_hidden_scope():
            m_tfn = RUST_TRAIT_FN_RE.match(line)
            if m_tfn:
                is_cfg = pending_cfg_test
                pending_cfg_test = False
                if not is_cfg:
                    counts[f"{path}::{mod_prefix()}{trait_scope[1]}::{m_tfn.group(1)}"] += 1
                if line.endswith("{"):
                    scopes.append(("test_item" if is_cfg else "fn", m_tfn.group(1), brace_depth, not is_cfg))
                    brace_depth += 1
                continue
            m_ta = RUST_TRAIT_ASSOC_RE.match(line)
            if m_ta:
                if not pending_cfg_test:
                    counts[f"{path}::{mod_prefix()}{trait_scope[1]}::{m_ta.group(2)}"] += 1
                pending_cfg_test = False
                continue

        # Match `pub` items (rejecting `pub(crate)`, `pub(super)`, `pub(in ...)`).
        m_item = RUST_ITEM_RE.match(line)
        if m_item:
            restriction, item_kind, item_name = m_item.group(1), m_item.group(2), m_item.group(3)
            is_cfg = pending_cfg_test
            pending_cfg_test = False
            is_unrestricted_pub = restriction is None and not is_cfg and not in_hidden_scope()
            impl_scope = current_scope(("impl",))
            mp = mod_prefix()
            if is_unrestricted_pub:
                if item_kind == "fn" and impl_scope is not None and brace_depth == impl_scope[2] + 1:
                    counts[f"{path}::{mp}{impl_scope[1]}::{item_name}"] += 1
                else:
                    counts[f"{path}::{mp}{item_name}"] += 1
                # Extract public tuple struct fields: `pub struct Pair(pub i32, pub String);` (`CPG3-05`).
                if item_kind == "struct" and not line.endswith("{") and "(" in line:
                    for fidx in _extract_rust_tuple_struct_fields(line, item_name):
                        counts[f"{path}::{mp}{item_name}::{fidx}"] += 1

            if line.endswith("{"):
                if is_cfg:
                    scopes.append(("test_item", item_name, brace_depth, False))
                elif item_kind == "enum":
                    pending_enum_buf.clear()
                    scopes.append(("enum", item_name, brace_depth, is_unrestricted_pub))
                elif item_kind == "struct":
                    pending_struct_buf.clear()
                    scopes.append(("struct", item_name, brace_depth, is_unrestricted_pub))
                elif item_kind == "trait":
                    scopes.append(("trait", item_name, brace_depth, is_unrestricted_pub))
                elif item_kind == "mod":
                    scopes.append(("mod", item_name, brace_depth, is_unrestricted_pub))
                brace_depth += 1
            continue

        # Non-pub item opening (CRITICAL for CPG2-04: consume pending_cfg_test immediately!).
        if line.endswith("{"):
            if pending_cfg_test:
                pending_cfg_test = False
                scopes.append(("test_item", "", brace_depth, False))
            brace_depth += 1
            continue

        if line.endswith(";"):
            pending_cfg_test = False

    return counts


def _extract_python_symbols(path: str, source: str) -> Counter[str]:
    counts: Counter[str] = Counter()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        for line in source.splitlines():
            m = PY_FALLBACK_RE.match(line)
            if m and not m.group(1).startswith("_"):
                counts[f"{path}::{m.group(1)}"] += 1
        return counts

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not node.name.startswith("_"):
                counts[f"{path}::{node.name}"] += 1
        elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            counts[f"{path}::{node.name}"] += 1
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if not item.name.startswith("_"):
                        counts[f"{path}::{node.name}.{item.name}"] += 1
    return counts


def _parse_ts_class_method(line: str) -> str | None:
    """Linear-time O(n) TypeScript/JS class method parser supporting nested `<T extends Record<K, V>>` (`CPG3-04`)."""
    s = line.lstrip()
    if not s or s.startswith("#"):
        return None
    # Strip optional leading access/async/static/accessor modifiers.
    while True:
        # Read one leading identifier word.
        end = 0
        while end < len(s) and (s[end].isalnum() or s[end] in "_$"):
            end += 1
        if end == 0:
            return None
        word = s[:end]
        rest = s[end:]
        if word in ("private", "protected"):
            if rest and (rest[0].isspace() or rest[0] == "#"):
                return None
        if word in TS_METHOD_MODIFIERS and rest and rest[0].isspace():
            s = rest.lstrip()
            continue
        break

    # `word` is the candidate method identifier.
    if not (word[0].isalpha() or word[0] in "_$") or word in TS_RESERVED_METHODS:
        return None
    rest = s[len(word) :].lstrip()
    # Skip optional balanced generic parameter list `<...>`.
    if rest.startswith("<"):
        depth = 0
        pos = 0
        while pos < len(rest):
            ch = rest[pos]
            if ch == "<":
                depth += 1
            elif ch == ">":
                depth -= 1
                if depth == 0:
                    rest = rest[pos + 1 :].lstrip()
                    break
            pos += 1
        else:
            return None
    if rest.startswith("("):
        return word
    return None


def _extract_ts_js_symbols(path: str, source: str) -> Counter[str]:
    cleaned = strip_c_comments_and_strings(source, go_raw_backtick=False)
    counts: Counter[str] = Counter()
    brace_depth = 0
    class_scope: tuple[str, int] | None = None
    in_export_brace: list[str] | None = None

    for raw_line in cleaned.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        if in_export_brace is not None:
            if "}" in line:
                before_close = line.split("}", 1)[0]
                in_export_brace.append(before_close)
                for part in ",".join(in_export_brace).split(","):
                    tok = part.strip()
                    if not tok:
                        continue
                    tok = re.sub(r"^type\s+", "", tok)
                    m_as = re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)$", tok)
                    name = m_as.group(1) if m_as else tok.split()[0]
                    if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", name):
                        counts[f"{path}::reexport::{name}"] += 1
                in_export_brace = None
            else:
                in_export_brace.append(line)
            brace_depth = max(0, brace_depth + line.count("{") - line.count("}"))
            continue

        if class_scope is not None and brace_depth == class_scope[1] + 1:
            meth_name = _parse_ts_class_method(line)
            if meth_name:
                counts[f"{path}::{class_scope[0]}.{meth_name}"] += 1

        m_decl = TS_EXPORT_DECL_RE.match(line)
        if m_decl:
            kind, name = m_decl.group(1), m_decl.group(2)
            counts[f"{path}::{name}"] += 1
            if kind == "class" and "{" in line and line.count("{") > line.count("}"):
                class_scope = (name, brace_depth)
        elif (m_sa := TS_EXPORT_STAR_AS_RE.match(line)) is not None:
            counts[f"{path}::reexport::{m_sa.group(1)}"] += 1
        elif TS_EXPORT_STAR_RE.match(line) is not None or line.startswith("export *"):
            counts[f"{path}::reexport::*"] += 1
        elif (m_eb := TS_EXPORT_BRACE_RE.match(line)) is not None:
            for part in m_eb.group(1).split(","):
                tok = part.strip()
                if not tok:
                    continue
                tok = re.sub(r"^type\s+", "", tok)
                m_as = re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)$", tok)
                name = m_as.group(1) if m_as else tok.split()[0]
                if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", name):
                    counts[f"{path}::reexport::{name}"] += 1
        elif re.match(r"^export\s+(?:type\s+)?\{", line) and "}" not in line:
            in_export_brace = [line.split("{", 1)[1]]

        brace_depth = max(0, brace_depth + line.count("{") - line.count("}"))
        if class_scope is not None and brace_depth <= class_scope[1]:
            class_scope = None

    return counts


def _extract_go_symbols(path: str, source: str) -> Counter[str]:
    cleaned = strip_c_comments_and_strings(source, go_raw_backtick=True)
    counts: Counter[str] = Counter()
    brace_depth = 0
    in_group_kind: str | None = None
    group_paren_depth = 0

    for raw_line in cleaned.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        if in_group_kind is not None:
            if line == ")" and group_paren_depth == 0:
                in_group_kind = None
                continue
            if group_paren_depth == 0 and brace_depth == 0:
                m_gi = GO_GROUP_ITEM_RE.match(line)
                if m_gi:
                    counts[f"{path}::{m_gi.group(1)}"] += 1
            group_paren_depth = max(0, group_paren_depth + line.count("(") - line.count(")"))
            brace_depth = max(0, brace_depth + line.count("{") - line.count("}"))
            continue

        if brace_depth == 0:
            m_go_grp = GO_GROUP_OPEN_RE.match(line)
            if m_go_grp:
                in_group_kind = m_go_grp.group(1)
                group_paren_depth = 0
                continue

            m_meth = GO_METHOD_RE.match(line)
            if m_meth:
                recv_raw, name = m_meth.group(1).strip(), m_meth.group(2)
                recv_type_tok = recv_raw.split()[-1] if recv_raw else ""
                recv_type_tok = recv_type_tok.lstrip("*")
                recv_type_tok = re.split(r"\[", recv_type_tok, maxsplit=1)[0].strip()
                if recv_type_tok:
                    counts[f"{path}::{recv_type_tok}.{name}"] += 1
                else:
                    counts[f"{path}::{name}"] += 1
            elif (m_fn := GO_FUNC_RE.match(line)) is not None:
                counts[f"{path}::{m_fn.group(1)}"] += 1
            elif (m_decl := GO_DECL_RE.match(line)) is not None:
                counts[f"{path}::{m_decl.group(2)}"] += 1

        brace_depth = max(0, brace_depth + line.count("{") - line.count("}"))

    return counts


def extract_public_symbols_from_source(path: str, source: str) -> Counter[str]:
    """Extracts public API symbols from a source file with scope-aware disambiguation."""
    ext = Path(path).suffix.lower()
    if ext == ".rs":
        return _extract_rust_symbols(path, source)
    if ext == ".py":
        return _extract_python_symbols(path, source)
    if ext in {".ts", ".tsx", ".js", ".jsx", ".mjs"}:
        return _extract_ts_js_symbols(path, source)
    if ext == ".go":
        return _extract_go_symbols(path, source)
    return Counter()


def _counter_diff_keys(before: Counter[str], after: Counter[str]) -> tuple[set[str], set[str]]:
    """Converts symbol multisets into comparable capability sets preserving duplicate drops."""
    all_keys = set(before.keys()) | set(after.keys())
    before_caps: set[str] = set()
    after_caps: set[str] = set()
    for key in sorted(all_keys):
        b_cnt = before.get(key, 0)
        a_cnt = after.get(key, 0)
        max_cnt = max(b_cnt, a_cnt)
        if max_cnt == 1:
            if b_cnt:
                before_caps.add(key)
            if a_cnt:
                after_caps.add(key)
        else:
            for idx in range(1, max_cnt + 1):
                label = key if idx == 1 else f"{key}#{idx}"
                if idx <= b_cnt:
                    before_caps.add(label)
                if idx <= a_cnt:
                    after_caps.add(label)
    return before_caps, after_caps


def _git_read_file(repo: Path, ref: str, rel_path: str) -> str | None:
    rc, content, _ = run_git_raw(repo, ["show", f"{ref}:{rel_path}"])
    return content if rc == 0 else None


def _parse_name_status_z(raw: str) -> list[tuple[str, str, str | None]]:
    """Parses NUL-delimited `git diff --name-status -z -M` into `(status, path1, path2_opt)`."""
    tokens = raw.split("\0")
    entries: list[tuple[str, str, str | None]] = []
    i = 0
    while i < len(tokens):
        status = tokens[i]
        if not status:
            i += 1
            continue
        if (status.startswith("R") or status.startswith("C")) and i + 2 < len(tokens):
            entries.append((status, tokens[i + 1], tokens[i + 2]))
            i += 3
        elif i + 1 < len(tokens):
            entries.append((status, tokens[i + 1], None))
            i += 2
        else:
            break
    return entries


def collect_git_capability_diff(
    repo: Path,
    base_ref: str,
    repo_baseline: bool = False,
) -> dict[str, Any]:
    """Computes baseline public-API capabilities at merge-base vs HEAD across `<base_ref>...HEAD`.

    Renamed files (`R*`) normalize symbols to `new_path` so pure `git mv` produces 0% reduction.
    """
    rc_mb, merge_base, err_mb = run_git(repo, ["merge-base", base_ref, "HEAD"])
    effective_base = merge_base if rc_mb == 0 and merge_base else base_ref

    rc_ns, name_status_z, err_ns = run_git_raw(
        repo,
        ["-c", "core.quotepath=false", "diff", "--name-status", "-z", "-M", f"{base_ref}...HEAD"],
    )
    if rc_ns != 0:
        return {
            "ok": False,
            "error": err_ns or err_mb or f"git diff --name-status -z -M {base_ref}...HEAD failed",
            "before_caps": set(),
            "after_caps": set(),
            "changed_files": [],
            "effective_base": effective_base,
        }

    before_counts: Counter[str] = Counter()
    after_counts: Counter[str] = Counter()
    changed_files: list[str] = []
    scanned_base_paths: set[str] = set()

    for status, path1, path2 in _parse_name_status_z(name_status_z):
        if status.startswith("R") and path2 is not None:
            old_path, new_path = path1, path2
            changed_files.append(f"{old_path} -> {new_path}")
            # Normalize BOTH snapshots to `new_path` so pure renames yield 0% false removal (`CPG2-06`).
            if Path(old_path).suffix.lower() in SOURCE_EXTENSIONS:
                src = _git_read_file(repo, effective_base, old_path)
                if src is not None:
                    before_counts.update(extract_public_symbols_from_source(new_path, src))
                    scanned_base_paths.add(old_path)
            if Path(new_path).suffix.lower() in SOURCE_EXTENSIONS:
                src = _git_read_file(repo, "HEAD", new_path)
                if src is not None:
                    after_counts.update(extract_public_symbols_from_source(new_path, src))
        elif status.startswith("C") and path2 is not None:
            new_path = path2
            changed_files.append(new_path)
            if Path(new_path).suffix.lower() in SOURCE_EXTENSIONS:
                src = _git_read_file(repo, "HEAD", new_path)
                if src is not None:
                    after_counts.update(extract_public_symbols_from_source(new_path, src))
        elif status == "D":
            old_path = path1
            changed_files.append(old_path)
            if Path(old_path).suffix.lower() in SOURCE_EXTENSIONS:
                src = _git_read_file(repo, effective_base, old_path)
                if src is not None:
                    before_counts.update(extract_public_symbols_from_source(old_path, src))
                    scanned_base_paths.add(old_path)
        elif status == "A":
            new_path = path1
            changed_files.append(new_path)
            if Path(new_path).suffix.lower() in SOURCE_EXTENSIONS:
                src = _git_read_file(repo, "HEAD", new_path)
                if src is not None:
                    after_counts.update(extract_public_symbols_from_source(new_path, src))
        else:
            path = path1
            changed_files.append(path)
            if Path(path).suffix.lower() in SOURCE_EXTENSIONS:
                old_src = _git_read_file(repo, effective_base, path)
                if old_src is not None:
                    before_counts.update(extract_public_symbols_from_source(path, old_src))
                    scanned_base_paths.add(path)
                new_src = _git_read_file(repo, "HEAD", path)
                if new_src is not None:
                    after_counts.update(extract_public_symbols_from_source(path, new_src))

    if repo_baseline:
        rc_ls, ls_z, _ = run_git_raw(
            repo,
            ["-c", "core.quotepath=false", "ls-tree", "-r", "-z", "--name-only", effective_base],
        )
        if rc_ls == 0:
            for rel_path in ls_z.split("\0"):
                if (
                    not rel_path
                    or rel_path in scanned_base_paths
                    or Path(rel_path).suffix.lower() not in SOURCE_EXTENSIONS
                ):
                    continue
                src = _git_read_file(repo, effective_base, rel_path)
                if src is not None:
                    syms = extract_public_symbols_from_source(rel_path, src)
                    before_counts.update(syms)
                    after_counts.update(syms)

    before_caps, after_caps = _counter_diff_keys(before_counts, after_counts)
    return {
        "ok": True,
        "error": None,
        "before_caps": before_caps,
        "after_caps": after_caps,
        "changed_files": changed_files,
        "effective_base": effective_base,
    }


def _infer_json_type(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "boolean"
    if isinstance(val, int):
        return "integer"
    if isinstance(val, float):
        return "number"
    if isinstance(val, str):
        return "string"
    if isinstance(val, list):
        return "array"
    return "object"


def _resolve_local_ref(ref: str, root: dict[str, Any]) -> dict[str, Any] | None:
    if not ref.startswith("#/"):
        return None
    node: Any = root
    for part in ref[2:].split("/"):
        unesc = part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and unesc in node:
            node = node[unesc]
        else:
            return None
    return node if isinstance(node, dict) else None


def _deref_schema(spec: dict[str, Any], root: dict[str, Any], seen: frozenset[str] = frozenset()) -> dict[str, Any]:
    ref = spec.get("$ref")
    if isinstance(ref, str) and ref not in seen:
        target = _resolve_local_ref(ref, root)
        if target is not None:
            merged = dict(target)
            for k, v in spec.items():
                if k != "$ref":
                    merged[k] = v
            return _deref_schema(merged, root, seen | {ref})
    return spec


def _normalize_schema_types(spec: dict[str, Any], root: dict[str, Any], seen: frozenset[str] = frozenset()) -> set[str]:
    spec = _deref_schema(spec, root, seen)
    types: set[str] = set()
    raw_t = spec.get("type")
    if isinstance(raw_t, str):
        types.add(raw_t)
    elif isinstance(raw_t, list):
        types |= {str(item) for item in raw_t}
    for comb in ("oneOf", "anyOf", "allOf"):
        subs = spec.get(comb)
        if isinstance(subs, list):
            for sub in subs:
                if isinstance(sub, dict):
                    sub_ref = sub.get("$ref")
                    if isinstance(sub_ref, str) and sub_ref in seen:
                        continue
                    next_seen = seen | ({sub_ref} if isinstance(sub_ref, str) else set())
                    types |= _normalize_schema_types(sub, root, next_seen)
    return types


def _record_schema_node(
    full_key: str,
    spec: dict[str, Any],
    is_required: bool,
    root: dict[str, Any],
    out: dict[str, dict[str, Any]],
    seen_refs: frozenset[str] = frozenset(),
) -> None:
    raw_ref = spec.get("$ref")
    if isinstance(raw_ref, str) and raw_ref in seen_refs:
        return
    next_seen = seen_refs | ({raw_ref} if isinstance(raw_ref, str) else set())
    resolved = _deref_schema(spec, root, next_seen)

    enum_vals = None
    if isinstance(resolved.get("enum"), list):
        enum_vals = {json.dumps(v, sort_keys=True) for v in resolved["enum"]}

    has_const = "const" in resolved
    const_val = json.dumps(resolved["const"], sort_keys=True) if has_const else None
    add_props = resolved.get("additionalProperties", True)
    if add_props is False:
        additional_mode = "none"
    elif isinstance(add_props, dict):
        additional_mode = "schema"
    else:
        additional_mode = "any"
    allows_additional = add_props is not False

    out[full_key] = {
        "types": _normalize_schema_types(resolved, root, next_seen),
        "enum": enum_vals,
        "required": is_required,
        "has_const": has_const,
        "const": const_val,
        "const_raw": resolved.get("const") if has_const else None,
        "allows_additional": allows_additional,
        "additional_mode": additional_mode,
        "minimum": resolved.get("minimum"),
        "maximum": resolved.get("maximum"),
        "exclusiveMinimum": resolved.get("exclusiveMinimum"),
        "exclusiveMaximum": resolved.get("exclusiveMaximum"),
        "minLength": resolved.get("minLength"),
        "maxLength": resolved.get("maxLength"),
        "minItems": resolved.get("minItems"),
        "maxItems": resolved.get("maxItems"),
        "pattern": resolved.get("pattern"),
    }

    if isinstance(resolved.get("properties"), dict):
        _flatten_json_schema_object(full_key, resolved, root, out, next_seen)

    if isinstance(add_props, dict):
        _record_schema_node(f"{full_key}.*", add_props, False, root, out, next_seen)

    items = resolved.get("items")
    if isinstance(items, dict):
        _record_schema_node(f"{full_key}[]", items, False, root, out, next_seen)
    elif isinstance(items, list):
        for idx, sub in enumerate(items):
            if isinstance(sub, dict):
                _record_schema_node(f"{full_key}[{idx}]", sub, False, root, out, next_seen)

    # JSON Schema Draft 2020-12 tuple items (`prefixItems`) (`CPG3-02`).
    prefix_items = resolved.get("prefixItems")
    if isinstance(prefix_items, list):
        for idx, sub in enumerate(prefix_items):
            if isinstance(sub, dict):
                _record_schema_node(f"{full_key}[{idx}]", sub, False, root, out, next_seen)

    for comb in ("oneOf", "anyOf", "allOf"):
        subs = resolved.get(comb)
        if isinstance(subs, list):
            for idx, sub in enumerate(subs):
                if isinstance(sub, dict):
                    sub_r = _deref_schema(sub, root, next_seen)
                    if isinstance(sub_r.get("properties"), dict):
                        _flatten_json_schema_object(full_key, sub_r, root, out, next_seen)
                    elif isinstance(sub_r.get("enum"), list):
                        ev_set = out[full_key]["enum"] or set()
                        ev_set |= {json.dumps(v, sort_keys=True) for v in sub_r["enum"]}
                        out[full_key]["enum"] = ev_set
                    elif comb in ("oneOf", "anyOf") and "items" in sub_r and isinstance(sub_r["items"], dict):
                        _record_schema_node(f"{full_key}[{comb}:{idx}][]", sub_r["items"], False, root, out, next_seen)


def _flatten_json_schema_object(
    prefix: str,
    schema_obj: dict[str, Any],
    root: dict[str, Any],
    out: dict[str, dict[str, Any]],
    seen_refs: frozenset[str] = frozenset(),
) -> None:
    props = schema_obj.get("properties")
    required = {str(x) for x in schema_obj.get("required", []) if isinstance(x, str)}
    if not isinstance(props, dict):
        return
    for key, spec in props.items():
        if not isinstance(spec, dict):
            continue
        full_key = f"{prefix}.{key}" if prefix else str(key)
        _record_schema_node(full_key, spec, str(key) in required, root, out, seen_refs)


def _flatten_arbitrary_json(prefix: str, value: Any, out: dict[str, dict[str, Any]]) -> None:
    if isinstance(value, dict):
        for key, sub in value.items():
            full_key = f"{prefix}.{key}" if prefix else str(key)
            out[full_key] = {
                "types": {_infer_json_type(sub)},
                "enum": None,
                "required": False,
                "has_const": False,
                "const": None,
                "allows_additional": True,
                "minimum": None,
                "maximum": None,
                "exclusiveMinimum": None,
                "exclusiveMaximum": None,
                "minLength": None,
                "maxLength": None,
                "minItems": None,
                "maxItems": None,
                "pattern": None,
            }
            if isinstance(sub, dict):
                _flatten_arbitrary_json(full_key, sub, out)


def normalize_schema_document(doc: Any) -> dict[str, dict[str, Any]]:
    """Normalizes MCP tool lists, JSON Schema objects, or arbitrary JSON configs into key specs."""
    out: dict[str, dict[str, Any]] = {}
    root = doc if isinstance(doc, dict) else {}
    tools_list: list[Any] | None = None
    if isinstance(doc, dict) and isinstance(doc.get("tools"), list):
        tools_list = doc["tools"]
    elif isinstance(doc, list) and all(isinstance(t, dict) and "name" in t for t in doc):
        tools_list = doc

    if tools_list is not None:
        for tool in tools_list:
            if not isinstance(tool, dict):
                continue
            tname = str(tool.get("name", "")).strip()
            if not tname:
                continue
            input_schema = tool.get("inputSchema") or tool.get("parameters")
            tool_root = input_schema if isinstance(input_schema, dict) else root
            add_props = (
                input_schema.get("additionalProperties", True)
                if isinstance(input_schema, dict)
                else True
            )
            add_mode = "none" if add_props is False else ("schema" if isinstance(add_props, dict) else "any")
            out[f"tool:{tname}"] = {
                "types": {"object"},
                "enum": None,
                "required": False,
                "has_const": False,
                "const": None,
                "const_raw": None,
                "allows_additional": add_props is not False,
                "additional_mode": add_mode,
                "minimum": None,
                "maximum": None,
                "exclusiveMinimum": None,
                "exclusiveMaximum": None,
                "minLength": None,
                "maxLength": None,
                "minItems": None,
                "maxItems": None,
                "pattern": None,
            }
            if isinstance(input_schema, dict):
                if isinstance(add_props, dict):
                    _record_schema_node(f"tool:{tname}.*", add_props, False, tool_root, out)
                _flatten_json_schema_object(tname, input_schema, tool_root, out)
        return out

    if isinstance(doc, dict) and isinstance(doc.get("properties"), dict):
        add_props = doc.get("additionalProperties", True)
        add_mode = "none" if add_props is False else ("schema" if isinstance(add_props, dict) else "any")
        out["$root"] = {
            "types": _normalize_schema_types(doc, root) or {"object"},
            "enum": None,
            "required": False,
            "has_const": False,
            "const": None,
            "const_raw": None,
            "allows_additional": add_props is not False,
            "additional_mode": add_mode,
            "minimum": doc.get("minimum"),
            "maximum": doc.get("maximum"),
            "exclusiveMinimum": doc.get("exclusiveMinimum"),
            "exclusiveMaximum": doc.get("exclusiveMaximum"),
            "minLength": doc.get("minLength"),
            "maxLength": doc.get("maxLength"),
            "minItems": doc.get("minItems"),
            "maxItems": doc.get("maxItems"),
            "pattern": doc.get("pattern"),
        }
        if isinstance(add_props, dict):
            _record_schema_node("$root.*", add_props, False, root, out)
        _flatten_json_schema_object("", doc, root, out)
        return out

    if isinstance(doc, dict):
        _flatten_arbitrary_json("", doc, out)
    return out


def _apply_schema_aliases(
    before_map: dict[str, dict[str, Any]],
    after_map: dict[str, dict[str, Any]],
    aliases: dict[str, Any] | None,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Remaps renamed schema keys 1:1 while rejecting any colliding or overwriting aliases (`CPG3-01`)."""
    if not aliases:
        return before_map, []

    planned: dict[str, str] = {}
    for key in before_map:
        new_key = key
        if key in aliases and isinstance(aliases[key], str):
            new_key = aliases[key]
        elif "." in key:
            leaf = key.rsplit(".", 1)[1]
            if leaf in aliases and isinstance(aliases[leaf], str):
                candidate = f"{key.rsplit('.', 1)[0]}.{aliases[leaf]}"
                if candidate in after_map:
                    new_key = candidate
        planned[key] = new_key

    aliased_sources = {k for k, target in planned.items() if target != k}
    target_counts = Counter(planned.values())
    remapped: dict[str, dict[str, Any]] = {}
    collisions: list[str] = []

    for key, spec in before_map.items():
        target = planned[key]
        if target != key:
            if target in before_map and target not in aliased_sources:
                collisions.append(
                    f"alias collision: '{key}' -> '{target}' rejected (target already exists in before schema)"
                )
                remapped[key] = spec
                continue
            if target_counts[target] > 1:
                collisions.append(
                    f"alias collision: '{key}' -> '{target}' rejected (multiple keys map to same target)"
                )
                remapped[key] = spec
                continue
        remapped[target] = spec

    return remapped, collisions


def _effective_accepted_types(types: set[str]) -> set[str]:
    """In JSON Schema, `number` accepts all `integer` values (so `integer -> number` is widening)."""
    return types | ({"integer"} if "number" in types else set())


def compare_schema_documents(
    before_doc: Any,
    after_doc: Any,
    aliases: dict[str, Any] | None = None,
) -> tuple[set[str], set[str], list[str]]:
    """Returns `(before_caps, after_caps, type_conflicts)` with deep JSON Schema parity checks."""
    b_map = normalize_schema_document(before_doc)
    a_map = normalize_schema_document(after_doc)
    b_map, alias_collisions = _apply_schema_aliases(b_map, a_map, aliases)

    before_caps: set[str] = set()
    after_caps: set[str] = set()
    type_conflicts: list[str] = list(alias_collisions)

    for key in sorted(set(b_map.keys()) | set(a_map.keys())):
        b_spec = b_map.get(key)
        a_spec = a_map.get(key)
        if b_spec is not None:
            before_caps.add(f"schema::{key}")
            if b_spec["enum"] is not None:
                for ev in b_spec["enum"]:
                    before_caps.add(f"schema::{key}[enum={ev}]")
        if a_spec is not None:
            after_caps.add(f"schema::{key}")
            if a_spec["enum"] is not None:
                for ev in a_spec["enum"]:
                    after_caps.add(f"schema::{key}[enum={ev}]")

        # Newly introduced required field breaks existing callers omitting it (`CPG2-07`).
        if b_spec is None and a_spec is not None and a_spec["required"]:
            before_caps.add(f"schema::{key}[no-new-required]")
            continue

        if b_spec is None or a_spec is None:
            continue

        b_types = b_spec["types"]
        a_types = a_spec["types"]
        eff_a_types = _effective_accepted_types(a_types)
        removed_t = sorted(b_types - eff_a_types) if (b_types and a_types) else []
        if b_types != a_types and (b_types or a_types):
            added_t = sorted(a_types - _effective_accepted_types(b_types))
            if removed_t:
                type_conflicts.append(f"{key}: {sorted(b_types)} -> {sorted(a_types)}")
                for rt in removed_t:
                    before_caps.add(f"schema::{key}[type={rt}]")
                for at in added_t:
                    after_caps.add(f"schema::{key}[type={at}]")

        # Enum narrowing vs widening (`CPG3-02`):
        # - Adding `enum` to an unrestricted field narrows accepted values (breaking).
        # - Removing `enum` while keeping/widening types widens accepted values (non-breaking).
        if b_spec["enum"] is None and a_spec["enum"] is not None:
            before_caps.add(f"schema::{key}[unrestricted-enum]")
        elif (
            b_spec["enum"] is not None
            and a_spec["enum"] is None
            and not a_spec["has_const"]
            and not removed_t
        ):
            for ev in b_spec["enum"]:
                after_caps.add(f"schema::{key}[enum={ev}]")

        if not b_spec["required"] and a_spec["required"]:
            before_caps.add(f"schema::{key}[optional]")

        b_add_mode = b_spec.get("additional_mode", "any" if b_spec["allows_additional"] else "none")
        a_add_mode = a_spec.get("additional_mode", "any" if a_spec["allows_additional"] else "none")
        if b_add_mode == "any" and a_add_mode == "none":
            before_caps.add(f"schema::{key}[additionalProperties=true]")
        elif b_add_mode == "any" and a_add_mode == "schema":
            before_caps.add(f"schema::{key}[additionalProperties=unrestricted]")
        elif b_add_mode == "schema" and a_add_mode == "none":
            before_caps.add(f"schema::{key}[additionalProperties=schema]")

        # Const narrowing vs widening (`CPG3-02`):
        if b_spec["has_const"]:
            if a_spec["has_const"]:
                if b_spec["const"] != a_spec["const"]:
                    before_caps.add(f"schema::{key}[const={b_spec['const']}]")
            else:
                const_type = _infer_json_type(b_spec.get("const_raw"))
                type_still_ok = (not a_types) or (const_type in eff_a_types)
                enum_still_ok = (a_spec["enum"] is None) or (b_spec["const"] in a_spec["enum"])
                if not (type_still_ok and enum_still_ok):
                    before_caps.add(f"schema::{key}[const={b_spec['const']}]")
        elif a_spec["has_const"]:
            before_caps.add(f"schema::{key}[unrestricted-const]")

        for lower_key in ("minimum", "exclusiveMinimum", "minLength", "minItems"):
            bv, av = b_spec[lower_key], a_spec[lower_key]
            if isinstance(av, (int, float)) and not isinstance(av, bool):
                if not isinstance(bv, (int, float)) or isinstance(bv, bool) or av > bv:
                    before_caps.add(f"schema::{key}[{lower_key}={bv}]")

        for upper_key in ("maximum", "exclusiveMaximum", "maxLength", "maxItems"):
            bv, av = b_spec[upper_key], a_spec[upper_key]
            if isinstance(av, (int, float)) and not isinstance(av, bool):
                if not isinstance(bv, (int, float)) or isinstance(bv, bool) or av < bv:
                    before_caps.add(f"schema::{key}[{upper_key}={bv}]")

        bp, ap = b_spec["pattern"], a_spec["pattern"]
        if ap is not None and ap != bp:
            before_caps.add(f"schema::{key}[pattern={bp}]")

    return before_caps, after_caps, type_conflicts


def _meaningful_distinct_tokens(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9_]+", text.lower())
    out: set[str] = set()
    for w in words:
        if w in FILLER_TOKENS or w in VAGUE_REASON_TOKENS:
            continue
        if len(w) >= 3 or "_" in w or any(ch.isdigit() for ch in w):
            out.add(w)
    return out


def validate_reason_and_impact(entry: Any) -> tuple[bool, list[str]]:
    """Checks that a removed capability explanation has non-vague reason, impact, and replacement."""
    if not isinstance(entry, dict):
        return False, ["explanation entry must be an object"]

    issues: list[str] = []
    reason = str(entry.get("reason", "")).strip()
    impact = str(entry.get("impact", "")).strip()
    replacement = str(entry.get("replacement", "")).strip()

    if len(reason) < 15:
        issues.append("reason must be at least 15 characters explaining why capability was reduced")
    else:
        tokens = _meaningful_distinct_tokens(reason)
        if len(tokens) < 3:
            issues.append(
                f"reason '{reason}' is too vague (found {len(tokens)} distinct technical tokens; need >= 3)"
            )

    if len(impact) < 10 or impact.lower().strip(".! ") in VAGUE_IMPACT_VALUES:
        issues.append(
            "impact must be at least 10 characters stating the concrete caller or user-visible impact"
        )
    elif NO_IMPACT_PHRASE_RE.search(impact):
        issues.append(
            f"impact '{impact}' dismisses impact generically; state exactly what callers observe or must change"
        )
    else:
        imp_tokens = _meaningful_distinct_tokens(impact)
        if len(imp_tokens) < 2:
            issues.append(
                f"impact '{impact}' is too vague (found {len(imp_tokens)} distinct technical tokens; need >= 2)"
            )

    if not replacement:
        issues.append("replacement must be specified (use 'none' if there is no replacement)")

    return len(issues) == 0, issues


def validate_manifest(manifest: Any) -> dict[str, Any]:
    """Strictly validates gate manifest field types (rejects stringified booleans like 'false')."""
    if not isinstance(manifest, dict):
        raise GateError("manifest root must be a JSON object")

    def expect_list(field: str) -> list[Any]:
        val = manifest.get(field)
        if val is None:
            return []
        if not isinstance(val, list):
            raise GateError(f"manifest field '{field}' must be a list")
        return val

    def expect_dict(field: str) -> dict[str, Any]:
        val = manifest.get(field)
        if val is None:
            return {}
        if not isinstance(val, dict):
            raise GateError(f"manifest field '{field}' must be an object")
        return val

    if "slug" in manifest and not isinstance(manifest["slug"], str):
        raise GateError("manifest field 'slug' must be a string")
    if "user_intent_locked" in manifest and not isinstance(manifest["user_intent_locked"], bool):
        raise GateError("manifest field 'user_intent_locked' must be a boolean")

    actions = expect_list("completed_actions")
    for idx, act in enumerate(actions):
        if not isinstance(act, dict):
            raise GateError(f"completed_actions[{idx}] must be an object")
        if "committed" not in act or not isinstance(act["committed"], bool):
            raise GateError(f"completed_actions[{idx}].committed must be an explicit boolean")
        for sfield in ("id", "summary", "commit_sha"):
            if sfield in act and act[sfield] is not None and not isinstance(act[sfield], str):
                raise GateError(f"completed_actions[{idx}].{sfield} must be a string")

    before_caps = expect_list("before_capabilities")
    after_caps = expect_list("after_capabilities")
    for field, lst in (("before_capabilities", before_caps), ("after_capabilities", after_caps)):
        if not all(isinstance(item, str) for item in lst):
            raise GateError(f"manifest field '{field}' must contain only strings")

    removed_explanations = expect_dict("removed_explanations")
    for cap, exp in removed_explanations.items():
        if not isinstance(exp, dict):
            raise GateError(f"removed_explanations['{cap}'] must be an object")
        if "approved_by_user" in exp and not isinstance(exp["approved_by_user"], bool):
            raise GateError(
                f"removed_explanations['{cap}'].approved_by_user must be a boolean (got {type(exp['approved_by_user']).__name__})"
            )
        for sfield in ("reason", "impact", "replacement"):
            if sfield in exp and exp[sfield] is not None and not isinstance(exp[sfield], str):
                raise GateError(f"removed_explanations['{cap}'].{sfield} must be a string")

    checks = expect_list("verification_checks")
    for idx, chk in enumerate(checks):
        if not isinstance(chk, dict):
            raise GateError(f"verification_checks[{idx}] must be an object")
        if not isinstance(chk.get("name"), str) or not chk["name"].strip():
            raise GateError(f"verification_checks[{idx}].name must be a non-empty string")
        if "passed" not in chk or not isinstance(chk["passed"], bool):
            raise GateError(f"verification_checks[{idx}].passed must be an explicit boolean")

    assumptions = expect_list("assumptions")
    for idx, item in enumerate(assumptions):
        if not isinstance(item, dict):
            raise GateError(f"assumptions[{idx}] must be an object")
        if "description" in item and item["description"] is not None and not isinstance(item["description"], str):
            raise GateError(f"assumptions[{idx}].description must be a string")
        sev = str(item.get("severity", "medium")).lower()
        if sev not in {"low", "medium", "high"}:
            raise GateError(f"assumptions[{idx}].severity must be 'low', 'medium', or 'high'")
        if "user_confirmed" in item and not isinstance(item["user_confirmed"], bool):
            raise GateError(f"assumptions[{idx}].user_confirmed must be a boolean")

    return {
        "slug": manifest.get("slug", "change"),
        "user_intent_locked": bool(manifest.get("user_intent_locked", False)),
        "completed_actions": actions,
        "before_capabilities": before_caps,
        "after_capabilities": after_caps,
        "removed_explanations": removed_explanations,
        "verification_checks": checks,
        "assumptions": assumptions,
    }


def execute_verification_check(
    repo: Path,
    spec: str,
    timeout_s: int = 300,  # hardcode-approved(rachmanzz:2026-12-21): API default, callers may override
) -> dict[str, Any]:
    """Parses `NAME=CMD` and runs it safely without a shell inside `repo`."""
    if timeout_s <= 0:
        raise GateError(f"--check-timeout must be > 0, got {timeout_s}")
    if "=" not in spec:
        raise GateError(f"--run-check must use NAME=CMD format, got '{spec}'")
    name, cmd_str = spec.split("=", 1)
    name = name.strip()
    cmd_str = cmd_str.strip()
    if not name or not cmd_str:
        raise GateError(f"--run-check NAME and CMD must be non-empty, got '{spec}'")
    try:
        argv = shlex.split(cmd_str)
    except ValueError as exc:
        raise GateError(f"--run-check '{name}' command failed to parse: {exc}") from exc
    if not argv:
        raise GateError(f"--run-check '{name}' command is empty")

    try:
        proc = subprocess.run(
            argv,
            cwd=str(repo),
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        passed = proc.returncode == 0
        tail = ""
        if not passed:
            combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip().splitlines()
            tail = "\n".join(combined[-15:])
        return {
            "name": name,
            "passed": passed,
            "exit_code": proc.returncode,
            "source": "executed",
            "command": cmd_str,
            "output_tail": tail,
        }
    except FileNotFoundError as exc:
        return {
            "name": name,
            "passed": False,
            "exit_code": 127,
            "source": "executed",
            "command": cmd_str,
            "output_tail": str(exc),
        }
    except subprocess.TimeoutExpired:
        return {
            "name": name,
            "passed": False,
            "exit_code": 124,
            "source": "executed",
            "command": cmd_str,
            "output_tail": f"command timed out after {timeout_s}s",
        }


def sanitize_slug(raw: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-")
    return slug[:40] if slug else "unverified-change"


def verify_completed_actions(
    repo: Path,
    git_info: dict[str, Any],
    actions: list[dict[str, Any]],
    has_committed_diff: bool,
    effective_base: str | None = None,
) -> dict[str, Any]:
    """Verifies real git commit existence, HEAD ancestry, range membership, uniqueness, and coverage."""
    uncommitted: list[str] = []
    invalid_commits: list[str] = []
    duplicate_shas: list[str] = []
    uncovered_commits: list[str] = []
    seen_shas: dict[str, str] = {}

    has_commits = bool(git_info.get("has_commits", False))

    for idx, act in enumerate(actions):
        label = str(act.get("id") or f"ACT-{idx + 1}")
        if not bool(act.get("committed", False)):
            uncommitted.append(label)
            continue

        sha = str(act.get("commit_sha", "") or "").strip()
        if not sha:
            invalid_commits.append(f"{label}: missing commit_sha")
            continue
        if sha.startswith("-"):
            invalid_commits.append(f"{label}: commit_sha '{sha}' cannot start with '-'")
            continue
        if not (7 <= len(sha) <= 40 and all(ch in "0123456789abcdefABCDEF" for ch in sha)):
            invalid_commits.append(
                f"{label}: commit_sha '{sha}' must be a 7-40 char hexadecimal commit hash (symbolic refs like HEAD or branch names are rejected)"
            )
            continue

        if not git_info.get("is_git_repo"):
            invalid_commits.append(f"{label}: cannot verify commit_sha outside git repository")
            continue
        if not has_commits:
            invalid_commits.append(f"{label}: git repository has zero commits")
            continue

        rc_ver, resolved_sha, _ = run_git(
            repo, ["rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}"]
        )
        if rc_ver != 0 or not resolved_sha:
            invalid_commits.append(f"{label}: commit_sha '{sha}' does not exist in git")
            continue

        rc_anc, _, _ = run_git(repo, ["merge-base", "--is-ancestor", resolved_sha, "HEAD"])
        if rc_anc != 0:
            invalid_commits.append(f"{label}: commit_sha '{sha}' is not an ancestor of HEAD")
            continue

        if effective_base and resolved_sha != effective_base:
            rc_after, _, _ = run_git(
                repo, ["merge-base", "--is-ancestor", effective_base, resolved_sha]
            )
            if rc_after != 0:
                invalid_commits.append(
                    f"{label}: commit_sha '{sha}' is older than diff base {effective_base[:8]}"
                )
                continue
        elif effective_base and resolved_sha == effective_base and has_committed_diff:
            invalid_commits.append(
                f"{label}: commit_sha '{sha}' points to diff base {effective_base[:8]}, not a new commit"
            )
            continue

        if resolved_sha in seen_shas:
            duplicate_shas.append(
                f"{label} shares commit {resolved_sha[:8]} with {seen_shas[resolved_sha]}"
            )
        else:
            seen_shas[resolved_sha] = label

    remote_tracking_exists = bool(git_info.get("remote_tracking_exists", False))
    head_full_sha = str(git_info.get("head_full_sha", "") or "")

    if git_info.get("is_git_repo") and has_commits and effective_base:
        rc_list, rev_out, _ = run_git(
            repo, ["rev-list", "--no-merges", f"{effective_base}..HEAD"]
        )
        if rc_list == 0:
            for csha in rev_out.splitlines():
                csha = csha.strip()
                if csha and csha not in seen_shas:
                    uncovered_commits.append(csha[:8])
    elif (
        git_info.get("is_git_repo")
        and has_commits
        and not effective_base
        and not remote_tracking_exists
    ):
        # Local repo with no origin/<branch> and no --from-git-diff: at minimum HEAD must be covered (`CPG3-03`).
        if head_full_sha and head_full_sha not in seen_shas:
            uncovered_commits.append(head_full_sha[:8])

    empty_actions_with_diff = (has_committed_diff or bool(uncovered_commits)) and len(actions) == 0
    return {
        "uncommitted_actions": uncommitted,
        "invalid_commits": invalid_commits,
        "duplicate_shas": duplicate_shas,
        "uncovered_commits": uncovered_commits,
        "empty_actions_with_diff": empty_actions_with_diff,
        "has_issues": bool(
            uncommitted
            or invalid_commits
            or duplicate_shas
            or uncovered_commits
            or empty_actions_with_diff
        ),
    }


def _merge_verification_checks(
    manifest_checks: list[dict[str, Any]],
    executed_checks: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Merges checks with logical AND on duplicate names; live runs override manifest entries."""
    manifest_map: dict[str, dict[str, Any]] = {}
    for chk in manifest_checks:
        cname = str(chk.get("name", "unnamed") or "unnamed").strip() or "unnamed"
        passed = bool(chk.get("passed", False))
        if cname in manifest_map:
            manifest_map[cname]["passed"] = manifest_map[cname]["passed"] and passed
        else:
            manifest_map[cname] = {"name": cname, "passed": passed, "source": "manifest"}

    exec_map: dict[str, dict[str, Any]] = {}
    for chk in executed_checks or []:
        cname = str(chk.get("name", "unnamed") or "unnamed").strip() or "unnamed"
        passed = bool(chk.get("passed", False))
        if cname in exec_map:
            exec_map[cname]["passed"] = exec_map[cname]["passed"] and passed
            if not passed:
                exec_map[cname]["output_tail"] = chk.get("output_tail", "")
                exec_map[cname]["exit_code"] = chk.get("exit_code", 1)
        else:
            exec_map[cname] = dict(chk)

    merged = dict(manifest_map)
    for cname, echk in exec_map.items():
        merged[cname] = echk
    return list(merged.values())


def evaluate_gate(
    repo: Path,
    manifest: dict[str, Any],
    diff_base: str | None = None,
    repo_baseline: bool = False,
    before_schema: Any = None,
    after_schema: Any = None,
    schema_aliases: dict[str, Any] | None = None,
    executed_checks: list[dict[str, Any]] | None = None,
    require_executed_checks: bool = False,
    checks_skipped_reason: str | None = None,
) -> dict[str, Any]:
    clean_manifest = validate_manifest(manifest)
    git_info = inspect_git_state(repo)

    before_caps: set[str] = set(clean_manifest["before_capabilities"])
    after_caps: set[str] = set(clean_manifest["after_capabilities"])
    diff_warning: str | None = None
    changed_files: list[str] = []
    effective_base: str | None = None
    schema_type_conflicts: list[str] = []
    auto_detected_base = False

    if diff_base is not None:
        if not isinstance(diff_base, str) or not diff_base.strip() or diff_base.strip().startswith("-"):
            raise GateError(f"invalid --from-git-diff base ref '{diff_base}'")
        diff_base = diff_base.strip()

    chosen_diff_base = diff_base
    if (
        not chosen_diff_base
        and git_info.get("is_git_repo")
        and git_info.get("has_commits")
        and git_info.get("remote_tracking_exists")
        and git_info.get("ahead_of_remote", 0) > 0
    ):
        chosen_diff_base = f"origin/{git_info['branch']}"
        auto_detected_base = True

    if chosen_diff_base and git_info.get("is_git_repo") and git_info.get("has_commits"):
        diff_res = collect_git_capability_diff(
            repo, chosen_diff_base, repo_baseline=repo_baseline
        )
        if diff_res["ok"]:
            before_caps |= diff_res["before_caps"]
            after_caps |= diff_res["after_caps"]
            changed_files = diff_res["changed_files"]
            effective_base = diff_res["effective_base"]
        elif diff_base is not None:
            # Explicit --from-git-diff failure must raise GateError (exit 1) instead of silently skipping diff (`CPG3-03`).
            raise GateError(
                f"invalid --from-git-diff ref '{diff_base}': {diff_res['error']}"
            )
        else:
            diff_warning = str(diff_res["error"])

    if before_schema is not None or after_schema is not None:
        sb, sa, schema_type_conflicts = compare_schema_documents(
            before_schema if before_schema is not None else {},
            after_schema if after_schema is not None else {},
            aliases=schema_aliases,
        )
        before_caps |= sb
        after_caps |= sa

    removed_caps = sorted(before_caps - after_caps)
    added_caps = sorted(after_caps - before_caps)
    retained_caps = sorted(before_caps & after_caps)

    before_count = len(before_caps)
    removed_count = len(removed_caps)
    reduction_pct = (removed_count / before_count * 100.0) if before_count > 0 else 0.0

    explanations_map = clean_manifest["removed_explanations"]
    explained_removals: list[dict[str, Any]] = []
    unexplained_removals: list[str] = []
    invalid_explanations: list[dict[str, Any]] = []
    unapproved_removals: list[str] = []

    for cap in removed_caps:
        entry = explanations_map.get(cap)
        if entry is None:
            unexplained_removals.append(cap)
            continue
        is_valid, issues = validate_reason_and_impact(entry)
        if not is_valid:
            unexplained_removals.append(cap)
            invalid_explanations.append({"capability": cap, "issues": issues})
            continue

        approved = entry.get("approved_by_user", False) is True
        explained_removals.append(
            {
                "capability": cap,
                "reason": str(entry.get("reason", "")).strip(),
                "impact": str(entry.get("impact", "")).strip(),
                "replacement": str(entry.get("replacement", "")).strip(),
                "approved_by_user": approved,
            }
        )
        if not approved:
            unapproved_removals.append(cap)

    actions = clean_manifest["completed_actions"]
    commit_audit = verify_completed_actions(
        repo=repo,
        git_info=git_info,
        actions=actions,
        has_committed_diff=bool(changed_files),
        effective_base=effective_base,
    )
    dirty_files = git_info.get("dirty_files", [])

    checks = _merge_verification_checks(clean_manifest["verification_checks"], executed_checks)
    failed_checks = [c for c in checks if not bool(c.get("passed", False))]
    manifest_only_checks = [c["name"] for c in checks if c.get("source") == "manifest"]
    executed_count = sum(1 for c in checks if c.get("source") == "executed")
    missing_live_exec = require_executed_checks and (
        executed_count == 0 or bool(manifest_only_checks)
    )

    assumptions = clean_manifest["assumptions"]
    unconfirmed_assumptions = [
        a for a in assumptions if not bool(a.get("user_confirmed", False))
    ]
    user_intent_locked = clean_manifest["user_intent_locked"]
    current_branch = str(git_info.get("branch", ""))
    on_main_branch = current_branch in MAIN_BRANCH_NAMES
    has_commits = bool(git_info.get("has_commits", False))

    confidence = 100.0
    deductions: list[dict[str, Any]] = []

    def deduct(amount: float, reason: str) -> None:
        nonlocal confidence
        if amount <= 0.0:
            return
        confidence -= amount
        deductions.append({"points": round(amount, 2), "reason": reason})

    if not git_info.get("is_git_repo"):
        deduct(30.0, "Target path is not a git repository")
    elif not has_commits:
        deduct(25.0, "Git repository has zero commits")
    if dirty_files:
        deduct(20.0, f"Working tree has {len(dirty_files)} uncommitted file(s)")
    if commit_audit["uncommitted_actions"]:
        deduct(
            15.0 * len(commit_audit["uncommitted_actions"]),
            f"{len(commit_audit['uncommitted_actions'])} completed action(s) not committed",
        )
    if commit_audit["invalid_commits"]:
        deduct(
            15.0 * len(commit_audit["invalid_commits"]),
            f"{len(commit_audit['invalid_commits'])} completed action commit SHA check(s) failed",
        )
    if commit_audit["duplicate_shas"]:
        deduct(
            10.0 * len(commit_audit["duplicate_shas"]),
            f"{len(commit_audit['duplicate_shas'])} bundled action(s) share a duplicate commit SHA",
        )
    if commit_audit["uncovered_commits"]:
        deduct(
            10.0 * len(commit_audit["uncovered_commits"]),
            f"{len(commit_audit['uncovered_commits'])} commit(s) in range are not covered by completed_actions",
        )
    if commit_audit["empty_actions_with_diff"]:
        deduct(15.0, "Diff contains committed changes with empty completed_actions")
    if not checks:
        deduct(10.0, "No automated verification checks recorded")
    if failed_checks:
        deduct(25.0 * len(failed_checks), f"{len(failed_checks)} verification check(s) failed")
    if missing_live_exec:
        deduct(
            15.0,
            "--require-executed-checks enabled: manifest-only or zero live checks executed",
        )
    if diff_warning:
        deduct(5.0, diff_warning)

    if unexplained_removals:
        unexp_pct = (len(unexplained_removals) / before_count * 100.0) if before_count > 0 else 0.0
        deduct(
            30.0 + unexp_pct,
            f"{len(unexplained_removals)} reduced capability(ies) lack valid explanation ({unexp_pct:.2f}% unexplained)",
        )
    if unapproved_removals:
        unapp_pct = (len(unapproved_removals) / before_count * 100.0) if before_count > 0 else 0.0
        deduct(
            10.0 + 0.5 * unapp_pct,
            f"{len(unapproved_removals)} explained capability reduction(s) not approved by user ({unapp_pct:.2f}% unapproved)",
        )

    severity_penalty = {"high": 15.0, "medium": 5.0, "low": 2.0}
    for item in unconfirmed_assumptions:
        sev = str(item.get("severity", "medium")).lower()
        pts = severity_penalty.get(sev, 5.0)
        desc = str(item.get("description", "unspecified assumption")).strip()
        deduct(pts, f"Unconfirmed {sev}-severity assumption: {desc}")

    if not user_intent_locked and confidence > 90.0:
        deduct(confidence - 90.0, "User intent is exploratory or not locked for main push")

    confidence = max(0.0, min(100.0, round(confidence, 2)))

    slug = sanitize_slug(clean_manifest["slug"])
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    emergency_branch = f"emergency/{slug}-{stamp}"

    reasons: list[str] = []
    if not git_info.get("is_git_repo") or not has_commits or dirty_files or commit_audit["has_issues"]:
        decision = "BLOCK_COMMIT"
        if not git_info.get("is_git_repo"):
            reasons.append("Target path is not a git repository.")
        elif not has_commits:
            reasons.append("Git repository has zero commits; create an initial commit first.")
        if dirty_files:
            reasons.append(f"{len(dirty_files)} uncommitted file(s) in working tree.")
        if commit_audit["uncommitted_actions"]:
            reasons.append(f"{len(commit_audit['uncommitted_actions'])} completed action(s) missing commit.")
        for msg in commit_audit["invalid_commits"]:
            reasons.append(f"Invalid commit record: {msg}.")
        for msg in commit_audit["duplicate_shas"]:
            reasons.append(f"Bundled commit violation: {msg}.")
        if commit_audit["uncovered_commits"]:
            reasons.append(
                f"Uncovered commits in range: {', '.join(commit_audit['uncovered_commits'])}."
            )
        if commit_audit["empty_actions_with_diff"]:
            reasons.append("Committed diff present but completed_actions is empty.")
        if checks_skipped_reason:
            reasons.append(checks_skipped_reason)
    elif failed_checks or missing_live_exec:
        decision = "BLOCK_VERIFY"
        if failed_checks:
            failed_names = ", ".join(str(c.get("name", "unnamed")) for c in failed_checks)
            reasons.append(f"{len(failed_checks)} verification check(s) failed: {failed_names}.")
        if missing_live_exec:
            if executed_count == 0:
                reasons.append(
                    "--require-executed-checks enabled but zero live checks were executed via --run-check."
                )
            if manifest_only_checks:
                reasons.append(
                    f"--require-executed-checks rejected unexecuted manifest check(s): {', '.join(manifest_only_checks)}."
                )
    elif unexplained_removals:
        decision = "BLOCK_EXPLAIN"
        reasons.append(
            f"{len(unexplained_removals)} reduced capability(ies) have missing or vague explanations."
        )
    elif (
        confidence >= 99.0
        and not unapproved_removals
        and not unconfirmed_assumptions
        and user_intent_locked
        and git_info.get("is_git_repo")
        and has_commits
        and on_main_branch
        and checks
    ):
        decision = "PUSH_MAIN"
        reasons.append(
            f"All commits verified on '{current_branch}', checks passed, zero unconfirmed assumptions, confidence >= 99%."
        )
    else:
        decision = "EMERGENCY_BRANCH"
        if confidence < 99.0:
            reasons.append(f"Confidence {confidence:.2f}% is below the 99.00% main-push threshold.")
        if not checks:
            reasons.append("No verification checks were executed or recorded.")
        if not on_main_branch:
            if current_branch == "HEAD":
                reasons.append("HEAD is detached; cannot push directly to main.")
            else:
                reasons.append(
                    f"Current branch '{current_branch}' is not main/master; refusing blind push to origin main."
                )
        if unconfirmed_assumptions:
            reasons.append(f"{len(unconfirmed_assumptions)} unconfirmed assumption(s) detected.")
        if unapproved_removals:
            reasons.append(
                f"{len(unapproved_removals)} explained capability reduction(s) not yet approved by user."
            )
        if not user_intent_locked:
            reasons.append("User intent is not locked for direct main push.")

    next_commands: list[str] = []
    if decision == "BLOCK_COMMIT":
        next_commands = [
            "git status -sb",
            "git add <files-for-single-action>",
            'git commit -m "<type>(<scope>): <completed action summary>"',
            "# Record each unique commit SHA covering the diff range in completed_actions, then re-run.",
        ]
    elif decision == "BLOCK_VERIFY":
        if missing_live_exec and not failed_checks:
            next_commands = [
                '# Pass --run-check "name=command" for every required check and re-run gate_check.py.',
            ]
        else:
            next_commands = [
                "# Fix failing verification check(s), commit the fix, then re-run gate_check.py.",
            ]
    elif decision == "BLOCK_EXPLAIN":
        next_commands = [
            "# Add concrete reason (>=15 chars, >=3 distinct technical tokens), concrete impact (>=10 chars, >=2 tokens, no 'no impact'), and replacement.",
        ]
    elif decision == "PUSH_MAIN":
        next_commands = [f"git push origin {current_branch}"]
    else:
        if on_main_branch:
            next_commands = [
                f"git checkout -b {emergency_branch}",
                f"git push -u origin {emergency_branch}",
            ]
            if git_info.get("remote_tracking_exists") and git_info.get("ahead_of_remote", 0) > 0:
                next_commands.append(
                    f"git branch -f {current_branch} origin/{current_branch}  # Run manually AFTER the push succeeds - the agent must not execute force ref updates"
                )
            elif not git_info.get("remote_tracking_exists"):
                next_commands.append(
                    f"# No origin/{current_branch} tracking ref found; review local {current_branch} manually before merging."
                )
        elif current_branch == "HEAD":
            next_commands = [
                f"git checkout -b {emergency_branch}",
                f"git push -u origin {emergency_branch}",
            ]
        else:
            next_commands = [
                f"git push -u origin {current_branch}",
                "# Keep working on this branch; merge to main only after 99% verified approval.",
            ]

    return {
        "decision": decision,
        "exit_code": EXIT_CODES[decision],
        "confidence_score": confidence,
        "main_threshold": 99.0,
        "git": {
            "is_git_repo": git_info.get("is_git_repo", False),
            "has_commits": has_commits,
            "current_branch": current_branch,
            "on_main_branch": on_main_branch,
            "head_sha": git_info.get("head_sha", ""),
            "dirty_file_count": len(dirty_files),
            "dirty_files": dirty_files[:30],
            "effective_diff_base": effective_base,
            "auto_detected_diff_base": auto_detected_base,
            "changed_file_count": len(changed_files),
            "remote_tracking_exists": git_info.get("remote_tracking_exists", False),
            "ahead_of_remote": git_info.get("ahead_of_remote", 0),
            "uncommitted_action_count": len(commit_audit["uncommitted_actions"]),
            "invalid_commit_issues": commit_audit["invalid_commits"],
            "duplicate_commit_shas": commit_audit["duplicate_shas"],
            "uncovered_commits": commit_audit["uncovered_commits"],
            "empty_actions_with_diff": commit_audit["empty_actions_with_diff"],
        },
        "functional_reduction": {
            "before_count": before_count,
            "after_count": len(after_caps),
            "retained_count": len(retained_caps),
            "added_count": len(added_caps),
            "removed_count": removed_count,
            "reduction_pct": round(reduction_pct, 2),
            "baseline_scope": "repo" if repo_baseline else "touched_files_and_manifest",
            "schema_type_conflicts": schema_type_conflicts,
            "explained_removals": explained_removals,
            "unexplained_removals": unexplained_removals,
            "invalid_explanations": invalid_explanations,
            "unapproved_removals": unapproved_removals,
        },
        "verification": {
            "total_checks": len(checks),
            "executed_count": executed_count,
            "manifest_count": len(manifest_only_checks),
            "require_executed_checks": require_executed_checks,
            "checks_skipped_reason": checks_skipped_reason,
            "checks": checks,
            "failed_checks": [str(c.get("name", "unnamed")) for c in failed_checks],
        },
        "assumptions": {
            "total": len(assumptions),
            "unconfirmed_count": len(unconfirmed_assumptions),
            "unconfirmed": unconfirmed_assumptions,
            "user_intent_locked": user_intent_locked,
        },
        "deductions": deductions,
        "reasons": reasons,
        "emergency_branch": emergency_branch if decision == "EMERGENCY_BRANCH" else None,
        "next_commands": next_commands,
    }


def format_human_report(result: dict[str, Any]) -> str:
    fr = result["functional_reduction"]
    git = result["git"]
    ver = result["verification"]
    lines = [
        f"DECISION          : {result['decision']} (exit {result['exit_code']})",
        f"CONFIDENCE SCORE  : {result['confidence_score']:.2f}% (main requires >= {result['main_threshold']:.2f}%)",
        (
            f"GIT BRANCH / HEAD : {git['current_branch'] or 'N/A'} @ {git['head_sha'] or 'N/A'} "
            f"(on_main={git['on_main_branch']}, dirty={git['dirty_file_count']}, "
            f"uncommitted={git['uncommitted_action_count']}, invalid_shas={len(git['invalid_commit_issues'])}, "
            f"dup_shas={len(git['duplicate_commit_shas'])}, uncovered={len(git['uncovered_commits'])})"
        ),
        (
            f"FUNCTION PARITY   : before={fr['before_count']} after={fr['after_count']} "
            f"removed={fr['removed_count']} added={fr['added_count']} "
            f"reduction={fr['reduction_pct']:.2f}% (scope={fr['baseline_scope']})"
        ),
        (
            f"REDUCTION REVIEW  : explained_valid={len(fr['explained_removals'])} | "
            f"unexplained={len(fr['unexplained_removals'])} (invalid={len(fr['invalid_explanations'])}) | "
            f"unapproved_explained={len(fr['unapproved_removals'])}"
        ),
        (
            f"CHECKS            : failed={len(ver['failed_checks'])} / total={ver['total_checks']} "
            f"(executed={ver['executed_count']}, manifest_only={ver['manifest_count']})"
        ),
        (
            f"ASSUMPTIONS       : {result['assumptions']['unconfirmed_count']} unconfirmed / "
            f"{result['assumptions']['total']} total | user_intent_locked={result['assumptions']['user_intent_locked']}"
        ),
    ]
    if fr["schema_type_conflicts"]:
        lines.append("\nSCHEMA TYPE CONFLICTS:")
        for tc in fr["schema_type_conflicts"]:
            lines.append(f"  - {tc}")
    if result["reasons"]:
        lines.append("\nREASONS:")
        for r in result["reasons"]:
            lines.append(f"  - {r}")
    if result["deductions"]:
        lines.append("\nSCORE DEDUCTIONS:")
        for d in result["deductions"]:
            lines.append(f"  - -{d['points']:.2f}: {d['reason']}")
    if fr["explained_removals"]:
        lines.append("\nFUNCTIONAL REDUCTION EXPLANATIONS:")
        for item in fr["explained_removals"]:
            status = "approved" if item["approved_by_user"] else "pending-user-approval"
            lines.append(
                f"  - {item['capability']} [{status}]: {item['reason']} | "
                f"impact: {item['impact']} | replacement: {item['replacement']}"
            )
    if fr["invalid_explanations"]:
        lines.append("\nINVALID EXPLANATIONS:")
        for inv in fr["invalid_explanations"]:
            lines.append(f"  - {inv['capability']}: {'; '.join(inv['issues'])}")
    if fr["unexplained_removals"]:
        lines.append("\nUNEXPLAINED REMOVALS (ACTION REQUIRED):")
        for cap in fr["unexplained_removals"]:
            lines.append(f"  - {cap}")
    if result["emergency_branch"]:
        lines.append(f"\nEMERGENCY BRANCH  : {result['emergency_branch']}")
    if result["next_commands"]:
        lines.append("\nRECOMMENDED COMMANDS:")
        for cmd in result["next_commands"]:
            lines.append(f"  $ {cmd}" if not cmd.startswith("#") else f"  {cmd}")
    return "\n".join(lines)


def _load_json_file(path_str: str, label: str) -> Any:
    path = Path(path_str)
    if path.is_symlink():
        raise GateError(f"{label} must not be a symlink: '{path_str}'")
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(path), flags)
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise GateError(f"{label} must be a regular file: '{path_str}'")
            if st.st_size > MAX_JSON_BYTES:
                raise GateError(
                    f"{label} exceeds maximum size ({MAX_JSON_BYTES} bytes): '{path_str}'"
                )
            raw = fh.read(MAX_JSON_BYTES + 1)
        if len(raw) > MAX_JSON_BYTES:
            raise GateError(
                f"{label} exceeds maximum size ({MAX_JSON_BYTES} bytes): '{path_str}'"
            )
        return json.loads(raw.decode("utf-8"))
    except GateError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise GateError(f"failed to read {label} '{path_str}': {exc}") from exc
    except json.JSONDecodeError as exc:
        raise GateError(f"invalid JSON in {label} '{path_str}': {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate commit hygiene, functional reduction, schema parity, and 99% main-push gate."
    )
    parser.add_argument("--repo", default=".", help="Path to git repository (default: .)")
    parser.add_argument("--manifest", help="Path to gate manifest JSON file")
    parser.add_argument(
        "--from-git-diff",
        dest="diff_base",
        help="Git base ref (e.g. origin/main or HEAD~1) compared as <base_ref>...HEAD using full file baselines",
    )
    parser.add_argument(
        "--repo-baseline",
        action="store_true",
        help="Include untouched source files at merge-base in the reduction_pct denominator",
    )
    parser.add_argument("--before-schema", help="Path to baseline JSON/MCP schema file")
    parser.add_argument("--after-schema", help="Path to updated JSON/MCP schema file")
    parser.add_argument(
        "--schema-aliases",
        help="Optional JSON object mapping intentional renamed schema keys (old -> new)",
    )
    parser.add_argument(
        "--run-check",
        action="append",
        default=[],
        metavar="NAME=CMD",
        help="Execute verification check command safely without shell (repeatable; overrides manifest check of same name)",
    )
    parser.add_argument(
        "--require-executed-checks",
        action="store_true",
        help="Reject manifest-only self-reported checks; require live --run-check execution for PUSH_MAIN",
    )
    parser.add_argument(
        "--force-checks",
        action="store_true",
        help="Run --run-check commands even when commit hygiene fails fast (BLOCK_COMMIT)",
    )
    parser.add_argument(
        "--check-timeout",
        type=int,
        default=300,
        help="Timeout in seconds for each --run-check command (must be > 0, default: 300)",
    )
    parser.add_argument(
        "--init-manifest",
        help="Write a starter gate manifest JSON to this path and exit",
    )
    parser.add_argument("--json", action="store_true", help="Output result as JSON")
    args = parser.parse_args(argv)

    try:
        if args.init_manifest:
            out_path = Path(args.init_manifest)
            if out_path.exists() or out_path.is_symlink():
                raise GateError(f"refusing to overwrite existing manifest path: {out_path}")
            out_path.write_text(json.dumps(SAMPLE_MANIFEST, indent=2) + "\n", encoding="utf-8")
            print(f"Wrote starter gate manifest to {out_path}")
            return 0

        if args.check_timeout <= 0:
            raise GateError(f"--check-timeout must be > 0, got {args.check_timeout}")

        if bool(args.before_schema) != bool(args.after_schema):
            raise GateError("--before-schema and --after-schema must be provided together")
        if args.schema_aliases and not args.before_schema:
            raise GateError("--schema-aliases requires --before-schema and --after-schema")

        repo = Path(args.repo)
        manifest = _load_json_file(args.manifest, "manifest") if args.manifest else {}
        validate_manifest(manifest)
        before_schema = (
            _load_json_file(args.before_schema, "before-schema") if args.before_schema else None
        )
        after_schema = (
            _load_json_file(args.after_schema, "after-schema") if args.after_schema else None
        )
        schema_aliases = (
            _load_json_file(args.schema_aliases, "schema-aliases") if args.schema_aliases else None
        )
        if schema_aliases is not None and not isinstance(schema_aliases, dict):
            raise GateError("--schema-aliases JSON root must be an object")

        # Validate --run-check syntax before executing anything.
        for spec in args.run_check:
            if "=" not in spec or not spec.split("=", 1)[0].strip() or not spec.split("=", 1)[1].strip():
                raise GateError(f"--run-check must use NAME=CMD format, got '{spec}'")

        # Single-pass evaluation when --run-check is absent or --force-checks is set (`CPG3-06`).
        if not args.run_check:
            result = evaluate_gate(
                repo,
                manifest,
                diff_base=args.diff_base,
                repo_baseline=args.repo_baseline,
                before_schema=before_schema,
                after_schema=after_schema,
                schema_aliases=schema_aliases,
                executed_checks=[],
                require_executed_checks=args.require_executed_checks,
            )
        elif args.force_checks:
            executed_checks = [
                execute_verification_check(repo, spec, timeout_s=args.check_timeout)
                for spec in args.run_check
            ]
            result = evaluate_gate(
                repo,
                manifest,
                diff_base=args.diff_base,
                repo_baseline=args.repo_baseline,
                before_schema=before_schema,
                after_schema=after_schema,
                schema_aliases=schema_aliases,
                executed_checks=executed_checks,
                require_executed_checks=args.require_executed_checks,
            )
        else:
            # Fail fast on commit hygiene before spending time on slow --run-check commands.
            pre_res = evaluate_gate(
                repo,
                manifest,
                diff_base=args.diff_base,
                repo_baseline=args.repo_baseline,
                before_schema=before_schema,
                after_schema=after_schema,
                schema_aliases=schema_aliases,
                executed_checks=[],
                require_executed_checks=args.require_executed_checks,
            )
            if pre_res["decision"] == "BLOCK_COMMIT":
                skip_reason = (
                    "Skipped --run-check execution due to BLOCK_COMMIT (pass --force-checks to run anyway)."
                )
                pre_res["verification"]["checks_skipped_reason"] = skip_reason
                pre_res["reasons"].append(skip_reason)
                result = pre_res
            else:
                executed_checks = [
                    execute_verification_check(repo, spec, timeout_s=args.check_timeout)
                    for spec in args.run_check
                ]
                result = evaluate_gate(
                    repo,
                    manifest,
                    diff_base=args.diff_base,
                    repo_baseline=args.repo_baseline,
                    before_schema=before_schema,
                    after_schema=after_schema,
                    schema_aliases=schema_aliases,
                    executed_checks=executed_checks,
                    require_executed_checks=args.require_executed_checks,
                )
    except GateError as exc:
        if args.json:
            print(json.dumps({"decision": "ERROR", "exit_code": 1, "error": str(exc)}, indent=2))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(format_human_report(result))

    return int(result["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
