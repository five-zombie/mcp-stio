#!/usr/bin/env python3
"""Regex Last-Resort, Hazard-Lint, ReDoS-Probe, and Multi-Case Accuracy Gate.

Zero-dependency Python 3 script for the `regex-last-resort-gate` skill.
Uses Python's own `re._parser` (with `sre_parse` fallback) and plain string
methods instead of fragile meta-regexes.

Exit codes:
  0  = PASS_REGEX           (alternatives ruled out, non-trivial, >= 90% accuracy, 0 FP, 0 ReDoS/critical)
  1  = ERROR                (invalid CLI flags, malformed manifest, or regex compile error)
  10 = USE_ALTERNATIVE      (non-regex alternative viable/unrejected, or trivial literal-only regex)
  20 = BLOCK_TESTS          (insufficient unique tests, duplicates, missing category/extraction groups)
  21 = BLOCK_FALSE_CONFIRM  (any false positive matched or capture group mismatch)
  22 = BLOCK_ACCURACY       (overall accuracy below required >= 90.0% floor)
  23 = BLOCK_HAZARD_REDOS   (catastrophic/polynomial ReDoS, timeout, or critical hazard/portability)
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

MAX_MANIFEST_BYTES = 16 * 1024 * 1024  # hardcode-approved(rachmanzz:2026-12-21): internal safety cap, unit-tested

try:
    import re._parser as sre_parser  # Python 3.11+
except ImportError:  # pragma: no cover
    import sre_parse as sre_parser  # type: ignore[no-redef]


EXIT_CODES = {
    "PASS_REGEX": 0,
    "ERROR": 1,
    "USE_ALTERNATIVE": 10,
    "BLOCK_TESTS": 20,
    "BLOCK_FALSE_CONFIRM": 21,
    "BLOCK_ACCURACY": 22,
    "BLOCK_HAZARD_REDOS": 23,
}

REQUIRED_ALTERNATIVES = (
    "exact_string",
    "stdlib_parser",
    "ast_or_grammar",
    "lexer_or_state_machine",
)
VALID_MODES = {"fullmatch", "match", "search"}
VALID_PURPOSES = {"validation", "extraction", "search"}
VALID_ENGINES = {"python", "rust", "re2", "go", "js", "pcre"}
PORTABLE_NO_BACKTRACK_ENGINES = {"rust", "re2", "go"}
VALID_CATEGORIES = {
    "true_positive",
    "true_negative",
    "false_confirmation_trap",
    "edge_case",
}

MIN_CATEGORY_COUNTS = {
    "true_positive": 3,
    "true_negative": 3,
    "false_confirmation_trap": 3,
    "edge_case": 1,
}

CATEGORY_EXPECTED_MATCH = {
    "true_positive": True,
    "true_negative": False,
    "false_confirmation_trap": False,
}

INLINE_FLAG_BITS = {
    "a": re.ASCII,
    "i": re.IGNORECASE,
    "L": getattr(re, "LOCALE", 4),
    "m": re.MULTILINE,
    "s": re.DOTALL,
    "u": re.UNICODE,
    "x": re.VERBOSE,
}

FLAG_MAP = {
    "IGNORECASE": re.IGNORECASE,
    "I": re.IGNORECASE,
    "MULTILINE": re.MULTILINE,
    "M": re.MULTILINE,
    "DOTALL": re.DOTALL,
    "S": re.DOTALL,
    "ASCII": re.ASCII,
    "A": re.ASCII,
    "VERBOSE": re.VERBOSE,
    "X": re.VERBOSE,
}

VAGUE_TOKENS = {
    "because",
    "better",
    "clean",
    "cleaner",
    "easy",
    "easier",
    "fast",
    "faster",
    "good",
    "hard",
    "just",
    "maybe",
    "need",
    "needed",
    "nice",
    "no",
    "none",
    "not",
    "prefer",
    "preferred",
    "quick",
    "regex",
    "simple",
    "simpler",
    "slow",
    "stuff",
    "temp",
    "thing",
    "try",
    "use",
    "using",
    "work",
    "works",
    # Indonesian
    "agak",
    "bagus",
    "biar",
    "bisa",
    "cepat",
    "cocok",
    "cukup",
    "enakan",
    "gampang",
    "harus",
    "kayak",
    "lebih",
    "mudah",
    "pakai",
    "paling",
    "praktis",
    "ribet",
    "saja",
    "simpel",
    "susah",
    "tidak",
}
FILLER_TOKENS = {
    "a",
    "an",
    "and",
    "as",
    "at",
    "be",
    "by",
    "can",
    "for",
    "from",
    "in",
    "is",
    "it",
    "of",
    "on",
    "or",
    "that",
    "the",
    "this",
    "to",
    "with",
    # Indonesian
    "atau",
    "dan",
    "dari",
    "dengan",
    "di",
    "ini",
    "itu",
    "jika",
    "karena",
    "ke",
    "pada",
    "tanpa",
    "untuk",
    "yang",
}

SAMPLE_MANIFEST: dict[str, Any] = {
    "name": "example-token-matcher",
    "purpose": "validation",
    "target_engine": "python",
    "pattern": r"\A[A-Z]{2,4}-[0-9]{3,5}\Z",
    "flags": ["ASCII"],
    "mode": "fullmatch",
    "ascii_only": True,
    "alternatives_evaluated": {
        "exact_string": {
            "viable": False,
            "rejected_reason": "Variable prefix length 2 to 4 and numeric segment 3 to 5 digits require character-range checks across positions",
        },
        "stdlib_parser": {
            "viable": False,
            "rejected_reason": "No Python stdlib parser defines custom internal ticket code grammar PREFIX-NUMBER",
        },
        "ast_or_grammar": {
            "viable": False,
            "rejected_reason": "Flat non-nested identifier token with zero recursive structure; full grammar dependency adds needless overhead",
        },
        "lexer_or_state_machine": {
            "viable": False,
            "rejected_reason": "Single anchored ASCII token matched once per record without comments, quotes, or nested delimiters",
        },
    },
    "tests": [
        {"id": "TP1", "category": "true_positive", "input": "AB-123", "expected_match": True},
        {"id": "TP2", "category": "true_positive", "input": "TASK-12345", "expected_match": True},
        {"id": "TP3", "category": "true_positive", "input": "XYZ-007", "expected_match": True},
        {"id": "TN1", "category": "true_negative", "input": "A-123", "expected_match": False},
        {"id": "TN2", "category": "true_negative", "input": "ABCDE-123", "expected_match": False},
        {"id": "TN3", "category": "true_negative", "input": "AB-12", "expected_match": False},
        {
            "id": "FC1",
            "category": "false_confirmation_trap",
            "input": "prefix AB-123 suffix",
            "expected_match": False,
            "description": "Substring embedding trap",
        },
        {
            "id": "FC2",
            "category": "false_confirmation_trap",
            "input": "AB-123\n",
            "expected_match": False,
            "description": "Trailing newline trap",
        },
        {
            "id": "FC3",
            "category": "false_confirmation_trap",
            "input": "AB-١٢٣",
            "expected_match": False,
            "description": "Unicode Arabic-Indic digit trap",
        },
        {"id": "ED1", "category": "edge_case", "input": "", "expected_match": False},
    ],
    "redos_probes": [],
}


class GateError(ValueError):
    """Raised when CLI inputs, manifest JSON, or regex syntax are invalid."""


def _distinct_technical_tokens(text: str) -> set[str]:
    buf: list[str] = []
    for ch in text.lower():
        buf.append(ch if (ch.isalnum() or ch == "_") else " ")
    tokens: set[str] = set()
    for word in "".join(buf).split():
        if word in FILLER_TOKENS or word in VAGUE_TOKENS:
            continue
        if len(word) >= 3 or "_" in word or any(c.isdigit() for c in word):
            tokens.add(word)
    return tokens


def validate_rejection_reason(reason: Any) -> tuple[bool, str]:
    if not isinstance(reason, str):
        return False, "rejected_reason must be a string"
    stripped = reason.strip()
    if len(stripped) < 15:
        return False, "rejected_reason must be at least 15 characters"
    toks = _distinct_technical_tokens(stripped)
    if len(toks) < 3:
        return (
            False,
            f"rejected_reason is too vague ({len(toks)} distinct technical tokens; need >= 3)",
        )
    return True, ""


def compile_flags(flag_names: list[str]) -> int:
    value = 0
    for raw in flag_names:
        if not isinstance(raw, str):
            raise GateError(f"flag entry must be a string, got {type(raw).__name__}")
        key = raw.strip().upper()
        if key not in FLAG_MAP:
            raise GateError(
                f"unknown regex flag '{raw}'; supported: {sorted(FLAG_MAP.keys())}"
            )
        value |= FLAG_MAP[key]
    return value


def validate_manifest(manifest: Any) -> dict[str, Any]:
    if not isinstance(manifest, dict):
        raise GateError("manifest root must be a JSON object")

    name = manifest.get("name", "unnamed-regex")
    if not isinstance(name, str) or not name.strip():
        raise GateError("manifest field 'name' must be a non-empty string")

    pattern = manifest.get("pattern")
    if not isinstance(pattern, str) or pattern == "":
        raise GateError("manifest field 'pattern' must be a non-empty string")

    purpose = manifest.get("purpose", "validation")
    if not isinstance(purpose, str) or purpose not in VALID_PURPOSES:
        raise GateError(
            f"manifest field 'purpose' must be one of {sorted(VALID_PURPOSES)}"
        )

    target_engine = manifest.get("target_engine", "python")
    if not isinstance(target_engine, str) or target_engine not in VALID_ENGINES:
        raise GateError(
            f"manifest field 'target_engine' must be one of {sorted(VALID_ENGINES)}"
        )

    mode = manifest.get("mode", "fullmatch")
    if not isinstance(mode, str) or mode not in VALID_MODES:
        raise GateError(f"manifest field 'mode' must be one of {sorted(VALID_MODES)}")

    flags = manifest.get("flags", [])
    if flags is None:
        flags = []
    if not isinstance(flags, list):
        raise GateError("manifest field 'flags' must be a list of strings")
    flag_bits = compile_flags(flags)

    ascii_only = manifest.get("ascii_only", False)
    if not isinstance(ascii_only, bool):
        raise GateError("manifest field 'ascii_only' must be a boolean")

    alts = manifest.get("alternatives_evaluated")
    if alts is None:
        alts = {}
    if not isinstance(alts, dict):
        raise GateError("manifest field 'alternatives_evaluated' must be an object")

    tests = manifest.get("tests")
    if tests is None:
        tests = []
    if not isinstance(tests, list):
        raise GateError("manifest field 'tests' must be a list")

    cleaned_tests: list[dict[str, Any]] = []
    for idx, item in enumerate(tests):
        if not isinstance(item, dict):
            raise GateError(f"tests[{idx}] must be an object")
        inp = item.get("input")
        if not isinstance(inp, str):
            raise GateError(f"tests[{idx}].input must be a string")
        exp = item.get("expected_match")
        if not isinstance(exp, bool):
            raise GateError(f"tests[{idx}].expected_match must be a boolean")
        cat = item.get("category")
        if not isinstance(cat, str) or cat not in VALID_CATEGORIES:
            raise GateError(
                f"tests[{idx}].category must be one of {sorted(VALID_CATEGORIES)}"
            )
        if cat in CATEGORY_EXPECTED_MATCH and exp is not CATEGORY_EXPECTED_MATCH[cat]:
            req_val = CATEGORY_EXPECTED_MATCH[cat]
            raise GateError(
                f"tests[{idx}] category '{cat}' requires expected_match={str(req_val).lower()}"
            )
        exp_groups = item.get("expected_groups")
        if exp_groups is not None:
            if not exp:
                raise GateError(
                    f"tests[{idx}].expected_groups is only valid when expected_match is true"
                )
            if not isinstance(exp_groups, dict):
                raise GateError(f"tests[{idx}].expected_groups must be an object")
            for gk, gv in exp_groups.items():
                if not isinstance(gk, str) or (gv is not None and not isinstance(gv, str)):
                    raise GateError(
                        f"tests[{idx}].expected_groups values must be string or null"
                    )
        tid = item.get("id", f"T{idx + 1}")
        if not isinstance(tid, str):
            raise GateError(f"tests[{idx}].id must be a string")
        desc = item.get("description", "")
        if not isinstance(desc, str):
            raise GateError(f"tests[{idx}].description must be a string")
        cleaned_tests.append(
            {
                "id": tid,
                "category": cat,
                "input": inp,
                "expected_match": exp,
                "expected_groups": exp_groups,
                "description": desc,
            }
        )

    redos_probes = manifest.get("redos_probes", [])
    if redos_probes is None:
        redos_probes = []
    if not isinstance(redos_probes, list) or not all(
        isinstance(p, str) for p in redos_probes
    ):
        raise GateError("manifest field 'redos_probes' must be a list of strings")

    # Verify regex compiles cleanly.
    try:
        re.compile(pattern, flag_bits)
    except re.error as exc:
        raise GateError(f"invalid regex pattern: {exc}") from exc

    return {
        "name": name.strip(),
        "purpose": purpose,
        "target_engine": target_engine,
        "pattern": pattern,
        "flags": [f.strip().upper() for f in flags],
        "flag_bits": flag_bits,
        "mode": mode,
        "ascii_only": ascii_only,
        "alternatives_evaluated": alts,
        "tests": cleaned_tests,
        "redos_probes": redos_probes,
    }


def check_alternatives(alts: dict[str, Any]) -> dict[str, Any]:
    viable_alternatives: list[str] = []
    missing_alternatives: list[str] = []
    vague_rejections: list[dict[str, str]] = []

    for key in REQUIRED_ALTERNATIVES:
        entry = alts.get(key)
        if not isinstance(entry, dict):
            missing_alternatives.append(key)
            continue
        viable = entry.get("viable")
        if not isinstance(viable, bool):
            raise GateError(f"alternatives_evaluated['{key}'].viable must be a boolean")
        if viable:
            viable_alternatives.append(key)
            continue
        ok, issue = validate_rejection_reason(entry.get("rejected_reason"))
        if not ok:
            vague_rejections.append({"alternative": key, "issue": issue})

    blocked = bool(viable_alternatives or missing_alternatives or vague_rejections)
    return {
        "ok": not blocked,
        "viable_alternatives": viable_alternatives,
        "missing_alternatives": missing_alternatives,
        "vague_rejections": vague_rejections,
    }


def _op_name(op: Any) -> str:
    return getattr(op, "name", str(op))


def _first_char_signature(subpattern: Any) -> set[str]:
    """Computes a coarse leading-token signature to spot overlapping branches/repeats."""
    sig: set[str] = set()
    for op, av in subpattern:
        name = _op_name(op)
        if name == "AT":
            continue
        if name == "LITERAL":
            sig.add(f"L:{av}")
            return sig
        if name == "ANY":
            sig.add("ANY")
            return sig
        if name == "CATEGORY":
            sig.add(f"C:{_op_name(av)}")
            return sig
        if name == "IN":
            negated = False
            for sub_op, sub_av in av:
                sname = _op_name(sub_op)
                if sname == "NEGATE":
                    negated = True
                elif sname == "LITERAL":
                    sig.add(f"L:{sub_av}" if not negated else "NEG_IN")
                elif sname == "RANGE":
                    if negated:
                        sig.add("NEG_IN")
                    else:
                        lo, hi = sub_av
                        if hi - lo <= 128:
                            for code in range(lo, hi + 1):
                                sig.add(f"L:{code}")
                        else:
                            sig.add(f"R:{lo}-{hi}")
                elif sname == "CATEGORY":
                    sig.add(f"C:{_op_name(sub_av)}" if not negated else "NEG_IN")
            return sig
        if name == "SUBPATTERN":
            sig |= _first_char_signature(av[3])
            return sig
        if name == "BRANCH":
            for br in av[1]:
                sig |= _first_char_signature(br)
            return sig
        if name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            sig |= _first_char_signature(av[2])
            if av[0] == 0:
                continue
            return sig
        sig.add(f"OP:{name}")
        return sig
    return sig


def _signatures_overlap(a: set[str], b: set[str]) -> bool:
    if not a or not b:
        return False
    if "ANY" in a or "ANY" in b or "NEG_IN" in a or "NEG_IN" in b:
        return True
    if a & b:
        return True
    digit_cat = "C:CATEGORY_DIGIT"
    word_cat = "C:CATEGORY_WORD"
    for s1, s2 in ((a, b), (b, a)):
        if digit_cat in s1 and any(
            x == word_cat or (x.startswith("L:") and chr(int(x[2:])).isdigit())
            for x in s2
        ):
            return True
        if word_cat in s1 and any(
            x.startswith("L:") and (chr(int(x[2:])).isalnum() or chr(int(x[2:])) == "_")
            for x in s2
        ):
            return True
    return False


def _extract_leading_literals(branch: Any) -> str | None:
    chars: list[str] = []
    for op, av in branch:
        name = _op_name(op)
        if name == "LITERAL":
            chars.append(chr(av))
        elif name == "SUBPATTERN":
            nested = _extract_leading_literals(av[3])
            if nested is None:
                break
            chars.append(nested)
        else:
            break
    return "".join(chars) if chars else None


def _parse_quantifier_at(pattern: str, pos: int) -> tuple[bool, bool, int] | None:
    """Parses a strict regex quantifier at `pos` (no spaces inside `{...}`).

    Returns `(is_unbounded_or_high, is_possessive, next_index)` or `None`.
    """
    n = len(pattern)
    if pos >= n:
        return None
    ch = pattern[pos]
    if ch in ("*", "+"):
        poss = pos + 1 < n and pattern[pos + 1] == "+"
        return True, poss, pos + (2 if poss else 1)
    if ch == "?":
        poss = pos + 1 < n and pattern[pos + 1] == "+"
        return False, poss, pos + (2 if poss else 1)
    if ch == "{":
        end = pattern.find("}", pos + 1)
        if end == -1:
            return None
        inner = pattern[pos + 1 : end]
        if not inner:
            return None
        is_unb = False
        if "," in inner:
            parts = inner.split(",", 1)
            lo_s, hi_s = parts[0], parts[1]
            if lo_s and not (lo_s.isascii() and lo_s.isdigit()):
                return None
            if hi_s and not (hi_s.isascii() and hi_s.isdigit()):
                return None
            if not lo_s and not hi_s:
                return None
            is_unb = (hi_s == "") or int(hi_s) >= 8
        elif inner.isascii() and inner.isdigit():
            is_unb = int(inner) >= 8
        else:
            return None
        poss = end + 1 < n and pattern[end + 1] == "+"
        return is_unb, poss, end + (2 if poss else 1)
    return None


def _skip_inline_comment(pattern: str, pos: int) -> int:
    """Skips a `(?#...)` comment starting at `pos` (pointing to `(`)."""
    n = len(pattern)
    i = pos + 3
    while i < n:
        if pattern[i] == "\\" and i + 1 < n:
            i += 2
            continue
        if pattern[i] == ")":
            return i + 1
        i += 1
    return n


def _parse_inline_flags_directive(
    pattern: str, pos: int
) -> tuple[bool, int, int, str, str, int] | None:
    """Parses `(?imsxauL)` or `(?imsxauL-imsx:...)` starting at `pos` (`(`).

    Returns `(is_scoped, add_bits, del_bits, raw_add, raw_del, next_index)` or `None`.
    """
    n = len(pattern)
    i = pos + 2
    add_bits = 0
    del_bits = 0
    raw_add_chars: list[str] = []
    raw_del_chars: list[str] = []
    in_del = False
    saw_flag = False
    while i < n:
        ch = pattern[i]
        if ch == "-" and not in_del:
            in_del = True
            i += 1
            continue
        if ch in INLINE_FLAG_BITS and (not in_del or ch in "imsx"):
            saw_flag = True
            if in_del:
                del_bits |= INLINE_FLAG_BITS[ch]
                raw_del_chars.append(ch)
            else:
                add_bits |= INLINE_FLAG_BITS[ch]
                raw_add_chars.append(ch)
            i += 1
            continue
        if ch == ":" and (saw_flag or in_del):
            return True, add_bits, del_bits, "".join(raw_add_chars), "".join(raw_del_chars), i + 1
        if ch == ")" and saw_flag and not in_del:
            return False, add_bits, 0, "".join(raw_add_chars), "", i + 1
        return None
    return None


def _scan_raw_alternations(
    pattern: str, flag_bits: int = 0
) -> list[tuple[list[str], bool, bool]]:
    """State-machine scanner over raw regex source before `re._parser` prefix-factoring.

    Returns `(branches, is_repeated, is_atomic)` for each alternation group so factored
    patterns like `(foo|foobar)`, `(?i:foo|foobar)`, or `((a|aa))+` are caught accurately
    without false positives from comments or character classes.
    """
    def make_node(is_atomic: bool, scope_flags: int, is_group: bool) -> dict[str, Any]:
        return {
            "branches": [],
            "cur_text": [],
            "cur_children": [],
            "branch_children": [],
            "is_atomic": is_atomic,
            "scope_flags": scope_flags,
            "is_rep": False,
            "is_group": is_group,
        }

    root = make_node(is_atomic=False, scope_flags=flag_bits, is_group=False)
    stack: list[dict[str, Any]] = [root]
    in_char_class = False
    char_class_first = False
    i = 0
    n = len(pattern)

    while i < n:
        ch = pattern[i]
        cur_flags = stack[-1]["scope_flags"]
        is_verbose = bool(cur_flags & re.VERBOSE)

        if in_char_class:
            if ch == "\\" and i + 1 < n:
                char_class_first = False
                i += 2
                continue
            if ch == "]" and not char_class_first:
                in_char_class = False
                i += 1
                continue
            char_class_first = False
            i += 1
            continue

        if is_verbose and ch == "#":
            nl = pattern.find("\n", i + 1)
            i = n if nl == -1 else nl + 1
            continue
        if is_verbose and ch in " \t\r\n\f\v":
            i += 1
            continue

        if ch == "\\" and i + 1 < n:
            stack[-1]["cur_text"].append(pattern[i : i + 2])
            i += 2
            continue
        if ch == "[":
            in_char_class = True
            char_class_first = True
            if i + 1 < n and pattern[i + 1] == "^":
                i += 2
            else:
                i += 1
            stack[-1]["cur_text"].append("[...]")
            continue
        if ch == "(":
            is_atomic = False
            child_flags = cur_flags
            if i + 1 < n and pattern[i + 1] == "?":
                if i + 2 < n and pattern[i + 2] == "#":
                    i = _skip_inline_comment(pattern, i)
                    continue
                if i + 3 < n and pattern[i + 2 : i + 4] == "P=":
                    end_p = pattern.find(")", i + 4)
                    stack[-1]["cur_text"].append("(?P=...)")
                    i = (end_p + 1) if end_p != -1 else n
                    continue
                flag_dir = _parse_inline_flags_directive(pattern, i)
                if flag_dir is not None:
                    is_scoped, add_b, del_b, _, _, nxt = flag_dir
                    if is_scoped:
                        child_flags = (cur_flags | add_b) & ~del_b
                        i = nxt
                        stack.append(make_node(is_atomic=False, scope_flags=child_flags, is_group=True))
                        continue
                    stack[-1]["scope_flags"] = (cur_flags | add_b) & ~del_b
                    i = nxt
                    continue
                if i + 2 < n and pattern[i + 2] == ">":
                    is_atomic = True
                    i += 3
                elif i + 2 < n and pattern[i + 2] == ":":
                    i += 3
                elif i + 3 < n and pattern[i + 2 : i + 4] == "P<":
                    end_gt = pattern.find(">", i + 4)
                    i = (end_gt + 1) if end_gt != -1 else (i + 4)
                elif i + 2 < n and pattern[i + 2] in ("=", "!"):
                    i += 3
                elif i + 3 < n and pattern[i + 2 : i + 4] in ("<=", "<!"):
                    i += 4
                elif i + 2 < n and pattern[i + 2] == "(":
                    end_cond = pattern.find(")", i + 3)
                    i = (end_cond + 1) if end_cond != -1 else (i + 3)
                else:
                    i += 2
            else:
                i += 1
            stack.append(make_node(is_atomic=is_atomic, scope_flags=child_flags, is_group=True))
            continue
        if ch == "|":
            top = stack[-1]
            top["branches"].append("".join(top["cur_text"]))
            top["branch_children"].append(top["cur_children"])
            top["cur_text"] = []
            top["cur_children"] = []
            i += 1
            continue
        if ch == ")" and len(stack) > 1:
            node = stack.pop()
            node["branches"].append("".join(node["cur_text"]))
            node["branch_children"].append(node["cur_children"])
            node["cur_text"] = []
            node["cur_children"] = []
            q = _parse_quantifier_at(pattern, i + 1)
            node["is_rep"] = bool(q is not None and q[0] and not q[1])
            stack[-1]["cur_children"].append(node)
            stack[-1]["cur_text"].append("(...)")
            i += 1
            continue
        stack[-1]["cur_text"].append(ch)
        i += 1

    while len(stack) > 1:
        node = stack.pop()
        node["branches"].append("".join(node["cur_text"]))
        node["branch_children"].append(node["cur_children"])
        stack[-1]["cur_children"].append(node)

    root["branches"].append("".join(root["cur_text"]))
    root["branch_children"].append(root["cur_children"])

    results: list[tuple[list[str], bool, bool]] = []

    def collect(node: dict[str, Any], inside_repeat: bool, outer_atomic: bool) -> None:
        is_rep = node["is_rep"]
        is_atomic = node["is_atomic"]
        eff_rep = is_rep or inside_repeat
        branches_atomic = is_atomic or (outer_atomic and not is_rep)

        if len(node["branches"]) >= 2:
            results.append((node["branches"], eff_rep, branches_atomic))

        if is_atomic and is_rep:
            child_inside_repeat = False
            child_outer_atomic = True
        elif is_rep:
            child_inside_repeat = True
            child_outer_atomic = False
        else:
            child_inside_repeat = inside_repeat
            child_outer_atomic = is_atomic or outer_atomic

        for ch_list in node["branch_children"]:
            for child in ch_list:
                collect(child, child_inside_repeat, child_outer_atomic)

    collect(root, inside_repeat=False, outer_atomic=False)
    return results


def _scan_js_incompatibilities(pattern: str, flag_bits: int) -> list[tuple[str, str]]:
    """Scans raw regex source for constructs unsupported or non-portable in JavaScript RegExp."""
    issues: list[tuple[str, str]] = []
    if flag_bits & re.VERBOSE:
        issues.append(
            (
                "NON_PORTABLE_JS_SYNTAX",
                "VERBOSE (re.X) flag is unsupported in JavaScript RegExp; whitespace and '#' comments change meaning.",
            )
        )

    scope_flags_stack: list[int] = [flag_bits]
    in_char_class = False
    char_class_first = False
    i = 0
    n = len(pattern)

    while i < n:
        ch = pattern[i]
        cur_flags = scope_flags_stack[-1]
        is_verbose = bool(cur_flags & re.VERBOSE)

        if in_char_class:
            if ch == "\\" and i + 1 < n:
                char_class_first = False
                i += 2
                continue
            if ch == "]" and not char_class_first:
                in_char_class = False
            else:
                char_class_first = False
            i += 1
            continue

        if is_verbose and ch == "#":
            nl = pattern.find("\n", i + 1)
            i = n if nl == -1 else nl + 1
            continue
        if is_verbose and ch in " \t\r\n\f\v":
            i += 1
            continue

        if ch == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            if nxt in ("A", "Z", "z"):
                issues.append(
                    (
                        "NON_PORTABLE_JS_SYNTAX",
                        f"Anchor '\\{nxt}' is Python/PCRE-specific and unsupported in JavaScript RegExp; use '^' / '$'.",
                    )
                )
            i += 2
            continue
        if ch == "[":
            in_char_class = True
            char_class_first = True
            i += 2 if (i + 1 < n and pattern[i + 1] == "^") else 1
            continue
        if ch == "(":
            child_flags = cur_flags
            if i + 1 < n and pattern[i + 1] == "?":
                if i + 2 < n and pattern[i + 2] == "#":
                    issues.append(
                        (
                            "NON_PORTABLE_JS_SYNTAX",
                            "Inline comment '(?#...)' is unsupported in JavaScript RegExp.",
                        )
                    )
                    i = _skip_inline_comment(pattern, i)
                    continue
                if i + 3 < n and pattern[i + 2 : i + 4] == "P<":
                    issues.append(
                        (
                            "NON_PORTABLE_JS_SYNTAX",
                            "Python named group '(?P<name>...)' is unsupported in JavaScript RegExp; use '(?<name>...)'.",
                        )
                    )
                    end_gt = pattern.find(">", i + 4)
                    i = (end_gt + 1) if end_gt != -1 else (i + 4)
                    scope_flags_stack.append(child_flags)
                    continue
                if i + 3 < n and pattern[i + 2 : i + 4] == "P=":
                    issues.append(
                        (
                            "NON_PORTABLE_JS_SYNTAX",
                            "Python named backreference '(?P=name)' is unsupported in JavaScript RegExp; use '\\k<name>'.",
                        )
                    )
                    end_p = pattern.find(")", i + 4)
                    i = (end_p + 1) if end_p != -1 else n
                    continue
                if i + 2 < n and pattern[i + 2] == ">":
                    issues.append(
                        (
                            "NON_PORTABLE_JS_SYNTAX",
                            "Atomic group '(?>...)' is unsupported in JavaScript RegExp.",
                        )
                    )
                    i += 3
                    scope_flags_stack.append(child_flags)
                    continue
                flag_dir = _parse_inline_flags_directive(pattern, i)
                if flag_dir is not None:
                    is_scoped, add_b, del_b, raw_add, raw_del, nxt = flag_dir
                    if not is_scoped:
                        issues.append(
                            (
                                "NON_PORTABLE_JS_SYNTAX",
                                f"Global inline flag '(?{raw_add})' is unsupported in JavaScript RegExp; pass flags externally.",
                            )
                        )
                        scope_flags_stack[-1] = (cur_flags | add_b) & ~del_b
                        i = nxt
                        continue
                    unsupported = [c for c in (raw_add + raw_del) if c in "axLu"]
                    if unsupported:
                        issues.append(
                            (
                                "NON_PORTABLE_JS_SYNTAX",
                                f"Scoped inline flag(s) '{''.join(unsupported)}' in '(?{raw_add}{('-' + raw_del) if raw_del else ''}:...)' are unsupported in JavaScript RegExp.",
                            )
                        )
                    else:
                        issues.append(
                            (
                                "PORTABILITY_JS_INLINE_MODIFIER",
                                f"Scoped modifier group '(?{raw_add}{('-' + raw_del) if raw_del else ''}:...)' requires modern ES2025 JS engines and is unsupported in older runtimes.",
                            )
                        )
                    child_flags = (cur_flags | add_b) & ~del_b
                    i = nxt
                    scope_flags_stack.append(child_flags)
                    continue
                if i + 2 < n and pattern[i + 2] in (":", "=", "!"):
                    i += 3
                elif i + 3 < n and pattern[i + 2 : i + 4] in ("<=", "<!"):
                    i += 4
                else:
                    i += 2
            else:
                i += 1
            scope_flags_stack.append(child_flags)
            continue
        if ch == ")":
            if len(scope_flags_stack) > 1:
                scope_flags_stack.pop()
            i += 1
            continue
        if ch in ("*", "+", "?", "{"):
            q = _parse_quantifier_at(pattern, i)
            if q is not None:
                _, is_poss, nxt = q
                if is_poss:
                    issues.append(
                        (
                            "NON_PORTABLE_JS_SYNTAX",
                            f"Possessive quantifier '{pattern[i:nxt]}' is unsupported in JavaScript RegExp.",
                        )
                    )
                i = nxt
                continue
        i += 1

    return issues


def _is_nullable_item(op: Any, av: Any) -> bool:
    oname = _op_name(op)
    if oname == "AT":
        return True
    if oname == "SUBPATTERN":
        return _is_nullable_seq(av[3])
    if oname == "ATOMIC_GROUP":
        return _is_nullable_seq(av)
    if oname in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
        return av[0] == 0 or _is_nullable_seq(av[2])
    if oname == "BRANCH":
        return any(_is_nullable_seq(br) for br in av[1])
    return False


def _is_nullable_seq(seq: Any) -> bool:
    return all(_is_nullable_item(op, av) for op, av in seq)


def _full_char_signature(subpattern: Any) -> set[str]:
    """Union of character signatures across all elements inside a repeated subpattern."""
    sig: set[str] = set()
    for op, av in subpattern:
        sig |= _first_char_signature([(op, av)])
    return sig


def _extract_leading_unbounded_repeat(op: Any, av: Any, is_unbounded_fn: Any) -> Any | None:
    oname = _op_name(op)
    if oname in ("MAX_REPEAT", "MIN_REPEAT"):
        _, max_v, sub = av
        if is_unbounded_fn(max_v):
            return sub
        if max_v == 1:
            return _leading_unbounded_in_seq(sub, is_unbounded_fn)
    elif oname == "SUBPATTERN":
        return _leading_unbounded_in_seq(av[3], is_unbounded_fn)
    return None


def _leading_unbounded_in_seq(seq: Any, is_unbounded_fn: Any) -> Any | None:
    for op, av in seq:
        if _op_name(op) == "AT":
            continue
        return _extract_leading_unbounded_repeat(op, av, is_unbounded_fn)
    return None


def _extract_trivial_literals(
    node: Any, cur_flags: int, max_alts: int = 64  # hardcode-approved(rachmanzz:2026-12-21): internal limit, callers may override
) -> tuple[list[str], bool] | None:
    """Returns `(literal_alternatives, used_ignorecase)` if AST matches only a finite literal set."""
    used_ic = False
    alts: list[str] = [""]

    for op, av in node:
        oname = _op_name(op)
        if oname == "AT":
            aname = _op_name(av)
            if aname not in ("AT_BEGINNING", "AT_BEGINNING_STRING", "AT_END", "AT_END_STRING"):
                return None
            if (cur_flags & re.MULTILINE) and aname in ("AT_BEGINNING", "AT_END"):
                return None
            continue
        if oname == "LITERAL":
            if cur_flags & re.IGNORECASE:
                used_ic = True
            ch = chr(av)
            alts = [a + ch for a in alts]
            continue
        if oname == "IN":
            negated = any(_op_name(sop) == "NEGATE" for sop, _ in av)
            if negated:
                return None
            chars: list[str] = []
            for sop, sav in av:
                if _op_name(sop) != "LITERAL":
                    return None
                chars.append(chr(sav))
            if not chars or len(alts) * len(chars) > max_alts:
                return None
            if cur_flags & re.IGNORECASE:
                used_ic = True
            alts = [a + c for a in alts for c in chars]
            continue
        if oname == "SUBPATTERN":
            sub_flags = (cur_flags | av[1]) & ~av[2]
            sub_res = _extract_trivial_literals(av[3], sub_flags, max_alts=max_alts)
            if sub_res is None:
                return None
            sub_alts, sub_ic = sub_res
            if len(alts) * len(sub_alts) > max_alts:
                return None
            if sub_ic:
                used_ic = True
            alts = [a + s for a in alts for s in sub_alts]
            continue
        if oname == "BRANCH":
            br_alts: list[str] = []
            for br in av[1]:
                br_res = _extract_trivial_literals(br, cur_flags, max_alts=max_alts)
                if br_res is None:
                    return None
                sub_alts, sub_ic = br_res
                if sub_ic:
                    used_ic = True
                br_alts.extend(sub_alts)
                if len(br_alts) > max_alts:
                    return None
            if len(alts) * len(br_alts) > max_alts:
                return None
            alts = [a + b for a in alts for b in br_alts]
            continue
        return None

    deduped = list(dict.fromkeys(alts))
    if not deduped:
        return None
    return deduped, used_ic


def _ast_contains_any(node: Any) -> bool:
    for op, av in node:
        oname = _op_name(op)
        if oname == "ANY":
            return True
        if oname == "SUBPATTERN" and _ast_contains_any(av[3]):
            return True
        if oname == "ATOMIC_GROUP" and _ast_contains_any(av):
            return True
        if oname in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") and _ast_contains_any(av[2]):
            return True
        if oname == "BRANCH" and any(_ast_contains_any(br) for br in av[1]):
            return True
        if oname in ("ASSERT", "ASSERT_NOT") and _ast_contains_any(av[1]):
            return True
    return False


def _raw_branch_is_plain_literal(branch: str) -> str | None:
    if not branch:
        return None
    out: list[str] = []
    i = 0
    while i < len(branch):
        ch = branch[i]
        if ch == "\\" and i + 1 < len(branch):
            out.append(branch[i + 1])
            i += 2
            continue
        if ch in ".^$*+?()[]{}|":
            return None
        out.append(ch)
        i += 1
    return "".join(out) if out else None


def lint_regex_ast(
    pattern: str,
    flag_bits: int,
    mode: str,
    purpose: str,
    target_engine: str,
    ascii_only: bool,
) -> dict[str, Any]:
    """Statically lints the parsed regex AST for ReDoS, false-confirmation, and portability hazards."""
    parsed = sre_parser.parse(pattern, flag_bits)
    effective_flags = flag_bits | int(parsed.state.flags)
    critical: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    seen_codes: set[str] = set()

    def add_issue(bucket: list[dict[str, str]], code: str, message: str) -> None:
        if (code, message) not in {(x["code"], x["message"]) for x in bucket}:
            bucket.append({"code": code, "message": message})
            seen_codes.add(code)

    has_start_anchor = False
    has_strict_end_anchor = False
    has_dollar_end = False
    has_multiline_start_anchor = False
    has_multiline_end_anchor = False
    has_any_multiline_dollar = False
    unbounded_any_count = 0
    is_multiline = bool(effective_flags & re.MULTILINE)
    is_ascii = bool(effective_flags & re.ASCII)
    is_verbose = bool(effective_flags & re.VERBOSE)
    sample_repeat_chars: list[str] = []

    def inspect_top_anchors(seq: Any, cur_flags: int) -> None:
        nonlocal has_start_anchor, has_strict_end_anchor, has_dollar_end
        nonlocal has_multiline_start_anchor, has_multiline_end_anchor
        seq_items = list(seq)
        local_ml = bool(cur_flags & re.MULTILINE)
        for idx, (op, av) in enumerate(seq_items):
            oname = _op_name(op)
            if oname == "AT":
                aname = _op_name(av)
                if aname == "AT_BEGINNING_STRING":
                    has_start_anchor = True
                elif aname == "AT_BEGINNING":
                    if local_ml:
                        has_multiline_start_anchor = True
                    else:
                        has_start_anchor = True
                elif aname == "AT_END_STRING":
                    has_strict_end_anchor = True
                elif aname == "AT_END":
                    has_dollar_end = True
                    if local_ml:
                        has_multiline_end_anchor = True
            elif oname == "SUBPATTERN" and (idx == 0 or idx == len(seq_items) - 1):
                sub_flags = (cur_flags | av[1]) & ~av[2]
                inspect_top_anchors(av[3], sub_flags)
            elif oname == "ATOMIC_GROUP" and (idx == 0 or idx == len(seq_items) - 1):
                inspect_top_anchors(av, cur_flags)

    inspect_top_anchors(parsed, effective_flags)
    has_end_anchor = has_strict_end_anchor or has_dollar_end

    def is_unbounded(max_val: Any) -> bool:
        return max_val == sre_parser.MAXREPEAT or (isinstance(max_val, int) and max_val >= 8)

    def harvest_probe_char(subpattern: Any) -> None:
        sig = _first_char_signature(subpattern)
        for item in sorted(sig):
            if item.startswith("L:"):
                ch = chr(int(item[2:]))
                if ch not in sample_repeat_chars:
                    sample_repeat_chars.append(ch)
                return
            if item == "C:CATEGORY_DIGIT" and "0" not in sample_repeat_chars:
                sample_repeat_chars.append("0")
                return
            if item == "C:CATEGORY_SPACE" and " " not in sample_repeat_chars:
                sample_repeat_chars.append(" ")
                return
            if item in ("C:CATEGORY_WORD", "ANY") and "a" not in sample_repeat_chars:
                sample_repeat_chars.append("a")
                return

    def walk(
        node: Any,
        inside_repeat: bool,
        direct_atomic: bool,
        cur_flags: int,
    ) -> None:
        nonlocal unbounded_any_count, has_any_multiline_dollar
        items = list(node)
        local_ascii = bool(cur_flags & re.ASCII)
        local_ml = bool(cur_flags & re.MULTILINE)

        # Adjacent (or nullable-bridged) overlapping unbounded repeats cause O(n^2) ReDoS.
        for idx in range(len(items)):
            op1, av1 = items[idx]
            on1 = _op_name(op1)
            if on1 not in ("MAX_REPEAT", "MIN_REPEAT"):
                continue
            _, max1, sub1 = av1
            if not is_unbounded(max1):
                continue
            sig1 = _full_char_signature(sub1)
            for j in range(idx + 1, len(items)):
                op2, av2 = items[j]
                sub2 = _extract_leading_unbounded_repeat(op2, av2, is_unbounded)
                if sub2 is not None:
                    sig2 = _full_char_signature(sub2)
                    if _signatures_overlap(sig1, sig2):
                        add_issue(
                            critical,
                            "REDOS_POLYNOMIAL_OVERLAP",
                            "Adjacent or nullable-bridged overlapping unbounded repeats (for example [a-z]+[a-z]+ or a+a+b) risk quadratic O(n^2) backtracking.",
                        )
                        break
                if not _is_nullable_item(op2, av2):
                    break

        for idx, (op, av) in enumerate(items):
            oname = _op_name(op)

            if oname in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
                _, max_v, sub = av
                is_possessive = oname == "POSSESSIVE_REPEAT"
                if is_possessive and target_engine in PORTABLE_NO_BACKTRACK_ENGINES:
                    add_issue(
                        critical,
                        "NON_PORTABLE_ATOMIC_POSSESSIVE",
                        f"Possessive quantifiers are unsupported in target engine '{target_engine}'.",
                    )
                unb = is_unbounded(max_v)
                if unb:
                    harvest_probe_char(sub)
                if inside_repeat and not direct_atomic and not is_possessive and unb:
                    add_issue(
                        critical,
                        "REDOS_NESTED_QUANTIFIER",
                        "Unbounded or high quantifier nested inside another quantifier risks exponential backtracking (ReDoS).",
                    )
                if unb and len(sub) == 1 and _op_name(sub[0][0]) == "ANY":
                    unbounded_any_count += 1
                # Non-possessive repeat resets direct_atomic so `(?>((a+)+b))` is still flagged.
                walk(
                    sub,
                    inside_repeat=(inside_repeat or unb),
                    direct_atomic=is_possessive,
                    cur_flags=cur_flags,
                )
                continue

            if oname == "ATOMIC_GROUP":
                if target_engine in PORTABLE_NO_BACKTRACK_ENGINES:
                    add_issue(
                        critical,
                        "NON_PORTABLE_ATOMIC_POSSESSIVE",
                        f"Atomic groups '(?>...)' are unsupported in target engine '{target_engine}'.",
                    )
                walk(
                    av,
                    inside_repeat=inside_repeat,
                    direct_atomic=True,
                    cur_flags=cur_flags,
                )
                continue

            if oname == "SUBPATTERN":
                sub_flags = (cur_flags | av[1]) & ~av[2]
                walk(
                    av[3],
                    inside_repeat=inside_repeat,
                    direct_atomic=direct_atomic,
                    cur_flags=sub_flags,
                )
                continue

            if oname == "BRANCH":
                branches = av[1]
                sigs = [_first_char_signature(br) for br in branches]
                if inside_repeat and not direct_atomic:
                    for bi in range(len(sigs)):
                        for bj in range(bi + 1, len(sigs)):
                            if _signatures_overlap(sigs[bi], sigs[bj]):
                                add_issue(
                                    critical,
                                    "REDOS_OVERLAPPING_BRANCH",
                                    "Repeated alternation contains overlapping leading branches (for example (a|aa)+), risking catastrophic backtracking.",
                                )
                # Eager prefix shadowing check: foo|foobar matches foo before foobar.
                lits = [_extract_leading_literals(br) for br in branches]
                for bi in range(len(lits)):
                    if not lits[bi]:
                        continue
                    for bj in range(bi + 1, len(lits)):
                        if not lits[bj]:
                            continue
                        if lits[bj].startswith(lits[bi]) and lits[bj] != lits[bi]:
                            add_issue(
                                warnings,
                                "BRANCH_PREFIX_SHADOW",
                                f"Alternation branch '{lits[bi]}' precedes longer '{lits[bj]}'; put the longest/most-specific branch first to avoid partial matches.",
                            )
                for br in branches:
                    walk(
                        br,
                        inside_repeat=inside_repeat,
                        direct_atomic=direct_atomic,
                        cur_flags=cur_flags,
                    )
                continue

            if oname in ("ASSERT", "ASSERT_NOT"):
                if target_engine in PORTABLE_NO_BACKTRACK_ENGINES:
                    add_issue(
                        critical,
                        "NON_PORTABLE_LOOKAROUND",
                        f"Lookaround assertions are unsupported in target engine '{target_engine}' (linear-time engines forbid them).",
                    )
                else:
                    add_issue(
                        warnings,
                        "PORTABILITY_LOOKAROUND",
                        "Lookaround assertions are not supported in Rust regex, Go regexp, or RE2.",
                    )
                walk(av[1], inside_repeat=False, direct_atomic=False, cur_flags=cur_flags)
                continue

            if oname == "GROUPREF":
                if target_engine in PORTABLE_NO_BACKTRACK_ENGINES:
                    add_issue(
                        critical,
                        "NON_PORTABLE_BACKREF",
                        f"Backreferences (\\{av}) are unsupported in target engine '{target_engine}' and can enable super-linear matching.",
                    )
                else:
                    add_issue(
                        warnings,
                        "PORTABILITY_BACKREF",
                        f"Backreference (\\{av}) harms portability to Rust regex/Go/RE2 and can cause slow backtracking.",
                    )
                continue

            if oname == "AT":
                if _op_name(av) == "AT_END" and local_ml:
                    has_any_multiline_dollar = True
                continue

            if oname == "ANY":
                # Check if unescaped dot sits between alphanumeric/digit/word tokens (like v1.2 or example.com).
                prev_ok = False
                next_ok = False
                if idx > 0:
                    pop, pav = items[idx - 1]
                    pname = _op_name(pop)
                    if pname == "LITERAL" and chr(pav).isalnum():
                        prev_ok = True
                    elif pname in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
                        prev_ok = True
                if idx + 1 < len(items):
                    nop, nav = items[idx + 1]
                    nname = _op_name(nop)
                    if nname == "LITERAL" and chr(nav).isalnum():
                        next_ok = True
                    elif nname in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
                        next_ok = True
                if prev_ok and next_ok:
                    add_issue(
                        warnings,
                        "UNESCAPED_DOT",
                        "Unescaped '.' sits between literal/repeated tokens and matches ANY character (false confirmation risk like '1X2'). Use '\\.' for a literal dot.",
                    )
                continue

            if oname == "CATEGORY":
                cname = _op_name(av)
                if cname in ("CATEGORY_DIGIT", "CATEGORY_WORD") and not local_ascii:
                    if ascii_only:
                        add_issue(
                            warnings,
                            "UNICODE_CLASS_TRAP",
                            f"{cname} matches non-ASCII Unicode characters in Python 3 unless ASCII flag is enabled (for example Arabic-Indic digits).",
                        )
                continue

            if oname == "IN":
                for sub_op, sub_av in av:
                    if _op_name(sub_op) == "CATEGORY" and _op_name(sub_av) in (
                        "CATEGORY_DIGIT",
                        "CATEGORY_WORD",
                    ):
                        if ascii_only and not local_ascii:
                            add_issue(
                                warnings,
                                "UNICODE_CLASS_TRAP",
                                f"{_op_name(sub_av)} inside character class matches Unicode characters unless ASCII flag is enabled.",
                            )

    walk(parsed, inside_repeat=False, direct_atomic=False, cur_flags=effective_flags)

    # Unanchored search starting with an unbounded repeat and ending at an end anchor (e.g. `\s+$`) is O(n^2).
    if mode == "search" and not has_start_anchor:
        top_items = list(parsed)
        non_at = [(op, av) for op, av in top_items if _op_name(op) != "AT"]
        if non_at:
            first_op, first_av = non_at[0]
            if _op_name(first_op) in ("MAX_REPEAT", "MIN_REPEAT") and is_unbounded(first_av[1]):
                if has_strict_end_anchor or has_dollar_end:
                    add_issue(
                        critical,
                        "REDOS_POLYNOMIAL_OVERLAP",
                        "Unanchored search pattern starts with an unbounded repeat and anchors at end (for example '\\s+$'), risking quadratic O(n^2) backtracking.",
                    )

    # Scan raw unfactored alternation groups before `re._parser` prefix-factoring.
    for raw_branches, is_rep, is_atomic in _scan_raw_alternations(pattern, flag_bits):
        lit_branches = [_raw_branch_is_plain_literal(b) for b in raw_branches]
        for bi in range(len(raw_branches)):
            b1 = raw_branches[bi]
            l1 = lit_branches[bi]
            for bj in range(bi + 1, len(raw_branches)):
                b2 = raw_branches[bj]
                l2 = lit_branches[bj]
                if l1 and l2 and l2.startswith(l1) and l2 != l1:
                    add_issue(
                        warnings,
                        "BRANCH_PREFIX_SHADOW",
                        f"Alternation branch '{l1}' precedes longer '{l2}'; put the longest/most-specific branch first to avoid partial matches.",
                    )
                if is_rep and not is_atomic:
                    # Overlapping prefix or identical leading char inside an unbounded repeat.
                    if l1 and l2 and (l2.startswith(l1) or l1.startswith(l2) or l1[0] == l2[0]):
                        add_issue(
                            critical,
                            "REDOS_OVERLAPPING_BRANCH",
                            f"Repeated alternation ({b1}|{b2})+ has overlapping branches, risking exponential backtracking (ReDoS).",
                        )

    if target_engine == "js":
        for code, msg in _scan_js_incompatibilities(pattern, flag_bits):
            bucket = critical if code == "NON_PORTABLE_JS_SYNTAX" else warnings
            add_issue(bucket, code, msg)

    if unbounded_any_count >= 2:
        add_issue(
            warnings,
            "MULTI_UNBOUNDED_DOTSTAR",
            "Pattern contains multiple unbounded '.*'/'.+' quantifiers; this can cause quadratic backtracking and unintended cross-delimiter matching.",
        )

    if purpose == "validation" and mode != "fullmatch":
        if has_multiline_start_anchor or has_multiline_end_anchor:
            add_issue(
                critical,
                "UNANCHORED_MULTILINE_VALIDATION",
                "Validation pattern with MULTILINE active uses '^'/'$' line anchors instead of full-string '\\A...\\Z'; substrings on inner lines trigger false confirmations.",
            )
        elif mode == "search" and not (has_start_anchor and has_strict_end_anchor):
            if has_start_anchor and has_dollar_end and not has_strict_end_anchor:
                add_issue(
                    critical,
                    "UNANCHORED_VALIDATION",
                    "Validation pattern using 'search' mode ends with '$' instead of '\\Z'; trailing newlines trigger false confirmations.",
                )
            else:
                add_issue(
                    critical,
                    "UNANCHORED_VALIDATION",
                    "Validation pattern using 'search' mode lacks start and end anchors (\\A...\\Z); substrings will trigger false confirmations.",
                )
        elif mode == "match" and not has_end_anchor:
            add_issue(
                critical,
                "UNANCHORED_VALIDATION_END",
                "Validation pattern using 'match' mode anchors only at start, not end; trailing junk will trigger false confirmations. Prefer fullmatch or \\Z.",
            )

    if (has_dollar_end and (mode != "fullmatch" or is_multiline)) or has_any_multiline_dollar:
        add_issue(
            warnings,
            "DOLLAR_NEWLINE_TRAP",
            "'$' matches before a trailing '\\n' (and before every newline in MULTILINE mode). Prefer '\\Z' and fullmatch.",
        )

    if len(pattern) > 60 and not is_verbose:
        add_issue(
            warnings,
            "READABILITY_LONG_PATTERN",
            f"Pattern is {len(pattern)} chars without VERBOSE (re.X) formatting and comments; consider splitting or using a parser.",
        )

    trivial_literal: dict[str, Any] | None = None
    triv_res = _extract_trivial_literals(parsed, effective_flags)
    if triv_res is not None:
        lits, used_ic = triv_res
        norm = "s.casefold()" if used_ic else "s"
        preview = lits[:6]
        if len(lits) == 1:
            op_hint = f"{norm} == {preview[0].casefold() if used_ic else preview[0]!r}"
            if mode == "search" and not (has_start_anchor and has_end_anchor):
                op_hint = f"{preview[0]!r} in {norm}"
        else:
            vals = {v.casefold() if used_ic else v for v in preview}
            op_hint = f"{norm} in {sorted(vals)!r}"
        trivial_literal = {
            "literals": lits,
            "case_insensitive": used_ic,
            "suggestion": f"Use exact_string comparison ({op_hint}) instead of regex.",
        }
        add_issue(
            warnings,
            "TRIVIAL_LITERAL_PATTERN",
            f"Pattern only matches fixed literal string(s) ({len(lits)} total). {trivial_literal['suggestion']}",
        )

    return {
        "critical": critical,
        "warnings": warnings,
        "effective_flags": effective_flags,
        "has_start_anchor": has_start_anchor,
        "has_end_anchor": has_end_anchor,
        "has_strict_end_anchor": has_strict_end_anchor,
        "has_multiline_anchor": has_multiline_start_anchor or has_multiline_end_anchor,
        "capture_group_count": max(0, int(parsed.state.groups) - 1),
        "named_groups": sorted(parsed.state.groupdict.keys()),
        "trivial_literal": trivial_literal,
        "repeat_probe_chars": sample_repeat_chars,
        "issue_codes": sorted(seen_codes),
    }


def _build_redos_probes(
    repeat_chars: list[str],
    user_probes: list[str],
) -> list[str]:
    probes = list(user_probes)
    for ch in repeat_chars[:3]:
        probes.append((ch * 32) + "!")
    default_probes = [
        ("a" * 32) + "!",
        ("a" * 24) + "b" + ("a" * 24) + "!",
        ("0" * 32) + "!",
        (" " * 32) + "!",
        ("ab" * 18) + "!",
    ]
    for p in default_probes:
        if p not in probes:
            probes.append(p)
    return probes


def _build_scaling_chars(repeat_chars: list[str]) -> list[str]:
    chars: list[str] = []
    for ch in list(repeat_chars[:2]) + ["a", "0", " "]:
        if ch not in chars:
            chars.append(ch)
    return chars


def run_redos_probe(
    pattern: str,
    flag_bits: int,
    mode: str,
    repeat_chars: list[str],
    user_probes: list[str],
    max_ms: float = 50.0,
    timeout_s: float = 1.0,
) -> dict[str, Any]:
    """Executes exponential and quadratic-scaling backtracking probes in an isolated subprocess."""
    probes = _build_redos_probes(repeat_chars, user_probes)
    scaling_chars = _build_scaling_chars(repeat_chars)
    runner = (
        "import json, re, statistics, sys, time\n"
        "payload = json.loads(sys.stdin.read())\n"
        "rx = re.compile(payload['pattern'], payload['flags'])\n"
        "mode = payload['mode']\n"
        "fn = rx.fullmatch if mode == 'fullmatch' else (rx.match if mode == 'match' else rx.search)\n"
        "worst_ms = 0.0\n"
        "slow = []\n"
        "for s in payload['probes']:\n"
        "    t0 = time.perf_counter()\n"
        "    fn(s)\n"
        "    ms = (time.perf_counter() - t0) * 1000.0\n"
        "    if ms > worst_ms:\n"
        "        worst_ms = ms\n"
        "    if ms > payload['max_ms']:\n"
        "        slow.append({'length': len(s), 'ms': round(ms, 2), 'preview': s[:24]})\n"
        "n_small, n_large = 500, 2500\n"
        "probe_count = len(payload['probes'])\n"
        "if not slow:\n"
        "    for ch in payload['scaling_chars']:\n"
        "        s_big = (ch * n_large) + '!'\n"
        "        probe_count += 1\n"
        "        t0 = time.perf_counter()\n"
        "        fn(s_big)\n"
        "        ms_big = (time.perf_counter() - t0) * 1000.0\n"
        "        if ms_big > worst_ms:\n"
        "            worst_ms = ms_big\n"
        "        if ms_big > payload['max_ms']:\n"
        "            slow.append({'length': len(s_big), 'ms': round(ms_big, 2), 'preview': s_big[:24]})\n"
        "            continue\n"
        "        if ms_big >= 1.5:\n"
        "            s_small = (ch * n_small) + '!'\n"
        "            small_runs = []\n"
        "            big_runs = [ms_big]\n"
        "            for _ in range(3):\n"
        "                ts = time.perf_counter()\n"
        "                fn(s_small)\n"
        "                small_runs.append((time.perf_counter() - ts) * 1000.0)\n"
        "            for _ in range(2):\n"
        "                tb = time.perf_counter()\n"
        "                fn(s_big)\n"
        "                big_runs.append((time.perf_counter() - tb) * 1000.0)\n"
        "            med_small = statistics.median(small_runs)\n"
        "            med_big = statistics.median(big_runs)\n"
        "            ratio = med_big / max(med_small, 0.05)\n"
        "            if med_big >= 1.5 and ratio >= 11.0:\n"
        "                slow.append({'length': len(s_big), 'ms': round(med_big, 2), 'ms_small': round(med_small, 2), 'scaling_pair': [n_small, n_large], 'ratio': round(ratio, 2), 'reason': 'quadratic_growth', 'preview': s_big[:24]})\n"
        "print(json.dumps({'worst_ms': round(worst_ms, 2), 'slow': slow, 'probe_count': probe_count}))\n"
    )
    payload = json.dumps(
        {
            "pattern": pattern,
            "flags": flag_bits,
            "mode": mode,
            "probes": probes,
            "scaling_chars": scaling_chars,
            "max_ms": max_ms,
        }
    )
    try:
        proc = subprocess.run(
            [sys.executable, "-c", runner],
            input=payload,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "timed_out": True,
            "worst_ms": round(timeout_s * 1000.0, 2),
            "slow_probes": [{"timeout_s": timeout_s}],
            "probe_count": len(probes),
        }

    if proc.returncode != 0:
        return {
            "ok": False,
            "timed_out": False,
            "worst_ms": 0.0,
            "slow_probes": [{"error": proc.stderr.strip() or f"exit {proc.returncode}"}],
            "probe_count": len(probes),
        }

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return {
            "ok": False,
            "timed_out": False,
            "worst_ms": 0.0,
            "slow_probes": [{"error": f"invalid probe JSON output: {exc}"}],
            "probe_count": len(probes),
        }
    if not isinstance(data, dict):
        return {
            "ok": False,
            "timed_out": False,
            "worst_ms": 0.0,
            "slow_probes": [{"error": "probe output root must be a JSON object"}],
            "probe_count": len(probes),
        }
    slow = data.get("slow", [])
    return {
        "ok": not bool(slow),
        "timed_out": False,
        "worst_ms": float(data.get("worst_ms", 0.0)),
        "slow_probes": slow,
        "probe_count": int(data.get("probe_count", len(probes))),
    }


def _match_with_mode(compiled: re.Pattern[str], mode: str, text: str) -> re.Match[str] | None:
    if mode == "fullmatch":
        return compiled.fullmatch(text)
    if mode == "match":
        return compiled.match(text)
    return compiled.search(text)


def _check_expected_groups(
    match_obj: re.Match[str],
    expected_groups: dict[str, Any] | None,
) -> list[str]:
    if not expected_groups:
        return []
    mismatches: list[str] = []
    for key, exp_val in expected_groups.items():
        try:
            lookup: int | str = int(key) if key.isdigit() else key
            actual = match_obj.group(lookup)
        except (IndexError, KeyError):
            mismatches.append(f"group '{key}' missing (expected {exp_val!r})")
            continue
        if actual != exp_val:
            mismatches.append(f"group '{key}': got {actual!r}, expected {exp_val!r}")
    return mismatches


def evaluate_test_suite(
    manifest: dict[str, Any],
    min_tests: int,
    min_accuracy: float,
) -> dict[str, Any]:
    parsed = sre_parser.parse(manifest["pattern"], manifest["flag_bits"])
    compiled = re.compile(manifest["pattern"], manifest["flag_bits"])
    mode = manifest["mode"]
    purpose = manifest["purpose"]
    tests = manifest["tests"]

    capture_group_count = max(0, int(parsed.state.groups) - 1)
    named_groups = sorted(parsed.state.groupdict.keys())

    cat_counts: dict[str, int] = {k: 0 for k in sorted(VALID_CATEGORIES)}
    unique_cat_counts: dict[str, int] = {k: 0 for k in sorted(VALID_CATEGORIES)}
    input_seen: dict[str, list[str]] = {}
    id_seen: dict[str, int] = {}
    checked_group_keys: set[str] = set()
    positive_tests_with_groups = 0

    tp = tn = fp = fn = 0
    trap_false_confirmations: list[dict[str, Any]] = []
    all_false_confirmations: list[dict[str, Any]] = []
    false_rejections: list[dict[str, Any]] = []
    capture_mismatches: list[dict[str, Any]] = []
    passed = 0

    for t in tests:
        inp = t["input"]
        tid = t["id"]
        cat = t["category"]
        cat_counts[cat] += 1
        id_seen[tid] = id_seen.get(tid, 0) + 1
        if inp not in input_seen:
            input_seen[inp] = [tid]
            unique_cat_counts[cat] += 1
        else:
            input_seen[inp].append(tid)

        exp = t["expected_match"]
        exp_groups = t["expected_groups"]
        if exp and exp_groups:
            positive_tests_with_groups += 1
            checked_group_keys.update(exp_groups.keys())

        m = _match_with_mode(compiled, mode, inp)
        matched = m is not None

        if matched and exp:
            group_issues = _check_expected_groups(m, exp_groups)
            if group_issues:
                # Count capture failures as FN so TP+TN+FP+FN == total and recall drops accurately.
                fn += 1
                capture_mismatches.append(
                    {
                        "id": tid,
                        "category": cat,
                        "input": inp,
                        "issues": group_issues,
                    }
                )
            else:
                tp += 1
                passed += 1
        elif (not matched) and (not exp):
            tn += 1
            passed += 1
        elif matched and (not exp):
            fp += 1
            detail = {
                "id": tid,
                "category": cat,
                "input": inp,
                "matched_span": m.group(0) if m is not None else "",
                "description": t["description"],
            }
            all_false_confirmations.append(detail)
            if cat == "false_confirmation_trap":
                trap_false_confirmations.append(detail)
        else:
            fn += 1
            false_rejections.append(
                {
                    "id": tid,
                    "category": cat,
                    "input": inp,
                    "description": t["description"],
                }
            )

    total = len(tests)
    unique_inputs = len(input_seen)
    duplicate_inputs = [
        {"input": inp, "ids": ids} for inp, ids in input_seen.items() if len(ids) > 1
    ]
    duplicate_ids = sorted(tid for tid, count in id_seen.items() if count > 1)

    accuracy_pct = (passed / total * 100.0) if total > 0 else 0.0
    precision_pct = (tp / (tp + fp) * 100.0) if (tp + fp) > 0 else (100.0 if fp == 0 else 0.0)
    recall_pct = (tp / (tp + fn) * 100.0) if (tp + fn) > 0 else 0.0

    missing_categories: list[str] = []
    for cat, req_n in MIN_CATEGORY_COUNTS.items():
        got_u = unique_cat_counts.get(cat, 0)
        if got_u < req_n:
            missing_categories.append(f"{cat}: got {got_u} unique, need >= {req_n}")

    extraction_group_issues: list[str] = []
    if purpose == "extraction" and capture_group_count > 0:
        if positive_tests_with_groups == 0:
            extraction_group_issues.append(
                f"purpose='extraction' defines {capture_group_count} capture group(s) but 0 positive tests specify expected_groups"
            )
        else:
            missing_named = [g for g in named_groups if g not in checked_group_keys]
            if missing_named:
                extraction_group_issues.append(
                    f"purpose='extraction' named group(s) never verified by expected_groups: {', '.join(missing_named)}"
                )

    insufficient_tests = (
        unique_inputs < min_tests
        or bool(missing_categories)
        or bool(duplicate_inputs)
        or bool(duplicate_ids)
        or bool(extraction_group_issues)
    )

    return {
        "total_tests": total,
        "unique_inputs": unique_inputs,
        "duplicate_inputs": duplicate_inputs,
        "duplicate_ids": duplicate_ids,
        "min_tests_required": min_tests,
        "min_accuracy_required": min_accuracy,
        "passed": passed,
        "failed": total - passed,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "accuracy_pct": round(accuracy_pct, 2),
        "precision_pct": round(precision_pct, 2),
        "recall_pct": round(recall_pct, 2),
        "category_counts": cat_counts,
        "unique_category_counts": unique_cat_counts,
        "missing_categories": missing_categories,
        "capture_group_count": capture_group_count,
        "named_groups": named_groups,
        "extraction_group_issues": extraction_group_issues,
        "insufficient_tests": insufficient_tests,
        "trap_false_confirmations": trap_false_confirmations,
        "false_confirmations": all_false_confirmations,
        "false_rejections": false_rejections,
        "capture_mismatches": capture_mismatches,
    }


def suggest_false_confirmation_traps(
    pattern: str,
    samples: list[str],
    flag_bits: int = 0,
) -> list[dict[str, Any]]:
    """Generates adversarial near-miss trap candidates from positive sample strings."""
    suggestions: list[dict[str, Any]] = []
    seen: set[str] = set()

    def push(val: str, description: str) -> None:
        if val not in seen:
            seen.add(val)
            suggestions.append(
                {
                    "category": "false_confirmation_trap",
                    "input": val,
                    "expected_match": False,
                    "description": description,
                }
            )

    has_dot = False
    if pattern:
        try:
            parsed = sre_parser.parse(pattern, flag_bits)
        except re.error as exc:
            raise GateError(f"invalid regex pattern: {exc}") from exc
        has_dot = _ast_contains_any(parsed)
    ascii_to_arabic = str.maketrans("0123456789", "٠١٢٣٤٥٦٧٨٩")

    for s in samples:
        if not s:
            continue
        push(f"prefix_{s}_suffix", "Embedded substring trap (unanchored regex check)")
        push(f"{s}extra", "Trailing suffix trap (missing end anchor check)")
        push(f"bad{s}", "Leading prefix trap (missing start anchor check)")
        push(f"{s}\n", "Trailing newline trap ($ vs \\Z check)")
        push(f"{s}\r\n", "CRLF line-ending trap")
        push(f" {s} ", "Leading/trailing whitespace padding trap")
        push(f"/* {s} */", "Inside block comment trap")
        push(f"// {s}", "Inside line comment trap")
        push(f'"{s}"', "Inside quoted string literal trap")
        push(f"{s}{s}", "Duplicated token trap")
        if s.swapcase() != s:
            push(s.swapcase(), "Case sensitivity flip trap")
        if any(ch.isdigit() for ch in s):
            push(s.translate(ascii_to_arabic), "Unicode Arabic-Indic digit trap (\\d without ASCII)")
        if has_dot and "." in s:
            dot_positions = [i for i, ch in enumerate(s) if ch == "."]
            for pos in dot_positions[:3]:
                push(
                    s[:pos] + "X" + s[pos + 1 :],
                    "Unescaped dot wildcard trap ('.' vs '\\.')",
                )
        push(f"\ufeff{s}", "Leading BOM zero-width character trap")
        push(f"{s}\u200b", "Trailing zero-width space trap")

    push("", "Empty string edge case")
    return suggestions


def evaluate_regex_gate(
    manifest: dict[str, Any],
    min_tests: int = 10,
    min_accuracy: float = 90.0,
    redos_max_ms: float = 50.0,
    redos_timeout_s: float = 1.0,
) -> dict[str, Any]:
    if min_tests < 5:
        raise GateError(f"--min-tests floor is 5 (1 test is never enough), got {min_tests}")
    if not math.isfinite(min_accuracy) or min_accuracy < 90.0 or min_accuracy > 100.0:
        raise GateError(f"--min-accuracy must be finite and within [90.0, 100.0], got {min_accuracy}")
    if (
        not math.isfinite(redos_max_ms)
        or not math.isfinite(redos_timeout_s)
        or redos_max_ms <= 0.0
        or redos_timeout_s <= 0.0
    ):
        raise GateError("ReDoS timing thresholds must be finite and > 0")

    clean = validate_manifest(manifest)
    alt_res = check_alternatives(clean["alternatives_evaluated"])
    lint_res = lint_regex_ast(
        pattern=clean["pattern"],
        flag_bits=clean["flag_bits"],
        mode=clean["mode"],
        purpose=clean["purpose"],
        target_engine=clean["target_engine"],
        ascii_only=clean["ascii_only"],
    )
    redos_res = run_redos_probe(
        pattern=clean["pattern"],
        flag_bits=clean["flag_bits"],
        mode=clean["mode"],
        repeat_chars=lint_res["repeat_probe_chars"],
        user_probes=clean["redos_probes"],
        max_ms=redos_max_ms,
        timeout_s=redos_timeout_s,
    )
    test_res = evaluate_test_suite(clean, min_tests=min_tests, min_accuracy=min_accuracy)

    reasons: list[str] = []
    if not alt_res["ok"] or lint_res["trivial_literal"]:
        decision = "USE_ALTERNATIVE"
        if alt_res["viable_alternatives"]:
            reasons.append(
                f"Non-regex alternative(s) marked viable: {', '.join(alt_res['viable_alternatives'])}. Do not use regex."
            )
        if alt_res["missing_alternatives"]:
            reasons.append(
                f"Missing evaluation for alternative(s): {', '.join(alt_res['missing_alternatives'])}."
            )
        for v in alt_res["vague_rejections"]:
            reasons.append(f"Alternative '{v['alternative']}': {v['issue']}.")
        if lint_res["trivial_literal"]:
            reasons.append(
                f"[TRIVIAL_LITERAL_PATTERN] {lint_res['trivial_literal']['suggestion']}"
            )
    elif lint_res["critical"] or not redos_res["ok"]:
        decision = "BLOCK_HAZARD_REDOS"
        for iss in lint_res["critical"]:
            reasons.append(f"[{iss['code']}] {iss['message']}")
        if redos_res["timed_out"]:
            reasons.append(f"Empirical ReDoS probe timed out after {redos_timeout_s}s.")
        elif redos_res["slow_probes"]:
            has_quad = any(p.get("reason") == "quadratic_growth" for p in redos_res["slow_probes"])
            if has_quad:
                quad = next(p for p in redos_res["slow_probes"] if p.get("reason") == "quadratic_growth")
                reasons.append(
                    f"Empirical ReDoS scaling probe detected quadratic O(n^2) growth "
                    f"({quad['scaling_pair'][0]}->{quad['scaling_pair'][1]} chars: "
                    f"{quad['ms_small']}ms->{quad['ms']}ms, ratio={quad['ratio']}x)."
                )
            else:
                reasons.append(
                    f"Empirical ReDoS probe exceeded {redos_max_ms}ms (worst={redos_res['worst_ms']}ms)."
                )
    elif test_res["insufficient_tests"]:
        decision = "BLOCK_TESTS"
        if test_res["duplicate_inputs"]:
            dup_desc = "; ".join(
                f"{d['input']!r} ({', '.join(d['ids'])})" for d in test_res["duplicate_inputs"]
            )
            reasons.append(f"Duplicate test input(s) rejected: {dup_desc}.")
        if test_res["duplicate_ids"]:
            reasons.append(
                f"Duplicate test ID(s) rejected: {', '.join(test_res['duplicate_ids'])}."
            )
        if test_res["unique_inputs"] < min_tests:
            reasons.append(
                f"Only {test_res['unique_inputs']} unique test input(s) provided; minimum required is {min_tests}."
            )
        for mc in test_res["missing_categories"]:
            reasons.append(f"Missing required test coverage ({mc}).")
        for eg in test_res["extraction_group_issues"]:
            reasons.append(eg + ".")
    elif test_res["false_confirmations"] or test_res["capture_mismatches"]:
        decision = "BLOCK_FALSE_CONFIRM"
        if test_res["false_confirmations"]:
            ids = ", ".join(
                f"{x['id']}({x['category']})" for x in test_res["false_confirmations"]
            )
            reasons.append(
                f"{len(test_res['false_confirmations'])} false confirmation(s) matched falsely "
                f"(trap_fp={len(test_res['trap_false_confirmations'])}): {ids}."
            )
        if test_res["capture_mismatches"]:
            ids = ", ".join(x["id"] for x in test_res["capture_mismatches"])
            reasons.append(
                f"{len(test_res['capture_mismatches'])} capture-group truncation/mismatch failure(s): {ids}."
            )
    elif test_res["accuracy_pct"] < min_accuracy:
        decision = "BLOCK_ACCURACY"
        reasons.append(
            f"Test accuracy {test_res['accuracy_pct']:.2f}% is below required {min_accuracy:.2f}%."
        )
    else:
        decision = "PASS_REGEX"
        reasons.append(
            f"All 4 non-regex alternatives ruled out, {test_res['unique_inputs']} unique tests ran "
            f"at {test_res['accuracy_pct']:.2f}% accuracy (>= {min_accuracy:.2f}%), "
            "0 false confirmations, 0 capture mismatches, and 0 critical/ReDoS hazards detected."
        )

    return {
        "name": clean["name"],
        "decision": decision,
        "exit_code": EXIT_CODES[decision],
        "pattern": clean["pattern"],
        "mode": clean["mode"],
        "purpose": clean["purpose"],
        "target_engine": clean["target_engine"],
        "alternatives": alt_res,
        "lint": lint_res,
        "redos_probe": redos_res,
        "tests": test_res,
        "reasons": reasons,
    }


def format_human_report(res: dict[str, Any]) -> str:
    t = res["tests"]
    lint = res["lint"]
    rd = res["redos_probe"]
    lines = [
        f"DECISION       : {res['decision']} (exit {res['exit_code']})",
        f"RULE / MODE    : {res['name']} | mode={res['mode']} | purpose={res['purpose']} | engine={res['target_engine']}",
        f"PATTERN        : {res['pattern']}",
        (
            f"ACCURACY       : {t['accuracy_pct']:.2f}% (need >= {t['min_accuracy_required']:.2f}%) | "
            f"precision={t['precision_pct']:.2f}% | recall={t['recall_pct']:.2f}%"
        ),
        (
            f"TESTS          : {t['passed']}/{t['total_tests']} passed (unique={t['unique_inputs']}, min={t['min_tests_required']}) | "
            f"TP={t['tp']} TN={t['tn']} FP={t['fp']} FN={t['fn']} | "
            f"trap_fp={len(t['trap_false_confirmations'])} cap_mismatch={len(t['capture_mismatches'])}"
        ),
        (
            f"HAZARDS        : critical={len(lint['critical'])} warnings={len(lint['warnings'])} | "
            f"redos_worst={rd['worst_ms']:.2f}ms timed_out={rd['timed_out']}"
        ),
    ]
    if res["reasons"]:
        lines.append("\nREASONS:")
        for r in res["reasons"]:
            lines.append(f"  - {r}")
    if lint["warnings"]:
        lines.append("\nWARNINGS (REVIEW RECOMMENDED):")
        for w in lint["warnings"]:
            lines.append(f"  - [{w['code']}] {w['message']}")
    if t["false_confirmations"]:
        lines.append("\nFALSE CONFIRMATIONS TRIGGERED:")
        for item in t["false_confirmations"]:
            lines.append(
                f"  - {item['id']} [{item['category']}]: input={item['input']!r} matched={item['matched_span']!r}"
            )
    if t["capture_mismatches"]:
        lines.append("\nCAPTURE GROUP MISMATCHES:")
        for item in t["capture_mismatches"]:
            lines.append(f"  - {item['id']}: input={item['input']!r} {'; '.join(item['issues'])}")
    return "\n".join(lines)


def _load_json(path_str: str) -> Any:
    path = Path(path_str)
    if path.is_symlink():
        raise GateError(f"manifest must not be a symlink: '{path_str}'")
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(path), flags)
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise GateError(f"manifest must be a regular file: '{path_str}'")
            if st.st_size > MAX_MANIFEST_BYTES:
                raise GateError(
                    f"manifest exceeds maximum size ({MAX_MANIFEST_BYTES} bytes): '{path_str}'"
                )
            raw = fh.read(MAX_MANIFEST_BYTES + 1)
        if len(raw) > MAX_MANIFEST_BYTES:
            raise GateError(
                f"manifest exceeds maximum size ({MAX_MANIFEST_BYTES} bytes): '{path_str}'"
            )
        return json.loads(raw.decode("utf-8"))
    except GateError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise GateError(f"failed to read manifest '{path_str}': {exc}") from exc
    except json.JSONDecodeError as exc:
        raise GateError(f"invalid JSON in manifest '{path_str}': {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Enforce non-regex alternatives first and validate last-resort regex patterns."
    )
    parser.add_argument("--manifest", help="Path to regex gate manifest JSON file")
    parser.add_argument(
        "--init-manifest",
        help="Write a starter regex gate manifest JSON to this path and exit",
    )
    parser.add_argument(
        "--suggest-traps",
        action="store_true",
        help="Print adversarial false-confirmation trap test candidates and exit",
    )
    parser.add_argument("--pattern", help="Regex pattern used with --suggest-traps")
    parser.add_argument(
        "--flags",
        default="",
        help="Comma-separated regex flags used with --suggest-traps (e.g. VERBOSE,ASCII)",
    )
    parser.add_argument(
        "--sample",
        action="append",
        default=[],
        help="Positive sample string used with --suggest-traps (repeatable)",
    )
    parser.add_argument(
        "--min-tests",
        type=int,
        default=10,
        help="Minimum test cases required (default: 10, hard floor: 5)",
    )
    parser.add_argument(
        "--min-accuracy",
        type=float,
        default=90.0,
        help="Minimum accuracy percent required (default: 90.0, hard floor: 90.0)",
    )
    parser.add_argument(
        "--redos-max-ms",
        type=float,
        default=50.0,
        help="Max allowed latency per ReDoS stress probe in ms (default: 50.0)",
    )
    parser.add_argument(
        "--redos-timeout-s",
        type=float,
        default=1.0,
        help="Subprocess hard timeout for ReDoS stress probes in seconds (default: 1.0)",
    )
    parser.add_argument("--json", action="store_true", help="Output result as JSON")
    args = parser.parse_args(argv)

    try:
        if args.init_manifest:
            out = Path(args.init_manifest)
            if out.exists() or out.is_symlink():
                raise GateError(f"refusing to overwrite existing manifest path: {out}")
            out.write_text(json.dumps(SAMPLE_MANIFEST, indent=2) + "\n", encoding="utf-8")
            print(f"Wrote starter regex gate manifest to {out}")
            return 0

        if args.suggest_traps:
            pat = args.pattern or ""
            samples = list(args.sample)
            raw_flags = [f.strip() for f in args.flags.split(",") if f.strip()]
            if args.manifest:
                m = _load_json(args.manifest)
                if not isinstance(m, dict):
                    raise GateError("manifest JSON root must be an object")
                if not pat and isinstance(m.get("pattern"), str):
                    pat = m["pattern"]
                if not raw_flags and isinstance(m.get("flags"), list):
                    raw_flags = m["flags"]
                if not samples and isinstance(m.get("tests"), list):
                    samples = [
                        t["input"]
                        for t in m["tests"]
                        if isinstance(t, dict)
                        and t.get("expected_match") is True
                        and isinstance(t.get("input"), str)
                    ]
            flag_bits = compile_flags(raw_flags) if raw_flags else 0
            traps = suggest_false_confirmation_traps(pat, samples, flag_bits=flag_bits)
            print(json.dumps({"pattern": pat, "suggested_traps": traps}, indent=2))
            return 0

        if not args.manifest:
            raise GateError("--manifest is required unless using --init-manifest or --suggest-traps")

        manifest = _load_json(args.manifest)
        result = evaluate_regex_gate(
            manifest,
            min_tests=args.min_tests,
            min_accuracy=args.min_accuracy,
            redos_max_ms=args.redos_max_ms,
            redos_timeout_s=args.redos_timeout_s,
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
