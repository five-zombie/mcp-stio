#!/usr/bin/env python3
"""Hardcode Approval Gate.

Scans source files for environment-shaped literals (ports, hosts/URLs, IPs,
absolute paths, timeouts, retry/limit counts, secrets, emails) and resolves
each hit in one of three ways:

1. the value comes from configuration/environment on the same statement;
2. an approval comment in the canonical format is attached:
       hardcode-approved(<approver>:<YYYY-MM-DD>): <why at least 10 chars>
3. otherwise the hit is unapproved and blocks: ask the user first.

Exit codes:
    0  PASS               every hit is config-sourced or approved
    1  ERROR              invalid CLI usage, JSON, or schema
    10 BLOCK_UNAPPROVED   hits without config sourcing or approval
    20 BLOCK_MALFORMED    approval comment present but malformed/too vague
    30 BLOCK_MANIFEST     approval manifest missing or incomplete entries
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

MAX_JSON_BYTES = 16 * 1024 * 1024  # hardcode-approved(rachmanzz:2026-12-21): internal safety cap, unit-tested
MAX_SOURCE_BYTES = 4 * 1024 * 1024  # hardcode-approved(rachmanzz:2026-12-21): internal safety cap, unit-tested
MAX_REPORTED_HITS = 200  # hardcode-approved(rachmanzz:2026-12-21): internal safety cap, unit-tested
MIN_WHY_LENGTH = 10

EXIT_CODES = {
    "PASS": 0,
    "ERROR": 1,
    "BLOCK_UNAPPROVED": 10,
    "BLOCK_MALFORMED": 20,
    "BLOCK_MANIFEST": 30,
}

CATEGORIES = {"network", "port", "path", "time", "count", "identifier"}

CODE_EXTENSIONS = {
    "py", "ts", "tsx", "js", "jsx", "mjs", "cjs", "go", "rs", "java",
    "kt", "rb", "php", "cs", "c", "h", "cpp", "hpp", "swift", "scala",
    "gd", "dart",
}

DEFAULT_ALLOWED_VALUES = {
    "0", "1", "-1", "true", "false",
    "utf-8", "utf8", "ascii", "json",
    "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS",
    "/tmp",  # universal temp-directory convention
}

DEFAULT_TEST_PATTERNS = (
    "test_*.py", "*_test.py", "conftest.py", "*_test.go",
    "test_*.gd", "*_test.gd",
    "*.test.js", "*.test.ts", "*.test.jsx", "*.test.tsx",
    "*.spec.js", "*.spec.ts", "*.spec.jsx", "*.spec.tsx",
)

DEFAULT_IGNORED_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env",
    "dist", "build", "target", "vendor", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", ".next", "coverage", ".tox", ".eggs", "site-packages",
    "docs",
}

COMMENT_PREFIXES = ("#", "//", "/*", "*", "--", "<!--")

CONFIG_ACCESS_RE = re.compile(
    r"os\.environ|os\.getenv\b|getenv\s*\(|process\.env\b|\benv\[|\bENV\["
    r"|viper\.|\bconfig\.|\bcfg\.|\bsettings\.|\bconf\."
    r"|\.Get(?:String|Int|Bool|Float|Value)\(|System\.getenv"
    r"|env::var|get_environment|ProjectSettings\.get_setting"
)

APPROVAL_RE = re.compile(r"hardcode-approved\(([^():\s]+):(\d{4}-\d{2}-\d{2})\):\s*(\S.*)")
# An approval only counts when it appears in comment context: a comment marker
# (# or //) must precede it. Documentation examples, docstrings, and error
# messages that mention the format without a marker are never approvals.
APPROVAL_MARKER_RE = re.compile(r"(?:#|//)\s*hardcode-approved")

URL_RE = re.compile(r"\bhttps?://|\bwss?://|\blocalhost\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ABS_PATH_RE = re.compile(r"(?:^|(?<=[\s'\"=(]))/(?:var|home|etc|opt|usr|tmp|srv|data|logs?)(?:/|\b)")
WIN_PATH_RE = re.compile(r"\b[A-Za-z]:\\")
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[A-Za-z]{2,}\b")

ASSIGN_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=[^=]|\s*:\s)\s*"
    r"(?:\"([^\"]*)\"|'([^']*)'|(-?\d+(?:\.\d+)?))"
)

# Typed assignments: `const PORT: i32 = 8080` (Rust), `val PORT: Int = 8080`
# (Kotlin), `let PORT: Int = 8080` (Swift) — the plain ASSIGN_RE cannot split
# name from value across the type annotation.
TYPED_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*:\s*[A-Za-z0-9_<>\[\],\s]+?=\s*"
    r"(?:\"([^\"]*)\"|'([^']*)'|(-?\d+(?:\.\d+)?))"
)

PORT_TOKENS = {"port"}
TIME_TOKENS = {"timeout", "ttl", "expire", "expires", "expiry", "delay", "interval", "deadline", "duration"}
COUNT_TOKENS = {
    "retry", "retries", "max", "maximum", "limit", "size", "capacity",
    "threshold", "batch", "page", "pagesize", "workers", "concurrency",
    "pool", "backoff", "attempts",
}
# A count hit whose name consists ONLY of these generic tokens (e.g. a bare
# `max = 56`) is noise; compound names like MAX_MANIFEST_BYTES or max_retries
# still trigger because they carry a domain token.
GENERIC_COUNT_TOKENS = {"max", "maximum", "limit", "size", "min", "count", "total", "n"}
SECRET_SUFFIXES = ("_key", "_token", "_secret", "_password", "_credential", "_credentials")
SECRET_EXACT = {"secret", "password", "passwd", "pwd", "token", "api_key", "apikey", "credentials"}
# A bare `*_key` suffix only indicates a secret when the stem is
# credential-flavored: heading_key/map_key style names are dictionary keys,
# not secrets.
KEY_STEM_WORDS = {
    "api", "auth", "access", "secret", "license", "licence", "signing",
    "encrypt", "encryption", "private", "ssh", "gpg", "webhook",
}
ENDPOINT_TOKENS = {"host", "hostname", "url", "uri", "endpoint", "addr", "address", "server", "domain", "origin"}

VAGUE_TOKENS = {
    "a", "an", "the", "and", "or", "of", "to", "in", "is", "are", "was", "was",
    "for", "with", "this", "that", "it", "its", "be", "on", "as", "by", "at",
    "from", "has", "have", "not", "no", "yes", "there", "their", "than", "then",
    "also", "into", "same", "code", "fine", "ok", "okay", "good", "needed",
    "using", "use", "new", "existing", "because", "so", "we", "i", "my", "our",
}


class GateError(ValueError):
    """Raised for schema or CLI errors that map to exit code 1."""


def _distinct_tokens(text: str) -> set[str]:
    return {tok for tok in re.findall(r"[a-zA-Z0-9_]+", text.lower()) if tok not in VAGUE_TOKENS}


def _require_reason(value: Any, label: str, min_len: int, min_tokens: int) -> str:
    if not isinstance(value, str) or len(value.strip()) < min_len:
        raise GateError(f"{label} must be a string of at least {min_len} characters")
    if len(_distinct_tokens(value)) < min_tokens:
        raise GateError(f"{label} is too vague: needs at least {min_tokens} distinct non-vague tokens")
    return value.strip()


def _snake_case(name: str) -> str:
    """Convert camelCase/PascalCase/UPPER_CASE to snake_case tokens safely."""
    step1 = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    step2 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", step1)
    return step2.lower()


def _name_tokens(name: str) -> set[str]:
    return {tok for tok in re.split(r"[^a-z0-9]+", _snake_case(name)) if tok}


def _strip_trailing_comment(line: str) -> str:
    """Best-effort split of trailing comments, preserving '://' inside URLs."""
    code = re.split(r"\s(?://|#)", line, maxsplit=1)[0]
    return code


def _is_comment_line(stripped: str) -> bool:
    return stripped.startswith(COMMENT_PREFIXES)


def _classify_numeric(name: str, raw: str) -> str | None:
    if not re.fullmatch(r"-?\d+", raw):
        return None
    number = int(raw)
    tokens = _name_tokens(name)
    if tokens & PORT_TOKENS and 0 <= number <= 65535:
        return "port"
    if tokens & TIME_TOKENS:
        return "time"
    if tokens & COUNT_TOKENS and number > 1 and not tokens <= GENERIC_COUNT_TOKENS:
        return "count"
    return None


def _classify_string(name: str, raw: str) -> str | None:
    if len(raw) < 4:
        return None
    snake = _snake_case(name)
    tokens = _name_tokens(name)
    if tokens & SECRET_EXACT or snake.startswith(("api_", "auth_")):
        return "identifier"
    for suffix in SECRET_SUFFIXES:
        if snake.endswith(suffix):
            if suffix == "_key":
                stem_tokens = _name_tokens(snake[: -len(suffix)])
                if stem_tokens & KEY_STEM_WORDS:
                    return "identifier"
                continue  # heading_key/map_key style: dictionary keys, not secrets
            return "identifier"
    if tokens & ENDPOINT_TOKENS:
        return "network"
    return None


def _classify_line(line: str) -> list[tuple[str, str, str]]:
    """Return (category, literal_text, name_or_empty) findings for one code line."""
    findings: list[tuple[str, str, str]] = []

    # Scheme-prefix membership checks like target.startswith(("http://", ...))
    # are protocol dispatchers, not hardcoded endpoints.
    tuple_membership = re.search(r"startswith\s*\(|endswith\s*\(", line)
    url_match = URL_RE.search(line)
    if url_match and not (
        tuple_membership and re.fullmatch(r"(?:https?|wss?)://", url_match.group(0))
    ):
        findings.append(("network", url_match.group(0), ""))
    ip_match = IP_RE.search(line)
    if ip_match and not re.search(r"version", line, re.IGNORECASE):
        findings.append(("network", ip_match.group(0), ""))
    path_match = ABS_PATH_RE.search(line) or WIN_PATH_RE.search(line)
    if path_match:
        findings.append(("path", path_match.group(0), ""))
    email_match = EMAIL_RE.search(line)
    if email_match:
        findings.append(("identifier", email_match.group(0), ""))

    code = _strip_trailing_comment(line)
    seen: set[tuple[str, str]] = set()
    for pattern in (ASSIGN_RE, TYPED_ASSIGN_RE):
        for match in pattern.finditer(code):
            name = match.group(1)
            value = match.group(2) if match.group(2) is not None else (
                match.group(3) if match.group(3) is not None else match.group(4)
            )
            if value is None or value == "":
                continue
            if (name, value) in seen:
                continue
            seen.add((name, value))
            category = _classify_numeric(name, value) if match.group(4) is not None else _classify_string(name, value)
            if category:
                findings.append((category, value, name))
    return findings


def _scan_file(
    path: Path,
    allowed_values: set[str],
    allowed_names: set[str],
) -> tuple[list[tuple[int, str, str, str]], list[tuple[int, str]], int]:
    """Return (unapproved hits, malformed approvals, approved count) for one file."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [], [], 0
    lines = text.splitlines()
    valid_approvals: dict[int, tuple[str, str, str]] = {}
    malformed: list[tuple[int, str]] = []

    for line_no, raw_line in enumerate(lines, 1):
        if "hardcode-approved" not in raw_line:
            continue
        if not APPROVAL_MARKER_RE.search(raw_line):
            continue  # documentation/reference text, not an approval
        match = APPROVAL_RE.search(raw_line)
        if not match or len(match.group(3).strip()) < MIN_WHY_LENGTH:
            malformed.append((line_no, "malformed or too-vague hardcode-approved comment"))
        else:
            valid_approvals[line_no] = (match.group(1), match.group(2), match.group(3).strip())

    hits: list[tuple[int, str, str, str]] = []
    approved_count = 0
    malformed_attached = 0
    malformed_lines = {line_no for line_no, _ in malformed}
    for line_no, raw_line in enumerate(lines, 1):
        stripped = raw_line.strip()
        if not stripped or _is_comment_line(stripped):
            continue
        if re.match(r"\s*@export\b", raw_line):
            continue  # Godot: @export defaults are the editor config surface
        for category, value_text, name in _classify_line(raw_line):
            if value_text in allowed_values or value_text in DEFAULT_ALLOWED_VALUES:
                continue
            if name and name in allowed_names:
                continue
            if CONFIG_ACCESS_RE.search(raw_line):
                continue
            if line_no in valid_approvals or (line_no - 1) in valid_approvals:
                approved_count += 1
                continue
            if line_no in malformed_lines or (line_no - 1) in malformed_lines:
                malformed_attached += 1  # reported via the malformed section
                continue
            hits.append((line_no, category, value_text, name))
    return hits, malformed, approved_count


def _iter_source_files(
    root: Path,
    extensions: set[str],
    include_tests: bool,
) -> list[Path]:
    if root.is_file():
        candidates = [root]
    else:
        candidates = []
        for path in sorted(root.rglob("*")):
            if path.suffix.lstrip(".").lower() not in extensions:
                continue
            if any(part in DEFAULT_IGNORED_DIRS for part in path.relative_to(root).parts):
                continue
            candidates.append(path)
    selected: list[Path] = []
    for path in candidates:
        if path.is_symlink() or not path.is_file():
            continue
        if not include_tests and any(path.match(pattern) for pattern in DEFAULT_TEST_PATTERNS):
            continue
        try:
            if path.stat().st_size > MAX_SOURCE_BYTES:
                print(f"WARNING: skipping oversized file: {path}", file=sys.stderr)
                continue
        except OSError:
            continue
        selected.append(path)
    return selected


def scan(
    paths: list[Path],
    allowed_values: set[str],
    allowed_names: set[str],
) -> tuple[list[str], list[str], int, int]:
    """Return (hit report lines, malformed report lines, hit count, approved count)."""
    report: list[str] = []
    malformed_report: list[str] = []
    total_hits = 0
    total_approved = 0
    total_malformed = 0
    for path in paths:
        hits, malformed, approved = _scan_file(path, allowed_values, allowed_names)
        total_hits += len(hits)
        total_approved += approved
        total_malformed += len(malformed)
        for line_no, category, value_text, name in hits:
            origin = f" (name {name})" if name else ""
            report.append(f"    - {path}:{line_no} [{category}] {value_text}{origin}")
        for line_no, message in malformed:
            malformed_report.append(f"    - {path}:{line_no} {message}")
    return (
        report[:MAX_REPORTED_HITS],
        malformed_report[:MAX_REPORTED_HITS],
        total_hits,
        total_approved,
    )


SCAFFOLD: dict[str, Any] = {
    "_instructions": (
        "Record every user-approved hardcode here, then attach the matching "
        "hardcode-approved(<approver>:<YYYY-MM-DD>): <why> comment in code. "
        "approved_by must be the human who approved it - never the agent. "
        "Keys starting with '_' are ignored. Place the file in /tmp."
    ),
    "approvals": [
        {
            "value": "",
            "category": "",
            "reason": "",
            "approved_by": "",
            "comment_added": "",
        }
    ],
}


def _init_manifest(path: Path) -> int:
    if path.exists():
        print(f"ERROR: refusing to overwrite existing manifest path: {path}", file=sys.stderr)
        return EXIT_CODES["ERROR"]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(SCAFFOLD, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote scaffold manifest to {path}")
    return EXIT_CODES["PASS"]


def validate_manifest(manifest: Any) -> tuple[int, list[str]]:
    """Validate the approval manifest. Returns (exit_code, problems)."""
    if not isinstance(manifest, dict):
        raise GateError("manifest JSON root must be an object")
    if "approvals" not in manifest:
        raise GateError("manifest is missing required key 'approvals'")
    approvals = manifest["approvals"]
    if not isinstance(approvals, list):
        raise GateError("approvals must be a list")
    problems: list[str] = []
    for index, entry in enumerate(approvals):
        if not isinstance(entry, dict):
            problems.append(f"approvals[{index}] must be an object")
            continue
        for key in ("value", "category", "reason", "approved_by", "comment_added"):
            if key not in entry:
                problems.append(f"approvals[{index}] is missing required key {key!r}")
        if any(f"approvals[{index}]" in problem for problem in problems):
            continue
        category = entry["category"]
        if not isinstance(category, str) or category.lower() not in CATEGORIES:
            problems.append(
                f"approvals[{index}].category must be one of {sorted(CATEGORIES)}"
            )
        try:
            _require_reason(entry["value"], f"approvals[{index}].value", min_len=1, min_tokens=1)
            _require_reason(entry["reason"], f"approvals[{index}].reason", min_len=10, min_tokens=3)
            _require_reason(entry["approved_by"], f"approvals[{index}].approved_by", min_len=2, min_tokens=1)
            _require_reason(entry["comment_added"], f"approvals[{index}].comment_added", min_len=1, min_tokens=1)
        except GateError as exc:
            problems.append(str(exc))
    if problems:
        return EXIT_CODES["BLOCK_MANIFEST"], problems
    return EXIT_CODES["PASS"], []


def _read_json_file(path: Path) -> Any:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise GateError(f"cannot read manifest {path}: {exc}") from exc
    if len(raw) > MAX_JSON_BYTES:
        raise GateError(f"manifest exceeds maximum size ({MAX_JSON_BYTES} bytes): {path}")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GateError(f"manifest is not valid UTF-8 JSON: {exc}") from exc


def _parse_extensions(value: str) -> set[str]:
    return {part.strip().lstrip(".").lower() for part in value.split(",") if part.strip()}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hardcode_gate.py",
        description="Hardcode Approval Gate: scan source files for unapproved "
        "environment-shaped literals or validate an approval manifest.",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--manifest", type=Path, help="validate the given approval manifest JSON")
    group.add_argument("--init-manifest", type=Path, help="write a scaffold manifest to the given path")
    group.add_argument("--scan", nargs="+", type=Path, metavar="FILE", help="scan explicit files")
    group.add_argument("--scan-root", type=Path, metavar="DIR", help="scan a directory tree recursively")
    parser.add_argument("--extensions", type=_parse_extensions, default=set(CODE_EXTENSIONS),
                        help="comma-separated source extensions (config formats are excluded by design)")
    parser.add_argument("--allow", action="append", default=[], metavar="VALUE_OR_NAME",
                        help="exact literal value or identifier name to skip (repeatable)")
    parser.add_argument("--include-tests", action="store_true",
                        help="include test files in the scan")
    parser.add_argument("--report-only", action="store_true",
                        help="legacy triage: always report and exit 0, never block")
    args = parser.parse_args(argv)

    try:
        if args.init_manifest is not None:
            return _init_manifest(args.init_manifest)

        if args.manifest is not None:
            exit_code, problems = validate_manifest(_read_json_file(args.manifest))
            if exit_code == EXIT_CODES["PASS"]:
                print("PASS_HARDCODE: approval manifest complete")
                return exit_code
            print("BLOCK_MANIFEST: approval manifest incomplete", file=sys.stderr)
            for problem in problems:
                print(f"  - {problem}", file=sys.stderr)
            return exit_code

        if args.scan is not None:
            files = args.scan
        else:
            root = args.scan_root
            if not root.exists():
                print(f"ERROR: scan root does not exist: {root}", file=sys.stderr)
                return EXIT_CODES["ERROR"]
            files = _iter_source_files(root, args.extensions, args.include_tests)

        report, malformed_report, hit_count, approved_count = scan(
            files, set(args.allow), set(args.allow)
        )

        if args.report_only:
            print(f"REPORT: {hit_count} unapproved hit(s), {len(malformed_report)} malformed "
                  f"approval(s), {approved_count} approved literal(s), {len(files)} file(s) scanned")
            for line in report:
                print(line)
            for line in malformed_report:
                print(line)
            return EXIT_CODES["PASS"]

        if hit_count:
            print(f"BLOCK_UNAPPROVED: {hit_count} hardcoded value(s) without config sourcing "
                  f"or approval (ask the user, then record the approval)")
            for line in report:
                print(line)
            for line in malformed_report:
                print(line)
            return EXIT_CODES["BLOCK_UNAPPROVED"]
        if malformed_report:
            print("BLOCK_MALFORMED: hardcode-approved comment(s) present but malformed "
                  f"(format: hardcode-approved(<approver>:<YYYY-MM-DD>): <why>={MIN_WHY_LENGTH}+ chars)")
            for line in malformed_report:
                print(line)
            return EXIT_CODES["BLOCK_MALFORMED"]

        print(f"PASS_HARDCODE: no unapproved hardcoded values "
              f"({approved_count} approved literal(s), {len(files)} file(s) scanned)")
        return EXIT_CODES["PASS"]
    except GateError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_CODES["ERROR"]


if __name__ == "__main__":
    sys.exit(main())
