#!/usr/bin/env python3
"""SRP and Reuse Gate.

Write-time gate enforcing single-responsibility declarations, mandatory
reuse-first search evidence, library-extraction thresholds, and an
overengineering counterbalance. Also scans a directory tree for the same
symbol defined in multiple files (the "same helper in every file" failure).

Exit codes:
    0  PASS_SRP_REUSE
    1  ERROR              invalid CLI usage, JSON, or schema
    10 BLOCK_SPLIT        responsibility declares multiple responsibilities
    20 BLOCK_REUSE_SEARCH search evidence missing, vague, or inconsistent
    30 BLOCK_DUPLICATE    scanner found duplicate symbol definitions
    40 BLOCK_LIB_EXTRACTION  extraction without required evidence
    50 BLOCK_OVERENGINEERING overengineering flag without justification
    60 BLOCK_VERIFICATION build/tests not run or note missing
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
from pathlib import Path
from typing import Any

MAX_JSON_BYTES = 16 * 1024 * 1024  # hardcode-approved(rachmanzz:2026-12-21): internal safety cap, unit-tested
MAX_SOURCE_BYTES = 4 * 1024 * 1024  # hardcode-approved(rachmanzz:2026-12-21): internal safety cap, unit-tested
MAX_REPORTED_DUPLICATES = 200  # hardcode-approved(rachmanzz:2026-12-21): internal safety cap, unit-tested
MAX_BODY_LINES = 400  # hardcode-approved(rachmanzz:2026-12-21): internal safety cap, unit-tested
MAX_SIMILARITY_FUNCTIONS = 10000  # hardcode-approved(rachmanzz:2026-12-21): internal safety cap, unit-tested
MIN_BODY_TOKENS = 10
DEFAULT_SIMILARITY_THRESHOLD = 0.85

EXIT_CODES = {
    "PASS": 0,
    "ERROR": 1,
    "BLOCK_SPLIT": 10,
    "BLOCK_REUSE_SEARCH": 20,
    "BLOCK_DUPLICATE": 30,
    "BLOCK_LIB_EXTRACTION": 40,
    "BLOCK_OVERENGINEERING": 50,
    "BLOCK_VERIFICATION": 60,
}

LANGUAGES = {"python", "typescript", "javascript", "go", "rust", "java", "other"}
TARGET_KINDS = {"function", "method", "class", "module", "lib"}
FINDINGS = {"existing_symbol", "coincidental_similarity", "none_found"}
DECISIONS = {"reuse_existing", "extend_existing", "extract_shared", "create_local"}
OVERENGINEERING_FLAGS = {
    "single_implementation_interface",
    "pass_through_wrapper",
    "flag_parameter_growth",
    "single_use_helper_extraction",
}

HARD_SPLIT_MARKERS = (
    " and then ",
    " and also ",
    " as well as ",
    " additionally ",
    " moreover ",
    " furthermore ",
    " plus ",
    "; ",
)
OUTCOME_VERBS = {
    "return", "returns", "returning",
    "yield", "yields", "yielding",
    "report", "reports", "reporting",
    "raise", "raising",
    "emit", "emits", "emitting",
    "produce", "produces", "producing",
    "log", "logs", "logging",
}

VAGUE_TOKENS = {
    "a", "an", "the", "and", "or", "of", "to", "in", "is", "are", "was",
    "were", "for", "with", "this", "that", "it", "its", "be", "on", "as",
    "by", "at", "from", "has", "have", "not", "no", "yes", "there", "their",
    "than", "then", "also", "into", "same", "code", "function", "functions",
    "fine", "ok", "okay", "good", "better", "works", "needed", "using", "use",
    "new", "existing", "because", "so", "we", "i", "my", "our", "you",
}

DEFAULT_ALLOWED_SYMBOLS = {
    "__init__", "__str__", "__repr__", "__eq__", "__len__", "__iter__",
    "__next__", "__enter__", "__exit__", "__call__", "__getitem__",
    "__setitem__", "__contains__", "__hash__", "__bool__", "__getattr__",
    "main", "toString", "equals", "hashCode", "render", "handle", "close",
}

DEFAULT_TEST_PATTERNS = (
    "test_*.py", "*_test.py", "conftest.py",
    "*_test.go",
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

LANGUAGE_EXTENSIONS = {
    "py": "python",
    "ts": "typescript", "tsx": "typescript",
    "js": "javascript", "jsx": "javascript", "mjs": "javascript", "cjs": "javascript",
    "go": "go",
    "rs": "rust",
    "java": "java",
    "gd": "gdscript",
}

# Symbol-definition patterns per extension. Group 1 must be the symbol name.
DEFINITION_PATTERNS = {
    "py": (
        re.compile(r"^\s*def\s+([A-Za-z_]\w*)\s*\("),
        re.compile(r"^\s*class\s+([A-Za-z_]\w*)\s*[:(]"),
    ),
    "go": (
        re.compile(r"^func\s+(?:\([^)]*\)\s+)?([A-Za-z_]\w*)\s*\("),
        re.compile(r"^type\s+([A-Za-z_]\w*)\s+(?:struct|interface)\b"),
    ),
    "ts": (
        re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\("),
        re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)"),
        re.compile(r"^\s*(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\("),
        re.compile(r"^\s*(?!(?:if|for|while|switch|catch|do|else|try|return|new|function|class|export|const|let|var|type|interface|enum)\b)(?:public\s+|private\s+|protected\s+|static\s+|readonly\s+|async\s+|get\s+|set\s+)*([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*(?::\s*[^;{=]+)?\{"),
    ),
    "js": None,  # resolved to the ts patterns at runtime
    "java": (
        re.compile(r"^\s*(?:public|protected|private)\s+(?:static\s+|final\s+|synchronized\s+|abstract\s+)*[\w<>\[\],.\s]+?\s+([A-Za-z_]\w*)\s*\([^;{)]*\)\s*\{"),
        re.compile(r"^\s*(?:public|protected|private)?\s*(?:final\s+|abstract\s+|static\s+)*class\s+([A-Za-z_]\w*)"),
        re.compile(r"^\s*(?!(?:if|for|while|switch|catch|do|else|try|return|new|throw)\b)[\w<>\[\],.]+\s+([A-Za-z_]\w*)\s*\([^;{)]*\)\s*\{"),
    ),
    "rs": (
        re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)"),
        re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait)\s+([A-Za-z_]\w*)"),
    ),
    "gd": (
        re.compile(r"^\s*(?:static\s+)?func\s+([A-Za-z_]\w*)\s*\("),
        re.compile(r"^\s*class\s+([A-Za-z_]\w*)"),
        re.compile(r"^\s*class_name\s+([A-Za-z_]\w*)"),
    ),
}
DEFINITION_PATTERNS["js"] = DEFINITION_PATTERNS["ts"]


class GateError(ValueError):
    """Raised for schema or CLI errors that map to exit code 1."""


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


def _require_type(value: Any, expected: type, label: str) -> None:
    if not isinstance(value, expected):
        raise GateError(f"{label} must be {expected.__name__}, got {type(value).__name__}")


def _require_str(value: Any, label: str) -> str:
    _require_type(value, str, label)
    return value


def _distinct_tokens(text: str) -> set[str]:
    return {tok for tok in re.findall(r"[a-zA-Z_][a-zA-Z0-9_]*", text.lower()) if tok not in VAGUE_TOKENS}


def _require_reason(value: Any, label: str, min_len: int = 15, min_tokens: int = 3) -> str:
    text = _require_str(value, label).strip()
    if len(text) < min_len:
        raise GateError(f"{label} must be at least {min_len} characters")
    tokens = _distinct_tokens(text)
    if len(tokens) < min_tokens:
        raise GateError(
            f"{label} is too vague: needs at least {min_tokens} distinct non-vague technical tokens, "
            f"found {sorted(tokens)}"
        )
    return text


def _string_list(value: Any, label: str) -> list[str]:
    _require_type(value, list, label)
    items: list[str] = []
    for index, item in enumerate(value):
        text = _require_str(item, f"{label}[{index}]").strip()
        if not text:
            raise GateError(f"{label}[{index}] must not be empty")
        items.append(text)
    return items


def check_single_responsibility(statement: str) -> list[str]:
    """Return the list of multi-responsibility markers found (empty = pass)."""
    problems: list[str] = []
    lowered = f" {statement.strip().lower()} "

    sentences = [part.strip() for part in re.split(r"[.!?]+\s+", statement.strip()) if part.strip()]
    if len(sentences) > 1:
        problems.append("multiple sentences (declare one responsibility per unit)")

    for marker in HARD_SPLIT_MARKERS:
        if marker in lowered:
            problems.append(f"coordinating marker {marker.strip()!r}")

    if " and " in lowered:
        for part in lowered.split(" and ")[1:]:
            first_word = re.match(r"[a-z]+", part.lstrip())
            word = first_word.group(0) if first_word else ""
            if word not in OUTCOME_VERBS:
                problems.append(
                    "bare 'and' joining a second action (only outcome phrasing such as "
                    "'and return ...' is allowed)"
                )
                break
    return problems


def _get_mapping(value: Any, label: str) -> dict[str, Any]:
    _require_type(value, dict, label)
    return value


def _overengineering_block(data: dict[str, Any]) -> str | None:
    """Return a block message when a present flag lacks justification, else None.

    The block may contain any subset of the four known flags; absent flags
    claim nothing. Unknown flag names are schema errors (exit 1) so typos are
    not silently ignored.
    """
    for flag, entry in data.items():
        if flag not in OVERENGINEERING_FLAGS:
            raise GateError(
                f"overengineering.{flag} is not a known flag; expected one of {sorted(OVERENGINEERING_FLAGS)}"
            )
        if not isinstance(entry, dict):
            raise GateError(f"overengineering.{flag} must be an object with present and justification")
        present = entry.get("present")
        if not isinstance(present, bool):
            raise GateError(f"overengineering.{flag}.present must be a boolean")
        if present:
            justification = entry.get("justification")
            invalid = (
                not isinstance(justification, str)
                or len(justification.strip()) < 15
                or len(_distinct_tokens(justification)) < 3
            )
            if invalid:
                return (
                    f"overengineering flag {flag} is marked present without a justification "
                    f"(>= 15 characters with >= 3 distinct technical tokens)"
                )
    return None


def validate_manifest(manifest: Any) -> tuple[int, str, list[str]]:
    """Validate the manifest. Returns (exit_code, decision_name, warnings)."""
    if not isinstance(manifest, dict):
        raise GateError("manifest JSON root must be an object")
    warnings: list[str] = []

    for key in ("target", "responsibility",
                "reuse_search", "decision", "decision_reason", "verification"):
        if key not in manifest:
            raise GateError(f"manifest is missing required key {key!r}")

    target = _get_mapping(manifest["target"], "target")
    for key in ("path", "symbol", "kind"):
        if key not in target:
            raise GateError(f"target is missing required key {key!r}")
    _require_reason(target["path"], "target.path", min_len=1, min_tokens=1)
    _require_reason(target["symbol"], "target.symbol", min_len=1, min_tokens=1)
    kind = _require_str(target["kind"], "target.kind")
    if kind not in TARGET_KINDS:
        raise GateError(f"target.kind must be one of {sorted(TARGET_KINDS)}")

    responsibility = _require_str(manifest["responsibility"], "responsibility").strip()
    if len(responsibility) < 15:
        raise GateError("responsibility must be at least 15 characters")
    split_problems = check_single_responsibility(responsibility)
    if split_problems:
        return EXIT_CODES["BLOCK_SPLIT"], "BLOCK_SPLIT", split_problems

    search = _get_mapping(manifest["reuse_search"], "reuse_search")
    for key in ("queries", "files_inspected", "finding"):
        if key not in search:
            raise GateError(f"reuse_search is missing required key {key!r}")
    queries = _string_list(search["queries"], "reuse_search.queries")
    if not queries:
        return EXIT_CODES["BLOCK_REUSE_SEARCH"], "BLOCK_REUSE_SEARCH", ["reuse_search.queries is empty"]
    for index, query in enumerate(queries):
        if len(query.strip()) < 3:
            raise GateError(f"reuse_search.queries[{index}] must be at least 3 characters")
    inspected = _string_list(search["files_inspected"], "reuse_search.files_inspected")
    if not inspected:
        return EXIT_CODES["BLOCK_REUSE_SEARCH"], "BLOCK_REUSE_SEARCH", ["reuse_search.files_inspected is empty"]
    finding = _require_str(search["finding"], "reuse_search.finding")
    if finding not in FINDINGS:
        raise GateError(f"reuse_search.finding must be one of {sorted(FINDINGS)}")

    decision = _require_str(manifest["decision"], "decision")
    if decision not in DECISIONS:
        raise GateError(f"decision must be one of {sorted(DECISIONS)}")
    _require_reason(manifest["decision_reason"], "decision_reason")

    duplicate_candidates: list[dict[str, Any]] = []
    if "duplicate_candidates" in manifest and manifest["duplicate_candidates"] is not None:
        raw_candidates = manifest["duplicate_candidates"]
        _require_type(raw_candidates, list, "duplicate_candidates")
        for index, entry in enumerate(raw_candidates):
            item = _get_mapping(entry, f"duplicate_candidates[{index}]")
            for key in ("name", "path", "why_not_reusable"):
                if key not in item:
                    raise GateError(f"duplicate_candidates[{index}] is missing required key {key!r}")
            _require_reason(item["name"], f"duplicate_candidates[{index}].name", min_len=1, min_tokens=1)
            _require_reason(item["path"], f"duplicate_candidates[{index}].path", min_len=1, min_tokens=1)
            _require_reason(item["why_not_reusable"], f"duplicate_candidates[{index}].why_not_reusable")
            duplicate_candidates.append(item)

    if finding == "existing_symbol":
        existing = search.get("existing_symbol")
        if not isinstance(existing, dict) or not existing.get("name") or not existing.get("path"):
            return (
                EXIT_CODES["BLOCK_REUSE_SEARCH"],
                "BLOCK_REUSE_SEARCH",
                ["finding existing_symbol requires reuse_search.existing_symbol with name and path"],
            )
    if finding == "coincidental_similarity" and not duplicate_candidates:
        return (
            EXIT_CODES["BLOCK_REUSE_SEARCH"],
            "BLOCK_REUSE_SEARCH",
            ["finding coincidental_similarity requires at least one duplicate_candidates entry"],
        )

    if decision in {"reuse_existing", "extend_existing"}:
        if finding != "existing_symbol":
            return (
                EXIT_CODES["BLOCK_REUSE_SEARCH"],
                "BLOCK_REUSE_SEARCH",
                [f"decision {decision} requires finding existing_symbol, got {finding}"],
            )
    if decision == "create_local" and finding == "existing_symbol":
        return (
            EXIT_CODES["BLOCK_REUSE_SEARCH"],
            "BLOCK_REUSE_SEARCH",
            ["decision create_local contradicts an existing symbol; reuse or extend it"],
        )

    if decision == "extract_shared":
        extraction = manifest.get("lib_extraction")
        if not isinstance(extraction, dict):
            return (
                EXIT_CODES["BLOCK_LIB_EXTRACTION"],
                "BLOCK_LIB_EXTRACTION",
                ["decision extract_shared requires a lib_extraction block"],
            )
        for key in ("usage_sites", "single_source_of_truth", "target", "tests_plan",
                    "language", "structure_observed"):
            if key not in extraction:
                return (
                    EXIT_CODES["BLOCK_LIB_EXTRACTION"],
                    "BLOCK_LIB_EXTRACTION",
                    [f"lib_extraction is missing required key {key!r}"],
                )
        sites = _string_list(extraction["usage_sites"], "lib_extraction.usage_sites")
        if len(set(sites)) < 2:
            return (
                EXIT_CODES["BLOCK_LIB_EXTRACTION"],
                "BLOCK_LIB_EXTRACTION",
                [f"lib_extraction.usage_sites needs at least 2 distinct files, got {sorted(set(sites))}"],
            )
        extraction_language = _require_str(extraction["language"], "lib_extraction.language").lower()
        if extraction_language not in LANGUAGES:
            raise GateError(f"lib_extraction.language must be one of {sorted(LANGUAGES)}")
        extraction_structure = _require_str(
            extraction["structure_observed"], "lib_extraction.structure_observed"
        ).strip()
        if len(extraction_structure) < 20:
            return (
                EXIT_CODES["BLOCK_LIB_EXTRACTION"],
                "BLOCK_LIB_EXTRACTION",
                ["lib_extraction.structure_observed must be at least 20 characters "
                 "(Step 1: map the project first)"],
            )
        try:
            _require_reason(extraction["single_source_of_truth"], "lib_extraction.single_source_of_truth")
            target_path = _require_str(extraction["target"], "lib_extraction.target").strip()
            if len(target_path) < 3 or ("/" not in target_path and not re.search(r"\.[A-Za-z0-9_]+$", target_path)):
                raise GateError("lib_extraction.target must look like a project path")
            _require_reason(extraction["tests_plan"], "lib_extraction.tests_plan")
        except GateError as exc:
            return EXIT_CODES["BLOCK_LIB_EXTRACTION"], "BLOCK_LIB_EXTRACTION", [str(exc)]
        warnings.append(
            f"extract_shared: confirm {target_path} matches the language placement table "
            f"for {extraction_language} projects"
        )

    if "overengineering" in manifest and manifest["overengineering"] is not None:
        overengineering_block = manifest["overengineering"]
        if not isinstance(overengineering_block, dict):
            raise GateError("overengineering must be an object")
        block_message = _overengineering_block(overengineering_block)
        if block_message:
            return EXIT_CODES["BLOCK_OVERENGINEERING"], "BLOCK_OVERENGINEERING", [block_message]

    verification = _get_mapping(manifest["verification"], "verification")
    ran = verification.get("build_or_tests_run")
    if ran is not True:
        return (
            EXIT_CODES["BLOCK_VERIFICATION"],
            "BLOCK_VERIFICATION",
            ["verification.build_or_tests_run must be true before the gate passes"],
        )
    try:
        _require_reason(verification.get("notes"), "verification.notes", min_len=10, min_tokens=2)
    except GateError as exc:
        return EXIT_CODES["BLOCK_VERIFICATION"], "BLOCK_VERIFICATION", [str(exc)]

    return EXIT_CODES["PASS"], "PASS_SRP_REUSE", warnings


SCAFFOLD: dict[str, Any] = {
    "_instructions": (
        "Complete every field. Empty strings/lists fail the gate. Keys starting with '_' "
        "are ignored. Two blocks are optional and only belong in the manifest when they "
        "apply: 'overengineering' (include only when a counterbalance flag is actually "
        "present; each present flag needs a justification) and 'duplicate_candidates' "
        "(required when finding is coincidental_similarity). When the decision is "
        "extract_shared, the lib_extraction block must include language and "
        "structure_observed. Place the file in /tmp."
    ),
    "target": {"path": "", "symbol": "", "kind": "function"},
    "responsibility": "",
    "reuse_search": {
        "queries": [],
        "files_inspected": [],
        "finding": "none_found",
        "existing_symbol": {"name": "", "path": ""},
    },
    "decision": "create_local",
    "decision_reason": "",
    "duplicate_candidates": [],
    "lib_extraction": {
        "usage_sites": [],
        "single_source_of_truth": "",
        "target": "",
        "tests_plan": "",
        "language": "",
        "structure_observed": "",
    },
    "verification": {"build_or_tests_run": False, "notes": ""},
}


def _init_manifest(path: Path) -> int:
    if path.exists():
        print(f"ERROR: refusing to overwrite existing manifest path: {path}", file=sys.stderr)
        return EXIT_CODES["ERROR"]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(SCAFFOLD, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote scaffold manifest to {path}")
    return EXIT_CODES["PASS"]


def _is_test_file(path: Path) -> bool:
    return any(path.match(pattern) for pattern in DEFAULT_TEST_PATTERNS)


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
        if not include_tests and _is_test_file(path):
            continue
        try:
            if path.stat().st_size > MAX_SOURCE_BYTES:
                print(f"WARNING: skipping oversized file: {path}", file=sys.stderr)
                continue
        except OSError:
            continue
        selected.append(path)
    return selected


def _extract_definitions(path: Path) -> list[str]:
    extension = path.suffix.lstrip(".").lower()
    patterns = DEFINITION_PATTERNS.get(extension)
    if not patterns:
        return []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    names: list[str] = []
    for line in text.splitlines():
        for pattern in patterns:
            match = pattern.match(line)
            if match:
                names.append(match.group(1))
                break
    return names


# Function-like definitions only (no classes/structs) — the similarity scan
# compares executable bodies, where copy-paste duplication actually lives.
FUNCTION_BODY_PATTERNS = {
    "py": (DEFINITION_PATTERNS["py"][0],),
    "go": (DEFINITION_PATTERNS["go"][0],),
    "ts": (DEFINITION_PATTERNS["ts"][0], DEFINITION_PATTERNS["ts"][2], DEFINITION_PATTERNS["ts"][3]),
    "js": (DEFINITION_PATTERNS["js"][0], DEFINITION_PATTERNS["js"][2], DEFINITION_PATTERNS["js"][3]),
    "java": (DEFINITION_PATTERNS["java"][0], DEFINITION_PATTERNS["java"][2]),
    "rs": (DEFINITION_PATTERNS["rs"][0],),
    "gd": (DEFINITION_PATTERNS["gd"][0],),
}


def _capture_body(lines: list[str], start_idx: int, extension: str) -> str:
    """Capture a function body from the definition line. Best-effort heuristic."""
    if extension in ("py", "gd"):  # indentation-scoped languages
        if start_idx + 1 >= len(lines):
            return ""
        indent = len(lines[start_idx]) - len(lines[start_idx].lstrip())
        body: list[str] = []
        end = min(len(lines), start_idx + 1 + MAX_BODY_LINES)
        for j in range(start_idx + 1, end):
            raw = lines[j]
            if not raw.strip():
                body.append("")
                continue
            current = len(raw) - len(raw.lstrip())
            if current <= indent:
                break
            body.append(raw)
        return "\n".join(body)

    depth = 0
    seen_brace = False
    body = []
    end = min(len(lines), start_idx + MAX_BODY_LINES)
    for j in range(start_idx, end):
        line = lines[j]
        for char in line:
            if char == "{":
                depth += 1
                seen_brace = True
            elif char == "}":
                depth -= 1
        body.append(line)
        if seen_brace and depth <= 0:
            break
    if not seen_brace:
        return ""  # abstract/forward declaration: nothing to compare
    return "\n".join(body)


def _extract_function_bodies(path: Path) -> list[tuple[str, int, str]]:
    """Return (name, 1-based line number, normalized body) per function."""
    extension = path.suffix.lstrip(".").lower()
    patterns = FUNCTION_BODY_PATTERNS.get(extension)
    if not patterns:
        return []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    lines = text.splitlines()
    functions: list[tuple[str, int, str]] = []
    for index, line in enumerate(lines):
        for pattern in patterns:
            match = pattern.match(line)
            if not match:
                continue
            body = _capture_body(lines, index, extension)
            normalized = " ".join(body.lower().split())
            if normalized:
                functions.append((match.group(1), index + 1, normalized))
            break
    return functions


def scan_similar_bodies(
    paths: list[Path],
    threshold: float,
    max_functions: int = MAX_SIMILARITY_FUNCTIONS,
) -> list[tuple[float, str, str, str, str]]:
    """Return (ratio, name1, where1, name2, where2) pairs of similar bodies.

    Heuristic net for renamed duplicates: functions with different names whose
    bodies are near-identical. Cheap pre-filters keep the pairwise comparison
    bounded; it stays within one language because bodies are extracted with
    language-specific rules.
    """
    functions: list[tuple[str, str, int, str]] = []
    for path in paths:
        for name, line_no, normalized in _extract_function_bodies(path):
            functions.append((name, str(path), line_no, normalized))
    if len(functions) > max_functions:
        print(
            f"WARNING: similarity scan skipped, {len(functions)} functions exceeds "
            f"the {max_functions} function cap",
            file=sys.stderr,
        )
        return []

    precomputed = []
    for name, where, line_no, normalized in functions:
        tokens = normalized.split()
        if len(tokens) < MIN_BODY_TOKENS:
            continue
        precomputed.append((name, where, line_no, normalized, tokens, set(tokens)))

    similar: list[tuple[float, str, str, str, str]] = []
    for i in range(len(precomputed)):
        name_a, where_a, line_a, norm_a, tokens_a, set_a = precomputed[i]
        for j in range(i + 1, len(precomputed)):
            name_b, where_b, line_b, norm_b, tokens_b, set_b = precomputed[j]
            if name_a == name_b:
                continue  # identical names are reported by the same-name scan
            len_a, len_b = len(tokens_a), len(tokens_b)
            if min(len_a, len_b) / max(len_a, len_b) < 0.5:
                continue
            intersection = len(set_a & set_b)
            union = len(set_a | set_b)
            if union == 0 or intersection / union < 0.3:
                continue
            ratio = difflib.SequenceMatcher(None, norm_a, norm_b).ratio()
            if ratio >= threshold:
                similar.append((
                    ratio,
                    name_a, f"{where_a}:{line_a}",
                    name_b, f"{where_b}:{line_b}",
                ))
    similar.sort(key=lambda entry: (-entry[0], entry[1], entry[3]))
    return similar[:MAX_REPORTED_DUPLICATES]


def scan_duplicates(
    paths: list[Path],
    allowed: set[str],
) -> tuple[int, list[tuple[str, list[str]]]]:
    """Return (exit_code, duplicates) where duplicates is (name, sorted files)."""
    locations: dict[str, set[str]] = {}
    for path in paths:
        for name in _extract_definitions(path):
            if name in allowed or name in DEFAULT_ALLOWED_SYMBOLS:
                continue
            locations.setdefault(name, set()).add(str(path))
    duplicates = sorted(
        (name, sorted(files)) for name, files in locations.items() if len(files) > 1
    )
    if not duplicates:
        return EXIT_CODES["PASS"], []
    return EXIT_CODES["BLOCK_DUPLICATE"], duplicates


def _print_duplicates(duplicates: list[tuple[str, list[str]]]) -> None:
    print("  same symbol defined in multiple files:")
    for name, files in duplicates[:MAX_REPORTED_DUPLICATES]:
        print(f"    {name}:")
        for file_path in files:
            print(f"      - {file_path}")
    if len(duplicates) > MAX_REPORTED_DUPLICATES:
        print(f"    ... {len(duplicates) - MAX_REPORTED_DUPLICATES} more truncated")


def _parse_extensions(value: str) -> set[str]:
    return {part.strip().lstrip(".").lower() for part in value.split(",") if part.strip()}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="srp_gate.py",
        description="SRP and Reuse Gate: validate the write-time evidence manifest "
        "or scan for duplicate symbol definitions.",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--manifest", type=Path, help="validate the given manifest JSON")
    group.add_argument("--init-manifest", type=Path, help="write a scaffold manifest to the given path")
    group.add_argument("--scan", nargs="+", type=Path, metavar="FILE", help="scan explicit files")
    group.add_argument("--scan-root", type=Path, metavar="DIR", help="scan a directory tree recursively")
    parser.add_argument("--extensions", type=_parse_extensions, default=set(LANGUAGE_EXTENSIONS),
                        help="comma-separated extensions for --scan-root (default: py,ts,tsx,js,jsx,mjs,cjs,go,rs,java)")
    parser.add_argument("--allow", action="append", default=[], metavar="NAME",
                        help="symbol name to exclude from duplicate reporting (repeatable)")
    parser.add_argument("--include-tests", action="store_true",
                        help="include test files in the duplicate scan")
    parser.add_argument("--no-similarity", action="store_true",
                        help="disable the similar-body (renamed duplicate) scan")
    parser.add_argument("--similarity-threshold", type=float, default=DEFAULT_SIMILARITY_THRESHOLD,
                        metavar="RATIO",
                        help=f"minimum SequenceMatcher ratio to report similar bodies "
                        f"(default: {DEFAULT_SIMILARITY_THRESHOLD})")
    parser.add_argument("--max-functions", type=int, default=MAX_SIMILARITY_FUNCTIONS, metavar="N",
                        help=f"skip the similarity scan when a repo has more than N functions "
                        f"(default: {MAX_SIMILARITY_FUNCTIONS})")
    args = parser.parse_args(argv)

    try:
        if args.init_manifest is not None:
            return _init_manifest(args.init_manifest)

        if args.manifest is not None:
            manifest = _read_json_file(args.manifest)
            exit_code, decision, notes = validate_manifest(manifest)
            if exit_code == EXIT_CODES["PASS"]:
                print(f"PASS_SRP_REUSE: manifest approved ({decision})")
                for warning in notes:
                    print(f"  warning: {warning}")
                return exit_code
            print(f"{decision}: {exit_code}", file=sys.stderr)
            for note in notes:
                print(f"  - {note}", file=sys.stderr)
            return exit_code

        if args.scan is not None:
            files = args.scan
        else:
            root = args.scan_root
            if not root.exists():
                print(f"ERROR: scan root does not exist: {root}", file=sys.stderr)
                return EXIT_CODES["ERROR"]
            files = _iter_source_files(root, args.extensions, args.include_tests)
        exit_code, duplicates = scan_duplicates(files, set(args.allow))
        similar: list[tuple[float, str, str, str, str]] = []
        if not args.no_similarity:
            similar = scan_similar_bodies(files, args.similarity_threshold, args.max_functions)
        if exit_code == EXIT_CODES["PASS"] and not similar:
            print("PASS_SRP_REUSE: no duplicate symbol definitions found "
                  f"({len(files)} file(s) scanned)")
            return exit_code
        print(f"BLOCK_DUPLICATE: {len(duplicates)} same-name and {len(similar)} "
              f"similar-body finding(s)")
        if duplicates:
            _print_duplicates(duplicates)
        if similar:
            print("  similar body (possible renamed duplicates):")
            for ratio, name_a, where_a, name_b, where_b in similar:
                print(f"    {name_a} ({where_a}) ~ {name_b} ({where_b}) [ratio={ratio:.2f}]")
        return EXIT_CODES["BLOCK_DUPLICATE"]
    except GateError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_CODES["ERROR"]


if __name__ == "__main__":
    sys.exit(main())
