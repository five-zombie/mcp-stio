#!/usr/bin/env python3
"""Unit tests for srp-reuse-gate scripts/srp_gate.py."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import srp_gate as sg  # noqa: E402


def _valid_manifest() -> dict[str, object]:
    return {
        "target": {"path": "src/orders/checkout.py", "symbol": "format_invoice_id", "kind": "function"},
        "responsibility": "Format the invoice identifier for display",
        "reuse_search": {
            "queries": ["format invoice id", "invoice identifier display"],
            "files_inspected": ["src/orders/models.py", "src/orders/checkout.py"],
            "finding": "none_found",
        },
        "decision": "create_local",
        "decision_reason": "No invoice display formatter exists in the orders package",
        "verification": {"build_or_tests_run": True, "notes": "pytest orders suite passed"},
    }


def _tmp_base(tmp: "str | tempfile.TemporaryDirectory[str]") -> Path:
    base = tmp if isinstance(tmp, str) else tmp.name
    return Path(base)


def _write_manifest(tmp: "str | tempfile.TemporaryDirectory[str]", manifest: object) -> Path:
    path = _tmp_base(tmp) / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


def _run_gate(
    tmp: "str | tempfile.TemporaryDirectory[str]",
    manifest: object,
) -> tuple[int, str, str]:
    path = _write_manifest(tmp, manifest)
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = sg.main(["--manifest", str(path)])
    return code, stdout.getvalue(), stderr.getvalue()


class ResponsibilityChecks(unittest.TestCase):
    def test_outcome_and_phrasing_passes(self) -> None:
        problems = sg.check_single_responsibility("Validate each input and return field errors")
        self.assertEqual(problems, [])

    def test_second_action_and_fails(self) -> None:
        problems = sg.check_single_responsibility("Validate input and persist the record")
        self.assertTrue(any("bare 'and'" in problem for problem in problems))

    def test_multiple_ands_checked(self) -> None:
        problems = sg.check_single_responsibility("Parse the payload and return fields and persist everything")
        self.assertTrue(any("bare 'and'" in problem for problem in problems))

    def test_semicolon_marker_fails(self) -> None:
        problems = sg.check_single_responsibility("Parse the payload; validate each field")
        self.assertTrue(any("';'" in problem for problem in problems))

    def test_hard_markers_fail(self) -> None:
        for statement in (
            "Load config and then start the server",
            "Load config and also warm the cache",
            "Load config as well as warm the cache",
            "Load config additionally update the schema",
        ):
            with self.subTest(statement=statement):
                self.assertTrue(sg.check_single_responsibility(statement))

    def test_two_sentences_fail(self) -> None:
        problems = sg.check_single_responsibility("Parse the payload. Validate each field")
        self.assertTrue(any("multiple sentences" in problem for problem in problems))


class ManifestGateTests(unittest.TestCase):
    def test_pass_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, stdout, _ = _run_gate(tmp, _valid_manifest())
            self.assertEqual(code, 0)
            self.assertIn("PASS_SRP_REUSE", stdout)

    def test_error_root_not_object(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, ["not", "an", "object"])
            self.assertEqual(code, 1)
            self.assertIn("root must be an object", stderr)

    def test_error_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text("{not json", encoding="utf-8")
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = sg.main(["--manifest", str(path)])
            self.assertEqual(code, 1)

    def test_error_missing_required_key(self) -> None:
        manifest = _valid_manifest()
        del manifest["responsibility"]
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, manifest)
            self.assertEqual(code, 1)
            self.assertIn("'responsibility'", stderr)

    def test_error_unknown_decision(self) -> None:
        manifest = _valid_manifest()
        manifest["decision"] = "copy_paste_anyway"
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, manifest)
            self.assertEqual(code, 1)

    def test_error_vague_decision_reason(self) -> None:
        manifest = _valid_manifest()
        manifest["decision_reason"] = "it is fine and ok"
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, manifest)
            self.assertEqual(code, 1)
            self.assertIn("too vague", stderr)

    def test_block_split_exit_code(self) -> None:
        manifest = _valid_manifest()
        manifest["responsibility"] = "Validate input and persist the record"
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, manifest)
            self.assertEqual(code, 10)
            self.assertIn("BLOCK_SPLIT", stderr)

    def test_block_search_empty_queries(self) -> None:
        manifest = _valid_manifest()
        manifest["reuse_search"] = {
            "queries": [],
            "files_inspected": ["src/orders/models.py"],
            "finding": "none_found",
        }
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, manifest)
            self.assertEqual(code, 20)
            self.assertIn("BLOCK_REUSE_SEARCH", stderr)

    def test_block_search_empty_files_inspected(self) -> None:
        manifest = _valid_manifest()
        manifest["reuse_search"] = {
            "queries": ["format invoice id"],
            "files_inspected": [],
            "finding": "none_found",
        }
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, manifest)
            self.assertEqual(code, 20)

    def test_block_create_local_despite_existing_symbol(self) -> None:
        manifest = _valid_manifest()
        manifest["reuse_search"] = {
            "queries": ["format invoice id"],
            "files_inspected": ["src/orders/models.py"],
            "finding": "existing_symbol",
            "existing_symbol": {"name": "format_invoice_id", "path": "src/orders/models.py"},
        }
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, manifest)
            self.assertEqual(code, 20)
            self.assertIn("contradicts", stderr)

    def test_block_existing_symbol_without_details(self) -> None:
        manifest = _valid_manifest()
        manifest["reuse_search"] = {
            "queries": ["format invoice id"],
            "files_inspected": ["src/orders/models.py"],
            "finding": "existing_symbol",
        }
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, manifest)
            self.assertEqual(code, 20)

    def test_block_coincidental_similarity_without_candidates(self) -> None:
        manifest = _valid_manifest()
        manifest["reuse_search"] = {
            "queries": ["format invoice id"],
            "files_inspected": ["src/orders/models.py"],
            "finding": "coincidental_similarity",
        }
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, manifest)
            self.assertEqual(code, 20)

    def test_block_reuse_without_existing_symbol(self) -> None:
        manifest = _valid_manifest()
        manifest["decision"] = "reuse_existing"
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, manifest)
            self.assertEqual(code, 20)

    def test_pass_reuse_existing(self) -> None:
        manifest = _valid_manifest()
        manifest["reuse_search"] = {
            "queries": ["format invoice id"],
            "files_inspected": ["src/orders/models.py"],
            "finding": "existing_symbol",
            "existing_symbol": {"name": "format_invoice_id", "path": "src/orders/models.py"},
        }
        manifest["decision"] = "extend_existing"
        manifest["decision_reason"] = "Extend the found formatter with a padding option"
        with tempfile.TemporaryDirectory() as tmp:
            code, stdout, _ = _run_gate(tmp, manifest)
            self.assertEqual(code, 0)
            self.assertIn("PASS_SRP_REUSE", stdout)

    def test_block_lib_extraction_missing_block(self) -> None:
        manifest = _valid_manifest()
        manifest["decision"] = "extract_shared"
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, manifest)
            self.assertEqual(code, 40)
            self.assertIn("lib_extraction", stderr)

    def test_block_lib_extraction_missing_language(self) -> None:
        manifest = _valid_manifest()
        manifest["decision"] = "extract_shared"
        manifest["lib_extraction"] = {
            "usage_sites": ["src/orders/checkout.py", "src/billing/invoice.py"],
            "single_source_of_truth": "The slug rule is identical at every call site",
            "target": "src/common/slug.py",
            "tests_plan": "Unit tests for slug edge cases and unicode input",
        }
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, manifest)
            self.assertEqual(code, 40)
            self.assertIn("'language'", stderr)

    def test_block_lib_extraction_single_site(self) -> None:
        manifest = _valid_manifest()
        manifest["decision"] = "extract_shared"
        manifest["lib_extraction"] = {
            "usage_sites": ["src/orders/checkout.py"],
            "single_source_of_truth": "The slug rule is identical at every call site",
            "target": "src/common/slug.py",
            "tests_plan": "Unit tests for slug edge cases and unicode input",
            "language": "python",
            "structure_observed": "Python src layout with pyproject.toml and a common package",
        }
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, manifest)
            self.assertEqual(code, 40)
            self.assertIn("2 distinct files", stderr)

    def test_block_lib_extraction_short_structure_observed(self) -> None:
        manifest = _valid_manifest()
        manifest["decision"] = "extract_shared"
        manifest["lib_extraction"] = {
            "usage_sites": ["src/orders/checkout.py", "src/billing/invoice.py"],
            "single_source_of_truth": "The slug rule is identical at every call site",
            "target": "src/common/slug.py",
            "tests_plan": "Unit tests for slug edge cases and unicode input",
            "language": "python",
            "structure_observed": "src/",
        }
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, manifest)
            self.assertEqual(code, 40)
            self.assertIn("structure_observed", stderr)

    def test_pass_extract_shared_with_warning(self) -> None:
        manifest = _valid_manifest()
        manifest["decision"] = "extract_shared"
        manifest["lib_extraction"] = {
            "usage_sites": ["src/orders/checkout.py", "src/billing/invoice.py"],
            "single_source_of_truth": "The slug rule is identical at every call site",
            "target": "src/common/slug.py",
            "tests_plan": "Unit tests for slug edge cases and unicode input",
            "language": "python",
            "structure_observed": "Python src layout with pyproject.toml and a common package",
        }
        with tempfile.TemporaryDirectory() as tmp:
            code, stdout, _ = _run_gate(tmp, manifest)
            self.assertEqual(code, 0)
            self.assertIn("warning", stdout)
            self.assertIn("src/common/slug.py", stdout)

    def test_block_overengineering_without_justification(self) -> None:
        manifest = _valid_manifest()
        manifest["overengineering"] = {
            "flag_parameter_growth": {"present": True},
        }
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, manifest)
            self.assertEqual(code, 50)
            self.assertIn("BLOCK_OVERENGINEERING", stderr)

    def test_pass_overengineering_with_justification(self) -> None:
        manifest = _valid_manifest()
        manifest["overengineering"] = {
            "single_implementation_interface": {
                "present": True,
                "justification": "Interface required for dependency inversion at the transport boundary",
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            code, stdout, _ = _run_gate(tmp, manifest)
            self.assertEqual(code, 0)

    def test_block_verification_not_run(self) -> None:
        manifest = _valid_manifest()
        manifest["verification"] = {"build_or_tests_run": False, "notes": "skipped"}
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, manifest)
            self.assertEqual(code, 60)
            self.assertIn("BLOCK_VERIFICATION", stderr)

    def test_block_verification_missing_notes(self) -> None:
        manifest = _valid_manifest()
        manifest["verification"] = {"build_or_tests_run": True, "notes": ""}
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_gate(tmp, manifest)
            self.assertEqual(code, 60)

    def test_unknown_top_level_keys_ignored(self) -> None:
        manifest = _valid_manifest()
        manifest["future_field"] = {"anything": True}
        with tempfile.TemporaryDirectory() as tmp:
            code, _, _ = _run_gate(tmp, manifest)
            self.assertEqual(code, 0)


class InitManifestTests(unittest.TestCase):
    def test_init_writes_scaffold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scaffold.json"
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--init-manifest", str(path)])
            self.assertEqual(code, 0)
            data = json.loads(path.read_text(encoding="utf-8"))
            for key in ("target", "responsibility", "reuse_search",
                        "decision", "verification", "lib_extraction"):
                self.assertIn(key, data)
            self.assertNotIn("overengineering", data)  # optional block: absent by default
            self.assertIn("language", data["lib_extraction"])
            self.assertIn("structure_observed", data["lib_extraction"])
            self.assertIn("_instructions", data)

    def test_init_refuses_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scaffold.json"
            with redirect_stdout(io.StringIO()):
                sg.main(["--init-manifest", str(path)])
            stderr = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                code = sg.main(["--init-manifest", str(path)])
            self.assertEqual(code, 1)
            self.assertIn("refusing to overwrite", stderr.getvalue())


class DuplicateScanTests(unittest.TestCase):
    def _project(self, files: dict[str, str]) -> tempfile.TemporaryDirectory:
        tmp = tempfile.TemporaryDirectory()
        for relative, content in files.items():
            target = Path(tmp.name) / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        return tmp

    def test_python_duplicate_detected(self) -> None:
        tmp = self._project({
            "a.py": "def slugify(text):\n    return text\n",
            "b.py": "def slugify(text):\n    return text.strip()\n",
        })
        try:
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = sg.main(["--scan-root", tmp.name])
            self.assertEqual(code, 30)
            self.assertIn("slugify", stdout.getvalue())
            self.assertIn("a.py", stdout.getvalue())
            self.assertIn("b.py", stdout.getvalue())
        finally:
            tmp.cleanup()

    def test_allow_flag_suppresses(self) -> None:
        tmp = self._project({
            "a.py": "def slugify(text):\n    return text\n",
            "b.py": "def slugify(text):\n    return text.strip()\n",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name, "--allow", "slugify"])
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_test_files_excluded_by_default(self) -> None:
        tmp = self._project({
            "app.py": "def slugify(text):\n    return text\n",
            "test_app.py": "def slugify(text):\n    return text\n",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name])
            self.assertEqual(code, 0)
            self.assertIn("no duplicate", stdout.getvalue())
        finally:
            tmp.cleanup()

    def test_include_tests_flag_reports(self) -> None:
        tmp = self._project({
            "app.py": "def slugify(text):\n    return text\n",
            "test_app.py": "def slugify(text):\n    return text\n",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name, "--include-tests"])
            self.assertEqual(code, 30)
        finally:
            tmp.cleanup()

    def test_ignored_directories_skipped(self) -> None:
        tmp = self._project({
            "src/app.py": "def slugify(text):\n    return text\n",
            "node_modules/pkg/index.js": "function slugify(text) { return text; }\n",
            ".git/hooks/sl.py": "def slugify(text):\n    return text\n",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name])
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_go_duplicate_detected(self) -> None:
        tmp = self._project({
            "a.go": "func FormatSlug(s string) string {\n\treturn s\n}\n",
            "b.go": "func FormatSlug(s string) string {\n\treturn strings.TrimSpace(s)\n}\n",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name])
            self.assertEqual(code, 30)
            self.assertIn("FormatSlug", stdout.getvalue())
        finally:
            tmp.cleanup()

    def test_typescript_duplicate_detected(self) -> None:
        tmp = self._project({
            "src/a.ts": "export function slugify(text: string): string { return text; }\n",
            "src/b.ts": "const slugify = (text: string) => text;\n",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name])
            self.assertEqual(code, 30)
            self.assertIn("slugify", stdout.getvalue())
        finally:
            tmp.cleanup()

    def test_dunder_methods_allowed(self) -> None:
        tmp = self._project({
            "a.py": "class Cart:\n    def __init__(self):\n        pass\n",
            "b.py": "class Invoice:\n    def __init__(self):\n        pass\n",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name])
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_single_definition_not_reported(self) -> None:
        tmp = self._project({
            "a.py": "def slugify(text):\n    return text\n",
            "b.py": "def truncate(text):\n    return text\n",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name])
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_scan_explicit_files(self) -> None:
        tmp = self._project({
            "a.py": "def slugify(text):\n    return text\n",
            "b.py": "def slugify(text):\n    return text\n",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan", f"{tmp.name}/a.py", f"{tmp.name}/b.py"])
            self.assertEqual(code, 30)
        finally:
            tmp.cleanup()

    def test_scan_root_missing_errors(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = sg.main(["--scan-root", "/nonexistent/path/for/scan"])
        self.assertEqual(code, 1)

    def test_symlinked_source_skipped(self) -> None:
        tmp = self._project({
            "a.py": "def truncate(text):\n    return text\n",
            "real/b.py": "def slugify(text):\n    return text\n",
        })
        try:
            (Path(tmp.name) / "link.py").symlink_to(Path(tmp.name) / "real" / "b.py")
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name])
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()


class SimilarityScanTests(unittest.TestCase):
    def _project(self, files: dict[str, str]) -> tempfile.TemporaryDirectory:
        tmp = tempfile.TemporaryDirectory()
        for relative, content in files.items():
            target = Path(tmp.name) / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        return tmp

    def test_python_renamed_duplicate_detected(self) -> None:
        body = (
            "    parts = value.split(\"-\")\n"
            "    year = int(parts[0])\n"
            "    month = int(parts[1])\n"
            "    day = int(parts[2])\n"
            "    return f\"{year}-{month}-{day}\"\n"
        )
        tmp = self._project({
            "a.py": f"def format_date(value):\n{body}",
            "b.py": f"def fmtDate(value):\n{body}",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name])
            self.assertEqual(code, 30)
            out = stdout.getvalue()
            self.assertIn("similar body (possible renamed duplicates)", out)
            self.assertIn("format_date", out)
            self.assertIn("fmtDate", out)
        finally:
            tmp.cleanup()

    def test_different_bodies_not_flagged(self) -> None:
        tmp = self._project({
            "a.py": (
                "def compress_rows(items):\n"
                "    out = []\n"
                "    for item in items:\n"
                "        out.append(item * 3)\n"
                "    return out\n"
            ),
            "b.py": (
                "def parse_config(text):\n"
                "    data = {}\n"
                "    for chunk in text.split(\",\"):\n"
                "        data[chunk] = True\n"
                "    return data\n"
            ),
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name])
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_trivial_bodies_skipped(self) -> None:
        tmp = self._project({
            "a.py": "def get_x(item):\n    return item\n",
            "b.py": "def fetch_x(item):\n    return item\n",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name])
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_go_renamed_duplicate_detected(self) -> None:
        body = (
            "\ttotal := 0\n"
            "\tfor _, item := range items {\n"
            "\t\ttotal += item.Value\n"
            "\t}\n"
            "\treturn total\n"
        )
        tmp = self._project({
            "sum.go": f"func SumItems(items []Item) int {{\n{body}}}\n",
            "agg.go": f"func AccumulateItems(items []Item) int {{\n{body}}}\n",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name])
            self.assertEqual(code, 30)
            out = stdout.getvalue()
            self.assertIn("similar body", out)
            self.assertIn("SumItems", out)
            self.assertIn("AccumulateItems", out)
        finally:
            tmp.cleanup()

    def test_threshold_flag_tuning(self) -> None:
        base = (
            "    total = 0\n"
            "    for item in items:\n"
            "        total += item.value\n"
            "    if total > limit:\n"
            "        total = limit\n"
            "    return total\n"
        )
        variant = (
            "    total = 0\n"
            "    for item in items:\n"
            "        total += item.value\n"
            "    if total >= cap_value:\n"
            "        total = cap_value\n"
            "        clipped = True\n"
            "    return total\n"
        )
        tmp = self._project({
            "a.py": f"def clamp_total(items, limit):\n{base}",
            "b.py": f"def cap_total(items, cap_value):\n{variant}",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                strict = sg.main(["--scan-root", tmp.name, "--similarity-threshold", "0.99"])
            self.assertEqual(strict, 0)
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                loose = sg.main(["--scan-root", tmp.name, "--similarity-threshold", "0.5"])
            self.assertEqual(loose, 30)
        finally:
            tmp.cleanup()


    def test_no_similarity_flag_disables_body_comparison(self) -> None:
        body = (
            "    parts = value.split(\"-\")\n"
            "    year = int(parts[0])\n"
            "    month = int(parts[1])\n"
            "    day = int(parts[2])\n"
            "    return f\"{year}-{month}-{day}\"\n"
        )
        tmp = self._project({
            "a.py": f"def format_date(value):\n{body}",
            "b.py": f"def fmtDate(value):\n{body}",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name, "--no-similarity"])
            self.assertEqual(code, 0)
            self.assertIn("no duplicate", stdout.getvalue())
            self.assertNotIn("similar body", stdout.getvalue())
        finally:
            tmp.cleanup()


class LanguagePatternTests(unittest.TestCase):
    def _project(self, files: dict[str, str]) -> tempfile.TemporaryDirectory:
        tmp = tempfile.TemporaryDirectory()
        for relative, content in files.items():
            target = Path(tmp.name) / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        return tmp

    def test_gdscript_definitions_detected(self) -> None:
        tmp = self._project({
            "npc.gd": (
                "class_name NPC\n"
                "extends Node\n"
                "\n"
                "func check_port(x: int) -> int:\n"
                "\treturn x\n"
                "\n"
                "static func helper(y: int) -> int:\n"
                "\treturn y\n"
                "\n"
                "class Nested:\n"
                "\tvar value = 1\n"
            ),
            "npc2.gd": (
                "class_name NPC\n"
                "\n"
                "func check_port(x: int) -> int:\n"
                "\treturn x\n"
            ),
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name, "--no-similarity"])
            self.assertEqual(code, 30)
            out = stdout.getvalue()
            self.assertIn("check_port", out)
            self.assertIn("NPC", out)  # class_name + class both captured
        finally:
            tmp.cleanup()

    def test_typescript_control_keywords_not_definitions(self) -> None:
        tmp = self._project({
            "a.ts": "if (x) {\n  doThing();\n}\nwhile (y) {\n  step();\n}\n",
            "b.ts": "if (x) {\n  doThing();\n}\nwhile (y) {\n  step();\n}\n",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name, "--no-similarity"])
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_java_control_keywords_not_definitions(self) -> None:
        tmp = self._project({
            "A.java": "void run() {\n    if (x) {\n        step();\n    }\n}\n",
            "B.java": "void run() {\n    if (x) {\n        step();\n    }\n}\n",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name, "--no-similarity"])
            self.assertEqual(code, 30)
            out = stdout.getvalue()
            self.assertIn("run", out)  # package-private method captured
        finally:
            tmp.cleanup()


    def test_max_functions_flag_skips_similarity(self) -> None:
        body = (
            "    parts = value.split(\"-\")\n"
            "    year = int(parts[0])\n"
            "    month = int(parts[1])\n"
            "    day = int(parts[2])\n"
            "    return f\"{year}-{month}-{day}\"\n"
        )
        tmp = self._project({
            "a.py": f"def format_date(value):\n{body}",
            "b.py": f"def fmtDate(value):\n{body}",
        })
        try:
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = sg.main(["--scan-root", tmp.name, "--max-functions", "1"])
            self.assertEqual(code, 0)
            self.assertIn("function cap", stderr.getvalue())
            self.assertNotIn("similar body", stdout.getvalue())
        finally:
            tmp.cleanup()

    def test_gd_test_fixtures_excluded(self) -> None:
        tmp = self._project({
            "test_plugin.gd": "func stub_connection():\n\treturn 1\n",
            "test_other.gd": "func stub_connection():\n\treturn 2\n",
            "src/real.gd": "func check_port(x: int) -> int:\n\treturn x\n",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = sg.main(["--scan-root", tmp.name, "--no-similarity"])
            self.assertEqual(code, 0)
            self.assertNotIn("stub_connection", stdout.getvalue())
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
