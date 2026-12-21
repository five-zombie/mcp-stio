#!/usr/bin/env python3
"""Unit tests for hardcode-approval-gate scripts/hardcode_gate.py."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hardcode_gate as hg  # noqa: E402


def _project(files: dict[str, str]) -> tempfile.TemporaryDirectory:
    tmp = tempfile.TemporaryDirectory()
    for relative, content in files.items():
        target = Path(tmp.name) / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return tmp


def _run_scan(tmp: "tempfile.TemporaryDirectory[str]", *extra: str) -> tuple[int, str, str]:
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = hg.main(["--scan-root", tmp.name, *extra])
    return code, stdout.getvalue(), stderr.getvalue()


def _write_manifest(tmp: "str | tempfile.TemporaryDirectory[str]", manifest: object) -> Path:
    base = tmp if isinstance(tmp, str) else tmp.name
    path = Path(base) / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


def _run_manifest(tmp: "str | tempfile.TemporaryDirectory[str]", manifest: object) -> tuple[int, str, str]:
    path = _write_manifest(tmp, manifest)
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = hg.main(["--manifest", str(path)])
    return code, stdout.getvalue(), stderr.getvalue()


def _valid_manifest() -> dict[str, object]:
    return {
        "approvals": [
            {
                "value": "8080",
                "category": "port",
                "reason": "Legacy vendor SDK binds to a fixed non-configurable port",
                "approved_by": "alice",
                "comment_added": "src/server/main.py:42",
            }
        ]
    }


class DetectionTests(unittest.TestCase):
    def test_url_literal_unapproved(self) -> None:
        tmp = _project({"a.py": "ENDPOINT = \"https://api.example.com/v1\"\n"})
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 10)
            self.assertIn("BLOCK_UNAPPROVED", out)
            self.assertIn("[network]", out)
        finally:
            tmp.cleanup()

    def test_port_name_camel_case_detected(self) -> None:
        tmp = _project({"a.go": "defaultPort := 8080\n"})
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 10)
            self.assertIn("[port]", out)
            self.assertIn("defaultPort", out)
        finally:
            tmp.cleanup()

    def test_timeout_and_count_detected(self) -> None:
        tmp = _project({
            "a.py": "request_timeout = 30\nmax_retries = 5\n",
        })
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 10)
            self.assertIn("[time]", out)
            self.assertIn("[count]", out)
        finally:
            tmp.cleanup()

    def test_secret_name_with_string_detected(self) -> None:
        tmp = _project({"a.py": "API_KEY = \"sk-live-abc123\"\n"})
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 10)
            self.assertIn("[identifier]", out)
        finally:
            tmp.cleanup()

    def test_absolute_path_detected(self) -> None:
        tmp = _project({"a.py": "LOG_DIR = \"/var/log/myapp\"\n"})
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 10)
            self.assertIn("[path]", out)
        finally:
            tmp.cleanup()

    def test_email_detected(self) -> None:
        tmp = _project({"a.py": "SUPPORT = \"team@example.com\"\n"})
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 10)
            self.assertIn("[identifier]", out)
        finally:
            tmp.cleanup()


class ResolutionTests(unittest.TestCase):
    def test_config_sourced_line_passes(self) -> None:
        tmp = _project({
            "a.py": "port = int(os.environ[\"APP_PORT\"])\n",
            "b.js": "const timeoutMs = process.env.TIMEOUT_MS;\n",
        })
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 0)
            self.assertIn("PASS_HARDCODE", out)
        finally:
            tmp.cleanup()

    def test_approval_comment_same_line(self) -> None:
        tmp = _project({
            "a.py": "PORT = 8080  # hardcode-approved(alice:2026-12-21): vendor SDK fixed port\n",
        })
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 0)
            self.assertIn("1 approved literal", out)
        finally:
            tmp.cleanup()

    def test_approval_comment_line_above(self) -> None:
        tmp = _project({
            "a.py": (
                "# hardcode-approved(alice:2026-12-21): legacy device only accepts this host\n"
                "DEVICE_HOST = \"192.168.1.50\"\n"
            ),
        })
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_malformed_approval_missing_date(self) -> None:
        tmp = _project({
            "a.py": "PORT = 8080  # hardcode-approved(alice): vendor SDK fixed port\n",
        })
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 20)
            self.assertIn("BLOCK_MALFORMED", out)
        finally:
            tmp.cleanup()

    def test_malformed_approval_vague_reason(self) -> None:
        tmp = _project({
            "a.py": "PORT = 8080  # hardcode-approved(alice:2026-12-21): ok\n",
        })
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 20)
        finally:
            tmp.cleanup()

    def test_unapproved_takes_priority_over_malformed(self) -> None:
        tmp = _project({
            "a.py": "PORT = 8080  # hardcode-approved(alice): ok\n",
            "b.py": "TIMEOUT = 30\n",
        })
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 10)
            self.assertIn("BLOCK_UNAPPROVED", out)
            self.assertIn("malformed", out)
        finally:
            tmp.cleanup()


class AllowAndScopeTests(unittest.TestCase):
    def test_allow_value(self) -> None:
        tmp = _project({"a.py": "PORT = 8080\n"})
        try:
            code, _, _ = _run_scan(tmp, "--allow", "8080")
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_allow_name(self) -> None:
        tmp = _project({"a.py": "PORT = 8080\n"})
        try:
            code, _, _ = _run_scan(tmp, "--allow", "PORT")
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_trivial_values_not_flagged(self) -> None:
        tmp = _project({
            "a.py": "ZERO = 0\nONE = 1\nNEG = -1\nENCODING = \"utf-8\"\n",
        })
        try:
            code, _, _ = _run_scan(tmp)
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_non_magic_numbers_not_flagged(self) -> None:
        tmp = _project({"a.py": "total = price * quantity\noffset = index + 3\n"})
        try:
            code, _, _ = _run_scan(tmp)
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_version_string_not_treated_as_ip(self) -> None:
        tmp = _project({"a.py": "VERSION = \"1.2.3.4\"\n"})
        try:
            code, _, _ = _run_scan(tmp)
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_test_files_excluded_by_default(self) -> None:
        tmp = _project({"test_server.py": "PORT = 8080\n"})
        try:
            code, _, _ = _run_scan(tmp)
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_include_tests_flag(self) -> None:
        tmp = _project({"test_server.py": "PORT = 8080\n"})
        try:
            code, _, _ = _run_scan(tmp, "--include-tests")
            self.assertEqual(code, 10)
        finally:
            tmp.cleanup()

    def test_ignored_directories_skipped(self) -> None:
        tmp = _project({
            "src/app.py": "PORT = 8080\n",
            "node_modules/pkg/index.js": "const port = 8080;\n",
        })
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 10)
            self.assertIn("src/app.py", out)
            self.assertNotIn("node_modules", out)
        finally:
            tmp.cleanup()


class ReportOnlyTests(unittest.TestCase):
    def test_report_only_always_passes(self) -> None:
        tmp = _project({"a.py": "PORT = 8080\nTIMEOUT = 30\n"})
        try:
            code, out, _ = _run_scan(tmp, "--report-only")
            self.assertEqual(code, 0)
            self.assertIn("REPORT: 2 unapproved hit(s)", out)
            self.assertIn("[port]", out)
            self.assertIn("[time]", out)
        finally:
            tmp.cleanup()

    def test_yaml_config_files_not_scanned(self) -> None:
        tmp = _project({"config.yaml": "port: 8080\nhost: https://api.example.com\n"})
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 0)
            self.assertIn("0 file(s) scanned", out)
        finally:
            tmp.cleanup()

    def test_scan_root_missing_errors(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = hg.main(["--scan-root", "/nonexistent/path/for/scan"])
        self.assertEqual(code, 1)


class ContextAwarenessTests(unittest.TestCase):
    def test_docstring_format_example_not_flagged(self) -> None:
        tmp = _project({
            "a.py": (
                "\"\"\"Usage: attach the comment below the value.\n"
                "\n"
                "hardcode-approved(<approver>:<YYYY-MM-DD>): <why at least 10 chars>\n"
                "\"\"\"\n"
            ),
        })
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 0)
            self.assertNotIn("malformed", out)
        finally:
            tmp.cleanup()

    def test_error_message_format_reference_not_flagged(self) -> None:
        tmp = _project({
            "a.py": "raise SystemExit(f\"format: hardcode-approved(<approver>:<date>): <why>\")\n",
        })
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_tmp_path_convention_not_flagged(self) -> None:
        tmp = _project({"a.py": "NOTE = \"Place the file in /tmp.\"\n"})
        try:
            code, _, _ = _run_scan(tmp)
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_scheme_tuple_membership_not_flagged(self) -> None:
        tmp = _project({
            "a.py": (
                "def clean(target):\n"
                "    if not target or target.startswith((\"http://\", \"https://\", \"mailto:\", \"#\")):\n"
                "        return None\n"
                "    return target\n"
            ),
        })
        try:
            code, _, _ = _run_scan(tmp)
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_real_endpoint_still_flagged(self) -> None:
        tmp = _project({
            "a.py": "ENDPOINT = \"https://api.example.com/v1\"\n",
            "b.py": "if not target or target.startswith((\"http://\", \"https://\")):\n    pass\n",
        })
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 10)
            self.assertIn("a.py", out)
            self.assertNotIn("b.py", out)
        finally:
            tmp.cleanup()

    def test_symlinked_source_skipped(self) -> None:
        tmp = _project({
            "real/b.py": "PORT = 8080\n",
        })
        try:
            (Path(tmp.name) / "link.py").symlink_to(Path(tmp.name) / "real" / "b.py")
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = hg.main(["--scan-root", tmp.name])
            self.assertEqual(code, 10)
            out = stdout.getvalue()
            self.assertIn("real/b.py", out)
            self.assertNotIn("link.py", out)
        finally:
            tmp.cleanup()

    def test_scan_explicit_files(self) -> None:
        tmp = _project({
            "a.py": "PORT = 8080\n",
            "b.py": "CLEAN = \"just text\"\n",
        })
        try:
            stdout, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout):
                code = hg.main(["--scan", f"{tmp.name}/a.py", f"{tmp.name}/b.py"])
            self.assertEqual(code, 10)
            self.assertIn("a.py", stdout.getvalue())
        finally:
            tmp.cleanup()


class TuningTests(unittest.TestCase):
    def test_bare_generic_max_not_flagged(self) -> None:
        tmp = _project({"a.py": "max = 56\nlimit = 10\nsize = 100\n"})
        try:
            code, _, _ = _run_scan(tmp)
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_compound_count_names_still_flagged(self) -> None:
        tmp = _project({
            "a.py": "MAX_MANIFEST_BYTES = 1024\nmax_retries = 5\npage_size = 20\n",
        })
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 10)
            self.assertIn("MAX_MANIFEST_BYTES", out)
            self.assertIn("max_retries", out)
            self.assertIn("page_size", out)
        finally:
            tmp.cleanup()

    def test_bare_key_suffix_not_flagged(self) -> None:
        tmp = _project({"a.py": "headingKey = \"charts\"\nmapKey = \"row\"\n"})
        try:
            code, _, _ = _run_scan(tmp)
            self.assertEqual(code, 0)
        finally:
            tmp.cleanup()

    def test_credential_key_still_flagged(self) -> None:
        tmp = _project({"a.py": "apiKey = \"sk-live-abc123\"\naccessKey = \"AKIA1234\"\n"})
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 10)
            self.assertIn("apiKey", out)
            self.assertIn("accessKey", out)
        finally:
            tmp.cleanup()

    def test_docs_directory_skipped(self) -> None:
        tmp = _project({
            "src/app.py": "PORT = 8080\n",
            "docs/guide.md.py": "PORT = 9999\n",
        })
        try:
            code, out, _ = _run_scan(tmp)
            self.assertEqual(code, 10)
            self.assertIn("src/app.py", out)
            self.assertNotIn("9999", out)
        finally:
            tmp.cleanup()


class ManifestTests(unittest.TestCase):
    def test_pass_valid_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, stdout, _ = _run_manifest(tmp, _valid_manifest())
            self.assertEqual(code, 0)
            self.assertIn("PASS_HARDCODE", stdout)

    def test_block_missing_approved_by(self) -> None:
        manifest = _valid_manifest()
        del manifest["approvals"][0]["approved_by"]
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_manifest(tmp, manifest)
            self.assertEqual(code, 30)
            self.assertIn("approved_by", stderr)

    def test_block_bad_category(self) -> None:
        manifest = _valid_manifest()
        manifest["approvals"][0]["category"] = "vibes"
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_manifest(tmp, manifest)
            self.assertEqual(code, 30)

    def test_block_vague_reason(self) -> None:
        manifest = _valid_manifest()
        manifest["approvals"][0]["reason"] = "because"
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_manifest(tmp, manifest)
            self.assertEqual(code, 30)

    def test_error_root_not_object(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run_manifest(tmp, ["nope"])
            self.assertEqual(code, 1)

    def test_error_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text("{not json", encoding="utf-8")
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = hg.main(["--manifest", str(path)])
            self.assertEqual(code, 1)

    def test_init_writes_scaffold_and_refuses_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scaffold.json"
            with redirect_stdout(io.StringIO()):
                first = hg.main(["--init-manifest", str(path)])
            self.assertEqual(first, 0)
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertIn("approvals", data)
            self.assertIn("_instructions", data)
            stderr = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                second = hg.main(["--init-manifest", str(path)])
            self.assertEqual(second, 1)
            self.assertIn("refusing to overwrite", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
