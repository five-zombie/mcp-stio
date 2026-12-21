#!/usr/bin/env python3
"""Unit tests for regex-last-resort-gate scripts/regex_gate.py."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import regex_gate as rg  # noqa: E402


def _find_repo_root() -> Path:
    """Walk up from this script to the nearest directory containing .git."""
    here = Path(__file__).resolve().parent
    for candidate in here.parents:
        if (candidate / ".git").exists():
            return candidate
    return here.parents[4]


def _default_alts(**overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
        "exact_string": {
            "viable": False,
            "rejected_reason": "Variable prefix length 2 to 4 and numeric segment 3 to 5 digits require positional range validation",
        },
        "stdlib_parser": {
            "viable": False,
            "rejected_reason": "No Python stdlib parser covers custom internal ticket code grammar PREFIX-NUMBER",
        },
        "ast_or_grammar": {
            "viable": False,
            "rejected_reason": "Flat non-nested token without recursion or balanced delimiters makes grammar parsers unnecessary",
        },
        "lexer_or_state_machine": {
            "viable": False,
            "rejected_reason": "Single anchored ASCII token matched once without comments, quotes, or nested context",
        },
    }
    data.update(overrides)
    return data


def _ticket_tests() -> list[dict[str, object]]:
    return [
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
        },
        {
            "id": "FC2",
            "category": "false_confirmation_trap",
            "input": "AB-123\n",
            "expected_match": False,
        },
        {
            "id": "FC3",
            "category": "false_confirmation_trap",
            "input": "AB-١٢٣",
            "expected_match": False,
        },
        {"id": "ED1", "category": "edge_case", "input": "", "expected_match": False},
    ]


def _base_manifest(**overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
        "name": "ticket-code",
        "purpose": "validation",
        "target_engine": "python",
        "pattern": r"\A[A-Z]{2,4}-[0-9]{3,5}\Z",
        "flags": ["ASCII"],
        "mode": "fullmatch",
        "ascii_only": True,
        "alternatives_evaluated": _default_alts(),
        "tests": _ticket_tests(),
        "redos_probes": [],
    }
    data.update(overrides)
    return data


class RegexGateTests(unittest.TestCase):
    def test_pass_regex_clean_last_resort(self) -> None:
        res = rg.evaluate_regex_gate(_base_manifest())
        self.assertEqual(res["decision"], "PASS_REGEX")
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["tests"]["accuracy_pct"], 100.0)
        self.assertEqual(res["tests"]["trap_false_confirmations"], [])

    def test_use_alternative_when_viable_or_vague_or_missing(self) -> None:
        m_viable = _base_manifest(
            alternatives_evaluated=_default_alts(
                stdlib_parser={"viable": True, "rejected_reason": ""}
            )
        )
        r1 = rg.evaluate_regex_gate(m_viable)
        self.assertEqual(r1["decision"], "USE_ALTERNATIVE")
        self.assertEqual(r1["exit_code"], 10)

        m_vague = _base_manifest(
            alternatives_evaluated=_default_alts(
                exact_string={"viable": False, "rejected_reason": "regex is just easier"}
            )
        )
        r2 = rg.evaluate_regex_gate(m_vague)
        self.assertEqual(r2["decision"], "USE_ALTERNATIVE")
        self.assertTrue(r2["alternatives"]["vague_rejections"])

        alts_missing = _default_alts()
        alts_missing.pop("ast_or_grammar")
        r3 = rg.evaluate_regex_gate(_base_manifest(alternatives_evaluated=alts_missing))
        self.assertEqual(r3["decision"], "USE_ALTERNATIVE")
        self.assertEqual(r3["alternatives"]["missing_alternatives"], ["ast_or_grammar"])

    def test_block_tests_when_single_test_or_missing_trap_category(self) -> None:
        one_test = [{"id": "TP1", "category": "true_positive", "input": "AB-123", "expected_match": True}]
        res = rg.evaluate_regex_gate(_base_manifest(tests=one_test))
        self.assertEqual(res["decision"], "BLOCK_TESTS")
        self.assertEqual(res["exit_code"], 20)

        no_traps = [t for t in _ticket_tests() if t["category"] != "false_confirmation_trap"]
        res2 = rg.evaluate_regex_gate(_base_manifest(tests=no_traps))
        self.assertEqual(res2["decision"], "BLOCK_TESTS")
        self.assertTrue(any("false_confirmation_trap" in x for x in res2["tests"]["missing_categories"]))

    def test_block_false_confirm_on_unanchored_and_trailing_newline_and_capture_truncation(self) -> None:
        # 1) Unanchored search triggers substring false confirmation trap
        res_sub = rg.evaluate_regex_gate(
            _base_manifest(pattern=r"[A-Z]{2,4}-[0-9]{3,5}", mode="search", purpose="extraction")
        )
        self.assertEqual(res_sub["decision"], "BLOCK_FALSE_CONFIRM")
        self.assertEqual(res_sub["exit_code"], 21)
        self.assertTrue(res_sub["tests"]["trap_false_confirmations"])

        # 2) $ matches before trailing \n in match mode
        res_nl = rg.evaluate_regex_gate(
            _base_manifest(pattern=r"^[A-Z]{2,4}-[0-9]{3,5}$", mode="match", purpose="validation")
        )
        self.assertEqual(res_nl["decision"], "BLOCK_FALSE_CONFIRM")
        self.assertTrue(
            any(x["id"] == "FC2" for x in res_nl["tests"]["trap_false_confirmations"])
        )

        # 3) Truncated capture group caught (like `r#match` -> `r`)
        tests_cap = _ticket_tests()
        tests_cap[0] = {
            "id": "TP1",
            "category": "true_positive",
            "input": "AB-123",
            "expected_match": True,
            "expected_groups": {"prefix": "AB"},
        }
        res_cap = rg.evaluate_regex_gate(
            _base_manifest(
                pattern=r"\A(?P<prefix>[A-Z])+[A-Z]-[0-9]{3,5}\Z",
                tests=tests_cap,
            )
        )
        self.assertEqual(res_cap["decision"], "BLOCK_FALSE_CONFIRM")
        self.assertTrue(res_cap["tests"]["capture_mismatches"])

    def test_block_accuracy_below_90_percent(self) -> None:
        # Pattern rejects 4-letter prefixes and 2-digit? Make 2 of 10 TP/TN fail (80% accuracy), zero trap FP.
        tests = [
            {"id": "TP1", "category": "true_positive", "input": "AB-123", "expected_match": True},
            {"id": "TP2", "category": "true_positive", "input": "TASK-1234", "expected_match": True},
            {"id": "TP3", "category": "true_positive", "input": "ABCD-999", "expected_match": True},
            {"id": "TN1", "category": "true_negative", "input": "A-123", "expected_match": False},
            {"id": "TN2", "category": "true_negative", "input": "ABCDE-123", "expected_match": False},
            {"id": "TN3", "category": "true_negative", "input": "AB-12", "expected_match": False},
            {"id": "FC1", "category": "false_confirmation_trap", "input": "x AB-123 x", "expected_match": False},
            {"id": "FC2", "category": "false_confirmation_trap", "input": "AB-123\n", "expected_match": False},
            {"id": "FC3", "category": "false_confirmation_trap", "input": "AB-١٢٣", "expected_match": False},
            {"id": "ED1", "category": "edge_case", "input": "", "expected_match": False},
        ]
        # Only allows 2-3 letters -> TP2 and TP3 fail -> 8/10 = 80% < 90%.
        res = rg.evaluate_regex_gate(
            _base_manifest(pattern=r"\A[A-Z]{2,3}-[0-9]{3,5}\Z", tests=tests)
        )
        self.assertEqual(res["decision"], "BLOCK_ACCURACY")
        self.assertEqual(res["exit_code"], 22)
        self.assertEqual(res["tests"]["accuracy_pct"], 80.0)

    def test_redos_nested_quantifier_and_overlapping_branch_and_empirical_timeout(self) -> None:
        res_nested = rg.evaluate_regex_gate(
            _base_manifest(pattern=r"\A(a+)+\Z", redos_timeout_s=0.4)
        )
        self.assertEqual(res_nested["decision"], "BLOCK_HAZARD_REDOS")
        self.assertEqual(res_nested["exit_code"], 23)
        self.assertIn("REDOS_NESTED_QUANTIFIER", res_nested["lint"]["issue_codes"])
        self.assertFalse(res_nested["redos_probe"]["ok"])

        res_overlap = rg.evaluate_regex_gate(
            _base_manifest(pattern=r"\A(a|aa)+\Z", redos_timeout_s=0.4)
        )
        self.assertEqual(res_overlap["decision"], "BLOCK_HAZARD_REDOS")
        self.assertIn("REDOS_OVERLAPPING_BRANCH", res_overlap["lint"]["issue_codes"])

    def test_portability_unicode_dot_branch_shadow_warnings(self) -> None:
        res_rust = rg.evaluate_regex_gate(
            _base_manifest(pattern=r"\A(?=AB)[A-Z]{2,4}-[0-9]{3,5}\Z", target_engine="rust")
        )
        self.assertEqual(res_rust["decision"], "BLOCK_HAZARD_REDOS")
        self.assertIn("NON_PORTABLE_LOOKAROUND", res_rust["lint"]["issue_codes"])

        res_warn = rg.evaluate_regex_gate(
            _base_manifest(
                pattern=r"\A(foo|foobar)-v1.2-\d+\Z",
                flags=[],
                ascii_only=True,
                mode="fullmatch",
                tests=[
                    {"id": "TP1", "category": "true_positive", "input": "foo-v1.2-10", "expected_match": True},
                    {"id": "TP2", "category": "true_positive", "input": "foobar-v1.2-20", "expected_match": True},
                    {"id": "TP3", "category": "true_positive", "input": "foo-v1.2-0", "expected_match": True},
                    {"id": "TN1", "category": "true_negative", "input": "baz-v1.2-10", "expected_match": False},
                    {"id": "TN2", "category": "true_negative", "input": "foo-v2.0-10", "expected_match": False},
                    {"id": "TN3", "category": "true_negative", "input": "foo-v1.2-ab", "expected_match": False},
                    {"id": "FC1", "category": "false_confirmation_trap", "input": "foo-v1X2-10", "expected_match": False},
                    {"id": "FC2", "category": "false_confirmation_trap", "input": "foo-v1.2-١٢", "expected_match": False},
                    {"id": "FC3", "category": "false_confirmation_trap", "input": "x foo-v1.2-10", "expected_match": False},
                    {"id": "ED1", "category": "edge_case", "input": "", "expected_match": False},
                ],
            )
        )
        # Unescaped dot and Unicode digits cause FC1/FC2 traps to falsely match!
        self.assertEqual(res_warn["decision"], "BLOCK_FALSE_CONFIRM")
        codes = res_warn["lint"]["issue_codes"]
        self.assertIn("UNESCAPED_DOT", codes)
        self.assertIn("UNICODE_CLASS_TRAP", codes)
        self.assertIn("BRANCH_PREFIX_SHADOW", codes)

    def test_suggest_traps_and_invalid_manifest_cli(self) -> None:
        traps = rg.suggest_false_confirmation_traps(r"v\d+.\d+", ["v1.2"])
        inputs = {t["input"] for t in traps}
        self.assertIn("v1.2\n", inputs)
        self.assertIn("v1X2", inputs)
        self.assertIn("v١.٢", inputs)
        self.assertIn("/* v1.2 */", inputs)

        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            bad.write_text(json.dumps({"pattern": "[unclosed"}), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = rg.main(["--manifest", str(bad), "--json"])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(buf.getvalue())["decision"], "ERROR")


    def test_rlr01_rejects_duplicate_inputs_and_duplicate_ids(self) -> None:
        # Gaming with repeated identical inputs across categories must fail BLOCK_TESTS.
        dup_tests = [
            {"id": "TP1", "category": "true_positive", "input": "AB-123", "expected_match": True},
            {"id": "TP2", "category": "true_positive", "input": "AB-123", "expected_match": True},
            {"id": "TP3", "category": "true_positive", "input": "AB-123", "expected_match": True},
            {"id": "TN1", "category": "true_negative", "input": "bad", "expected_match": False},
            {"id": "TN2", "category": "true_negative", "input": "bad", "expected_match": False},
            {"id": "TN3", "category": "true_negative", "input": "bad", "expected_match": False},
            {"id": "FC1", "category": "false_confirmation_trap", "input": "bad", "expected_match": False},
            {"id": "FC2", "category": "false_confirmation_trap", "input": "bad", "expected_match": False},
            {"id": "FC3", "category": "false_confirmation_trap", "input": "bad", "expected_match": False},
            {"id": "ED1", "category": "edge_case", "input": "", "expected_match": False},
        ]
        res = rg.evaluate_regex_gate(_base_manifest(tests=dup_tests))
        self.assertEqual(res["decision"], "BLOCK_TESTS")
        self.assertEqual(res["exit_code"], 20)
        self.assertEqual(res["tests"]["unique_inputs"], 3)
        self.assertTrue(res["tests"]["duplicate_inputs"])

        # Cross-category duplicate input is rejected even when unique_inputs >= 10.
        cross_dup = _ticket_tests() + [
            {"id": "ED2", "category": "edge_case", "input": "A-123", "expected_match": False},
        ]
        res_cross = rg.evaluate_regex_gate(_base_manifest(tests=cross_dup))
        self.assertEqual(res_cross["decision"], "BLOCK_TESTS")
        self.assertEqual(res_cross["tests"]["unique_inputs"], 10)
        self.assertTrue(any(d["input"] == "A-123" for d in res_cross["tests"]["duplicate_inputs"]))

        # Duplicate test IDs with distinct inputs are also rejected.
        dup_id_tests = _ticket_tests()
        dup_id_tests[1]["id"] = "TP1"
        res_id = rg.evaluate_regex_gate(_base_manifest(tests=dup_id_tests))
        self.assertEqual(res_id["decision"], "BLOCK_TESTS")
        self.assertEqual(res_id["tests"]["duplicate_ids"], ["TP1"])

    def test_rlr02_enforces_category_expected_match_and_expected_groups_contract(self) -> None:
        # true_positive with expected_match=False -> GateError
        bad_tp = _ticket_tests()
        bad_tp[0]["expected_match"] = False
        with self.assertRaises(rg.GateError):
            rg.evaluate_regex_gate(_base_manifest(tests=bad_tp))

        # true_negative with expected_match=True -> GateError
        bad_tn = _ticket_tests()
        bad_tn[3]["expected_match"] = True
        with self.assertRaises(rg.GateError):
            rg.evaluate_regex_gate(_base_manifest(tests=bad_tn))

        # false_confirmation_trap with expected_match=True -> GateError
        bad_fc = _ticket_tests()
        bad_fc[6]["expected_match"] = True
        with self.assertRaises(rg.GateError):
            rg.evaluate_regex_gate(_base_manifest(tests=bad_fc))

        # expected_groups on a negative test -> GateError
        bad_grp = _ticket_tests()
        bad_grp[3]["expected_groups"] = {"1": "A"}
        with self.assertRaises(rg.GateError):
            rg.evaluate_regex_gate(_base_manifest(tests=bad_grp))

        # edge_case remains flexible (expected_match=True is valid for min/max boundary inputs).
        pos_edge = _ticket_tests()
        pos_edge[9] = {
            "id": "ED1",
            "category": "edge_case",
            "input": "AA-000",
            "expected_match": True,
        }
        res_edge = rg.evaluate_regex_gate(_base_manifest(tests=pos_edge))
        self.assertEqual(res_edge["decision"], "PASS_REGEX")

    def test_rlr03_blocks_false_positive_on_true_negative_and_edge_case(self) -> None:
        # TN1 falsely matches (9/10 = 90.0%, 0 trap FPs) -> must still BLOCK_FALSE_CONFIRM (21).
        tests_tn_fp = _ticket_tests()
        tests_tn_fp[3] = {
            "id": "TN1",
            "category": "true_negative",
            "input": "ZZ-999",
            "expected_match": False,
        }
        res = rg.evaluate_regex_gate(_base_manifest(tests=tests_tn_fp))
        self.assertEqual(res["decision"], "BLOCK_FALSE_CONFIRM")
        self.assertEqual(res["exit_code"], 21)
        self.assertEqual(res["tests"]["fp"], 1)
        self.assertEqual(res["tests"]["trap_false_confirmations"], [])
        self.assertEqual(len(res["tests"]["false_confirmations"]), 1)
        self.assertEqual(res["tests"]["false_confirmations"][0]["id"], "TN1")
        report = rg.format_human_report(res)
        self.assertIn("FALSE CONFIRMATIONS TRIGGERED:", report)
        self.assertIn("TN1 [true_negative]", report)

        # Edge case with expected_match=False that matches falsely -> also BLOCK_FALSE_CONFIRM.
        tests_ed_fp = _ticket_tests()
        tests_ed_fp[9] = {
            "id": "ED1",
            "category": "edge_case",
            "input": "CD-456",
            "expected_match": False,
        }
        res_ed = rg.evaluate_regex_gate(_base_manifest(tests=tests_ed_fp))
        self.assertEqual(res_ed["decision"], "BLOCK_FALSE_CONFIRM")
        self.assertEqual(res_ed["tests"]["false_confirmations"][0]["category"], "edge_case")

    def test_rlr04_rejects_trivial_literal_only_patterns_as_use_alternative(self) -> None:
        # Exact literal `\Ahello\Z`
        res_single = rg.evaluate_regex_gate(_base_manifest(pattern=r"\Ahello\Z"))
        self.assertEqual(res_single["decision"], "USE_ALTERNATIVE")
        self.assertEqual(res_single["exit_code"], 10)
        self.assertIn("TRIVIAL_LITERAL_PATTERN", res_single["lint"]["issue_codes"])
        self.assertEqual(res_single["lint"]["trivial_literal"]["literals"], ["hello"])

        # Fixed alternation `\A(foo|bar|baz)\Z`
        res_alt = rg.evaluate_regex_gate(_base_manifest(pattern=r"\A(foo|bar|baz)\Z"))
        self.assertEqual(res_alt["decision"], "USE_ALTERNATIVE")
        self.assertEqual(res_alt["lint"]["trivial_literal"]["literals"], ["foo", "bar", "baz"])

        # Single-char alternation `\A(a|b|c)\Z` folded by re._parser into `IN` of LITERALs
        res_in = rg.evaluate_regex_gate(_base_manifest(pattern=r"\A(a|b|c)\Z"))
        self.assertEqual(res_in["decision"], "USE_ALTERNATIVE")
        self.assertEqual(res_in["lint"]["trivial_literal"]["literals"], ["a", "b", "c"])

        # Case-insensitive literal `(?i)\Ahello\Z`
        res_ic = rg.evaluate_regex_gate(_base_manifest(pattern=r"(?i)\Ahello\Z"))
        self.assertEqual(res_ic["decision"], "USE_ALTERNATIVE")
        self.assertTrue(res_ic["lint"]["trivial_literal"]["case_insensitive"])
        self.assertIn("casefold()", res_ic["lint"]["trivial_literal"]["suggestion"])

        # Real ranged pattern is NOT trivial.
        res_ok = rg.evaluate_regex_gate(_base_manifest())
        self.assertIsNone(res_ok["lint"]["trivial_literal"])

    def test_rlr05_raw_alternation_scanner_comments_flags_and_nested_repeats(self) -> None:
        # 1) VERBOSE `# (a|aa)+` comment (via manifest flag AND inline `(?x)`) -> no false positives.
        pat_v = "\\A\n# (a|aa)+\n[A-Z]{2,4}-[0-9]{3,5}\n\\Z"
        lint_v1 = rg.lint_regex_ast(pat_v, rg.compile_flags(["VERBOSE", "ASCII"]), "fullmatch", "validation", "python", True)
        self.assertNotIn("REDOS_OVERLAPPING_BRANCH", lint_v1["issue_codes"])
        self.assertNotIn("BRANCH_PREFIX_SHADOW", lint_v1["issue_codes"])

        pat_vx = "(?x)\\A\n# (a|aa)+\n[A-Z]{2,4}-[0-9]{3,5}\n\\Z"
        lint_v2 = rg.lint_regex_ast(pat_vx, rg.compile_flags(["ASCII"]), "fullmatch", "validation", "python", True)
        self.assertNotIn("REDOS_OVERLAPPING_BRANCH", lint_v2["issue_codes"])
        self.assertNotIn("BRANCH_PREFIX_SHADOW", lint_v2["issue_codes"])

        # 2) Inline comment `(?# (a|aa)+ )` -> ignored cleanly.
        self.assertEqual(rg._scan_raw_alternations(r"(?# (a|aa)+ )abc"), [])
        self.assertEqual(rg._scan_raw_alternations(r"(?# a\) (a|aa)+ )abc"), [])

        # 3) Scoped flag group `(?i:foo|foobar)` parses branches cleanly and spots prefix shadow.
        scanned_flag = rg._scan_raw_alternations(r"(?i:foo|foobar)")
        self.assertEqual(scanned_flag, [(["foo", "foobar"], False, False)])
        lint_flag = rg.lint_regex_ast(r"\A(?i:foo|foobar)-[0-9]+\Z", 0, "fullmatch", "validation", "python", True)
        self.assertIn("BRANCH_PREFIX_SHADOW", lint_flag["issue_codes"])

        # 4) Nested repeated group `((a|aa))+` propagates `is_rep=True` -> catches ReDoS.
        scanned_nested = rg._scan_raw_alternations(r"((a|aa))+")
        self.assertEqual(scanned_nested, [(["a", "aa"], True, False)])
        lint_nested = rg.lint_regex_ast(r"\A((a|aa))+\Z", 0, "fullmatch", "validation", "python", True)
        self.assertIn("REDOS_OVERLAPPING_BRANCH", lint_nested["issue_codes"])

        # 5) `#` inside character class under VERBOSE is literal, not a comment start.
        scanned_cc = rg._scan_raw_alternations(r"(?x)[# ]|(a|aa)+")
        self.assertTrue(any(br == ["a", "aa"] and rep for br, rep, _ in scanned_cc))

    def test_rlr06_inline_flags_multiline_and_dollar_in_validation(self) -> None:
        # Global inline (?m) + ^...$ in search validation -> critical UNANCHORED_MULTILINE_VALIDATION.
        lint_gm = rg.lint_regex_ast(
            r"(?m)^[A-Z]{2,4}-[0-9]{3,5}$", 0, "search", "validation", "python", True
        )
        self.assertIn("UNANCHORED_MULTILINE_VALIDATION", lint_gm["issue_codes"])
        self.assertIn("DOLLAR_NEWLINE_TRAP", lint_gm["issue_codes"])
        self.assertTrue(bool(lint_gm["effective_flags"] & rg.re.MULTILINE))

        # Scoped inline (?m:^...$) in search validation -> also critical UNANCHORED_MULTILINE_VALIDATION.
        lint_sm = rg.lint_regex_ast(
            r"(?m:^[A-Z]{2,4}-[0-9]{3,5}$)", 0, "search", "validation", "python", True
        )
        self.assertIn("UNANCHORED_MULTILINE_VALIDATION", lint_sm["issue_codes"])
        self.assertIn("DOLLAR_NEWLINE_TRAP", lint_sm["issue_codes"])

        # Global inline (?m) + ^...$ in match validation -> also blocked.
        lint_mm = rg.lint_regex_ast(
            r"(?m)^[A-Z]{2,4}-[0-9]{3,5}$", 0, "match", "validation", "python", True
        )
        self.assertIn("UNANCHORED_MULTILINE_VALIDATION", lint_mm["issue_codes"])

        # Non-multiline `^...$` in search validation -> critical UNANCHORED_VALIDATION ($ allows \n).
        lint_s_dollar = rg.lint_regex_ast(
            r"^[A-Z]{2,4}-[0-9]{3,5}$", 0, "search", "validation", "python", True
        )
        self.assertIn("UNANCHORED_VALIDATION", lint_s_dollar["issue_codes"])

        # Inline `(?a)` clears UNICODE_CLASS_TRAP warning when ascii_only=True.
        lint_a = rg.lint_regex_ast(
            r"(?a)\A[A-Z]{2,4}-\d{3,5}\Z", 0, "fullmatch", "validation", "python", True
        )
        self.assertNotIn("UNICODE_CLASS_TRAP", lint_a["issue_codes"])

    def test_rlr07_and_blindspot4_js_and_linear_engine_portability(self) -> None:
        # RLR-07: Python-only \A, \Z, (?P<name>...) must block target_engine="js".
        res_js = rg.evaluate_regex_gate(
            _base_manifest(
                pattern=r"\A(?P<id>[A-Z]{2,4}-[0-9]{3,5})\Z",
                target_engine="js",
            )
        )
        self.assertEqual(res_js["decision"], "BLOCK_HAZARD_REDOS")
        self.assertEqual(res_js["exit_code"], 23)
        self.assertIn("NON_PORTABLE_JS_SYNTAX", res_js["lint"]["issue_codes"])

        # Blindspot #4: additional Python-only constructs blocked on target_engine="js".
        js_forbidden_patterns = [
            r"(?P<k>[A-Z]{2,4})-(?P=k)",
            r"(?>[A-Z]{2,4})-[0-9]{3,5}",
            r"[A-Z]++-[0-9]{3,5}",
            r"(?#comment)[A-Z]{2,4}-[0-9]{3,5}",
            r"(?i)[A-Z]{2,4}-[0-9]{3,5}",
            r"(?x:[A-Z]{2,4}-[0-9]{3,5})",
        ]
        if sys.version_info >= (3, 14):
            js_forbidden_patterns.append(r"^[A-Z]{2,4}-[0-9]{3,5}\z")

        for pat in js_forbidden_patterns:
            lint = rg.lint_regex_ast(pat, 0, "fullmatch", "validation", "js", True)
            self.assertIn(
                "NON_PORTABLE_JS_SYNTAX",
                lint["issue_codes"],
                f"expected NON_PORTABLE_JS_SYNTAX for JS pattern {pat!r}",
            )

        # Manifest VERBOSE flag also rejected on JS.
        lint_js_v = rg.lint_regex_ast(
            r"^[A-Z]{2,4}-[0-9]{3,5}$",
            rg.compile_flags(["VERBOSE"]),
            "fullmatch",
            "validation",
            "js",
            True,
        )
        self.assertIn("NON_PORTABLE_JS_SYNTAX", lint_js_v["issue_codes"])

        # Scoped ES2025 modifier (?i:...) emits portability warning, not critical.
        lint_es2025 = rg.lint_regex_ast(
            r"^(?i:[a-z]{2,4})-[0-9]{3,5}$", 0, "fullmatch", "validation", "js", True
        )
        self.assertEqual(lint_es2025["critical"], [])
        self.assertIn("PORTABILITY_JS_INLINE_MODIFIER", lint_es2025["issue_codes"])

        # Linear-time engines (rust/re2/go) block atomic groups and possessive quantifiers.
        for eng in ("rust", "re2", "go"):
            for pat in (r"\A(?>[A-Z]{2,4})-[0-9]{3,5}\Z", r"\A[A-Z]++-[0-9]{3,5}\Z"):
                lint_lin = rg.lint_regex_ast(pat, 0, "fullmatch", "validation", eng, True)
                self.assertIn("NON_PORTABLE_ATOMIC_POSSESSIVE", lint_lin["issue_codes"])

    def test_rlr08_polynomial_redos_static_ast_and_scaling_probe(self) -> None:
        # Adjacent and nullable-bridged overlapping unbounded repeats caught statically.
        for pat in (r"\A[a-z]+[a-z]+\Z", r"\Aa+a+b\Z", r"\A[a-z]+-?[a-z]+b\Z"):
            res = rg.evaluate_regex_gate(_base_manifest(pattern=pat))
            self.assertEqual(res["decision"], "BLOCK_HAZARD_REDOS", f"pattern {pat!r}")
            self.assertIn("REDOS_POLYNOMIAL_OVERLAP", res["lint"]["issue_codes"])

        # Unanchored search starting with unbounded repeat and ending at anchor (`\s+$`).
        lint_ws = rg.lint_regex_ast(r"\s+$", 0, "search", "search", "python", True)
        self.assertIn("REDOS_POLYNOMIAL_OVERLAP", lint_ws["issue_codes"])

        # Empirical scaling probe catches quadratic O(n^2) growth directly.
        probe_quad = rg.run_redos_probe(
            pattern=r"\A[a-z]+[a-z]+\Z",
            flag_bits=0,
            mode="fullmatch",
            repeat_chars=["a"],
            user_probes=[],
            max_ms=50.0,
            timeout_s=2.0,
        )
        self.assertFalse(probe_quad["ok"])
        self.assertTrue(probe_quad["slow_probes"])

        # Linear pattern passes empirical scaling probe cleanly.
        probe_lin = rg.run_redos_probe(
            pattern=r"\A[A-Z]{2,4}-[0-9]{3,5}\Z",
            flag_bits=rg.compile_flags(["ASCII"]),
            mode="fullmatch",
            repeat_chars=["A", "0"],
            user_probes=[],
            max_ms=50.0,
            timeout_s=2.0,
        )
        self.assertTrue(probe_lin["ok"])

    def test_rlr09_extraction_requires_expected_groups_and_mixed_dot_trap(self) -> None:
        pat_named = r"\A(?P<prefix>[A-Z]{2,4})-(?P<num>[0-9]{3,5})\Z"

        # 0 expected_groups on extraction with capture groups -> BLOCK_TESTS (20).
        res_none = rg.evaluate_regex_gate(
            _base_manifest(purpose="extraction", pattern=pat_named)
        )
        self.assertEqual(res_none["decision"], "BLOCK_TESTS")
        self.assertEqual(res_none["exit_code"], 20)
        self.assertTrue(res_none["tests"]["extraction_group_issues"])

        # Partial named group coverage (`prefix` checked, `num` never checked) -> BLOCK_TESTS.
        tests_partial = _ticket_tests()
        tests_partial[0]["expected_groups"] = {"prefix": "AB"}
        res_partial = rg.evaluate_regex_gate(
            _base_manifest(purpose="extraction", pattern=pat_named, tests=tests_partial)
        )
        self.assertEqual(res_partial["decision"], "BLOCK_TESTS")
        self.assertTrue(
            any("num" in issue for issue in res_partial["tests"]["extraction_group_issues"])
        )

        # Full named group coverage -> PASS_REGEX (0).
        tests_full = _ticket_tests()
        tests_full[0]["expected_groups"] = {"prefix": "AB", "num": "123"}
        res_full = rg.evaluate_regex_gate(
            _base_manifest(purpose="extraction", pattern=pat_named, tests=tests_full)
        )
        self.assertEqual(res_full["decision"], "PASS_REGEX")
        self.assertEqual(res_full["exit_code"], 0)

        # Mixed escaped + unescaped dot (`v1\.2.3`) generates unescaped dot trap `v1.2X3`.
        mixed_traps = rg.suggest_false_confirmation_traps(r"v1\.2.3", ["v1.2.3"])
        mixed_inputs = {t["input"] for t in mixed_traps}
        self.assertIn("v1.2X3", mixed_inputs)

        # VERBOSE comment dot does NOT falsely trigger unescaped dot trap when flag_bits=VERBOSE.
        verbose_traps = rg.suggest_false_confirmation_traps(
            "v1\\.2 # literal version v1.2\n",
            ["v1.2"],
            flag_bits=rg.compile_flags(["VERBOSE"]),
        )
        self.assertNotIn("v1X2", {t["input"] for t in verbose_traps})

        # CLI --suggest-traps honors --flags and turns invalid regex into exit code 1 ERROR.
        buf_ok = io.StringIO()
        with redirect_stdout(buf_ok):
            rc_ok = rg.main(
                [
                    "--suggest-traps",
                    "--pattern",
                    "v1\\.2 # comment v1.2\n",
                    "--flags",
                    "VERBOSE",
                    "--sample",
                    "v1.2",
                ]
            )
        self.assertEqual(rc_ok, 0)
        cli_inputs = {t["input"] for t in json.loads(buf_ok.getvalue())["suggested_traps"]}
        self.assertNotIn("v1X2", cli_inputs)

        buf_err = io.StringIO()
        with redirect_stdout(buf_err):
            rc_err = rg.main(["--suggest-traps", "--pattern", "[unclosed", "--sample", "a", "--json"])
        self.assertEqual(rc_err, 1)
        self.assertEqual(json.loads(buf_err.getvalue())["decision"], "ERROR")

    def test_blindspot1_atomic_group_nested_quantifier_not_masked(self) -> None:
        # Outer atomic group `(?>...)` does NOT stop internal exponential backtracking of `(a+)+b`.
        res_nested = rg.evaluate_regex_gate(
            _base_manifest(pattern=r"\A(?>(a+)+b)\Z", redos_timeout_s=0.4)
        )
        self.assertEqual(res_nested["decision"], "BLOCK_HAZARD_REDOS")
        self.assertIn("REDOS_NESTED_QUANTIFIER", res_nested["lint"]["issue_codes"])

        res_branch = rg.evaluate_regex_gate(
            _base_manifest(pattern=r"\A(?>(a|aa)+b)\Z", redos_timeout_s=0.4)
        )
        self.assertEqual(res_branch["decision"], "BLOCK_HAZARD_REDOS")
        self.assertIn("REDOS_OVERLAPPING_BRANCH", res_branch["lint"]["issue_codes"])

        # Inner atomic `(?>a+)+b` directly guards the inner repeat -> no nested-quantifier false positive.
        lint_safe = rg.lint_regex_ast(r"\A(?>a+)+b\Z", 0, "fullmatch", "validation", "python", True)
        self.assertNotIn("REDOS_NESTED_QUANTIFIER", lint_safe["issue_codes"])

    def test_blindspot2_capture_mismatch_accounting_and_recall(self) -> None:
        tests_cap = _ticket_tests()
        tests_cap[0] = {
            "id": "TP1",
            "category": "true_positive",
            "input": "AB-123",
            "expected_match": True,
            "expected_groups": {"prefix": "AB"},
        }
        res = rg.evaluate_regex_gate(
            _base_manifest(
                pattern=r"\A(?P<prefix>[A-Z])+[A-Z]-[0-9]{3,5}\Z",
                tests=tests_cap,
            )
        )
        self.assertEqual(res["decision"], "BLOCK_FALSE_CONFIRM")
        t = res["tests"]
        self.assertEqual(t["tp"] + t["tn"] + t["fp"] + t["fn"], t["total_tests"])
        self.assertEqual(t["fn"], 1)
        self.assertLess(t["recall_pct"], 100.0)

    def test_blindspot3_raw_scanner_char_class_bracket_named_backref_and_spaced_quantifier(self) -> None:
        # Leading `]` in `[...]` or `[^...]` is a literal member, not the closing bracket.
        self.assertEqual(rg._scan_raw_alternations(r"[]a|(b|bb)+]"), [])
        self.assertEqual(rg._scan_raw_alternations(r"[^]a|(b|bb)+]"), [])

        # Named backreference `(?P=name)` must not be misread as literal `'P=name'`.
        scanned_ref = rg._scan_raw_alternations(r"(?P=foo|foobar)")
        self.assertEqual(scanned_ref, [])

        # Spaced brace `{ 2 , 10 }` is literal text in Python re, not a quantifier.
        scanned_sp = rg._scan_raw_alternations(r"(a|aa){ 2 , 10 }")
        self.assertEqual(scanned_sp, [(["a", "aa"], False, False)])

    def test_blindspot5_gitignore_excludes_python_bytecode(self) -> None:
        repo_root = _find_repo_root()
        gitignore_path = repo_root / ".gitignore"
        self.assertTrue(gitignore_path.is_file(), ".gitignore must exist at repository root")
        lines = {line.strip() for line in gitignore_path.read_text(encoding="utf-8").splitlines()}
        self.assertIn("__pycache__/", lines)
        self.assertIn("*.pyc", lines)

    def test_d29_non_finite_thresholds_array_manifest_and_init_overwrite_guard(self) -> None:
        manifest = _base_manifest()
        with self.assertRaises(rg.GateError):
            rg.evaluate_regex_gate(manifest, min_accuracy=float("nan"))
        with self.assertRaises(rg.GateError):
            rg.evaluate_regex_gate(manifest, redos_max_ms=float("nan"))
        with self.assertRaises(rg.GateError):
            rg.evaluate_regex_gate(manifest, redos_timeout_s=float("inf"))

        with tempfile.TemporaryDirectory() as tmp:
            arr_file = Path(tmp) / "array.json"
            arr_file.write_text("[]", encoding="utf-8")
            rc = rg.main(["--suggest-traps", "--manifest", str(arr_file)])
            self.assertEqual(rc, 1)

            existing = Path(tmp) / "existing.json"
            existing.write_text("{}", encoding="utf-8")
            rc_overwrite = rg.main(["--init-manifest", str(existing)])
            self.assertEqual(rc_overwrite, 1)
            self.assertEqual(existing.read_text(encoding="utf-8"), "{}")

            link = Path(tmp) / "link.json"
            link.symlink_to(arr_file)
            with self.assertRaises(rg.GateError):
                rg._load_json(str(link))


if __name__ == "__main__":
    unittest.main()
