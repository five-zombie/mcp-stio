#!/usr/bin/env python3
"""Unit tests for scripts/gates/py/check_fail_closed.py (zero external dependencies)."""

from __future__ import annotations

import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import check_fail_closed as gate


class CheckFailClosedTests(unittest.TestCase):
    def test_detects_ok_flatten_and_ignores_comments_and_strings(self) -> None:
        src = """
        // foo().ok().flatten()
        /* outer /* inner .ok().flatten() */ still comment */
        pub fn sample() -> Option<i32> {
            let _s = "bar().ok().flatten()";
            let _r = r#"baz().ok().flatten()"#;
            let _v = qux().ok().flatten();
            _v
        }
        """
        hits = gate.scan_source("crates/demo/src/lib.rs", src)
        self.assertEqual(hits, [(".ok().flatten()", 7, "crates/demo/src/lib.rs")])

    def test_detects_single_and_multiline_ok_unwrap_or_variants(self) -> None:
        src = """
        pub fn f() {
            let _a = read_one().ok().unwrap_or(1);
            let _b = read_two()
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .unwrap_or_else(|| json!({}));
            let _c = read_three()
                .ok()
                .map::<Option<Vec<u8>>, _>(|x| Some(x))
                .unwrap_or_default();
        }
        """
        hits = gate.scan_source("crates/demo/src/lib.rs", src)
        self.assertEqual(
            hits,
            [
                (".ok()...unwrap_or*", 3, "crates/demo/src/lib.rs"),
                (".ok()...unwrap_or*", 5, "crates/demo/src/lib.rs"),
                (".ok()...unwrap_or*", 9, "crates/demo/src/lib.rs"),
            ],
        )

    def test_detects_nested_combinator_ok_unwrap_or(self) -> None:
        src = """
        pub fn f(raw: Option<String>, primary: Option<String>) {
            let _kv = raw
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(1);
            let _id = primary
                .or_else(|| {
                    std::env::var("HOSTNAME")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                })
                .unwrap_or_else(|| "local".to_string());
            let _xs = items()
                .filter_map(|v| v.parse::<i32>().ok())
                .unwrap_or_default();
        }
        """
        hits = gate.scan_source("crates/demo/src/lib.rs", src)
        self.assertEqual(
            hits,
            [
                (".and_then(... .ok() ...)...unwrap_or*", 4, "crates/demo/src/lib.rs"),
                (".or_else(... .ok() ...)...unwrap_or*", 7, "crates/demo/src/lib.rs"),
                (".filter_map(... .ok() ...)...unwrap_or*", 14, "crates/demo/src/lib.rs"),
            ],
        )

    def test_deduplicates_nested_ok_chains_sharing_terminal_unwrap_or(self) -> None:
        src = """
        pub fn mtime(path: &std::path::Path) -> i64 {
            std::fs::metadata(path)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0)
        }
        """
        hits = gate.scan_source("crates/demo/src/lib.rs", src)
        self.assertEqual(hits, [(".ok()...unwrap_or*", 4, "crates/demo/src/lib.rs")])

    def test_ignores_safe_patterns_and_unrelated_statements(self) -> None:
        src = r"""
        pub fn safe<'a>(s: &'a str, ch: char) -> Result<i32, &'static str> {
            let _q = ch == '\'';
            let _ok_flag = parse(s).is_ok();
            let _opt = parse(s).ok();
            let _after_semi = other_opt().unwrap_or(0);
            let _raw_ident = r#type;
            let _msg = "x.ok().unwrap_or(0)";
            let _fallback = parse(s).ok_or("bad")?;
            Ok(_fallback + _after_semi)
        }
        """
        self.assertNotIn("'", gate.strip_comments_and_strings(r"let _q = ch == '\'';"))
        self.assertEqual(gate.scan_source("crates/demo/src/lib.rs", src), [])

    def test_masks_cfg_test_with_braces_in_strings_and_extra_attrs(self) -> None:
        src = """
        #[cfg(test)]
        #[allow(dead_code)]
        mod tests {
            fn t() {
                let _s = "}";
                let _x = foo().ok().unwrap_or(1);
            }
        }

        pub fn prod() {
            let _y = bar().ok().unwrap_or(2);
        }
        """
        hits = gate.scan_source("crates/demo/src/lib.rs", src)
        self.assertEqual(hits, [(".ok()...unwrap_or*", 12, "crates/demo/src/lib.rs")])

    def test_cfg_test_mod_declaration_does_not_mask_following_code(self) -> None:
        src = """
        #[cfg(test)]
        mod tests;

        pub fn prod() {
            let _x = bar().ok().unwrap_or(2);
        }
        """
        hits = gate.scan_source("crates/demo/src/lib.rs", src)
        self.assertEqual(hits, [(".ok()...unwrap_or*", 6, "crates/demo/src/lib.rs")])

    def test_critical_call_pattern_preserved(self) -> None:
        src = """
        pub fn auth() -> bool {
            has_write_delegate(conn, ws).unwrap_or(false)
        }
        """
        hits = gate.scan_source("crates/demo/src/lib.rs", src)
        self.assertEqual(
            hits, [("has_*_delegate + unwrap_or*", 3, "crates/demo/src/lib.rs")]
        )

    def test_detects_rows_and_query_map_flatten_and_ignores_option_or_readdir(self) -> None:
        src = """
        pub fn demo(opt: Option<Option<i32>>, dir: &std::path::Path) {
            let _o = opt.flatten();
            for _e in std::fs::read_dir(dir).into_iter().flatten() {}
            // rows.flatten()
            for _r in rows.flatten() {}
            let _items: Vec<_> = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .flatten()
                .collect();
        }
        """
        hits = gate.scan_source("crates/demo/src/lib.rs", src)
        self.assertEqual(
            hits,
            [
                ("rows.flatten()", 6, "crates/demo/src/lib.rs"),
                (".query_map(...).flatten()", 8, "crates/demo/src/lib.rs"),
            ],
        )

    def test_detects_let_ok_prepare_and_query_map(self) -> None:
        src = """
        pub fn load(conn: &Db) {
            if let Ok(mut stmt) = conn.conn().prepare("SELECT 1")
                && let Ok(rows) = stmt.query_map([], |r| r.get::<_, i64>(0))
            {
                let _ = rows;
            }
            let Ok(mut s2) = conn.prepare("SELECT 2") else { return; };
            let _ = s2;
        }
        """
        hits = gate.scan_source("crates/demo/src/lib.rs", src)
        self.assertEqual(
            hits,
            [
                ("let Ok(...) = *.prepare/query_map()", 3, "crates/demo/src/lib.rs"),
                ("let Ok(...) = *.prepare/query_map()", 4, "crates/demo/src/lib.rs"),
                ("let Ok(...) = *.prepare/query_map()", 8, "crates/demo/src/lib.rs"),
            ],
        )

    def test_detects_plan_status_and_plan_json_unwrap_or(self) -> None:
        src = """
        pub fn parse(raw: &str) {
            let _st = PlanStatus::parse(raw).unwrap_or(PlanStatus::Draft);
            let _ms = serde_json::from_str::<Vec<MilestoneSpec>>(raw).unwrap_or_default();
            let _dt = serde_json::from_str::<Vec<DraftTicketSpec>>(raw)
                .unwrap_or_else(|_| Vec::new());
        }
        """
        hits = gate.scan_source("crates/demo/src/lib.rs", src)
        self.assertEqual(
            hits,
            [
                ("PlanStatus::parse + unwrap_or*", 3, "crates/demo/src/lib.rs"),
                ("plans json + unwrap_or*", 4, "crates/demo/src/lib.rs"),
                ("plans json + unwrap_or*", 5, "crates/demo/src/lib.rs"),
            ],
        )

    def test_detects_cors_config_from_json_and_cors_json_unwrap_or(self) -> None:
        src = """
        pub fn parse(raw: &str, cors_json: &str) {
            let _a = CorsConfig::from_json(raw).unwrap_or_default();
            let _b = mcp_studio_core::cors::CorsConfig::from_json(raw)
                .unwrap_or_else(|_| CorsConfig::default());
            let _c = serde_json::from_str::<mcp_studio_core::cors::CorsConfig>(raw)
                .unwrap_or_default();
            let _d = serde_json::from_str(cors_json).unwrap_or_default();
            let _ok = CorsConfig::from_json(raw).map_err(|e| e.to_string());
        }
        """
        hits = gate.scan_source("crates/demo/src/lib.rs", src)
        self.assertEqual(
            hits,
            [
                ("CorsConfig::from_json + unwrap_or*", 3, "crates/demo/src/lib.rs"),
                ("CorsConfig::from_json + unwrap_or*", 4, "crates/demo/src/lib.rs"),
                ("CorsConfig json + unwrap_or*", 6, "crates/demo/src/lib.rs"),
                ("cors_json parse + unwrap_or*", 8, "crates/demo/src/lib.rs"),
            ],
        )

    def test_main_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_dir = os.path.join(tmp, "crates", "demo", "src")
            os.makedirs(src_dir)
            target = os.path.join(src_dir, "lib.rs")

            with open(target, "w", encoding="utf-8") as fh:
                fh.write("pub fn clean() -> i32 { 1 }\n")
            buf_out = io.StringIO()
            with redirect_stdout(buf_out):
                self.assertEqual(gate.main([tmp]), 0)
            self.assertIn("0 violations", buf_out.getvalue())

            with open(target, "w", encoding="utf-8") as fh:
                fh.write("pub fn bad() { let _ = f()\n.ok()\n.unwrap_or(1); }\n")
            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                self.assertEqual(gate.main([tmp]), 1)
            self.assertIn("lib.rs:2: .ok()...unwrap_or*", buf_err.getvalue())


if __name__ == "__main__":
    unittest.main()
