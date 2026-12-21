#!/usr/bin/env python3
"""Unit tests for .agents/skills/commit-parity-push-gate/scripts/gate_check.py (CPG-01..CPG2-11)."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gate_check as gc  # noqa: E402


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(repo: Path, branch: str = "main") -> str:
    _git(repo, "init", "-b", branch)
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    (repo / "keep.txt").write_text("seed\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial commit")
    return _git(repo, "rev-parse", "HEAD")


def _base_manifest(sha: str, **overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
        "slug": "test-change",
        "user_intent_locked": True,
        "completed_actions": [
            {
                "id": "ACT-1",
                "summary": "Implemented verified change",
                "committed": True,
                "commit_sha": sha,
            }
        ],
        "before_capabilities": [],
        "after_capabilities": [],
        "removed_explanations": {},
        "verification_checks": [{"name": "unit", "passed": True}],
        "assumptions": [],
    }
    data.update(overrides)
    return data


class GateCheckTests(unittest.TestCase):
    def test_cpg01_cpg02_cpg03_deleted_file_narrowed_pub_and_full_denominator(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_repo(repo)
            (repo / "a.rs").write_text(
                "pub fn keep_a() {}\n"
                "pub fn narrow_me() {}\n"
                "pub enum Color { Red, Green, Blue }\n",
                encoding="utf-8",
            )
            (repo / "b.rs").write_text("pub fn deleted_fn() {}\n", encoding="utf-8")
            (repo / "untouched.rs").write_text("pub fn other_fn() {}\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "add rust api")
            base_sha = _git(repo, "rev-parse", "HEAD")

            (repo / "a.rs").write_text(
                "pub fn keep_a() {}\n"
                "pub(crate) fn narrow_me() {}\n"
                "pub enum Color { Red, Green }\n",
                encoding="utf-8",
            )
            (repo / "b.rs").unlink()
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "refactor rust api")
            head_sha = _git(repo, "rev-parse", "HEAD")

            diff_res = gc.collect_git_capability_diff(repo, base_sha)
            self.assertTrue(diff_res["ok"])
            removed = diff_res["before_caps"] - diff_res["after_caps"]
            self.assertIn("b.rs::deleted_fn", removed)
            self.assertNotIn("a.rs::deleted_fn", removed)
            self.assertIn("a.rs::narrow_me", removed)
            self.assertIn("a.rs::Color::Blue", removed)

            # a.rs: keep_a, narrow_me, Color, Red, Green, Blue (6) + b.rs: deleted_fn (1) = 7.
            res = gc.evaluate_gate(repo, _base_manifest(head_sha), diff_base=base_sha)
            fr = res["functional_reduction"]
            self.assertEqual(res["decision"], "BLOCK_EXPLAIN")
            self.assertEqual(res["exit_code"], 21)
            self.assertEqual(fr["before_count"], 7)
            self.assertEqual(fr["removed_count"], 3)
            self.assertAlmostEqual(fr["reduction_pct"], round(3 / 7 * 100.0, 2), places=2)

            res_full = gc.evaluate_gate(
                repo, _base_manifest(head_sha), diff_base=base_sha, repo_baseline=True
            )
            self.assertEqual(res_full["functional_reduction"]["before_count"], 8)
            self.assertAlmostEqual(
                res_full["functional_reduction"]["reduction_pct"], round(3 / 8 * 100.0, 2), places=2
            )

    def test_cpg2_01_rejects_stringified_approved_by_user_false(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            sha = _init_repo(repo)
            bad_manifest = _base_manifest(
                sha,
                before_capabilities=["fn_a", "fn_b"],
                after_capabilities=["fn_a"],
                removed_explanations={
                    "fn_b": {
                        "reason": "Replaced legacy parser with streaming decoder for memory bounds",
                        "impact": "Callers of fn_b must migrate to fn_a streaming input",
                        "replacement": "fn_a",
                        "approved_by_user": "false",
                    }
                },
            )
            with self.assertRaises(gc.GateError) as ctx:
                gc.evaluate_gate(repo, bad_manifest)
            self.assertIn("approved_by_user must be a boolean", str(ctx.exception))

    def test_cpg2_02_auto_detects_origin_ahead_and_rejects_uncovered_or_ancient_sha(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            origin = root / "origin.git"
            repo = root / "repo"
            _git(root, "init", "--bare", str(origin))
            repo.mkdir()
            old_sha = _init_repo(repo, branch="main")
            _git(repo, "remote", "add", "origin", str(origin))
            _git(repo, "push", "-u", "origin", "main")

            (repo / "f1.py").write_text("def step_one(): return 1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "action 1")
            sha1 = _git(repo, "rev-parse", "HEAD")

            (repo / "f2.py").write_text("def step_two(): return 2\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "action 2")
            sha2 = _git(repo, "rev-parse", "HEAD")

            # Without --from-git-diff, empty completed_actions MUST fail due to auto-detected origin/main..HEAD.
            res_empty = gc.evaluate_gate(repo, _base_manifest(sha2, completed_actions=[]))
            self.assertEqual(res_empty["decision"], "BLOCK_COMMIT")
            self.assertTrue(res_empty["git"]["auto_detected_diff_base"])
            self.assertTrue(res_empty["git"]["empty_actions_with_diff"])
            self.assertEqual(len(res_empty["git"]["uncovered_commits"]), 2)

            # Covering only sha2 leaves sha1 uncovered -> BLOCK_COMMIT.
            res_partial = gc.evaluate_gate(repo, _base_manifest(sha2))
            self.assertEqual(res_partial["decision"], "BLOCK_COMMIT")
            self.assertEqual(res_partial["git"]["uncovered_commits"], [sha1[:8]])

            # Ancient SHA before origin/main -> BLOCK_COMMIT.
            res_old = gc.evaluate_gate(repo, _base_manifest(old_sha))
            self.assertEqual(res_old["decision"], "BLOCK_COMMIT")
            self.assertTrue(
                any("diff base" in msg or "older" in msg for msg in res_old["git"]["invalid_commit_issues"])
            )

            # Covering both commits uniquely -> PUSH_MAIN.
            both = _base_manifest(
                sha2,
                completed_actions=[
                    {"id": "ACT-1", "summary": "step one", "committed": True, "commit_sha": sha1},
                    {"id": "ACT-2", "summary": "step two", "committed": True, "commit_sha": sha2},
                ],
            )
            res_ok = gc.evaluate_gate(repo, both)
            self.assertEqual(res_ok["decision"], "PUSH_MAIN")
            self.assertEqual(res_ok["exit_code"], 0)

    def test_cpg2_03_duplicate_check_uses_and_and_require_executed_checks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            sha = _init_repo(repo)

            # Duplicate check name: False followed by True MUST stay False (BLOCK_VERIFY).
            dup_checks = _base_manifest(
                sha,
                verification_checks=[
                    {"name": "tests", "passed": False},
                    {"name": "tests", "passed": True},
                ],
            )
            res_dup = gc.evaluate_gate(repo, dup_checks)
            self.assertEqual(res_dup["decision"], "BLOCK_VERIFY")
            self.assertEqual(res_dup["exit_code"], 22)
            self.assertIn("tests", res_dup["verification"]["failed_checks"])

            # --require-executed-checks rejects manifest-only passed=True claims.
            manifest_path = root / "m.json"
            manifest_path.write_text(json.dumps(_base_manifest(sha)), encoding="utf-8")
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc_req = gc.main(
                    [
                        "--repo",
                        str(repo),
                        "--manifest",
                        str(manifest_path),
                        "--require-executed-checks",
                        "--json",
                    ]
                )
            self.assertEqual(rc_req, 22)
            self.assertEqual(json.loads(out_buf.getvalue())["decision"], "BLOCK_VERIFY")

            # Passing live check matching manifest check name satisfies --require-executed-checks.
            out_ok = io.StringIO()
            with redirect_stdout(out_ok):
                rc_ok = gc.main(
                    [
                        "--repo",
                        str(repo),
                        "--manifest",
                        str(manifest_path),
                        "--require-executed-checks",
                        "--run-check",
                        f"unit={sys.executable} -c 'print(1)'",
                        "--json",
                    ]
                )
            self.assertEqual(rc_ok, 0)
            self.assertEqual(json.loads(out_ok.getvalue())["decision"], "PUSH_MAIN")

    def test_cpg2_04_cpg2_05_rust_cfg_test_impl_trait_pub_use_fields_and_raw_ident(self) -> None:
        rs_src = """
#[cfg(test)]
fn helper_val() -> i32 {
    42
}

#[cfg(test)]
struct TestFixture {
    x: i32,
}

pub mod api {
    #[inline] pub fn inline_fn() {}
    pub fn r#match() {}
}

pub mod inline_mod { pub fn hidden_inside() {} }

pub use crate::math::{Alpha, Beta as RenamedBeta};

pub trait Service {
    fn handle(&self);
    fn reset(&self) {
        let _ = 1;
    }
}

pub struct Config {
    pub timeout_ms: u64,
    pub(crate) internal_flag: bool,
    secret: u8,
}

impl<T: Clone> From<Vec<T>> for Wrapper<T> {
    pub fn weird_method() {}
}

pub struct Alpha;
impl Alpha {
    pub fn new() -> Self { Self }
}
pub(super) fn restricted_space() {}
"""
        syms = gc.extract_public_symbols_from_source("lib.rs", rs_src)
        self.assertIn("lib.rs::api", syms)
        self.assertIn("lib.rs::api::inline_fn", syms)
        self.assertIn("lib.rs::api::r#match", syms)
        self.assertIn("lib.rs::inline_mod", syms)
        self.assertIn("lib.rs::inline_mod::hidden_inside", syms)
        self.assertIn("lib.rs::reexport::Alpha", syms)
        self.assertIn("lib.rs::reexport::RenamedBeta", syms)
        self.assertIn("lib.rs::Service", syms)
        self.assertIn("lib.rs::Service::handle", syms)
        self.assertIn("lib.rs::Service::reset", syms)
        self.assertIn("lib.rs::Config", syms)
        self.assertIn("lib.rs::Config::timeout_ms", syms)
        self.assertNotIn("lib.rs::Config::internal_flag", syms)
        self.assertNotIn("lib.rs::Config::secret", syms)
        self.assertIn("lib.rs::Wrapper::weird_method", syms)
        self.assertNotIn("lib.rs::for::weird_method", syms)
        self.assertIn("lib.rs::Alpha::new", syms)
        self.assertNotIn("lib.rs::restricted_space", syms)
        self.assertNotIn("lib.rs::helper_val", syms)
        self.assertNotIn("lib.rs::TestFixture", syms)

    def test_cpg2_06_git_mv_rename_yields_zero_reduction_and_handles_spaces(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_repo(repo)
            (repo / "old mod.rs").write_text(
                "pub fn alpha() {}\npub fn beta() {}\n", encoding="utf-8"
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "add spaced file")
            base_sha = _git(repo, "rev-parse", "HEAD")

            _git(repo, "mv", "old mod.rs", "new mod.rs")
            _git(repo, "commit", "-m", "rename spaced file")
            head_sha = _git(repo, "rev-parse", "HEAD")

            res = gc.evaluate_gate(repo, _base_manifest(head_sha), diff_base=base_sha)
            self.assertEqual(res["decision"], "PUSH_MAIN")
            self.assertEqual(res["functional_reduction"]["removed_count"], 0)
            self.assertEqual(res["functional_reduction"]["reduction_pct"], 0.0)

    def test_cpg2_07_deep_json_schema_items_additional_props_required_and_aliases(self) -> None:
        before_schema = {
            "tools": [
                {
                    "name": "project",
                    "inputSchema": {
                        "type": "object",
                        "additionalProperties": True,
                        "properties": {
                            "tags": {
                                "type": "array",
                                "items": {"type": "string", "enum": ["a", "b"]},
                                "maxItems": 10,
                            },
                            "legacy_key": {"type": "string"},
                            "node_name": {"type": ["string", "null"]},
                            "depth": {"type": "integer", "minimum": 1, "maximum": 10},
                        },
                        "required": [],
                    },
                }
            ]
        }
        after_schema = {
            "tools": [
                {
                    "name": "project",
                    "inputSchema": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "tags": {
                                "type": "array",
                                "items": {"type": "string", "enum": ["a"]},
                                "maxItems": 5,
                            },
                            "grouped_key": {"type": "string"},
                            "node_name": {"type": "string"},
                            "depth": {"type": "integer", "minimum": 2, "maximum": 8},
                            "new_req": {"type": "string"},
                        },
                        "required": ["new_req"],
                    },
                }
            ]
        }
        rem, add, conflicts = gc.compare_schema_documents(
            before_schema,
            after_schema,
            aliases={"project.legacy_key": "project.grouped_key"},
        )
        dropped = rem - add
        self.assertNotIn("schema::project.legacy_key", dropped)
        self.assertIn("schema::tool:project[additionalProperties=true]", dropped)
        self.assertIn('schema::project.tags[][enum="b"]', dropped)
        self.assertIn("schema::project.tags[maxItems=10]", dropped)
        self.assertIn("schema::project.depth[minimum=1]", dropped)
        self.assertIn("schema::project.depth[maximum=10]", dropped)
        self.assertIn("schema::project.new_req[no-new-required]", dropped)
        self.assertIn("schema::project.node_name[type=null]", dropped)
        self.assertTrue(conflicts)

    def test_cpg2_08_ts_js_and_go_comment_strip_and_generics(self) -> None:
        ts_src = """
/*
export function commentedOutFake() {}
*/
export function realFn() {}
export { foo, bar as baz } from './x';
export class Engine {
    run() {}
    private secret() {}
}
"""
        ts_syms = gc.extract_public_symbols_from_source("mod.ts", ts_src)
        self.assertNotIn("mod.ts::commentedOutFake", ts_syms)
        self.assertIn("mod.ts::realFn", ts_syms)
        self.assertIn("mod.ts::reexport::foo", ts_syms)
        self.assertIn("mod.ts::reexport::baz", ts_syms)
        self.assertIn("mod.ts::Engine.run", ts_syms)
        self.assertNotIn("mod.ts::Engine.secret", ts_syms)

        go_src = """
/*
func FakeCommented() {}
*/
type (
    Store struct{}
    internal struct{}
)
var (
    DefaultTimeout = 5
    hidden = 1
)
func (b *Box[T]) Get() T { var z T; return z }
func (Service) Run() {}
func unexported() {}
"""
        go_syms = gc.extract_public_symbols_from_source("api.go", go_src)
        self.assertNotIn("api.go::FakeCommented", go_syms)
        self.assertIn("api.go::Store", go_syms)
        self.assertNotIn("api.go::internal", go_syms)
        self.assertIn("api.go::DefaultTimeout", go_syms)
        self.assertNotIn("api.go::hidden", go_syms)
        self.assertIn("api.go::Box.Get", go_syms)
        self.assertIn("api.go::Service.Run", go_syms)
        self.assertNotIn("api.go::unexported", go_syms)

    def test_cpg2_09_indonesian_and_padded_vague_explanations_rejected(self) -> None:
        ok1, _ = gc.validate_reason_and_impact(
            {"reason": "pembersihan saja biar rapi", "impact": "aman buat caller lama", "replacement": "x"}
        )
        self.assertFalse(ok1)

        ok2, _ = gc.validate_reason_and_impact(
            {"reason": "cleanup cleanup xy", "impact": "no impact on callers", "replacement": "x"}
        )
        self.assertFalse(ok2)

        ok3, _ = gc.validate_reason_and_impact(
            {"reason": "Replaced legacy parser with streaming decoder for memory bounds", "impact": "tidak ada dampak ke pengguna", "replacement": "x"}
        )
        self.assertFalse(ok3)

        ok4, issues = gc.validate_reason_and_impact(
            {
                "reason": "Replaced legacy parser with streaming decoder for memory bounds",
                "impact": "Direct callers of old_parse must switch to stream_parse(reader)",
                "replacement": "stream_parse",
            }
        )
        self.assertTrue(ok4, msg=str(issues))

    def test_cpg2_10_zero_commit_repo_timeout_validation_and_skip_checks_on_dirty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            empty_repo = root / "empty"
            empty_repo.mkdir()
            _git(empty_repo, "init", "-b", "main")
            res_empty = gc.evaluate_gate(empty_repo, {"slug": "init"})
            self.assertTrue(res_empty["git"]["is_git_repo"])
            self.assertFalse(res_empty["git"]["has_commits"])
            self.assertEqual(res_empty["decision"], "BLOCK_COMMIT")

            # Invalid --check-timeout <= 0 -> exit 1.
            err_buf = io.StringIO()
            with redirect_stdout(err_buf):
                rc_to = gc.main(["--repo", str(empty_repo), "--check-timeout", "0", "--json"])
            self.assertEqual(rc_to, 1)

            # Dirty tree skips --run-check unless --force-checks is passed.
            repo = root / "dirty"
            repo.mkdir()
            sha = _init_repo(repo)
            (repo / "untracked.txt").write_text("dirty\n", encoding="utf-8")
            marker = root / "ran.txt"
            manifest_path = root / "m.json"
            manifest_path.write_text(json.dumps(_base_manifest(sha)), encoding="utf-8")

            out_skip = io.StringIO()
            with redirect_stdout(out_skip):
                rc_skip = gc.main(
                    [
                        "--repo",
                        str(repo),
                        "--manifest",
                        str(manifest_path),
                        "--run-check",
                        f"probe={sys.executable} -c \"from pathlib import Path; Path('{marker}').write_text('yes')\"",
                        "--json",
                    ]
                )
            self.assertEqual(rc_skip, 20)
            self.assertFalse(marker.exists())
            self.assertIsNotNone(json.loads(out_skip.getvalue())["verification"]["checks_skipped_reason"])

            out_force = io.StringIO()
            with redirect_stdout(out_force):
                rc_force = gc.main(
                    [
                        "--repo",
                        str(repo),
                        "--manifest",
                        str(manifest_path),
                        "--force-checks",
                        "--run-check",
                        f"probe={sys.executable} -c \"from pathlib import Path; Path('{marker}').write_text('yes')\"",
                        "--json",
                    ]
                )
            self.assertEqual(rc_force, 20)
            self.assertTrue(marker.exists())

    def test_cpg04_cpg05_push_main_vs_emergency_branch_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            origin = root / "origin.git"
            repo = root / "repo"
            _git(root, "init", "--bare", str(origin))
            repo.mkdir()
            _init_repo(repo, branch="main")
            _git(repo, "remote", "add", "origin", str(origin))
            _git(repo, "push", "-u", "origin", "main")

            (repo / "feat.py").write_text("def run_ok(): return True\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "add run_ok")
            head_sha = _git(repo, "rev-parse", "HEAD")

            # Duplicate SHA across 2 actions -> BLOCK_COMMIT
            dup_m = _base_manifest(
                head_sha,
                completed_actions=[
                    {"id": "ACT-1", "summary": "First", "committed": True, "commit_sha": head_sha},
                    {"id": "ACT-2", "summary": "Second", "committed": True, "commit_sha": head_sha},
                ],
            )
            self.assertEqual(gc.evaluate_gate(repo, dup_m)["decision"], "BLOCK_COMMIT")

            # Unconfirmed low assumption -> EMERGENCY_BRANCH with safe rewind command
            res_emg = gc.evaluate_gate(
                repo,
                _base_manifest(
                    head_sha,
                    assumptions=[
                        {
                            "description": "Assumed timeout matches slow links",
                            "severity": "low",
                            "user_confirmed": False,
                        }
                    ],
                ),
            )
            self.assertEqual(res_emg["decision"], "EMERGENCY_BRANCH")
            self.assertEqual(res_emg["exit_code"], 10)
            self.assertTrue(
                any("git branch -f main origin/main" in c for c in res_emg["next_commands"])
            )

            # Non-main branch -> never recommends `git push origin main`
            _git(repo, "checkout", "-b", "feature/topic")
            res_feat = gc.evaluate_gate(repo, _base_manifest(head_sha))
            self.assertEqual(res_feat["decision"], "EMERGENCY_BRANCH")
            self.assertTrue(
                any("git push -u origin feature/topic" in c for c in res_feat["next_commands"])
            )
            self.assertFalse(any(c == "git push origin main" for c in res_feat["next_commands"]))


    def test_cpg3_01_rejects_colliding_or_overwriting_schema_aliases(self) -> None:
        # 1) Alias onto an already-existing unaliased key (`a -> b`) must NOT hide removal of `a`.
        before_ov = {"type": "object", "properties": {"a": {"type": "string"}, "b": {"type": "integer"}}}
        after_ov = {"type": "object", "properties": {"b": {"type": "integer"}}}
        sb, sa, conflicts = gc.compare_schema_documents(before_ov, after_ov, aliases={"a": "b"})
        self.assertIn("schema::a", sb - sa)
        self.assertTrue(any("alias collision" in c for c in conflicts))

        # 2) N:1 alias collision (`old_a -> new_x` and `old_b -> new_x`) must reject both colliding aliases.
        before_n1 = {
            "type": "object",
            "properties": {"old_a": {"type": "string"}, "old_b": {"type": "integer"}},
        }
        after_n1 = {"type": "object", "properties": {"new_x": {"type": "string"}}}
        sb2, sa2, conflicts2 = gc.compare_schema_documents(
            before_n1, after_n1, aliases={"old_a": "new_x", "old_b": "new_x"}
        )
        self.assertIn("schema::old_a", sb2 - sa2)
        self.assertIn("schema::old_b", sb2 - sa2)
        self.assertTrue(any("alias collision" in c for c in conflicts2))

        # 3) Valid 1:1 chain rename (`a -> b`, `b -> c`) stays lossless with 0 removals.
        before_ch = {"type": "object", "properties": {"a": {"type": "string"}, "b": {"type": "integer"}}}
        after_ch = {"type": "object", "properties": {"b": {"type": "string"}, "c": {"type": "integer"}}}
        sb3, sa3, conflicts3 = gc.compare_schema_documents(
            before_ch, after_ch, aliases={"a": "b", "b": "c"}
        )
        self.assertEqual(sb3 - sa3, set())
        self.assertEqual(conflicts3, [])

    def test_cpg3_02_schema_narrowing_vs_compatible_widening_and_prefix_items(self) -> None:
        # Adding enum to unrestricted string -> breaking narrowing.
        b_free = {"type": "object", "properties": {"mode": {"type": "string"}}}
        a_enum = {"type": "object", "properties": {"mode": {"type": "string", "enum": ["a", "b"]}}}
        sb, sa, _ = gc.compare_schema_documents(b_free, a_enum)
        self.assertIn("schema::mode[unrestricted-enum]", sb - sa)

        # Removing enum while keeping string -> compatible widening (0 removals).
        sb_w, sa_w, _ = gc.compare_schema_documents(a_enum, b_free)
        self.assertEqual(sb_w - sa_w, set())

        # `integer -> number` is compatible widening (0 removals, 0 conflicts),
        # while `number -> integer` is breaking narrowing.
        b_int = {"type": "object", "properties": {"x": {"type": "integer"}}}
        a_num = {"type": "object", "properties": {"x": {"type": "number"}}}
        sb_iw, sa_iw, c_iw = gc.compare_schema_documents(b_int, a_num)
        self.assertEqual(sb_iw - sa_iw, set())
        self.assertEqual(c_iw, [])

        sb_ni, sa_ni, c_ni = gc.compare_schema_documents(a_num, b_int)
        self.assertIn("schema::x[type=number]", sb_ni - sa_ni)
        self.assertTrue(c_ni)

        # Removing const while keeping compatible type -> widening (0 removals).
        b_const = {"type": "object", "properties": {"v": {"type": "string", "const": "foo"}}}
        a_noconst = {"type": "object", "properties": {"v": {"type": "string"}}}
        sb_cw, sa_cw, _ = gc.compare_schema_documents(b_const, a_noconst)
        self.assertEqual(sb_cw - sa_cw, set())

        # Root additionalProperties true -> false & object additionalProperties true -> schema.
        b_root = {
            "type": "object",
            "additionalProperties": True,
            "properties": {
                "meta": {"type": "object", "additionalProperties": True},
                "pt": {"type": "array", "prefixItems": [{"type": "number"}, {"type": "number"}]},
            },
        }
        a_root = {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "meta": {"type": "object", "additionalProperties": {"type": "string"}},
                "pt": {"type": "array", "prefixItems": [{"type": "number"}]},
            },
        }
        sb_r, sa_r, _ = gc.compare_schema_documents(b_root, a_root)
        dropped = sb_r - sa_r
        self.assertIn("schema::$root[additionalProperties=true]", dropped)
        self.assertIn("schema::meta[additionalProperties=unrestricted]", dropped)
        self.assertIn("schema::pt[1]", dropped)

    def test_cpg3_03_diff_base_errors_symbolic_sha_and_no_remote_empty_actions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            sha1 = _init_repo(repo, branch="main")
            (repo / "lib.rs").write_text("pub fn keep() {}\npub fn drop_me() {}\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "add api")
            sha_api = _git(repo, "rev-parse", "HEAD")

            (repo / "lib.rs").write_text("pub fn keep() {}\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "remove drop_me")
            sha2 = _git(repo, "rev-parse", "HEAD")

            # 1) Explicit invalid --from-git-diff ref raises GateError (exit 1), never silent removed=0.
            with self.assertRaises(gc.GateError):
                gc.evaluate_gate(repo, _base_manifest(sha2), diff_base="nonexistent/ref")
            with self.assertRaises(gc.GateError):
                gc.evaluate_gate(repo, _base_manifest(sha2), diff_base="--all")

            # 2) Local repo with no origin/main and empty completed_actions -> BLOCK_COMMIT (not PUSH_MAIN).
            res_empty = gc.evaluate_gate(repo, _base_manifest(sha2, completed_actions=[]))
            self.assertEqual(res_empty["decision"], "BLOCK_COMMIT")
            self.assertEqual(res_empty["exit_code"], 20)
            self.assertIn(sha2[:8], res_empty["git"]["uncovered_commits"])

            # 3) Symbolic ref (`HEAD` or `main`) rejected as commit_sha -> BLOCK_COMMIT.
            for sym_ref in ("HEAD", "main"):
                res_sym = gc.evaluate_gate(
                    repo,
                    _base_manifest(
                        sha2,
                        completed_actions=[
                            {"id": "ACT-1", "summary": "bad ref", "committed": True, "commit_sha": sym_ref}
                        ],
                    ),
                    diff_base=sha_api,
                )
                self.assertEqual(res_sym["decision"], "BLOCK_COMMIT")
                self.assertTrue(
                    any("hexadecimal" in m for m in res_sym["git"]["invalid_commit_issues"])
                )
            _ = sha1

    def test_cpg3_04_ts_class_method_nested_generics_and_linear_time(self) -> None:
        import time

        ts_src = """
export class Service {
    public async run<T extends Record<string, Map<string, number>>>(payload: T): Promise<void> {}
    private secret<K>(k: K) {}
    #privField() {}
}
"""
        syms = gc.extract_public_symbols_from_source("svc.ts", ts_src)
        self.assertIn("svc.ts::Service", syms)
        self.assertIn("svc.ts::Service.run", syms)
        self.assertNotIn("svc.ts::Service.secret", syms)
        self.assertNotIn("svc.ts::Service.#privField", syms)

        # Must run in linear time even on 20,000 spaces without ReDoS backtracking.
        t0 = time.perf_counter()
        self.assertIsNone(gc._parse_ts_class_method("foo" + (" " * 20000) + "!"))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_ms, 50.0)

    def test_cpg3_05_rust_multiline_impl_tuple_struct_mod_prefix_and_cfg_any_test(self) -> None:
        rs_src = """
#[cfg(any(test, feature = "testing"))]
pub fn test_only_helper() {}

#[cfg(not(test))]
pub fn prod_only_fn() {}

pub struct Pair(pub i32, pub(crate) u8, pub String);

pub mod a {
    pub fn run() {}
}
pub mod b {
    pub fn run() {}
}

pub struct Boxed<T>(T);
impl<T> Boxed<T>
where
    T: Clone,
{
    pub fn unwrap_clone(&self) -> T { loop {} }
}
"""
        syms = gc.extract_public_symbols_from_source("m.rs", rs_src)
        self.assertNotIn("m.rs::test_only_helper", syms)
        self.assertIn("m.rs::prod_only_fn", syms)
        self.assertIn("m.rs::Pair", syms)
        self.assertIn("m.rs::Pair::0", syms)
        self.assertNotIn("m.rs::Pair::1", syms)
        self.assertIn("m.rs::Pair::2", syms)
        self.assertIn("m.rs::a::run", syms)
        self.assertIn("m.rs::b::run", syms)
        self.assertEqual(syms["m.rs::a::run"], 1)
        self.assertEqual(syms["m.rs::b::run"], 1)
        self.assertIn("m.rs::Boxed::unwrap_clone", syms)
        self.assertNotIn("m.rs::unwrap_clone", syms)

    def test_cpg3_06_main_runs_evaluate_gate_once_without_run_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            sha = _init_repo(repo)
            manifest_path = root / "m.json"
            manifest_path.write_text(json.dumps(_base_manifest(sha)), encoding="utf-8")

            calls = 0
            orig_eval = gc.evaluate_gate

            def counting_eval(*args: object, **kwargs: object) -> dict[str, object]:
                nonlocal calls
                calls += 1
                return orig_eval(*args, **kwargs)  # type: ignore[arg-type]

            gc.evaluate_gate = counting_eval  # type: ignore[assignment]
            try:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = gc.main(["--repo", str(repo), "--manifest", str(manifest_path), "--json"])
                self.assertEqual(rc, 0)
                self.assertEqual(calls, 1)
            finally:
                gc.evaluate_gate = orig_eval

    def test_cpg3_07_no_impact_phrases_manifest_required_fields_and_orphan_aliases(self) -> None:
        # Generic dismissal phrases now rejected.
        for bad_impact in (
            "does not affect any callers at all",
            "zero breaking changes for downstream clients",
            "tidak berpengaruh terhadap pemanggil lama",
        ):
            ok, _ = gc.validate_reason_and_impact(
                {
                    "reason": "Replaced legacy parser with streaming decoder for memory bounds",
                    "impact": bad_impact,
                    "replacement": "stream_parse",
                }
            )
            self.assertFalse(ok, f"expected vague impact to be rejected: {bad_impact!r}")

        # Missing `committed` or `passed` or empty check `name` rejected in validate_manifest.
        with self.assertRaises(gc.GateError):
            gc.validate_manifest({"completed_actions": [{"id": "A1", "summary": "x"}]})
        with self.assertRaises(gc.GateError):
            gc.validate_manifest({"verification_checks": [{"name": "fmt"}]})
        with self.assertRaises(gc.GateError):
            gc.validate_manifest({"verification_checks": [{"name": "  ", "passed": True}]})

        # `--schema-aliases` without `--before-schema`/`--after-schema` fails immediately with exit 1.
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = gc.main(["--schema-aliases", "/does/not/exist.json", "--json"])
        self.assertEqual(rc, 1)
        self.assertIn("--schema-aliases requires --before-schema", json.loads(buf.getvalue())["error"])

    def test_d29_load_json_rejects_symlink_and_init_manifest_no_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_file = Path(tmp) / "manifest.json"
            real_file.write_text("{}", encoding="utf-8")
            link = Path(tmp) / "link.json"
            link.symlink_to(real_file)
            with self.assertRaises(gc.GateError):
                gc._load_json_file(str(link), "manifest")

            rc_overwrite = gc.main(["--init-manifest", str(real_file)])
            self.assertEqual(rc_overwrite, 1)
            self.assertEqual(real_file.read_text(encoding="utf-8"), "{}")


if __name__ == "__main__":
    unittest.main()
