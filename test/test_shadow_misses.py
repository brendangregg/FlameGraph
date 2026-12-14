"""Tests for scripts/shadow_misses.py."""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import shadow_misses  # noqa: E402


def _write_json(path: Path, payload: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _run_cli(args):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = shadow_misses.main(args)
    return code, stdout.getvalue(), stderr.getvalue()


class TestShadowMisses(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _base_selection(self, **overrides):
        data = {
            "version": 1,
            "base": "HEAD^1",
            "changed": ["myflames/locks.py"],
            "full_python": False,
            "full_suites": False,
            "python": [
                {"test": "test/test_locks.py", "reasons": ["direct"]},
            ],
            "suites": [
                {"suite": "locks.mjs", "reasons": ["impact"]},
            ],
            "live_suites": [],
            "notes": [],
            "estimate": {"python_seconds": 5.0, "suites_seconds": 20.0},
        }
        data.update(overrides)
        return data

    def test_no_failures(self):
        sel = _write_json(self.tmp / "selection.json", self._base_selection())
        py = _write_json(
            self.tmp / "py-results.json",
            {
                "version": 1,
                "exit": 0,
                "modules": {
                    "test/test_locks.py": {
                        "status": "ok",
                        "tests": 4,
                        "failures": 0,
                        "errors": 0,
                        "skipped": 0,
                        "seconds": 5.0,
                    },
                    "test/test_health.py": {
                        "status": "ok",
                        "tests": 3,
                        "failures": 0,
                        "errors": 0,
                        "skipped": 0,
                        "seconds": 15.0,
                    },
                },
            },
        )
        code, out, err = _run_cli(
            [
                "--selection",
                str(sel),
                "--python-results",
                str(py),
                "--github-annotations",
                "--strict",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertIn("| Python | 1 | 2 | 0 | 0 | 5.0s / 20.0s (25.0%) |", out)
        self.assertIn("No selection misses.", out)
        self.assertNotIn("::warning", out)

    def test_time_share_uses_this_runs_times_and_full_reads_100(self):
        py = _write_json(
            self.tmp / "py-results.json",
            {
                "version": 1,
                "exit": 0,
                "modules": {
                    "test/test_locks.py": {"status": "ok", "tests": 1, "failures": 0,
                                           "errors": 0, "skipped": 0, "seconds": 3.0},
                    "test/test_health.py": {"status": "ok", "tests": 1, "failures": 0,
                                            "errors": 0, "skipped": 0, "seconds": 9.0},
                },
            },
        )
        receipts = self.tmp / "receipts"
        receipts.mkdir()
        _write_json(
            receipts / "receipt-1.json",
            {"suites": [
                {"file": "locks.mjs", "status": "passed", "seconds": 2.0},
                {"file": "health.mjs", "status": "passed", "seconds": 6.0},
            ]},
        )
        # The estimate from another machine must not drive the share.
        full_sel = _write_json(
            self.tmp / "full.json",
            self._base_selection(full_python=True, python=[],
                                 estimate={"python_seconds": 1.0, "suites_seconds": 1.0}),
        )
        code, out, err = _run_cli(
            ["--selection", str(full_sel), "--python-results", str(py),
             "--suite-receipts", str(receipts)]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("| Python | full | 2 | 0 | 0 | 12.0s / 12.0s (100.0%) |", out)
        self.assertIn("| Suites | 1 | 2 | 0 | 0 | 2.0s / 8.0s (25.0%) |", out)

    def test_failure_inside_selection_is_not_a_miss(self):
        sel = _write_json(
            self.tmp / "selection.json",
            self._base_selection(estimate=None),
        )
        py = _write_json(
            self.tmp / "py-results.json",
            {
                "version": 1,
                "exit": 1,
                "modules": {
                    "test/test_locks.py": {
                        "status": "failed",
                        "tests": 4,
                        "failures": 1,
                        "errors": 0,
                        "skipped": 0,
                        "seconds": 4.2,
                    },
                    "test/test_health.py": {
                        "status": "ok",
                        "tests": 3,
                        "failures": 0,
                        "errors": 0,
                        "skipped": 0,
                        "seconds": 2.0,
                    },
                },
            },
        )
        code, out, err = _run_cli(
            [
                "--selection",
                str(sel),
                "--python-results",
                str(py),
                "--github-annotations",
                "--strict",
            ]
        )
        self.assertEqual(code, 0, err)
        # The share uses this run's own times: 4.2 s selected of 6.2 s recorded.
        self.assertIn("| Python | 1 | 2 | 1 | 0 | 4.2s / 6.2s (67.7%) |", out)
        self.assertIn("No selection misses.", out)
        self.assertNotIn("::warning", out)

    def test_failure_outside_selection_is_miss_and_strict_exits_one(self):
        sel = _write_json(self.tmp / "selection.json", self._base_selection())
        py = _write_json(
            self.tmp / "py-results.json",
            {
                "version": 1,
                "exit": 1,
                "modules": {
                    "test/test_locks.py": {
                        "status": "ok",
                        "tests": 4,
                        "failures": 0,
                        "errors": 0,
                        "skipped": 0,
                        "seconds": 5.0,
                    },
                    "test/test_health.py": {
                        "status": "error",
                        "tests": 3,
                        "failures": 0,
                        "errors": 1,
                        "skipped": 0,
                        "seconds": 15.0,
                    },
                },
            },
        )
        # Non-strict exits 0 even with a miss.
        code, out, err = _run_cli(
            [
                "--selection",
                str(sel),
                "--python-results",
                str(py),
                "--github-annotations",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("| Python | 1 | 2 | 1 | 1 | 5.0s / 20.0s (25.0%) |", out)
        self.assertIn("- `test/test_health.py`", out)
        self.assertIn("::warning title=Selection miss::test/test_health.py", out)

        # Strict mode exits 1 on a miss.
        code_strict, out_strict, err_strict = _run_cli(
            [
                "--selection",
                str(sel),
                "--python-results",
                str(py),
                "--github-annotations",
                "--strict",
            ]
        )
        self.assertEqual(code_strict, 1, err_strict)
        self.assertIn("::warning title=Selection miss::test/test_health.py", out_strict)

    def test_full_selection_is_never_a_miss(self):
        sel = _write_json(
            self.tmp / "selection.json",
            self._base_selection(full_python=True, full_suites=True, python=[], suites=[]),
        )
        py = _write_json(
            self.tmp / "py-results.json",
            {
                "version": 1,
                "exit": 1,
                "modules": {
                    "test/test_anything.py": {
                        "status": "timeout",
                        "tests": 0,
                        "failures": 0,
                        "errors": 0,
                        "skipped": 0,
                        "seconds": 60.0,
                    }
                },
            },
        )
        receipts_dir = self.tmp / "receipts"
        _write_json(
            receipts_dir / "shard-1.json",
            {
                "suites": [
                    {"file": "audit.mjs", "seconds": 40.0, "status": "failed", "attempts": 1}
                ]
            },
        )
        code, out, err = _run_cli(
            [
                "--selection",
                str(sel),
                "--python-results",
                str(py),
                "--suite-receipts",
                str(receipts_dir),
                "--github-annotations",
                "--strict",
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("| Python | full | 1 | 1 | 0 |", out)
        self.assertIn("| Suites | full | 1 | 1 | 0 |", out)
        self.assertIn("No selection misses.", out)
        self.assertNotIn("::warning", out)

    def test_two_shard_receipts_with_timed_out_suite(self):
        sel = _write_json(self.tmp / "selection.json", self._base_selection())
        receipts_dir = self.tmp / "receipts"
        # Nested subdirectories mirror actions/download-artifact layout.
        _write_json(
            receipts_dir / "workspace-suites-receipt-1" / "shard-1.json",
            {
                "suites": [
                    {"file": "locks.mjs", "seconds": 20.0, "status": "passed", "attempts": 1},
                    {"file": "retry-pass.mjs", "seconds": 30.0, "status": "passed", "attempts": 2},
                    {"file": "flaky-pass.mjs", "seconds": 10.0, "status": "flaky", "attempts": 2},
                ]
            },
        )
        _write_json(
            receipts_dir / "workspace-suites-receipt-2" / "shard-2.json",
            {
                "suites": [
                    {"file": "sessions.mjs", "seconds": 40.0, "status": "timed_out", "attempts": 2},
                ]
            },
        )
        code, out, err = _run_cli(
            [
                "--selection",
                str(sel),
                "--suite-receipts",
                str(receipts_dir),
                "--github-annotations",
                "--strict",
            ]
        )
        self.assertEqual(code, 1, err)
        self.assertIn("| Suites | 1 | 4 | 1 | 1 | 20.0s / 100.0s (20.0%) |", out)
        self.assertIn("- `sessions.mjs`", out)
        self.assertIn("::warning title=Selection miss::sessions.mjs", out)
        self.assertNotIn("retry-pass.mjs", out)
        self.assertNotIn("flaky-pass.mjs", out)

    def test_missing_results_file_exits_two(self):
        sel = _write_json(self.tmp / "selection.json", self._base_selection())
        code, out, err = _run_cli(
            [
                "--selection",
                str(sel),
                "--python-results",
                str(self.tmp / "does-not-exist.json"),
            ]
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("Cannot read python results file", err)

    def test_missing_selection_or_empty_receipts_exits_two(self):
        empty_dir = self.tmp / "empty-receipts"
        empty_dir.mkdir()
        sel = _write_json(self.tmp / "selection.json", self._base_selection())

        code1, _, err1 = _run_cli(
            ["--selection", str(self.tmp / "missing.json"), "--suite-receipts", str(empty_dir)]
        )
        self.assertEqual(code1, 2)
        self.assertIn("Cannot read selection file", err1)

        code2, _, err2 = _run_cli(
            ["--selection", str(sel), "--suite-receipts", str(empty_dir)]
        )
        self.assertEqual(code2, 2)
        self.assertIn("No receipt JSON files found", err2)

        code3, _, err3 = _run_cli(["--selection", str(sel)])
        self.assertEqual(code3, 2)
        self.assertIn("at least one of --python-results or --suite-receipts", err3)

    def test_name_sanitizing(self):
        dirty = "bad\n::error::injected\r\n:test:\n:name::::end"
        self.assertEqual(
            shadow_misses.sanitize_name(dirty),
            "baderrorinjected:testnameend",
        )

        sel = _write_json(self.tmp / "selection.json", self._base_selection())
        py = _write_json(
            self.tmp / "py-results.json",
            {
                "version": 1,
                "exit": 1,
                "modules": {
                    "test/bad\n::error::spoof.py": {
                        "status": "failed",
                        "tests": 1,
                        "failures": 1,
                        "errors": 0,
                        "skipped": 0,
                        "seconds": 1.0,
                    }
                },
            },
        )
        code, out, err = _run_cli(
            [
                "--selection",
                str(sel),
                "--python-results",
                str(py),
                "--github-annotations",
            ]
        )
        self.assertEqual(code, 0, err)
        annotation_lines = [line for line in out.splitlines() if line.startswith("::warning ")]
        self.assertEqual(
            annotation_lines,
            ["::warning title=Selection miss::test/baderrorspoof.py"],
        )
        self.assertNotIn("::error::", out)

    def test_run_errors_are_misses_on_partial_selection_only(self):
        partial_sel = _write_json(self.tmp / "partial.json", self._base_selection(estimate=None))
        full_sel = _write_json(
            self.tmp / "full.json",
            self._base_selection(full_python=True, python=[], estimate=None),
        )
        py = _write_json(
            self.tmp / "py-results.json",
            {
                "version": 1,
                "exit": 1,
                "modules": {
                    "test/test_locks.py": {
                        "status": "ok",
                        "tests": 4,
                        "failures": 0,
                        "errors": 0,
                        "skipped": 0,
                        "seconds": 5.0,
                    }
                },
                "run_errors": [
                    "inventory mismatch: test_x\n::error::spoof"
                ],
            },
        )

        code, out, err = _run_cli(
            [
                "--selection",
                str(partial_sel),
                "--python-results",
                str(py),
                "--github-annotations",
                "--strict",
            ]
        )
        self.assertEqual(code, 1, err)
        self.assertIn("| Python | 1 | 1 | 1 | 1 |", out)
        self.assertIn("**Selection misses (1):**", out)
        self.assertIn("- `run-level failure: inventory mismatch: test_xerrorspoof`", out)
        self.assertIn(
            "::warning title=Selection miss::run-level failure: inventory mismatch: test_xerrorspoof",
            out,
        )
        self.assertNotIn("::error::", out)

        code_full, out_full, err_full = _run_cli(
            [
                "--selection",
                str(full_sel),
                "--python-results",
                str(py),
                "--github-annotations",
                "--strict",
            ]
        )
        self.assertEqual(code_full, 0, err_full)
        self.assertIn("| Python | full | 1 | 1 | 0 |", out_full)
        self.assertIn("No selection misses.", out_full)
        self.assertIn(
            "run-level failure: inventory mismatch: test_xerrorspoof",
            out_full,
        )
        self.assertNotIn("::warning", out_full)

    def test_invalid_run_errors_exits_two(self):
        sel = _write_json(self.tmp / "selection.json", self._base_selection())
        py = _write_json(
            self.tmp / "bad-run-errors.json",
            {
                "version": 1,
                "exit": 1,
                "modules": {},
                "run_errors": [123],
            },
        )
        code, _, err = _run_cli(["--selection", str(sel), "--python-results", str(py)])
        self.assertEqual(code, 2)
        self.assertIn("run_errors", err)

    def test_run_errors_sanitize_workflow_commands(self):
        self.assertEqual(
            shadow_misses.sanitize_name("x ##[set-output name=a;]b"),
            "x # #[set-output name=a;]b",
        )
        self.assertNotIn("##[", shadow_misses.sanitize_name("###[nested"))
        self.assertNotIn("##[", shadow_misses.sanitize_name("#::#[split"))
        self.assertNotIn("::", shadow_misses.sanitize_name("#::#[split"))

        partial_sel = _write_json(self.tmp / "partial.json", self._base_selection(estimate=None))
        full_sel = _write_json(
            self.tmp / "full.json",
            self._base_selection(full_python=True, python=[], estimate=None),
        )
        py = _write_json(
            self.tmp / "py-results.json",
            {
                "version": 1,
                "exit": 1,
                "modules": {
                    "test/test_locks.py": {
                        "status": "ok",
                        "tests": 4,
                        "failures": 0,
                        "errors": 0,
                        "skipped": 0,
                        "seconds": 5.0,
                    }
                },
                "run_errors": [
                    "inventory mismatch: x ##[set-output name=a;]b",
                    "inventory mismatch: ::error::y",
                ],
            },
        )

        # Partial selection: stdout (with annotations) and step summary file.
        code, out, err = _run_cli(
            [
                "--selection",
                str(partial_sel),
                "--python-results",
                str(py),
                "--github-annotations",
                "--strict",
            ]
        )
        self.assertEqual(code, 1, err)
        self.assertNotIn("##[", out)

        summary_lines = [
            line for line in out.splitlines() if not line.startswith("::warning ")
        ]
        summary_file = self.tmp / "step-summary.md"
        summary_file.write_text("\n".join(summary_lines) + "\n", encoding="utf-8")
        summary_text = summary_file.read_text(encoding="utf-8")
        self.assertNotIn("##[", summary_text)
        self.assertNotIn("::", summary_text)
        self.assertIn(
            "- `run-level failure: inventory mismatch: x # #[set-output name=a;]b`",
            summary_text,
        )
        self.assertIn(
            "- `run-level failure: inventory mismatch: errory`",
            summary_text,
        )

        prefix = "::warning title=Selection miss::"
        annotation_lines = [
            line for line in out.splitlines() if line.startswith("::warning ")
        ]
        self.assertEqual(len(annotation_lines), 2)
        for line in annotation_lines:
            self.assertTrue(line.startswith(prefix), line)
            payload = line[len(prefix):]
            self.assertNotIn("##[", payload)
            self.assertNotIn("::", payload)

        # Plain stdout (without --github-annotations) has neither ##[ nor ::.
        code_plain, out_plain, err_plain = _run_cli(
            [
                "--selection",
                str(partial_sel),
                "--python-results",
                str(py),
            ]
        )
        self.assertEqual(code_plain, 0, err_plain)
        self.assertNotIn("##[", out_plain)
        self.assertNotIn("::", out_plain)

        # Full selection: run_errors still print sanitized in stdout / step summary.
        code_full, out_full, err_full = _run_cli(
            [
                "--selection",
                str(full_sel),
                "--python-results",
                str(py),
                "--github-annotations",
                "--strict",
            ]
        )
        self.assertEqual(code_full, 0, err_full)
        self.assertNotIn("##[", out_full)
        self.assertNotIn("::", out_full)
        self.assertIn(
            "run-level failure: inventory mismatch: x # #[set-output name=a;]b",
            out_full,
        )
        self.assertIn(
            "run-level failure: inventory mismatch: errory",
            out_full,
        )

        # Malformed input carrying workflow markers is sanitized on stderr too.
        bad_py = _write_json(
            self.tmp / "bad-status.json",
            {
                "version": 1,
                "exit": 1,
                "modules": {
                    "bad ##[set-output name=a;]b ::error::y": {"status": 123},
                },
            },
        )
        code_bad, _, err_bad = _run_cli(
            ["--selection", str(partial_sel), "--python-results", str(bad_py)]
        )
        self.assertEqual(code_bad, 2)
        self.assertNotIn("##[", err_bad)
        self.assertNotIn("::", err_bad)


if __name__ == "__main__":
    unittest.main()
