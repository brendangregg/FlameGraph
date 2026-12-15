"""Coverage and malformed-input checks for the required Python receipt gate."""
import contextlib
import io
import os
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check_python_receipts.py"
SPEC = importlib.util.spec_from_file_location("check_python_receipts", str(SCRIPT))
receipts = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(receipts)


def _clean_environment():
    """The caller's environment without GITHUB_SHA, GITHUB_ACTIONS or GIT_*
    overrides (a Git hook sets GIT_DIR), so fixtures never reach another
    repository and CI variables never decide a local case."""
    return dict((key, value) for key, value in os.environ.items()
                if key not in ("GITHUB_SHA", "GITHUB_ACTIONS")
                and not key.upper().startswith("GIT_"))


class PythonReceiptsTest(unittest.TestCase):
    def setUp(self):
        environment = mock.patch.dict(os.environ, _clean_environment(), clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        tmp = tempfile.TemporaryDirectory(prefix="myflames-python-receipts-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.test_dir = self.root / "test"
        self.test_dir.mkdir()
        for name in ("test_a.py", "test_b.py", "_helper.py", "notes.txt"):
            (self.test_dir / name).write_text("", encoding="utf-8")
        self.result = self.root / "result.json"
        entry = {"status": "ok", "tests": 2, "failures": 0, "errors": 0,
                 "skipped": 0, "seconds": 0.01}
        self.receipt = {"version": 1, "exit": 0, "run_errors": [], "modules": {
            "test/test_a.py": dict(entry), "test/test_b.py": dict(entry)}}

    def run_cli(self, content):
        self.result.write_text(content, encoding="utf-8")
        return subprocess.run([sys.executable, str(SCRIPT), str(self.result), str(self.test_dir)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, timeout=10, env=_clean_environment())

    def test_complete(self):
        proc = self.run_cli(json.dumps(self.receipt))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("all 2 modules exactly once", proc.stdout)

    def test_one_module_missing(self):
        del self.receipt["modules"]["test/test_b.py"]
        proc = self.run_cli(json.dumps(self.receipt))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Missing modules: test/test_b.py", proc.stderr)

    def test_unknown_and_extra_entries_are_rejected(self):
        for name in ("test/test_unknown.py", "test/_helper.py", "other/test_a.py"):
            with self.subTest(name=name):
                changed = copy.deepcopy(self.receipt)
                changed["modules"][name] = dict(changed["modules"]["test/test_a.py"])
                proc = self.run_cli(json.dumps(changed))
                self.assertEqual(proc.returncode, 1)
                self.assertIn("Unexpected modules: " + name, proc.stderr)

    def test_bad_json_empty_and_malformed_files(self):
        for content in ("{", "", "null", "[]", "{}", '{"version": 1, "modules": []}'):
            with self.subTest(content=content):
                proc = self.run_cli(content)
                self.assertEqual(proc.returncode, 1)
                self.assertIn("Python receipt check failed:", proc.stderr)

    def test_unreadable_file_and_usage(self):
        for args, code in (([], 2), ([str(self.result)], 1)):
            proc = subprocess.run([sys.executable, str(SCRIPT)] + args,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  universal_newlines=True, timeout=10)
            self.assertEqual(proc.returncode, code)

    def test_unsuccessful_and_malformed_results(self):
        for key, value in (("exit", 1), ("exit", False), ("run_errors", ["interrupted"]),
                           ("run_errors", None)):
            changed = copy.deepcopy(self.receipt)
            changed[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                receipts.check_receipts(changed, self.test_dir)
        for field, value in (("status", "failed"), ("tests", "2"), ("errors", 1),
                             ("failures", -1), ("skipped", -1)):
            changed = copy.deepcopy(self.receipt)
            changed["modules"]["test/test_a.py"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                receipts.check_receipts(changed, self.test_dir)

    def test_a_module_skipped_in_setupclass_passes(self):
        # run_tests_parallel records a class-level skip as tests 0, skipped 1.
        self.receipt["modules"]["test/test_a.py"].update(tests=0, skipped=1)
        self.receipt["modules"]["test/test_b.py"].update(tests=1, skipped=3)
        self.assertEqual(receipts.check_receipts(self.receipt, self.test_dir), 2)

    def test_version_must_be_the_integer_one(self):
        for value in (True, 1.0, "1"):
            changed = copy.deepcopy(self.receipt)
            changed["version"] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                receipts.check_receipts(changed, self.test_dir)

    def test_modules_in_test_packages_are_expected_and_others_are_not(self):
        package = self.test_dir / "live"
        package.mkdir()
        (package / "__init__.py").write_text("", encoding="utf-8")
        (package / "test_nested.py").write_text("", encoding="utf-8")
        plain = self.test_dir / "fixtures"
        plain.mkdir()
        (plain / "test_not_discovered.py").write_text("", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Missing modules: test/live/test_nested.py"):
            receipts.check_receipts(self.receipt, self.test_dir)
        self.receipt["modules"]["test/live/test_nested.py"] = dict(self.receipt["modules"]["test/test_a.py"])
        self.assertEqual(receipts.check_receipts(self.receipt, self.test_dir), 3)

    def test_duplicate_module_is_rejected(self):
        content = json.dumps(self.receipt).replace('"test/test_b.py":', '"test/test_a.py":')
        proc = self.run_cli(content)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Duplicate receipt entry: test/test_a.py", proc.stderr)

    def test_empty_inventory_fails(self):
        empty_dir = self.root / "empty"
        empty_dir.mkdir()
        with self.assertRaisesRegex(ValueError, "contains no test modules"):
            receipts.check_receipts(self.receipt, empty_dir)


    def git(self, *args):
        # The ceiling keeps Git from finding a repository above the fixture.
        environment = dict(_clean_environment(), GIT_CEILING_DIRECTORIES=str(self.root.parent))
        return subprocess.check_output(["git"] + list(args), cwd=str(self.root), env=environment,
                                       stderr=subprocess.PIPE, timeout=10).decode().strip()

    def committed_fixture(self):
        for name in ("pkg/__init__.py", "pkg/test_nested.py",
                     "pkg/deeper/__init__.py", "pkg/deeper/test_deep.py",
                     "plain/test_ignored.py", "plain/pkg/__init__.py",
                     "plain/pkg/test_also_ignored.py"):
            path = self.test_dir / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("", encoding="utf-8")
        self.git("init")
        self.git("config", "user.name", "Receipt Test")
        self.git("config", "user.email", "receipt@example.com")
        self.git("config", "commit.gpgsign", "false")
        self.git("add", "test")
        self.git("commit", "-m", "test inventory")
        commit = self.git("rev-parse", "HEAD")
        self.receipt["commit"] = commit
        for name in ("test/pkg/test_nested.py", "test/pkg/deeper/test_deep.py"):
            self.receipt["modules"][name] = dict(self.receipt["modules"]["test/test_a.py"])
        return commit

    def test_commit_binding_and_committed_inventory(self):
        commit = self.committed_fixture()
        # Neither deletion of a test nor deletion of package markers shrinks coverage.
        (self.test_dir / "test_b.py").unlink()
        (self.test_dir / "pkg/__init__.py").unlink()
        with mock.patch.object(receipts, "ROOT", self.root):
            self.assertEqual(receipts.check_receipts(self.receipt, commit=commit), 4)
            for value in ("a" * 40, None):
                changed = copy.deepcopy(self.receipt)
                if value is None:
                    del changed["commit"]
                else:
                    changed["commit"] = value
                with self.subTest(value=value), self.assertRaisesRegex(ValueError, "commit does not match"):
                    receipts.check_receipts(changed, commit=commit)
            del self.receipt["modules"]["test/test_b.py"]
            with self.assertRaisesRegex(ValueError, "Missing modules: test/test_b.py"):
                receipts.check_receipts(self.receipt, commit=commit)

    def test_git_failure_is_closed(self):
        with mock.patch.object(receipts, "ROOT", self.root):
            with self.assertRaisesRegex(ValueError, "Cannot inventory committed tests"):
                receipts.check_receipts(self.receipt, commit="a" * 40)

    def test_actions_requires_valid_sha(self):
        for sha in (None, "", "short", "g" * 40, "a" * 40 + "\n"):
            env = {"GITHUB_ACTIONS": "true"}
            if sha is not None:
                env["GITHUB_SHA"] = sha
            with self.subTest(sha=sha), mock.patch.dict(os.environ, env, clear=True):
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(receipts.main([str(self.result)]), 1)
                self.assertIn("GITHUB_SHA", err.getvalue())

    def test_cli_commit_and_test_dir_usage(self):
        commit = self.committed_fixture()
        self.result.write_text(json.dumps(self.receipt), encoding="utf-8")
        with mock.patch.object(receipts, "ROOT", self.root), mock.patch.dict(
                os.environ, {"GITHUB_ACTIONS": "true", "GITHUB_SHA": commit}, clear=True):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(receipts.main([str(self.result)]), 0)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(receipts.main([str(self.result), str(self.test_dir)]), 2)

    def test_unreadable_file_reports_the_file_not_the_environment(self):
        missing = self.root / "absent.json"
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(receipts.main([str(missing), str(self.test_dir)]), 1)
        self.assertIn("absent.json", err.getvalue())
        self.assertNotIn("GITHUB_SHA", err.getvalue())

    def test_uppercase_or_short_commits_are_refused(self):
        commit = self.committed_fixture()
        with mock.patch.object(receipts, "ROOT", self.root):
            for value in (commit.upper(), commit[:12]):
                with self.subTest(value=value), self.assertRaisesRegex(ValueError, "lowercase hex SHA"):
                    receipts.check_receipts(self.receipt, commit=value)
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "GITHUB_SHA": commit.upper()}):
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(receipts.main([str(self.result)]), 1)
            self.assertIn("lowercase hex SHA", err.getvalue())

    def test_git_overrides_from_the_caller_are_ignored(self):
        commit = self.committed_fixture()
        other = tempfile.TemporaryDirectory(prefix="myflames-python-receipts-other-")
        self.addCleanup(other.cleanup)
        subprocess.check_output(["git", "init", "-q", other.name], env=_clean_environment(), timeout=10)
        with mock.patch.object(receipts, "ROOT", self.root), mock.patch.dict(
                os.environ, {"GIT_DIR": os.path.join(other.name, ".git"), "GIT_WORK_TREE": other.name}):
            self.assertEqual(receipts.check_receipts(self.receipt, commit=commit), 4)

    def test_symlinks_and_empty_trees_fail_closed(self):
        self.committed_fixture()
        # Stage the link through the index, so no symlink privilege is needed
        # (Windows without Developer Mode refuses os.symlink).
        blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=str(self.root),
                              input=b"test_a.py", stdout=subprocess.PIPE, check=True, timeout=10,
                              env=dict(_clean_environment(),
                                       GIT_CEILING_DIRECTORIES=str(self.root.parent))).stdout.decode().strip()
        self.git("update-index", "--add", "--cacheinfo", "120000,%s,test/test_link.py" % blob)
        self.git("commit", "-q", "-m", "symlink")
        with mock.patch.object(receipts, "ROOT", self.root):
            with self.assertRaisesRegex(ValueError, "non-regular entry: test/test_link.py"):
                receipts.check_receipts(self.receipt, commit=self.git("rev-parse", "HEAD"))
            # A submodule (gitlink, mode 160000) fails the same way.
            self.git("rm", "-q", "--cached", "test/test_link.py")
            self.git("update-index", "--add", "--cacheinfo",
                     "160000,%s,test/sub" % self.git("rev-parse", "HEAD"))
            self.git("commit", "-q", "-m", "gitlink")
            with self.assertRaisesRegex(ValueError, "non-regular entry: test/sub"):
                receipts.check_receipts(self.receipt, commit=self.git("rev-parse", "HEAD"))
            self.git("rm", "-q", "-r", "test")
            (self.root / "keep").write_text("", encoding="utf-8")
            self.git("add", "keep")
            self.git("commit", "-q", "-m", "no tests")
            with self.assertRaisesRegex(ValueError, "Committed test tree contains no test modules"):
                receipts.check_receipts(self.receipt, commit=self.git("rev-parse", "HEAD"))

    def test_names_unittest_discovery_skips_are_not_expected(self):
        # unittest's VALID_MODULE_NAME refuses these test_*.py names.
        for name in ("test_case.extra.py", "test_dash-x.py"):
            (self.test_dir / name).write_text("", encoding="utf-8")
        self.assertEqual(receipts.check_receipts(self.receipt, self.test_dir), 2)
        commit = self.committed_fixture()
        self.assertIn("test/test_case.extra.py", self.git("ls-files", "test"))
        with mock.patch.object(receipts, "ROOT", self.root):
            self.assertEqual(receipts.check_receipts(self.receipt, commit=commit), 4)

    def test_deeply_nested_receipt_fails_cleanly(self):
        proc = self.run_cli("[" * 200000 + "]" * 200000)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("nested too deeply", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_oversize_receipt_is_refused(self):
        proc = self.run_cli(" " * (receipts.MAX_RECEIPT_BYTES + 1))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("exceeds 16 MiB", proc.stderr)

    def test_hostile_names_and_keys_are_escaped(self):
        # Inventory names are valid module names, so hostile text can only
        # come from the receipt: an unexpected module or a duplicate key.
        name = "test/test_bad\n::error::x\r\x1b\u2028.py"
        self.receipt["modules"][name] = dict(self.receipt["modules"]["test/test_a.py"])
        unexpected = self.run_cli(json.dumps(self.receipt))
        self.assertIn("Unexpected modules:", unexpected.stderr)
        key = json.dumps("bad\n::error::x\r")
        duplicate = self.run_cli("{%s: 1, %s: 2}" % (key, key))
        self.assertIn("Duplicate receipt entry:", duplicate.stderr)
        self.assertEqual(receipts._safe("a\n::error::x\r\u2028"), "a\\n::error::x\\r\\u2028")
        for proc in (unexpected, duplicate):
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(len(proc.stderr.splitlines()), 1, repr(proc.stderr))
            self.assertIn(r"\n::error::x\r", proc.stderr)
            self.assertTrue(all(32 <= ord(ch) <= 126 for ch in proc.stderr.rstrip("\n")))
