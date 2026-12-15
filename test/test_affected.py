"""Tests for scripts/affected.py and scripts/check_fast.sh selection wiring.

Builds isolated synthetic git repositories inside tempfile.TemporaryDirectory
and never reads or modifies the real repository or ~/.myflames.

Run:
  python3 -m unittest discover -s test -p "test_affected.py" -v
"""
import contextlib
import importlib.util
import io
import json
import os
import re
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO / "scripts"
AFFECTED_SCRIPT = SCRIPTS_DIR / "affected.py"
CHECK_FAST_SCRIPT = SCRIPTS_DIR / "check_fast.sh"
HAS_GIT = shutil.which("git") is not None


def _load_script(name):
    if str(SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_DIR))
    spec = importlib.util.spec_from_file_location(name, str(SCRIPTS_DIR / (name + ".py")))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


module_map = _load_script("module_map")
affected = _load_script("affected")


ALL_TESTS = [
    "test/test_core.py",
    "test/test_feat_a.py",
    "test/test_feat_a_extra.py",
    "test/test_feat_b.py",
    "test/test_feat_c.py",
    "test/test_feat_other.py",
    "test/test_kit.py",
    "test/test_platform.py",
    "test/test_shell.py",
    "test/test_tooling.py",
]

ALL_SUITES = [
    "feat-a.mjs",
    "feat-b.mjs",
    "feat-c.mjs",
    "feat-other.mjs",
    "shell.mjs",
    "tooling.mjs",
]

ALL_LIVE_SUITES = [
    "feat-a-live.mjs",
]


def _default_suites_manifest():
    return {
        "version": 1,
        "entries": {
            "feat-a.mjs": {"kind": "suite"},
            "feat-b.mjs": {"kind": "suite"},
            "feat-c.mjs": {"kind": "suite"},
            "feat-other.mjs": {"kind": "suite"},
            "shell.mjs": {"kind": "suite"},
            "tooling.mjs": {"kind": "suite"},
            "feat-a-live.mjs": {"kind": "live"},
            "common-helper.mjs": {"kind": "helper"},
            "seed-fixture.py": {"kind": "fixture"},
            "gen-data.mjs": {"kind": "generator"},
        },
    }


def _default_modules_map():
    return {
        "version": 1,
        "layers": list(module_map.LAYERS),
        "rules": {
            "full_run": ["pyproject.toml", "scripts/modules.json"],
            "no_tests": ["docs/*", "*.md"],
        },
        "modules": {
            "core": {
                "layer": "core",
                "description": "Core utilities",
                "python": ["myflames/__init__.py", "myflames/core_util.py"],
                "workspace": [],
                "scripts": [],
                "tests": ["test/test_core.py"],
                "suites": [],
            },
            "kit": {
                "layer": "platform",
                "description": "Shared UI kit",
                "python": [],
                "workspace": ["apps/workspace/src/KitButton.tsx"],
                "scripts": [],
                "tests": ["test/test_kit.py"],
                "suites": ["shell.mjs"],
            },
            "platform": {
                "layer": "platform",
                "description": "Platform connection helpers",
                "python": ["myflames/plat_conn.py"],
                "workspace": [],
                "scripts": [],
                "tests": ["test/test_platform.py"],
                "suites": [],
            },
            "feat-a": {
                "layer": "feature",
                "description": "Feature A",
                "depends": [],
                "python": ["myflames/feat_a.py", "myflames/feat_a_extra.py"],
                "workspace": ["apps/workspace/src/FeatAView.tsx"],
                "scripts": [],
                "tests": ["test/test_feat_a*.py"],
                "suites": ["feat-a.mjs", "feat-a-live.mjs"],
            },
            "feat-b": {
                "layer": "feature",
                "description": "Feature B depends on A",
                "depends": ["feat-a"],
                "python": ["myflames/feat_b.py"],
                "workspace": ["apps/workspace/src/FeatBView.tsx"],
                "scripts": [],
                "tests": ["test/test_feat_b.py"],
                "suites": ["feat-b.mjs"],
            },
            "feat-c": {
                "layer": "feature",
                "description": "Feature C depends on B (transitive on A)",
                "depends": ["feat-b"],
                "python": ["myflames/feat_c.py"],
                "workspace": [],
                "scripts": [],
                "tests": ["test/test_feat_c.py"],
                "suites": ["feat-c.mjs"],
            },
            "feat-other": {
                "layer": "feature",
                "description": "Unrelated feature",
                "depends": [],
                "python": ["myflames/feat_other.py"],
                "workspace": [],
                "scripts": [],
                "tests": ["test/test_feat_other.py"],
                "suites": ["feat-other.mjs"],
            },
            "shell": {
                "layer": "shell",
                "description": "Workspace shell",
                "python": ["myflames/shell_ui.py"],
                "workspace": ["apps/workspace/src/ShellApp.tsx"],
                "scripts": [],
                "tests": ["test/test_shell.py"],
                "suites": ["shell.mjs"],
            },
            "release-tooling": {
                "layer": "tooling",
                "description": "Release scripts",
                "python": [],
                "workspace": [],
                "scripts": ["scripts/release_tool.py"],
                "tests": ["test/test_tooling.py"],
                "suites": ["tooling.mjs"],
            },
        },
    }


def _populate_synthetic_repo(root):
    """Write a small valid synthetic repository layout under *root*."""
    def write(relpath, content):
        path = root / relpath
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    write("docs/guide.md", "# Guide\n")
    write("README.md", "# Readme\n")
    write("pyproject.toml", "[project]\nname = 'synthetic'\n")
    write("myflames/__init__.py", "")
    write("myflames/core_util.py", "VALUE = 1\n")
    write("myflames/plat_conn.py", "CONN = 1\n")
    write("myflames/feat_a.py", "A = 1\n")
    write("myflames/feat_a_extra.py", "A2 = 2\n")
    write("myflames/feat_b.py", "B = 1\n")
    write("myflames/feat_c.py", "C = 1\n")
    write("myflames/feat_other.py", "OTHER = 1\n")
    write("myflames/shell_ui.py", "UI = 1\n")
    write("apps/workspace/src/KitButton.tsx", "export const KitButton = () => null;\n")
    write("apps/workspace/src/FeatAView.tsx", "export const FeatAView = () => null;\n")
    write("apps/workspace/src/FeatBView.tsx", "export const FeatBView = () => null;\n")
    write("apps/workspace/src/ShellApp.tsx", "export const ShellApp = () => null;\n")
    write("scripts/release_tool.py", "RELEASE = 1\n")

    for test_rel in ALL_TESTS:
        write(test_rel, "import unittest\n")

    for name in _default_suites_manifest()["entries"]:
        write("apps/workspace/test/" + name, "// test file\n")

    write(
        "scripts/workspace-suites.json",
        json.dumps(_default_suites_manifest(), indent=2) + "\n",
    )
    write(
        "scripts/modules.json",
        json.dumps(_default_modules_map(), indent=2) + "\n",
    )


class _RepoMixin(object):
    """Shared file and CLI helpers for synthetic repository tests."""

    def write(self, relpath, content):
        path = self.root / relpath
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def write_json(self, relpath, data):
        return self.write(relpath, json.dumps(data, indent=2, ensure_ascii=False) + "\n")

    def run_affected(self, *args):
        """Invoke affected.main with --root self.root, returning (rc, stdout, stderr)."""
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = affected.main(["--root", str(self.root)] + list(args))
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
        return code, out.getvalue(), err.getvalue()

    def run_json(self, *args):
        """Invoke affected.main with --json-out and return (rc, payload, stdout, stderr)."""
        json_out = self.out_dir / "report.json"
        if json_out.exists():
            json_out.unlink()
        rc, out, err = self.run_affected("--json-out", str(json_out), *args)
        payload = json.loads(json_out.read_text(encoding="utf-8")) if json_out.exists() else None
        return rc, payload, out, err


class AffectedSafetySuiteTests(unittest.TestCase):
    """Safety coverage must not depend on the changed front-end file's owner."""

    def _select_real(self, changed):
        return affected.select_affected(
            REPO, module_map.load(REPO), [changed], affected._load_suite_manifest(REPO))

    def test_receipt_checker_changes_select_all_tests_and_suites(self):
        manifest = affected._load_suite_manifest(REPO)
        all_tests = module_map.discover_test_files(REPO)
        all_suites = sorted(name for name, kind in manifest.items() if kind == "suite")
        live_suites = sorted(name for name, kind in manifest.items() if kind == "live")
        mmap = module_map.load(REPO)
        for changed in ("scripts/check_python_receipts.py", "scripts/check_workspace_receipts.mjs"):
            with self.subTest(changed=changed):
                # Listed in rules.full_run itself, not full only because unmapped.
                self.assertTrue(affected._first_matching_glob(changed, mmap.full_run), changed)
                data = self._select_real(changed)
                self.assertTrue(data["full_python"])
                self.assertTrue(data["full_suites"])
                self.assertEqual([entry["test"] for entry in data["python"]], all_tests)
                self.assertEqual([entry["suite"] for entry in data["suites"]], all_suites)
                self.assertEqual(data["live_suites"], live_suites)

    def test_required_workflow_scripts_have_full_run_rules(self):
        mmap = module_map.load(REPO)
        required = set()
        for workflow in ("test.yml", "workspace.yml"):
            text = (REPO / ".github/workflows" / workflow).read_text(encoding="utf-8") + "\n"
            # Steps have six spaces in these workflows. Limit extraction to
            # run values, including block continuations, and ignore soft gates.
            for step in re.split(r"(?m)^      - ", text)[1:]:
                if re.search(r"(?m)^        continue-on-error:\s*true\s*$", step):
                    continue
                run = re.search(r"(?m)^(?:        )?run:\s*([^\n]*)(?:\n((?:          [^\n]*\n|\n)*))?", step)
                if run:
                    required.update(re.findall(r"scripts/[A-Za-z0-9_./-]*[A-Za-z0-9_]", run.group(0)))
        self.assertTrue({"scripts/check_python_receipts.py", "scripts/check_workspace_receipts.mjs",
                         "scripts/module_graph.py"}.issubset(required), required)
        for script in sorted(required):
            with self.subTest(script=script):
                self.assertTrue(affected._first_matching_glob(script, mmap.full_run),
                                "Required workflow script lacks full_run coverage: " + script)

    def test_connections_grid_selects_every_real_manifest_safety_suite(self):
        manifest = json.loads((REPO / "scripts/workspace-suites.json").read_text(encoding="utf-8"))
        safety = {name for name, entry in manifest["entries"].items()
                  if entry.get("kind") == "suite" and entry.get("safety")}
        self.assertTrue(safety)
        # Explicitly retain the eight omissions reported by security gate F3.
        omissions = {name + ".mjs" for name in (
            "iframe-attributes-unit", "auth", "safe-frames", "report-teach-abuse",
            "decline-review-token-unit", "extensions", "instruments", "villagesql-identity-unit")}
        self.assertTrue(omissions <= safety, omissions - safety)
        for changed in ("apps/workspace/src/ConnectionsGrid.tsx", "apps/workspace/index.html"):
            with self.subTest(changed=changed):
                data = self._select_real(changed)
                by_suite = {entry["suite"]: entry["reasons"] for entry in data["suites"]}
                self.assertTrue(safety <= set(by_suite), safety - set(by_suite))
                for suite in sorted(safety):
                    self.assertIn("safety suite (front-end change: %s)" % changed, by_suite[suite])
                if changed.endswith("ConnectionsGrid.tsx"):
                    self.assertFalse(data["full_suites"])
                    self.assertTrue(any(not reason.startswith("safety suite (")
                                        for reasons in by_suite.values() for reason in reasons))

    def test_safety_rule_normalizes_windows_and_dot_slash_paths(self):
        manifest = json.loads((REPO / "scripts/workspace-suites.json").read_text(encoding="utf-8"))
        safety = {name for name, entry in manifest["entries"].items()
                  if entry.get("kind") == "suite" and entry.get("safety")}
        for changed, shown in (("apps\\workspace\\src\\ConnectionsGrid.tsx", "apps/workspace/src/ConnectionsGrid.tsx"),
                               ("./apps/workspace/index.html", "apps/workspace/index.html")):
            with self.subTest(changed=changed):
                by_suite = {entry["suite"]: entry["reasons"] for entry in self._select_real(changed)["suites"]}
                self.assertTrue(safety <= set(by_suite), safety - set(by_suite))
                for suite in sorted(safety):
                    self.assertIn("safety suite (front-end change: %s)" % shown, by_suite[suite])
                    if shown.endswith(".tsx"):
                        # Other rules' reasons come first, the safety reason last
                        # (a full run adds its reason to every suite afterwards).
                        self.assertEqual(by_suite[suite][-1], "safety suite (front-end change: %s)" % shown)

    def test_python_feature_change_does_not_apply_front_end_safety_rule(self):
        data = self._select_real("myflames/locks.py")
        self.assertFalse(data["full_suites"])
        self.assertFalse(any(reason.startswith("safety suite (")
                             for entry in data["suites"] for reason in entry["reasons"]))


@unittest.skipUnless(HAS_GIT, "git is not available")
class AffectedGitSelectionTests(_RepoMixin, unittest.TestCase):
    """Tests exercising scripts/affected.py against real temporary git repos."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory(prefix="myflames-affected-git-")
        self.addCleanup(self._tmpdir.cleanup)
        base_tmp = Path(self._tmpdir.name)
        self.root = base_tmp / "repo"
        self.root.mkdir()
        self.out_dir = base_tmp / "out"
        self.out_dir.mkdir()

        _populate_synthetic_repo(self.root)
        self.git("init")
        self.git("checkout", "-B", "master")
        self.git("config", "user.name", "Test Author")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "commit.gpgsign", "false")
        self.git("add", "-A")
        self.git("commit", "-m", "base")
        self.git("checkout", "-b", "feature-branch")

    def git(self, *args):
        env = dict(os.environ)
        env["GIT_TERMINAL_PROMPT"] = "0"
        proc = subprocess.run(
            ["git"] + list(args),
            cwd=str(self.root),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        if proc.returncode != 0:
            self.fail(
                "git %s failed (exit %d):\nstdout: %s\nstderr: %s"
                % (" ".join(args), proc.returncode, proc.stdout, proc.stderr)
            )
        return proc.stdout

    def commit_all(self, message="change"):
        self.git("add", "-A")
        self.git("commit", "-m", message)

    def test_docs_only_change(self):
        self.write("docs/guide.md", "# Updated guide\n")
        self.commit_all("docs")
        rc, data, out, err = self.run_json()
        self.assertEqual(rc, 0, err)
        self.assertEqual(data["changed"], ["docs/guide.md"])
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(data["python"], [])
        self.assertEqual(data["suites"], [])
        self.assertEqual(data["live_suites"], [])
        self.assertTrue(any("docs only" in n for n in data["notes"]), data["notes"])
        self.assertTrue(any("no impact map" in n for n in data["notes"]), data["notes"])
        self.assertIn("docs only", out)

    def test_full_run_glob(self):
        self.write("pyproject.toml", "[project]\nname = 'changed'\n")
        self.commit_all("pyproject")
        rc, data, out, err = self.run_json()
        self.assertEqual(rc, 0, err)
        self.assertTrue(data["full_python"])
        self.assertTrue(data["full_suites"])
        self.assertEqual([e["test"] for e in data["python"]], ALL_TESTS)
        self.assertEqual([e["suite"] for e in data["suites"]], ALL_SUITES)
        self.assertEqual(data["live_suites"], ALL_LIVE_SUITES)
        self.assertTrue(
            all("pyproject.toml" in " ".join(e["reasons"]) for e in data["python"])
        )
        self.assertIn("full_run: pyproject.toml", out)

    def test_changed_python_test(self):
        self.write("test/test_feat_other.py", "import unittest\n# edited\n")
        self.commit_all("test edit")
        rc, data, _, err = self.run_json()
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual([e["test"] for e in data["python"]], ["test/test_feat_other.py"])
        self.assertEqual(data["suites"], [])

    def test_workspace_test_suite_helper_live_and_unknown(self):
        # Suite entry selects only that suite.
        self.write("apps/workspace/test/feat-other.mjs", "// modified\n")
        rc, data, _, err = self.run_json()
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(data["python"], [])
        self.assertEqual([e["suite"] for e in data["suites"]], ["feat-other.mjs"])
        self.assertEqual(data["live_suites"], [])

        # Live entry selects into live_suites only (never suites-out).
        self.git("checkout", "--", "apps/workspace/test/feat-other.mjs")
        self.write("apps/workspace/test/feat-a-live.mjs", "// modified live\n")
        suites_out = self.out_dir / "live_suites.txt"
        rc, data, _, err = self.run_json("--suites-out", str(suites_out))
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(data["suites"], [])
        self.assertEqual(data["live_suites"], ["feat-a-live.mjs"])
        self.assertEqual(suites_out.read_text(encoding="utf-8"), "")

        # Helper, fixture, and generator entries trigger full suites only (not full Python).
        self.git("checkout", "--", "apps/workspace/test/feat-a-live.mjs")
        for non_suite in ("common-helper.mjs", "seed-fixture.py", "gen-data.mjs"):
            rel = "apps/workspace/test/" + non_suite
            self.write(rel, "// non-suite changed\n")
            rc, data, _, err = self.run_json()
            self.assertEqual(rc, 0, err)
            self.assertFalse(data["full_python"], non_suite)
            self.assertTrue(data["full_suites"], non_suite)
            self.assertEqual(data["python"], [], non_suite)
            self.assertEqual([e["suite"] for e in data["suites"]], ALL_SUITES, non_suite)
            self.git("checkout", "--", rel)

        # Unknown (unlisted) file under apps/workspace/test triggers full suites only.
        self.write("apps/workspace/test/unlisted-new.mjs", "// brand new\n")
        rc, data, _, err = self.run_json()
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertTrue(data["full_suites"])
        self.assertEqual(data["python"], [])
        self.assertEqual([e["suite"] for e in data["suites"]], ALL_SUITES)

    def test_core_python_without_and_with_impact_map(self):
        self.write("myflames/core_util.py", "VALUE = 2\n")
        self.commit_all("core edit")

        # Without impact map: full Python and full suites, plus static note.
        rc, data_static, out_static, err = self.run_json()
        self.assertEqual(rc, 0, err)
        self.assertTrue(data_static["full_python"])
        self.assertTrue(data_static["full_suites"])
        self.assertEqual([e["test"] for e in data_static["python"]], ALL_TESTS)
        self.assertEqual([e["suite"] for e in data_static["suites"]], ALL_SUITES)
        self.assertIn("no impact map", out_static)

        # With an empty python section in the impact map: every test lacks an
        # impact record so all Python tests are still selected (not narrowed);
        # recorded unrelated suites (feat-c.mjs) are excluded while unrecorded
        # suites are kept with reason 'no impact record'.
        impact_path = self.out_dir / "impact.json"
        impact_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "commit": "abc123",
                    "generated": "2026-12-14T16:00:00Z",
                    "python": {},
                    "suites": {
                        "feat-b.mjs": ["myflames/core_util.py"],
                        "feat-a-live.mjs": ["myflames/core_util.py"],
                        "feat-c.mjs": ["myflames/feat_c.py"],
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        rc, data_impact, _, err = self.run_json("--impact", str(impact_path))
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_impact["full_python"])
        self.assertFalse(data_impact["narrowed"])
        self.assertFalse(data_impact["full_suites"])
        self.assertEqual([e["test"] for e in data_impact["python"]], ALL_TESTS)
        self.assertEqual(
            [e["suite"] for e in data_impact["suites"]],
            ["feat-a.mjs", "feat-b.mjs", "feat-other.mjs", "shell.mjs", "tooling.mjs"],
        )
        by_suite = dict((e["suite"], e["reasons"]) for e in data_impact["suites"])
        self.assertTrue(any("executed myflames/core_util.py" in r for r in by_suite["feat-b.mjs"]))
        self.assertTrue(any("no impact record" in r for r in by_suite["feat-a.mjs"]))
        self.assertEqual(data_impact["live_suites"], ["feat-a-live.mjs"])
        self.assertEqual(data_impact["notes"], [])

    def test_platform_python_without_and_with_impact_map(self):
        self.write("myflames/plat_conn.py", "CONN = 2\n")
        rc, data_static, _, err = self.run_json()
        self.assertEqual(rc, 0, err)
        self.assertTrue(data_static["full_python"])
        self.assertFalse(data_static["narrowed"])
        self.assertTrue(data_static["full_suites"])

        impact_path = self.out_dir / "plat_impact.json"
        impact_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "commit": None,
                    "generated": "2026-12-14T16:00:00Z",
                    "python": {},
                    "suites": {
                        "feat-a.mjs": [],
                        "feat-b.mjs": [],
                        "feat-c.mjs": [],
                        "feat-other.mjs": [],
                        "shell.mjs": ["myflames/plat_conn.py"],
                        "tooling.mjs": [],
                        "feat-a-live.mjs": [],
                    },
                }
            ),
            encoding="utf-8",
        )
        rc, data_impact, _, err = self.run_json("--impact", str(impact_path))
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_impact["full_python"])
        self.assertFalse(data_impact["narrowed"])
        self.assertFalse(data_impact["full_suites"])
        self.assertEqual([e["test"] for e in data_impact["python"]], ALL_TESTS)
        self.assertEqual([e["suite"] for e in data_impact["suites"]], ["shell.mjs"])

    def test_shell_python_file(self):
        self.write("myflames/shell_ui.py", "UI = 2\n")
        self.commit_all("shell py")
        rc, data, _, err = self.run_json()
        self.assertEqual(rc, 0, err)
        self.assertTrue(data["full_python"])
        self.assertTrue(data["full_suites"])
        self.assertEqual([e["test"] for e in data["python"]], ALL_TESTS)
        self.assertEqual([e["suite"] for e in data["suites"]], ALL_SUITES)

    def test_kit_workspace_file(self):
        self.write("apps/workspace/src/KitButton.tsx", "export const KitButton = () => <button />;\n")
        self.commit_all("kit ws")
        rc, data, _, err = self.run_json()
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertTrue(data["full_suites"])
        self.assertEqual([e["test"] for e in data["python"]], ["test/test_kit.py"])
        self.assertEqual([e["suite"] for e in data["suites"]], ALL_SUITES)

    def test_shell_workspace_file(self):
        self.write("apps/workspace/src/ShellApp.tsx", "export const ShellApp = () => <div />;\n")
        rc, data, _, err = self.run_json()
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertTrue(data["full_suites"])
        self.assertEqual([e["test"] for e in data["python"]], ["test/test_shell.py"])
        self.assertEqual([e["suite"] for e in data["suites"]], ALL_SUITES)

    def test_feature_python_with_dependents_and_third_module_impact(self):
        self.write("myflames/feat_a.py", "A = 99\n")
        self.commit_all("feat-a py")
        impact_path = self.out_dir / "feat_impact.json"
        py_records = dict((t, []) for t in ALL_TESTS)
        py_records["test/test_feat_other.py"] = ["myflames/feat_a.py"]
        py_records["test/test_deleted_stale.py"] = ["myflames/feat_a.py"]
        suite_records = dict((s, []) for s in ALL_SUITES + ALL_LIVE_SUITES)
        suite_records["feat-other.mjs"] = ["myflames/feat_a.py"]
        suite_records["removed-suite.mjs"] = ["myflames/feat_a.py"]
        impact_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "commit": "deadbeef",
                    "generated": "2026-12-14T16:00:00Z",
                    "python": py_records,
                    "suites": suite_records,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        rc, data, _, err = self.run_json("--impact", str(impact_path))
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(
            [e["test"] for e in data["python"]],
            [
                "test/test_feat_a.py",
                "test/test_feat_a_extra.py",
                "test/test_feat_b.py",
                "test/test_feat_c.py",
                "test/test_feat_other.py",
            ],
        )
        self.assertEqual(
            [e["suite"] for e in data["suites"]],
            ["feat-a.mjs", "feat-b.mjs", "feat-c.mjs", "feat-other.mjs"],
        )
        self.assertEqual(data["live_suites"], ["feat-a-live.mjs"])
        by_test = dict((e["test"], e["reasons"]) for e in data["python"])
        self.assertTrue(any("impact" in r for r in by_test["test/test_feat_other.py"]))
        self.assertTrue(any("dependent feat-b" in r for r in by_test["test/test_feat_b.py"]))
        self.assertTrue(any("dependent feat-c" in r for r in by_test["test/test_feat_c.py"]))

    def test_feature_workspace_file(self):
        self.write("apps/workspace/src/FeatAView.tsx", "export const FeatAView = () => <span />;\n")
        self.commit_all("feat-a ws")
        rc, data, _, err = self.run_json()
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(data["python"], [])
        self.assertEqual(
            [e["suite"] for e in data["suites"]],
            ["feat-a.mjs", "feat-b.mjs", "feat-c.mjs"],
        )
        self.assertEqual(data["live_suites"], ["feat-a-live.mjs"])

    def test_tooling_file(self):
        self.write("scripts/release_tool.py", "RELEASE = 2\n")
        self.commit_all("tooling edit")
        rc, data, _, err = self.run_json()
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual([e["test"] for e in data["python"]], ["test/test_tooling.py"])
        self.assertEqual([e["suite"] for e in data["suites"]], ["tooling.mjs"])

    def test_unmapped_file(self):
        self.write("scripts/brand_new_unmapped.py", "X = 1\n")
        self.commit_all("unmapped")
        rc, data, _, err = self.run_json()
        self.assertEqual(rc, 0, err)
        self.assertTrue(data["full_python"])
        self.assertTrue(data["full_suites"])
        self.assertEqual([e["test"] for e in data["python"]], ALL_TESTS)
        self.assertEqual([e["suite"] for e in data["suites"]], ALL_SUITES)
        self.assertTrue(
            all("unmapped" in " ".join(e["reasons"]) for e in data["python"])
        )

    def test_deleted_source_file_and_deleted_test(self):
        # Deleted feature source file still routes through its owner module.
        (self.root / "myflames/feat_a_extra.py").unlink()
        self.commit_all("delete source")
        rc, data, _, err = self.run_json()
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(
            [e["test"] for e in data["python"]],
            [
                "test/test_feat_a.py",
                "test/test_feat_a_extra.py",
                "test/test_feat_b.py",
                "test/test_feat_c.py",
            ],
        )
        self.assertEqual(
            [e["suite"] for e in data["suites"]],
            ["feat-a.mjs", "feat-b.mjs", "feat-c.mjs"],
        )

        # Reset and test a deleted test file: not selected, and does NOT become unmapped.
        self.git("reset", "--hard", "master")
        (self.root / "test/test_feat_a_extra.py").unlink()
        self.commit_all("delete test")
        rc, data, _, err = self.run_json()
        self.assertEqual(rc, 0, err)
        self.assertEqual(data["changed"], ["test/test_feat_a_extra.py"])
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(data["python"], [])
        self.assertEqual(data["suites"], [])

    def test_reasons_accumulate_across_multiple_changed_files(self):
        self.write("myflames/feat_a.py", "A = 2\n")
        self.write("test/test_feat_a.py", "import unittest\n# modified\n")
        self.git("add", "myflames/feat_a.py")
        # Leave test/test_feat_a.py unstaged to also exercise staged + unstaged union.
        rc, data, _, err = self.run_json()
        self.assertEqual(rc, 0, err)
        by_test = dict((e["test"], e["reasons"]) for e in data["python"])
        reasons = by_test["test/test_feat_a.py"]
        self.assertEqual(len(reasons), 2, reasons)
        self.assertTrue(any("myflames/feat_a.py" in r for r in reasons))
        self.assertTrue(any("test/test_feat_a.py" in r for r in reasons))

    def test_outputs_and_full_selection_expansion(self):
        self.write("pyproject.toml", "[project]\nname = 'full'\n")
        self.commit_all("full run")

        py_out = self.out_dir / "python.txt"
        suites_out = self.out_dir / "suites.txt"
        json_out = self.out_dir / "out.json"
        gh_out = self.out_dir / "github_output.txt"
        gh_out.write_text("existing_key=keep\n", encoding="utf-8")

        rc, out, err = self.run_affected(
            "--python-out", str(py_out),
            "--suites-out", str(suites_out),
            "--json-out", str(json_out),
            "--github-output", str(gh_out),
        )
        self.assertEqual(rc, 0, err)

        self.assertEqual(py_out.read_text(encoding="utf-8").splitlines(), ALL_TESTS)
        # Live entries are NEVER listed in --suites-out.
        suites_lines = suites_out.read_text(encoding="utf-8").splitlines()
        self.assertEqual(suites_lines, ALL_SUITES)
        for live_name in ALL_LIVE_SUITES:
            self.assertNotIn(live_name, suites_lines)

        payload = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertEqual(
            set(payload.keys()),
            {
                "version",
                "base",
                "changed",
                "full_python",
                "full_suites",
                "narrowed",
                "python",
                "suites",
                "live_suites",
                "notes",
                "estimate",
            },
        )
        self.assertEqual(payload["version"], 1)
        self.assertTrue(isinstance(payload["base"], str) and len(payload["base"]) >= 7)
        self.assertTrue(payload["full_python"])
        self.assertTrue(payload["full_suites"])
        self.assertFalse(payload["narrowed"])
        self.assertEqual(payload["live_suites"], ALL_LIVE_SUITES)
        self.assertIsNone(payload["estimate"])

        gh_lines = gh_out.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            gh_lines,
            [
                "existing_key=keep",
                "python_count=%d" % len(ALL_TESTS),
                "suites_count=%d" % len(ALL_SUITES),
                "full_python=true",
                "full_suites=true",
            ],
        )
        self.assertIn("Total:", out)

    def test_check_fast_selection_call_with_args_git_and_impact(self):
        # Copy scripts into the synthetic repo with a stub run-tests.sh that
        # only records what check_fast.sh selected and passed to --only-from.
        shutil.copy2(str(SCRIPTS_DIR / "module_map.py"), str(self.root / "scripts/module_map.py"))
        shutil.copy2(str(AFFECTED_SCRIPT), str(self.root / "scripts/affected.py"))
        shutil.copy2(str(CHECK_FAST_SCRIPT), str(self.root / "scripts/check_fast.sh"))

        recorded = self.out_dir / "run_tests_selected.txt"
        stub = self.root / "run-tests.sh"
        stub.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" != \"--only-from\" ]; then echo \"bad args: $*\" >&2; exit 9; fi\n"
            "cp \"$2\" \"%s\"\n"
            "exit 0\n" % str(recorded),
            encoding="utf-8",
        )
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)

        def run_check_fast(*args, impact=None):
            env = dict(os.environ)
            env.pop("MYFLAMES_CHECK_FAST_ACTIVE", None)
            env.pop("MYFLAMES_LIVE_DOCKER", None)
            if impact is None:
                env.pop("MYFLAMES_CHECK_FAST_IMPACT", None)
            else:
                env["MYFLAMES_CHECK_FAST_IMPACT"] = impact
            return subprocess.run(
                ["/bin/sh", "scripts/check_fast.sh"] + list(args),
                cwd=str(self.root),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                universal_newlines=True,
                timeout=60,
            )

        # 1) Explicit file arguments -> --files-from path.
        proc = run_check_fast("myflames/feat_b.py", impact="none")
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("python-tests selection: 2 modules (partial)", proc.stdout)
        self.assertIn("PASS python-tests (2 modules)", proc.stdout)
        self.assertEqual(
            recorded.read_text(encoding="utf-8").splitlines(),
            ["test/test_feat_b.py", "test/test_feat_c.py"],
        )

        # 2) local/test_impact.json is automatically passed when present.
        recorded.unlink()
        py_records = dict((t, []) for t in ALL_TESTS)
        py_records["test/test_feat_other.py"] = ["myflames/feat_b.py"]
        self.write_json(
            "local/test_impact.json",
            {
                "version": 1,
                "commit": "abc",
                "generated": "2026-12-14T16:00:00Z",
                "python": py_records,
                "suites": dict((s, []) for s in ALL_SUITES + ALL_LIVE_SUITES),
            },
        )
        proc = run_check_fast("myflames/feat_b.py")
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("python-tests selection: 3 modules (partial)", proc.stdout)
        self.assertIn("PASS python-tests (3 modules)", proc.stdout)
        self.assertEqual(
            recorded.read_text(encoding="utf-8").splitlines(),
            ["test/test_feat_b.py", "test/test_feat_c.py", "test/test_feat_other.py"],
        )

        # 3) Docs-only argument selects 0 tests and never calls run-tests.sh.
        recorded.unlink()
        proc = run_check_fast("docs/guide.md", impact="none")
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("python-tests selection: 0 modules (partial)", proc.stdout)
        self.assertIn("PASS python-tests (no test modules to run)", proc.stdout)
        self.assertFalse(recorded.exists())

        # 4) Default git change set (no args) uses affected.py without --files-from.
        (self.root / "local/test_impact.json").unlink()
        self.commit_all("add harness scripts to base")
        self.git("branch", "-f", "master", "HEAD")
        self.write("myflames/feat_b.py", "B = 999\n")
        proc = run_check_fast(impact="none")
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("python-tests selection: 2 modules (partial)", proc.stdout)
        self.assertIn("PASS python-tests (2 modules)", proc.stdout)
        self.assertEqual(
            recorded.read_text(encoding="utf-8").splitlines(),
            ["test/test_feat_b.py", "test/test_feat_c.py"],
        )

        # 5) A full selection prints '(full)' and a NOTE, and runs only the
        #    name-matched modules (none for pyproject.toml), never the suite.
        recorded.unlink()
        proc = run_check_fast("pyproject.toml", impact="none")
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn(
            "python-tests selection: %d modules (full)" % len(ALL_TESTS),
            proc.stdout,
        )
        self.assertIn(
            "NOTE python-tests: the change reaches the full Python suite",
            proc.stdout,
        )
        self.assertIn("SKIP python-tests (no name-matched modules)", proc.stdout)
        self.assertFalse(recorded.exists(), "check_fast ran tests on a full selection")

    def test_explicit_base_revision(self):
        self.write("myflames/feat_a.py", "A = 10\n")
        self.commit_all("first commit")
        self.write("myflames/feat_other.py", "OTHER = 10\n")
        self.commit_all("second commit")

        rc, data, _, err = self.run_json("--base", "HEAD~1")
        self.assertEqual(rc, 0, err)
        self.assertEqual(data["base"], "HEAD~1")
        self.assertEqual(data["changed"], ["myflames/feat_other.py"])
        self.assertEqual([e["test"] for e in data["python"]], ["test/test_feat_other.py"])
        self.assertEqual([e["suite"] for e in data["suites"]], ["feat-other.mjs"])

    def test_base_rejects_leading_dash_and_passes_end_of_options_when_supported(self):
        injected_file = self.out_dir / "injected.txt"
        rc, out, err = self.run_affected("--base=--output=%s" % injected_file)
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertFalse(injected_file.exists())
        self.assertEqual(len(err.strip().splitlines()), 1, err)
        self.assertIn("invalid --base revision", err)

        # Single-dash, empty, and workflow-command payloads are also rejected on one sanitized line.
        rc_dash, _, err_dash = self.run_affected("--base", "-")
        self.assertEqual(rc_dash, 2)
        self.assertEqual(len(err_dash.strip().splitlines()), 1, err_dash)

        files_list = self.out_dir / "changed_base_check.txt"
        files_list.write_text("myflames/feat_a.py\n", encoding="utf-8")
        rc_ff, _, err_ff = self.run_affected(
            "--files-from",
            str(files_list),
            "--base=--output=%s\n::error::pwn" % injected_file,
        )
        self.assertEqual(rc_ff, 2)
        self.assertFalse(injected_file.exists())
        self.assertNotIn("::", err_ff)
        self.assertIn(": :error: :", err_ff)
        self.assertEqual(len(err_ff.strip().splitlines()), 1, err_ff)

        rc_empty, _, err_empty = self.run_affected("--base=")
        self.assertEqual(rc_empty, 2)
        self.assertEqual(len(err_empty.strip().splitlines()), 1, err_empty)

        # Verify --end-of-options behavior for git >= 2.24 vs < 2.24.
        self.write("myflames/feat_other.py", "OTHER = 20\n")
        self.commit_all("third commit")
        seen_cmds = []
        real_run = subprocess.run

        def make_fake_run(version_text):
            def fake_run(cmd, *args, **kwargs):
                seen_cmds.append(list(cmd))
                if cmd[:2] == ["git", "--version"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=version_text, stderr="")
                # Strip --end-of-options before delegating if simulating old git shouldn't see it anyway.
                return real_run(cmd, *args, **kwargs)
            return fake_run

        with mock.patch.object(affected, "_GIT_END_OF_OPTIONS", None), mock.patch.object(
            affected.subprocess, "run", side_effect=make_fake_run("git version 2.24.0\n")
        ):
            base_rev, changed = affected._git_changed_files(self.root, "HEAD~1")
            self.assertEqual(base_rev, "HEAD~1")
            self.assertEqual(changed, ["myflames/feat_other.py"])
            affected._git_show_bytes(self.root, "HEAD~1", "myflames/feat_other.py")
            affected._try_git_default_base(self.root)
        diff_cmds = [c for c in seen_cmds if c[:2] == ["git", "diff"] and "HEAD~1...HEAD" in c]
        show_cmds = [c for c in seen_cmds if c[:2] == ["git", "show"]]
        mb_cmds = [c for c in seen_cmds if c[:2] == ["git", "merge-base"]]
        self.assertTrue(diff_cmds and "--end-of-options" in diff_cmds[0], diff_cmds)
        self.assertTrue(show_cmds and "--end-of-options" in show_cmds[0], show_cmds)
        self.assertTrue(mb_cmds and "--end-of-options" in mb_cmds[0], mb_cmds)

        seen_cmds.clear()
        with mock.patch.object(affected, "_GIT_END_OF_OPTIONS", None), mock.patch.object(
            affected.subprocess, "run", side_effect=make_fake_run("git version 2.23.9\n")
        ):
            base_rev, changed = affected._git_changed_files(self.root, "HEAD~1")
            self.assertEqual(base_rev, "HEAD~1")
            self.assertEqual(changed, ["myflames/feat_other.py"])
            affected._git_show_bytes(self.root, "HEAD~1", "myflames/feat_other.py")
            affected._try_git_default_base(self.root)
        self.assertFalse(any("--end-of-options" in c for c in seen_cmds), seen_cmds)

    @unittest.skipUnless(os.name != "nt", "POSIX allows newlines in file names")
    def test_newline_workflow_command_in_changed_path_is_sanitized_in_stdout(self):
        note_path = "docs/a\n::warning::forged-note.md"
        unmapped_path = "evil\n::warning::forged-summary.py"
        self.write(note_path, "# doc\n")
        self.write(unmapped_path, "X = 1\n")
        self.commit_all("newline paths")

        py_out = self.out_dir / "py_exact.txt"
        suites_out = self.out_dir / "suites_exact.txt"
        rc, data, out, err = self.run_json(
            "--python-out", str(py_out),
            "--suites-out", str(suites_out),
        )
        self.assertEqual(rc, 0, err)
        for line in out.splitlines():
            self.assertFalse(line.startswith("::"), "workflow command leaked to stdout: %r" % line)
        self.assertNotIn("::", out)
        self.assertIn("docs/a?: :warning: :forged-note.md: docs only", out)
        self.assertIn("evil?: :warning: :forged-summary.py (unmapped)", out)
        # JSON and list files preserve the exact paths and names.
        self.assertEqual(data["changed"], sorted([note_path, unmapped_path]))
        self.assertIn("%s: docs only" % note_path, data["notes"])
        self.assertTrue(
            all("%s (unmapped)" % unmapped_path in e["reasons"] for e in data["python"])
        )
        self.assertEqual(py_out.read_text(encoding="utf-8").splitlines(), ALL_TESTS)
        self.assertEqual(suites_out.read_text(encoding="utf-8").splitlines(), ALL_SUITES)

    def _v2_all_recorded_impact(self, py_overrides=None, suite_overrides=None, dropped=None):
        py = dict((t, {"executed": [], "imported": []}) for t in ALL_TESTS)
        if py_overrides:
            py.update(py_overrides)
        suites = dict((s, {"executed": [], "imported": []}) for s in ALL_SUITES + ALL_LIVE_SUITES)
        if suite_overrides:
            suites.update(suite_overrides)
        payload = {
            "version": 2,
            "commit": "abc123",
            "generated": "2026-12-14T16:00:00Z",
            "python": py,
            "suites": suites,
        }
        if dropped is not None:
            payload["dropped"] = dropped
        path = self.out_dir / "impact_v2.json"
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return path

    def test_v2_impact_constants_vs_function_body_change_in_core_and_feature(self):
        # Establish base commit with a constant and a function in core_util.py and feat_a.py.
        self.write(
            "myflames/core_util.py",
            "PRODUCT_NAMES = {'mysql': 'MySQL'}\n\n"
            "def label(kind):\n"
            '    """Return label."""\n'
            "    return PRODUCT_NAMES.get(kind, kind)\n",
        )
        self.write(
            "myflames/feat_a.py",
            "A_CONST = 1\n\n"
            "def run_a(x):\n"
            "    return x + A_CONST\n",
        )
        self.commit_all("seed functions and constants")
        self.git("branch", "-f", "master", "HEAD")

        impact_path = self._v2_all_recorded_impact(
            py_overrides={
                "test/test_feat_a.py": {
                    "executed": ["myflames/core_util.py"],
                    "imported": ["myflames/core_util.py"],
                },
                "test/test_feat_b.py": {
                    "executed": [],
                    "imported": ["myflames/core_util.py"],
                },
                "test/test_feat_other.py": {
                    "executed": [],
                    "imported": ["myflames/feat_a.py"],
                },
            },
            suite_overrides={
                "feat-a.mjs": {
                    "executed": ["myflames/core_util.py"],
                    "imported": ["myflames/core_util.py"],
                },
                "feat-b.mjs": {
                    "executed": [],
                    "imported": ["myflames/core_util.py"],
                },
                "feat-other.mjs": {
                    "executed": [],
                    "imported": ["myflames/feat_a.py"],
                },
            },
        )

        # 1) Function-body-only edit (including function docstring) in core_util.py:
        #    selects executed test/suite, does NOT select imported-only test/suite.
        self.write(
            "myflames/core_util.py",
            "PRODUCT_NAMES = {'mysql': 'MySQL'}\n\n"
            "def label(kind):\n"
            '    """Return display label."""\n'
            "    name = PRODUCT_NAMES.get(kind)\n"
            "    return name or kind\n",
        )
        rc, data_fn, _, err = self.run_json("--impact", str(impact_path))
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_fn["full_python"])
        self.assertTrue(data_fn["narrowed"])
        self.assertEqual(
            [e["test"] for e in data_fn["python"]],
            ["test/test_core.py", "test/test_feat_a.py"],
        )
        self.assertEqual([e["suite"] for e in data_fn["suites"]], ["feat-a.mjs"])
        by_test = dict((e["test"], e["reasons"]) for e in data_fn["python"])
        self.assertIn("executed myflames/core_util.py", by_test["test/test_feat_a.py"])
        self.assertNotIn("test/test_feat_b.py", by_test)

        # --files-from uses default merge-base (and explicit --base) in a git repo too.
        files_list = self.out_dir / "changed_core.txt"
        files_list.write_text("myflames/core_util.py\n", encoding="utf-8")
        rc, data_ff, _, err = self.run_json(
            "--files-from", str(files_list), "--impact", str(impact_path)
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(
            [e["test"] for e in data_ff["python"]],
            ["test/test_core.py", "test/test_feat_a.py"],
        )
        rc, data_ff_base, _, err = self.run_json(
            "--files-from", str(files_list), "--base", "master", "--impact", str(impact_path)
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(
            [e["test"] for e in data_ff_base["python"]],
            ["test/test_core.py", "test/test_feat_a.py"],
        )

        # 2) Constants-only edit in core_util.py: selects BOTH executed and imported-only.
        self.write(
            "myflames/core_util.py",
            "PRODUCT_NAMES = {'mysql': 'MySQL', 'mariadb': 'MariaDB'}\n\n"
            "def label(kind):\n"
            '    """Return label."""\n'
            "    return PRODUCT_NAMES.get(kind, kind)\n",
        )
        rc, data_const, _, err = self.run_json("--impact", str(impact_path))
        self.assertEqual(rc, 0, err)
        self.assertEqual(
            [e["test"] for e in data_const["python"]],
            ["test/test_core.py", "test/test_feat_a.py", "test/test_feat_b.py"],
        )
        self.assertEqual(
            [e["suite"] for e in data_const["suites"]],
            ["feat-a.mjs", "feat-b.mjs"],
        )
        by_test = dict((e["test"], e["reasons"]) for e in data_const["python"])
        self.assertIn("executed myflames/core_util.py", by_test["test/test_feat_a.py"])
        self.assertIn(
            "imported myflames/core_util.py (module-level change)",
            by_test["test/test_feat_b.py"],
        )
        by_suite = dict((e["suite"], e["reasons"]) for e in data_const["suites"])
        self.assertIn("executed myflames/core_util.py", by_suite["feat-a.mjs"])
        self.assertIn(
            "imported myflames/core_util.py (module-level change)",
            by_suite["feat-b.mjs"],
        )

        # 3) Feature file impact reasons also follow function-body vs module-level classification.
        self.git("checkout", "--", "myflames/core_util.py")
        self.write(
            "myflames/feat_a.py",
            "A_CONST = 1\n\n"
            "def run_a(x):\n"
            "    return (x * 3) + A_CONST\n",
        )
        rc, data_feat_fn, _, err = self.run_json("--impact", str(impact_path))
        self.assertEqual(rc, 0, err)
        self.assertNotIn("test/test_feat_other.py", [e["test"] for e in data_feat_fn["python"]])
        self.assertNotIn("feat-other.mjs", [e["suite"] for e in data_feat_fn["suites"]])

        self.write(
            "myflames/feat_a.py",
            "A_CONST = 99\n\n"
            "def run_a(x):\n"
            "    return x + A_CONST\n",
        )
        rc, data_feat_const, _, err = self.run_json("--impact", str(impact_path))
        self.assertEqual(rc, 0, err)
        by_test = dict((e["test"], e["reasons"]) for e in data_feat_const["python"])
        self.assertIn(
            "impact: imported myflames/feat_a.py (module-level change)",
            by_test["test/test_feat_other.py"],
        )
        by_suite = dict((e["suite"], e["reasons"]) for e in data_feat_const["suites"])
        self.assertIn(
            "impact: imported myflames/feat_a.py (module-level change)",
            by_suite["feat-other.mjs"],
        )

    def test_skeleton_classifier_variants_new_file_and_unknown_base(self):
        base = (
            "CONST = 1\n\n"
            "def dec(val):\n"
            "    return lambda fn: fn\n\n"
            "@dec(1)\n"
            "def fn(a: int = 10, *, k: str = 'x') -> int:\n"
            '    """Old docstring."""\n'
            "    def nested(y):\n"
            "        return y + 1\n"
            "    return nested(a)\n\n"
            "class Box:\n"
            "    ATTR = 'a'\n\n"
            "    def method(self, x):\n"
            "        return x + 1\n\n"
            "    async def amethod(self, x):\n"
            "        return x + 2\n"
        )

        # Function-body changes: method body, async method body, nested function body, function docstring.
        fn_body_edit = base.replace(
            '"""Old docstring."""\n    def nested(y):\n        return y + 1\n    return nested(a)',
            '"""New docstring."""\n    def nested(y):\n        return y * 10\n    return nested(a) + 5',
        ).replace(
            "return x + 1", "return x * 2"
        ).replace(
            "return x + 2", "return x * 3"
        )
        self.assertEqual(affected.classify_py_change(base, fn_body_edit), "function-body")

        # Module-level changes: decorator, default arg, kw-only default, annotation, class attribute, module constant.
        self.assertEqual(
            affected.classify_py_change(base, base.replace("@dec(1)", "@dec(2)")),
            "module-level",
        )
        self.assertEqual(
            affected.classify_py_change(base, base.replace("a: int = 10", "a: int = 20")),
            "module-level",
        )
        self.assertEqual(
            affected.classify_py_change(base, base.replace("k: str = 'x'", "k: str = 'y'")),
            "module-level",
        )
        self.assertEqual(
            affected.classify_py_change(base, base.replace("-> int:", "-> str:")),
            "module-level",
        )
        self.assertEqual(
            affected.classify_py_change(base, base.replace("ATTR = 'a'", "ATTR = 'b'")),
            "module-level",
        )
        self.assertEqual(
            affected.classify_py_change(base, base.replace("CONST = 1", "CONST = 2")),
            "module-level",
        )
        # New file, deleted file, syntax error, identical bytes -> module-level.
        self.assertEqual(affected.classify_py_change(None, base), "module-level")
        self.assertEqual(affected.classify_py_change(base, None), "module-level")
        self.assertEqual(affected.classify_py_change(base, "def broken(\n"), "module-level")
        self.assertEqual(affected.classify_py_change(base, base), "module-level")
        base_bytes = base.encode("utf-8")
        self.assertEqual(affected.classify_py_change(base_bytes, base_bytes), "module-level")
        self.assertEqual(affected.classify_py_change(b"", b""), "module-level")
        self.assertEqual(
            affected.classify_py_change(b"def broken(\n", b"def broken(\n"),
            "module-level",
        )
        self.assertEqual(
            affected.classify_py_change(b"\xff\xfe", base_bytes),
            "module-level",
        )
        self.assertEqual(
            affected.classify_py_change(base_bytes, fn_body_edit.encode("utf-8")),
            "function-body",
        )

        # End-to-end: new core file not at base -> module-level (selects imported-only test).
        mod_map = _default_modules_map()
        mod_map["modules"]["core"]["python"].append("myflames/core_new.py")
        self.write_json("scripts/modules.json", mod_map)
        self.commit_all("register core_new in map")
        self.git("branch", "-f", "master", "HEAD")

        self.write("myflames/core_new.py", "def f():\n    return 1\n")
        impact_path = self._v2_all_recorded_impact(
            py_overrides={
                "test/test_feat_b.py": {
                    "executed": [],
                    "imported": ["myflames/core_new.py", "myflames/core_util.py"],
                },
            }
        )
        rc, data_new, _, err = self.run_json("--impact", str(impact_path))
        self.assertEqual(rc, 0, err)
        by_test = dict((e["test"], e["reasons"]) for e in data_new["python"])
        self.assertIn("test/test_feat_b.py", by_test)
        self.assertIn(
            "imported myflames/core_new.py (module-level change)",
            by_test["test/test_feat_b.py"],
        )

        # End-to-end: unknown base (--files-from with bogus --base, or missing git)
        # classifies as module-level without failing the run.
        self.write("myflames/core_util.py", "VALUE = 1\ndef helper():\n    return 1\n")
        self.commit_all("seed helper")
        self.git("branch", "-f", "master", "HEAD")
        self.write("myflames/core_util.py", "VALUE = 1\ndef helper():\n    return 2\n")
        files_list = self.out_dir / "unknown_base.txt"
        files_list.write_text("myflames/core_util.py\n", encoding="utf-8")

        rc, data_bad_base, _, err = self.run_json(
            "--files-from", str(files_list),
            "--base", "nonexistent-ref-000",
            "--impact", str(impact_path),
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("test/test_feat_b.py", [e["test"] for e in data_bad_base["python"]])

        with mock.patch.object(affected.subprocess, "run", side_effect=FileNotFoundError("no git")):
            rc, data_nogit, _, err = self.run_json(
                "--files-from", str(files_list),
                "--impact", str(impact_path),
            )
        self.assertEqual(rc, 0, err)
        self.assertIn("test/test_feat_b.py", [e["test"] for e in data_nogit["python"]])

    def test_unchanged_file_against_head_is_module_level_and_keeps_importers(self):
        # Mirrors --base HEAD and --files-from naming myflames/server_info.py on an
        # unchanged tree where test/test_param_versions.py only imports server_info.py.
        mod_map = _default_modules_map()
        mod_map["modules"]["core"]["python"].append("myflames/server_info.py")
        mod_map["modules"]["feat-a"]["tests"].append("test/test_param_versions.py")
        self.write_json("scripts/modules.json", mod_map)
        self.write(
            "myflames/server_info.py",
            "BASE_CONST = 1\n\ndef version():\n    return BASE_CONST\n",
        )
        self.write("test/test_param_versions.py", "import unittest\n")
        self.commit_all("add server_info and test_param_versions")
        self.git("branch", "-f", "master", "HEAD")

        tests = ALL_TESTS + ["test/test_param_versions.py"]
        py_records = dict((t, {"executed": [], "imported": []}) for t in tests)
        py_records["test/test_param_versions.py"] = {
            "executed": [],
            "imported": ["myflames/server_info.py"],
        }
        py_records["test/test_feat_other.py"] = {
            "executed": ["myflames/server_info.py"],
            "imported": ["myflames/server_info.py"],
        }
        suites = dict(
            (s, {"executed": [], "imported": []}) for s in ALL_SUITES + ALL_LIVE_SUITES
        )
        impact_path = self.out_dir / "unchanged_head_v2.json"
        impact_path.write_text(
            json.dumps(
                {"version": 2, "python": py_records, "suites": suites},
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        files_list = self.out_dir / "server_info_only.txt"
        files_list.write_text("myflames/server_info.py\n", encoding="utf-8")

        # Unchanged tree vs HEAD -> module-level -> keeps imported-only test_param_versions.py.
        rc, data_same, _, err = self.run_json(
            "--files-from", str(files_list),
            "--base", "HEAD",
            "--impact", str(impact_path),
        )
        self.assertEqual(rc, 0, err)
        by_test = dict((e["test"], e["reasons"]) for e in data_same["python"])
        self.assertIn("test/test_param_versions.py", by_test)
        self.assertIn(
            "imported myflames/server_info.py (module-level change)",
            by_test["test/test_param_versions.py"],
        )
        self.assertIn("test/test_feat_other.py", by_test)

        # Real function-body edit vs HEAD -> function-body -> drops imported-only test.
        self.write(
            "myflames/server_info.py",
            "BASE_CONST = 1\n\ndef version():\n    return BASE_CONST + 1\n",
        )
        rc_edit, data_edit, _, err_edit = self.run_json(
            "--files-from", str(files_list),
            "--base", "HEAD",
            "--impact", str(impact_path),
        )
        self.assertEqual(rc_edit, 0, err_edit)
        by_test_edit = dict((e["test"], e["reasons"]) for e in data_edit["python"])
        self.assertNotIn("test/test_param_versions.py", by_test_edit)
        self.assertIn("test/test_feat_other.py", by_test_edit)

        # Also check against the real repository map and myflames/server_info.py bytes.
        real_tests = module_map.discover_test_files(REPO)
        real_manifest = affected._load_suite_manifest(REPO)
        real_py = dict((t, {"executed": [], "imported": []}) for t in real_tests)
        real_py["test/test_param_versions.py"] = {
            "executed": [],
            "imported": ["myflames/server_info.py"],
        }
        real_suites = dict(
            (name, {"executed": [], "imported": []})
            for name, kind in real_manifest.items()
            if kind in ("suite", "live")
        )
        real_impact_path = self.out_dir / "real_server_info_v2.json"
        real_impact_path.write_text(
            json.dumps(
                {"version": 2, "python": real_py, "suites": real_suites},
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        real_json = self.out_dir / "real_server_info_report.json"
        server_info_bytes = (REPO / "myflames/server_info.py").read_bytes()
        out = io.StringIO()
        err_buf = io.StringIO()
        with mock.patch.object(
            affected, "_git_show_bytes", return_value=server_info_bytes
        ), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err_buf):
            rc_real = affected.main(
                [
                    "--root", str(REPO),
                    "--files-from", str(files_list),
                    "--base", "HEAD",
                    "--impact", str(real_impact_path),
                    "--json-out", str(real_json),
                ]
            )
        self.assertEqual(rc_real, 0, err_buf.getvalue())
        real_data = json.loads(real_json.read_text(encoding="utf-8"))
        real_by_test = dict((e["test"], e["reasons"]) for e in real_data["python"])
        self.assertIn("test/test_param_versions.py", real_by_test)
        self.assertIn(
            "imported myflames/server_info.py (module-level change)",
            real_by_test["test/test_param_versions.py"],
        )

    def test_imported_module_file_launcher_catches_function_body_edit_under_v2_map(self):
        # Mirrors myflames/ssh_tunnel.py launching myflames/ssh_watchdog.py with python -I
        # via `from . import ssh_watchdog; getattr(ssh_watchdog, '__file__', None)`.
        self.write("myflames/core_util.py", "ARG = '--wd'\ndef main():\n    return 0\n")
        self.write(
            "myflames/plat_conn.py",
            '"""Starts core_util.py via python -I."""\n'
            "from . import core_util\n"
            "def start():\n"
            "    script = getattr(core_util, '__file__', None)\n"
            "    return ['python', '-I', script]\n",
        )
        self.commit_all("watchdog launcher pattern")
        self.git("branch", "-f", "master", "HEAD")

        # Function-body-only edit to core_util.py; test_feat_other executed plat_conn.py
        # and only imported core_util.py (because child ran with python -I).
        self.write("myflames/core_util.py", "ARG = '--wd'\ndef main():\n    return 1\n")
        impact_path = self._v2_all_recorded_impact(
            py_overrides={
                "test/test_feat_other.py": {
                    "executed": ["myflames/plat_conn.py"],
                    "imported": ["myflames/plat_conn.py", "myflames/core_util.py"],
                },
            },
            suite_overrides={
                "feat-other.mjs": {
                    "executed": ["myflames/plat_conn.py"],
                    "imported": ["myflames/plat_conn.py"],
                },
            },
        )
        rc, data, _, err = self.run_json("--impact", str(impact_path))
        self.assertEqual(rc, 0, err)
        by_test = dict((e["test"], e["reasons"]) for e in data["python"])
        self.assertIn("test/test_feat_other.py", by_test)
        self.assertIn(
            "myflames/plat_conn.py launches or reads myflames/core_util.py",
            by_test["test/test_feat_other.py"],
        )
        by_suite = dict((e["suite"], e["reasons"]) for e in data["suites"])
        self.assertIn("feat-other.mjs", by_suite)
        self.assertIn(
            "myflames/plat_conn.py launches or reads myflames/core_util.py",
            by_suite["feat-other.mjs"],
        )


class AffectedStaticAndErrorTests(_RepoMixin, unittest.TestCase):
    """Tests that do not require git (--files-from, --estimate, invalid maps)."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory(prefix="myflames-affected-nogit-")
        self.addCleanup(self._tmpdir.cleanup)
        base_tmp = Path(self._tmpdir.name)
        self.root = base_tmp / "repo"
        self.root.mkdir()
        self.out_dir = base_tmp / "out"
        self.out_dir.mkdir()
        _populate_synthetic_repo(self.root)

    def test_files_from_replaces_git_and_ignores_comments(self):
        # self.root is NOT a git repository; --files-from must still succeed.
        files_list = self.out_dir / "changed.txt"
        files_list.write_text(
            "# comment line\n"
            "\n"
            "  myflames/feat_b.py  \n"
            "# another comment\n"
            "./docs/guide.md\n",
            encoding="utf-8",
        )
        py_out = self.out_dir / "py.txt"
        suites_out = self.out_dir / "suites.txt"
        gh_out = self.out_dir / "gh.txt"

        rc, data, _, err = self.run_json(
            "--files-from", str(files_list),
            "--python-out", str(py_out),
            "--suites-out", str(suites_out),
            "--github-output", str(gh_out),
        )
        self.assertEqual(rc, 0, err)
        self.assertIsNone(data["base"])
        self.assertEqual(data["changed"], ["docs/guide.md", "myflames/feat_b.py"])
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(
            py_out.read_text(encoding="utf-8").splitlines(),
            ["test/test_feat_b.py", "test/test_feat_c.py"],
        )
        self.assertEqual(
            suites_out.read_text(encoding="utf-8").splitlines(),
            ["feat-b.mjs", "feat-c.mjs"],
        )
        self.assertEqual(
            gh_out.read_text(encoding="utf-8").splitlines(),
            [
                "python_count=2",
                "suites_count=2",
                "full_python=false",
                "full_suites=false",
            ],
        )

    def test_estimate_with_duration_files(self):
        self.write_json(
            "scripts/test_durations.json",
            {
                "test_feat_b": 1.25,
                "test_feat_c": 2.5,
                "test_core": 99.0,
            },
        )
        self.write_json(
            "scripts/workspace_suite_durations.json",
            {
                "feat-b.mjs": 4.1,
                "feat-c.mjs": 5.2,
                "shell.mjs": 50.0,
            },
        )
        files_list = self.out_dir / "est.txt"
        files_list.write_text("myflames/feat_b.py\n", encoding="utf-8")

        rc, data, out, err = self.run_json("--files-from", str(files_list), "--estimate")
        self.assertEqual(rc, 0, err)
        self.assertEqual(
            data["estimate"],
            {"python_seconds": 3.75, "suites_seconds": 9.3},
        )
        self.assertIn("python=3.750s", out)
        self.assertIn("suites=9.300s", out)

    def test_invalid_map_exits_2_and_prints_problems(self):
        bad_map = _default_modules_map()
        bad_map["modules"]["feat-b"]["depends"] = ["nonexistent-module"]
        bad_map["modules"]["core"]["layer"] = "bogus-layer"
        self.write_json("scripts/modules.json", bad_map)

        files_list = self.out_dir / "any.txt"
        files_list.write_text("docs/guide.md\n", encoding="utf-8")
        rc, _, err = self.run_affected("--files-from", str(files_list))
        self.assertEqual(rc, 2)
        self.assertIn("nonexistent-module", err)
        self.assertIn("bogus-layer", err)

    def test_missing_files_from_exits_2(self):
        rc, _, err = self.run_affected("--files-from", str(self.out_dir / "missing.txt"))
        self.assertEqual(rc, 2)
        self.assertIn("cannot read", err)

    def test_stderr_sanitizes_workflow_commands(self):
        bad_path = str(self.out_dir / "missing\n::error::x##[error]y\u2028\u0085.txt")
        rc, _, err = self.run_affected("--files-from", bad_path)
        self.assertEqual(rc, 2)
        self.assertNotIn("::", err)
        self.assertNotIn("##[", err)
        self.assertNotIn("\u2028", err)
        self.assertNotIn("\u0085", err)
        self.assertIn(": :error: :x", err)
        self.assertIn("# #[error]y", err)

    def test_invalid_impact_map_exits_2(self):
        bad_impact = self.out_dir / "bad_impact.json"
        bad_impact.write_text(json.dumps({"version": 99, "python": {}, "suites": {}}), encoding="utf-8")
        files_list = self.out_dir / "any.txt"
        files_list.write_text("myflames/feat_a.py\n", encoding="utf-8")
        rc, _, err = self.run_affected(
            "--files-from", str(files_list),
            "--impact", str(bad_impact),
        )
        self.assertEqual(rc, 2)
        self.assertIn("version must be 1 or 2", err)

    def test_impact_map_v1_and_v2_load_and_v3_rejected(self):
        v1_path = self.out_dir / "v1.json"
        v1_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "python": {"test/test_feat_a.py": ["myflames/core_util.py"]},
                    "suites": {"feat-a.mjs": ["myflames/core_util.py"]},
                }
            ),
            encoding="utf-8",
        )
        v1 = affected._load_impact_map(v1_path)
        self.assertEqual(v1.python_executed, {"myflames/core_util.py": ["test/test_feat_a.py"]})
        self.assertEqual(v1.python_imported, {"myflames/core_util.py": ["test/test_feat_a.py"]})
        self.assertEqual(v1.suites_executed, {"myflames/core_util.py": ["feat-a.mjs"]})
        self.assertEqual(v1.suites_imported, {"myflames/core_util.py": ["feat-a.mjs"]})
        self.assertEqual(v1.recorded_python, frozenset(["test/test_feat_a.py"]))
        self.assertEqual(v1.recorded_suites, frozenset(["feat-a.mjs"]))

        v2_path = self.out_dir / "v2.json"
        v2_path.write_text(
            json.dumps(
                {
                    "version": 2,
                    "python": {
                        "test/test_feat_a.py": {
                            "executed": ["myflames/core_util.py"],
                            "imported": ["myflames/core_util.py", "myflames/plat_conn.py"],
                        },
                        "test/test_core.py": {"executed": [], "imported": []},
                    },
                    "suites": {
                        "feat-a.mjs": {
                            "executed": [],
                            "imported": ["myflames/core_util.py"],
                        },
                    },
                    "dropped": {"python": ["test/test_feat_b.py"], "suites": ["feat-b.mjs"]},
                }
            ),
            encoding="utf-8",
        )
        v2 = affected._load_impact_map(v2_path)
        self.assertEqual(v2.python_executed, {"myflames/core_util.py": ["test/test_feat_a.py"]})
        self.assertEqual(
            v2.python_imported,
            {
                "myflames/core_util.py": ["test/test_feat_a.py"],
                "myflames/plat_conn.py": ["test/test_feat_a.py"],
            },
        )
        self.assertEqual(v2.suites_executed, {})
        self.assertEqual(v2.suites_imported, {"myflames/core_util.py": ["feat-a.mjs"]})
        self.assertEqual(
            v2.recorded_python, frozenset(["test/test_feat_a.py", "test/test_core.py"])
        )
        self.assertEqual(v2.recorded_suites, frozenset(["feat-a.mjs"]))

        v3_path = self.out_dir / "v3.json"
        v3_path.write_text(
            json.dumps({"version": 3, "python": {}, "suites": {}}), encoding="utf-8"
        )
        with self.assertRaises(affected.UsageError) as ctx:
            affected._load_impact_map(v3_path)
        self.assertIn("version must be 1 or 2", str(ctx.exception))

        files_list = self.out_dir / "v3_files.txt"
        files_list.write_text("myflames/core_util.py\n", encoding="utf-8")
        rc, _, err = self.run_affected(
            "--files-from", str(files_list), "--impact", str(v3_path)
        )
        self.assertEqual(rc, 2)
        self.assertIn("version must be 1 or 2", err)

        # Malformed v2 entry (list instead of {executed, imported}) is also rejected.
        bad_v2 = self.out_dir / "bad_v2.json"
        bad_v2.write_text(
            json.dumps({"version": 2, "python": {"test/test_a.py": ["myflames/a.py"]}, "suites": {}}),
            encoding="utf-8",
        )
        with self.assertRaises(affected.UsageError):
            affected._load_impact_map(bad_v2)

    def test_subprocess_cli_exit_2_on_invalid_map(self):
        self.write("scripts/modules.json", "{not valid json\n")
        files_list = self.out_dir / "any.txt"
        files_list.write_text("docs/guide.md\n", encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                str(AFFECTED_SCRIPT),
                "--root", str(self.root),
                "--files-from", str(files_list),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("invalid JSON", proc.stderr)

    def test_relative_map_and_impact_resolve_against_root_only_no_cwd_fallback(self):
        other_cwd = Path(self._tmpdir.name) / "other_cwd"
        other_cwd.mkdir()

        # Put decoy map, decoy impact, and caller's --files-from list under other_cwd.
        (other_cwd / "alt").mkdir()
        (other_cwd / "alt/modules.json").write_text(
            (self.root / "scripts/modules.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (other_cwd / "local").mkdir()
        (other_cwd / "local/test_impact.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "python": dict(
                        (t, {"executed": [], "imported": []}) for t in ALL_TESTS
                    ),
                    "suites": dict(
                        (s, {"executed": [], "imported": []}) for s in ALL_SUITES + ALL_LIVE_SUITES
                    ),
                }
            )
            + "\n",
            encoding="utf-8",
        )
        (other_cwd / "changed.txt").write_text("myflames/core_util.py\n", encoding="utf-8")

        # 1) Relative --impact existing only under cwd (not under --root) must fail
        #    with exit 2 and name the root-relative path.
        expected_impact = str((self.root / "local/test_impact.json").resolve())
        proc_imp = subprocess.run(
            [
                sys.executable,
                str(AFFECTED_SCRIPT),
                "--root", str(self.root),
                "--files-from", "changed.txt",
                "--impact", "local/test_impact.json",
            ],
            cwd=str(other_cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        self.assertEqual(proc_imp.returncode, 2, proc_imp.stdout + proc_imp.stderr)
        self.assertIn("cannot read impact map", proc_imp.stderr)
        self.assertIn(expected_impact, proc_imp.stderr)

        # 2) Relative --map existing only under cwd (not under --root) must fail
        #    with exit 2 and name the root-relative path.
        expected_map = str((self.root / "alt/modules.json").resolve())
        proc_map = subprocess.run(
            [
                sys.executable,
                str(AFFECTED_SCRIPT),
                "--root", str(self.root),
                "--files-from", "changed.txt",
                "--map", "alt/modules.json",
            ],
            cwd=str(other_cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        self.assertEqual(proc_map.returncode, 2, proc_map.stdout + proc_map.stderr)
        self.assertIn("cannot read", proc_map.stderr)
        self.assertIn(expected_map, proc_map.stderr)

        # 3) When --map and --impact exist under --root, they resolve from --root
        #    (not cwd's decoys), while --files-from still resolves relative to cwd.
        self.write(
            "alt/modules.json",
            (self.root / "scripts/modules.json").read_text(encoding="utf-8"),
        )
        self.write_json(
            "local/test_impact.json",
            {
                "version": 2,
                "python": dict(
                    list((t, {"executed": [], "imported": []}) for t in ALL_TESTS)
                    + [
                        (
                            "test/test_feat_other.py",
                            {
                                "executed": ["myflames/core_util.py"],
                                "imported": ["myflames/core_util.py"],
                            },
                        )
                    ]
                ),
                "suites": dict(
                    (s, {"executed": [], "imported": []}) for s in ALL_SUITES + ALL_LIVE_SUITES
                ),
            },
        )
        json_out = self.out_dir / "rel_root.json"
        proc_ok = subprocess.run(
            [
                sys.executable,
                str(AFFECTED_SCRIPT),
                "--root", str(self.root),
                "--files-from", "changed.txt",
                "--map", "alt/modules.json",
                "--impact", "local/test_impact.json",
                "--json-out", str(json_out),
            ],
            cwd=str(other_cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
        payload = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertEqual(
            [e["test"] for e in payload["python"]],
            ["test/test_core.py", "test/test_feat_other.py"],
        )


class AffectedReferenceAndImportRulesTests(_RepoMixin, unittest.TestCase):
    """Tests for reference scanning, import/importer selection, and impact narrowing."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory(prefix="myflames-affected-rules-")
        self.addCleanup(self._tmpdir.cleanup)
        base_tmp = Path(self._tmpdir.name)
        self.root = base_tmp / "repo"
        self.root.mkdir()
        self.out_dir = base_tmp / "out"
        self.out_dir.mkdir()
        _populate_synthetic_repo(self.root)

    def _run_for_files(self, changed_files, *extra_args):
        files_list = self.out_dir / "changed.txt"
        files_list.write_text("\n".join(changed_files) + "\n", encoding="utf-8")
        return self.run_json("--files-from", str(files_list), *extra_args)

    def _enable_reference_rules(self, mutate_map=None, mutate_manifest=None):
        mod_map = _default_modules_map()
        mod_map["rules"] = {
            "full_run": [
                "pyproject.toml",
                "scripts/modules.json",
                "docs/schemas/*",
                "docs/brand/*",
            ],
            "no_tests": [".claude/*", ".gitignore"],
            "reference": ["*.md", "docs/*", "assets/*", "LICENSE", "NOTICE"],
        }
        if mutate_map is not None:
            mutate_map(mod_map)
        self.write_json("scripts/modules.json", mod_map)

        if mutate_manifest is not None:
            manifest = _default_suites_manifest()
            mutate_manifest(manifest)
            self.write_json("scripts/workspace-suites.json", manifest)

    def test_reference_readme_read_by_one_test_and_one_suite(self):
        self._enable_reference_rules()
        self.write(
            "test/test_feat_other.py",
            "import unittest\nDOC = 'README.md'\n",
        )
        self.write(
            "apps/workspace/test/feat-b.mjs",
            "// checks README.md inspiration line\n",
        )

        rc, data, _, err = self._run_for_files(["README.md"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertFalse(data["narrowed"])
        self.assertEqual([e["test"] for e in data["python"]], ["test/test_feat_other.py"])
        self.assertEqual([e["suite"] for e in data["suites"]], ["feat-b.mjs"])
        self.assertEqual(data["live_suites"], [])
        self.assertTrue(
            any("read by test/test_feat_other.py" in r for r in data["python"][0]["reasons"])
        )
        self.assertTrue(
            any("read by apps/workspace/test/feat-b.mjs" in r for r in data["suites"][0]["reasons"])
        )

    def test_reference_docs_page_read_by_nothing_and_parent_token_rules(self):
        self._enable_reference_rules()
        # Mentioning generic 'docs' must NOT match docs/guide.md because 'docs' is excluded.
        self.write("test/test_core.py", "import unittest\n# checks docs folder\n")

        rc, data, out, err = self._run_for_files(["docs/guide.md"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(data["python"], [])
        self.assertEqual(data["suites"], [])
        self.assertEqual(data["live_suites"], [])
        self.assertTrue(
            any("docs/guide.md: no test reads it" in n for n in data["notes"]),
            data["notes"],
        )
        self.assertIn("no test reads it", out)

        # Parent directory name other than root, 'docs' or 'test' IS a token.
        self.write("docs/handbook/quickstart.md", "# Quickstart\n")
        self.write("test/test_tooling.py", "import unittest\nPATH = 'handbook'\n")
        rc, data_hb, _, err = self._run_for_files(["docs/handbook/quickstart.md"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_hb["full_python"])
        self.assertFalse(data_hb["full_suites"])
        self.assertEqual([e["test"] for e in data_hb["python"]], ["test/test_tooling.py"])

        # full_run precedes reference (docs/schemas/* is in full_run).
        self.write("docs/schemas/report.json", "{}\n")
        rc, data_schema, _, err = self._run_for_files(["docs/schemas/report.json"])
        self.assertEqual(rc, 0, err)
        self.assertTrue(data_schema["full_python"])
        self.assertTrue(data_schema["full_suites"])

    def test_reference_docs_file_in_workspace_main_and_index_html_triggers_full_suites(self):
        def add_main(mod_map):
            mod_map["modules"]["shell"]["workspace"].append("apps/workspace/src/main.tsx")

        self._enable_reference_rules(mutate_map=add_main)

        # Plain comments and non-import strings in apps/workspace/src/ select nothing.
        self.write(
            "apps/workspace/src/main.tsx",
            "// docs/guide.md\n"
            "/* guide.md */\n"
            "export const docLink = 'guide.md';\n"
            "export const docTemplate = `docs/guide.md`;\n",
        )
        rc, data_plain, _, err = self._run_for_files(["docs/guide.md"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_plain["full_python"])
        self.assertFalse(data_plain["full_suites"])
        self.assertEqual(data_plain["python"], [])
        self.assertEqual(data_plain["suites"], [])
        self.assertTrue(
            any("docs/guide.md: no test reads it" in n for n in data_plain["notes"]),
            data_plain["notes"],
        )

        # A real import specifier resolving to docs/guide.md selects every suite.
        self.write(
            "apps/workspace/src/main.tsx",
            "import guideText from '../../../docs/guide.md?raw';\n"
            "export const docLink = guideText;\n",
        )
        rc, data, _, err = self._run_for_files(["docs/guide.md"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertTrue(data["full_suites"])
        self.assertEqual(data["python"], [])
        self.assertEqual([e["suite"] for e in data["suites"]], ALL_SUITES)
        self.assertEqual(data["live_suites"], ALL_LIVE_SUITES)
        self.assertTrue(
            all(
                any("read by apps/workspace/src/main.tsx" in r for r in e["reasons"])
                for e in data["suites"]
            )
        )

        # import.meta.glob resolving outside src/ also selects every suite.
        self.write(
            "apps/workspace/src/main.tsx",
            "export const docs = import.meta.glob('../../../docs/*.md');\n",
        )
        rc, data_glob, _, err = self._run_for_files(["docs/guide.md"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_glob["full_python"])
        self.assertTrue(data_glob["full_suites"])
        self.assertEqual([e["suite"] for e in data_glob["suites"]], ALL_SUITES)

        # apps/workspace/index.html containing a token also triggers full suites.
        self.write("docs/changelog-note.md", "# Note\n")
        self.write(
            "apps/workspace/index.html",
            "<!doctype html><!-- changelog-note.md -->\n",
        )
        rc, data_idx, _, err = self._run_for_files(["docs/changelog-note.md"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_idx["full_python"])
        self.assertTrue(data_idx["full_suites"])
        self.assertTrue(
            all(
                any("read by apps/workspace/index.html" in r for r in e["reasons"])
                for e in data_idx["suites"]
            )
        )

    def test_reference_bundle_specs_after_regex_and_template_literals(self):
        def add_main(mod_map):
            mod_map["modules"]["shell"]["workspace"].append("apps/workspace/src/main.tsx")

        self._enable_reference_rules(mutate_map=add_main)

        # 1) Regex literal containing /* before a relative import and a later block comment.
        regex_src = (
            "const strip = (p: string) => p.replace(/\\/*/, '');\n"
            "import guideText from '../../../docs/guide.md?raw';\n"
            "/* trailing comment */\n"
            "export const docLink = [strip, guideText];\n"
        )
        specs_re, globs_re = affected._extract_ts_bundle_specs(regex_src)
        self.assertIn("../../../docs/guide.md?raw", specs_re)
        self.assertEqual(globs_re, ())

        self.write("apps/workspace/src/main.tsx", regex_src)
        rc, data_re, _, err = self._run_for_files(["docs/guide.md"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_re["full_python"])
        self.assertTrue(data_re["full_suites"])
        self.assertTrue(
            all(
                any("read by apps/workspace/src/main.tsx" in r for r in e["reasons"])
                for e in data_re["suites"]
            )
        )

        # 2) Interpolated template literal containing /* before an import and a later */.
        tpl_src = (
            "export const label = (x: string) => `${x} /*`;\n"
            "import guideText from '../../../docs/guide.md?raw';\n"
            "const closer = `*/`;\n"
            "export const docLink = [guideText, closer];\n"
        )
        specs_tpl, _ = affected._extract_ts_bundle_specs(tpl_src)
        self.assertIn("../../../docs/guide.md?raw", specs_tpl)

        self.write("apps/workspace/src/main.tsx", tpl_src)
        rc, data_tpl, _, err = self._run_for_files(["docs/guide.md"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_tpl["full_python"])
        self.assertTrue(data_tpl["full_suites"])
        self.assertTrue(
            all(
                any("read by apps/workspace/src/main.tsx" in r for r in e["reasons"])
                for e in data_tpl["suites"]
            )
        )

        # 3) Dynamic import and import.meta.glob after regex/template literals also survive.
        glob_src = (
            "const re = /\\/*/;\n"
            "const s = `${re} /*`;\n"
            "export const load = () => import('../../../docs/guide.md?raw');\n"
            "export const docs = import.meta.glob('../../../docs/*.md');\n"
            "/* end */\n"
        )
        specs_g, globs_g = affected._extract_ts_bundle_specs(glob_src)
        self.assertIn("../../../docs/guide.md?raw", specs_g)
        self.assertIn("../../../docs/*.md", globs_g)

        self.write("apps/workspace/src/main.tsx", glob_src)
        rc, data_g, _, err = self._run_for_files(["docs/guide.md"])
        self.assertEqual(rc, 0, err)
        self.assertTrue(data_g["full_suites"])

    def test_reference_readme_named_by_test_helper_selects_only_importers(self):
        self._enable_reference_rules()
        self.write(
            "test/_doc_helper.py",
            '"""See test/README.md for recording instructions."""\nVALUE = 1\n',
        )
        self.write("test/test_feat_a.py", "import unittest\nimport _doc_helper\n")
        self.write("test/test_feat_b.py", "import unittest\nfrom _doc_helper import VALUE\n")
        self.write(
            "test/test_feat_c.py",
            "import importlib\nimport unittest\nMOD = importlib.import_module('_doc_helper')\n",
        )
        self.write(
            "test/test_feat_other.py",
            "import importlib.util\n"
            "from pathlib import Path\n"
            "import unittest\n"
            "SPEC = importlib.util.spec_from_file_location('h', str(Path(__file__).parent / '_doc_helper.py'))\n",
        )
        # Comment or plain string mentioning _doc_helper without importing it must not match.
        self.write(
            "test/test_core.py",
            "import unittest\n# _doc_helper\nNAME = '_doc_helper'\n",
        )

        rc, data, _, err = self._run_for_files(["README.md"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(
            [e["test"] for e in data["python"]],
            [
                "test/test_feat_a.py",
                "test/test_feat_b.py",
                "test/test_feat_c.py",
                "test/test_feat_other.py",
            ],
        )
        self.assertEqual(data["suites"], [])
        for entry in data["python"]:
            self.assertIn(
                "uses test/_doc_helper.py, which names README.md",
                entry["reasons"],
                entry,
            )

        # A helper that no test imports selects nothing and emits 'no test reads it'.
        self.write("docs/orphan.md", "# Orphan\n")
        self.write("test/_unused_helper.py", "DOC = 'orphan.md'\n")
        rc, data_orphan, _, err = self._run_for_files(["docs/orphan.md"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_orphan["full_python"])
        self.assertEqual(data_orphan["python"], [])
        self.assertTrue(
            any("docs/orphan.md: no test reads it" in n for n in data_orphan["notes"]),
            data_orphan["notes"],
        )

    def test_reference_test_helper_transitive_chain_and_cycles(self):
        self._enable_reference_rules()
        # Chain mirroring _accounts_replay -> _reviewed_replay -> _perf_replay,
        # plus a helper import cycle (_cycle_a <-> _cycle_b) reaching _perf_replay.
        self.write("test/_perf_replay.py", "GUIDE = 'guide.md'\n")
        self.write("test/_reviewed_replay.py", "from _perf_replay import GUIDE\n")
        self.write(
            "test/_accounts_replay.py",
            "from _reviewed_replay import GUIDE\n"
            "def use():\n"
            "    from _reviewed_replay import GUIDE as G\n"
            "    return G\n",
        )
        self.write(
            "test/_cycle_a.py",
            "import _cycle_b\nfrom _perf_replay import GUIDE\n",
        )
        self.write("test/_cycle_b.py", "import _cycle_a\n")
        self.write("test/_unrelated_helper.py", "OTHER = 1\n")

        self.write("test/test_feat_a.py", "import unittest\nimport _perf_replay\n")
        self.write("test/test_feat_b.py", "import unittest\nimport _reviewed_replay\n")
        self.write("test/test_feat_c.py", "import unittest\nimport _accounts_replay\n")
        self.write("test/test_feat_other.py", "import unittest\nimport _cycle_b\n")
        self.write("test/test_core.py", "import unittest\nimport _unrelated_helper\n")

        rc, data, _, err = self._run_for_files(["docs/guide.md"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(
            [e["test"] for e in data["python"]],
            [
                "test/test_feat_a.py",
                "test/test_feat_b.py",
                "test/test_feat_c.py",
                "test/test_feat_other.py",
            ],
        )
        by_test = dict((e["test"], e["reasons"]) for e in data["python"])
        self.assertIn(
            "uses test/_perf_replay.py, which names docs/guide.md",
            by_test["test/test_feat_a.py"],
        )
        self.assertIn(
            "uses test/_reviewed_replay.py -> test/_perf_replay.py, which names docs/guide.md",
            by_test["test/test_feat_b.py"],
        )
        self.assertIn(
            "uses test/_accounts_replay.py -> test/_reviewed_replay.py -> test/_perf_replay.py, "
            "which names docs/guide.md",
            by_test["test/test_feat_c.py"],
        )
        self.assertIn(
            "uses test/_cycle_b.py -> test/_cycle_a.py -> test/_perf_replay.py, which names docs/guide.md",
            by_test["test/test_feat_other.py"],
        )

        # Pure cycle starting at the helper that names the reference file terminates safely.
        self.write("docs/cycle.md", "# Cycle\n")
        self.write("test/_cyc_one.py", "import _cyc_two\nDOC = 'cycle.md'\n")
        self.write("test/_cyc_two.py", "import _cyc_one\n")
        self.write("test/test_kit.py", "import unittest\nimport _cyc_two\n")
        rc, data_cyc, _, err = self._run_for_files(["docs/cycle.md"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_cyc["full_python"])
        self.assertEqual([e["test"] for e in data_cyc["python"]], ["test/test_kit.py"])
        self.assertIn(
            "uses test/_cyc_two.py -> test/_cyc_one.py, which names docs/cycle.md",
            data_cyc["python"][0]["reasons"],
        )

    def test_reference_docs_file_read_by_myflames_file_uses_owner_rule(self):
        self._enable_reference_rules()
        self.write("myflames/feat_other.py", "OTHER = 1\nDOC = 'guide.md'\n")

        rc, data, _, err = self._run_for_files(["docs/guide.md"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual([e["test"] for e in data["python"]], ["test/test_feat_other.py"])
        self.assertEqual([e["suite"] for e in data["suites"]], ["feat-other.mjs"])
        self.assertTrue(
            any("read by myflames/feat_other.py" in r for r in data["python"][0]["reasons"]),
            data["python"][0]["reasons"],
        )

    def test_reference_myflames_skips_docstrings_comments_and_non_python(self):
        def add_non_py(mod_map):
            mod_map["modules"]["feat-other"]["python"].append("myflames/feat_other.js")

        self._enable_reference_rules(mutate_map=add_non_py)
        self.write(
            "myflames/feat_other.py",
            '"""Module docstring mentioning docs/guide.md."""\n'
            "# Comment mentioning docs/guide.md\n"
            "class Helper:\n"
            '    """Class docstring mentioning guide.md."""\n'
            "    def method(self):\n"
            '        """Method docstring mentioning guide.md."""\n'
            "        return 1\n"
            "async def async_fn():\n"
            '    """Async function docstring mentioning guide.md."""\n'
            "    return 2\n",
        )
        # Non-Python files under myflames/ are ignored by the reference rule.
        self.write("myflames/feat_other.js", "const doc = 'docs/guide.md';\n")

        rc, data_none, _, err = self._run_for_files(["docs/guide.md"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_none["full_python"])
        self.assertFalse(data_none["full_suites"])
        self.assertEqual(data_none["python"], [])
        self.assertEqual(data_none["suites"], [])
        self.assertTrue(
            any("docs/guide.md: no test reads it" in n for n in data_none["notes"]),
            data_none["notes"],
        )

        # Adding a real string literal path in code selects the owning module.
        self.write(
            "myflames/feat_other.py",
            '"""Module docstring mentioning docs/guide.md."""\n'
            "def load_guide(root):\n"
            '    """Docstring mentioning guide.md."""\n'
            "    return root / 'docs/guide.md'\n",
        )
        rc, data_hit, _, err = self._run_for_files(["docs/guide.md"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_hit["full_python"])
        self.assertFalse(data_hit["full_suites"])
        self.assertEqual([e["test"] for e in data_hit["python"]], ["test/test_feat_other.py"])
        self.assertEqual([e["suite"] for e in data_hit["suites"]], ["feat-other.mjs"])
        self.assertTrue(
            any("read by myflames/feat_other.py" in r for r in data_hit["python"][0]["reasons"]),
            data_hit["python"][0]["reasons"],
        )

    def test_feature_python_imported_directly_by_test_of_another_module(self):
        # test_feat_other imports a sibling file in feat-a; test_tooling imports feat_a directly.
        self.write("test/test_feat_other.py", "import unittest\nfrom myflames import feat_a_extra\n")
        self.write("test/test_tooling.py", "import unittest\nimport myflames.feat_a\n")

        rc, data, _, err = self._run_for_files(["myflames/feat_a.py"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(
            [e["test"] for e in data["python"]],
            [
                "test/test_feat_a.py",
                "test/test_feat_a_extra.py",
                "test/test_feat_b.py",
                "test/test_feat_c.py",
                "test/test_feat_other.py",
                "test/test_tooling.py",
            ],
        )
        # Only test_imports matched (not module importers), so other modules' suites are not added.
        self.assertEqual(
            [e["suite"] for e in data["suites"]],
            ["feat-a.mjs", "feat-b.mjs", "feat-c.mjs"],
        )
        by_test = dict((e["test"], e["reasons"]) for e in data["python"])
        self.assertTrue(
            any("imports myflames/feat_a_extra.py" in r for r in by_test["test/test_feat_other.py"]),
            by_test["test/test_feat_other.py"],
        )
        self.assertTrue(
            any("imports myflames/feat_a.py" in r for r in by_test["test/test_tooling.py"]),
            by_test["test/test_tooling.py"],
        )

    def test_feature_python_imported_by_platform_and_undeclared_feature(self):
        # Platform file imports feat_a: platform's declared tests are NOT taken;
        # only tests whose test_imports contain plat_conn.py are selected.
        self.write("myflames/plat_conn.py", "from . import feat_a\nCONN = feat_a.A\n")
        self.write("test/test_tooling.py", "import unittest\nimport myflames.plat_conn\n")
        # Core file imports feat_a_extra (same module feat-a): only tests importing
        # core_util.py are selected, not core's unrelated declared tests.
        self.write("myflames/core_util.py", "from . import feat_a_extra\nVALUE = feat_a_extra.A2\n")
        self.write("test/test_kit.py", "import unittest\nfrom myflames import core_util\n")
        # feat-other (layer feature) imports feat_a without declaring depends on feat-a:
        # its declared tests and suites ARE still selected.
        self.write("myflames/feat_other.py", "import myflames.feat_a\nOTHER = 1\n")
        # Shell directly imports feat_a AND test_shell imports shell_ui: shell importer
        # is ignored completely (no shell tests or suites added).
        self.write("myflames/shell_ui.py", "from . import feat_a\nUI = feat_a.A\n")
        self.write("test/test_shell.py", "import unittest\nimport myflames.shell_ui\n")

        rc, data, _, err = self._run_for_files(["myflames/feat_a.py"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(
            [e["test"] for e in data["python"]],
            [
                "test/test_feat_a.py",
                "test/test_feat_a_extra.py",
                "test/test_feat_b.py",
                "test/test_feat_c.py",
                "test/test_feat_other.py",
                "test/test_kit.py",
                "test/test_tooling.py",
            ],
        )
        self.assertEqual(
            [e["suite"] for e in data["suites"]],
            ["feat-a.mjs", "feat-b.mjs", "feat-c.mjs", "feat-other.mjs"],
        )
        by_test = dict((e["test"], e["reasons"]) for e in data["python"])
        self.assertNotIn("test/test_platform.py", by_test)
        self.assertNotIn("test/test_core.py", by_test)
        self.assertNotIn("test/test_shell.py", by_test)
        self.assertTrue(
            any(
                "imports myflames/plat_conn.py, which imports feat-a" in r
                for r in by_test["test/test_tooling.py"]
            ),
            by_test["test/test_tooling.py"],
        )
        self.assertTrue(
            any(
                "imports myflames/core_util.py, which imports feat-a" in r
                for r in by_test["test/test_kit.py"]
            ),
            by_test["test/test_kit.py"],
        )
        self.assertTrue(
            any("imports feat-a via feat-other" in r for r in by_test["test/test_feat_other.py"]),
            by_test["test/test_feat_other.py"],
        )
        by_suite = dict((e["suite"], e["reasons"]) for e in data["suites"])
        self.assertNotIn("shell.mjs", by_suite)
        self.assertTrue(
            any("imports feat-a via feat-other" in r for r in by_suite["feat-other.mjs"]),
            by_suite["feat-other.mjs"],
        )

    def test_feature_workspace_referenced_by_kit_suite_and_imported_by_other_feature(self):
        def add_ws_and_suite(mod_map):
            mod_map["modules"]["kit"]["suites"].append("kit-unit.mjs")
            mod_map["modules"]["feat-other"]["workspace"].append(
                "apps/workspace/src/FeatOtherView.tsx"
            )

        def add_manifest_suite(manifest):
            manifest["entries"]["kit-unit.mjs"] = {"kind": "suite"}

        self._enable_reference_rules(
            mutate_map=add_ws_and_suite,
            mutate_manifest=add_manifest_suite,
        )
        self.write(
            "apps/workspace/test/kit-unit.mjs",
            "const target = 'src/FeatAView.tsx';\n",
        )
        self.write(
            "apps/workspace/src/FeatOtherView.tsx",
            "import { FeatAView } from './FeatAView';\nexport const X = FeatAView;\n",
        )
        # Platform (kit) and shell workspace importers are ignored (no declared suites added).
        self.write(
            "apps/workspace/src/KitButton.tsx",
            "import { FeatAView } from './FeatAView';\nexport const KitButton = FeatAView;\n",
        )
        self.write(
            "apps/workspace/src/ShellApp.tsx",
            "import { FeatAView } from './FeatAView';\nexport const ShellApp = FeatAView;\n",
        )

        rc, data, _, err = self._run_for_files(["apps/workspace/src/FeatAView.tsx"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(data["python"], [])
        self.assertEqual(
            [e["suite"] for e in data["suites"]],
            [
                "feat-a.mjs",
                "feat-b.mjs",
                "feat-c.mjs",
                "feat-other.mjs",
                "kit-unit.mjs",
            ],
        )
        self.assertEqual(data["live_suites"], ["feat-a-live.mjs"])
        by_suite = dict((e["suite"], e["reasons"]) for e in data["suites"])
        self.assertNotIn("shell.mjs", by_suite)
        self.assertTrue(
            any("refers to apps/workspace/src/FeatAView.tsx" in r for r in by_suite["kit-unit.mjs"]),
            by_suite["kit-unit.mjs"],
        )
        self.assertFalse(
            any("via kit" in r for r in by_suite["kit-unit.mjs"]),
            by_suite["kit-unit.mjs"],
        )
        self.assertTrue(
            any("imports feat-a via feat-other" in r for r in by_suite["feat-other.mjs"]),
            by_suite["feat-other.mjs"],
        )

    def test_feature_workspace_imported_by_non_feature_selects_referencing_or_bundling_suites_one_hop(self):
        def add_modules(mod_map):
            mod_map["modules"]["core"]["workspace"].append("apps/workspace/src/CoreHelper.ts")
            mod_map["modules"]["kit"]["workspace"].append("apps/workspace/src/KitHop2.tsx")
            mod_map["modules"]["kit"]["suites"].extend(
                ["kit-ref.mjs", "kit-bundle.mjs", "kit-hop2.mjs", "kit-unrelated.mjs"]
            )
            mod_map["modules"]["shell"]["suites"].append("shell-ref.mjs")
            mod_map["modules"]["core"]["suites"].append("core-bundle.mjs")

        def add_manifest(manifest):
            for name in (
                "kit-ref.mjs",
                "kit-bundle.mjs",
                "kit-hop2.mjs",
                "kit-unrelated.mjs",
                "shell-ref.mjs",
                "core-bundle.mjs",
            ):
                manifest["entries"][name] = {"kind": "suite"}

        self._enable_reference_rules(mutate_map=add_modules, mutate_manifest=add_manifest)
        # Non-feature files directly importing feature workspace file FeatAView.tsx (1 hop):
        self.write(
            "apps/workspace/src/KitButton.tsx",
            "import { FeatAView } from './FeatAView';\nexport const KitButton = FeatAView;\n",
        )
        self.write(
            "apps/workspace/src/CoreHelper.ts",
            "import { FeatAView } from './FeatAView';\nexport const CoreHelper = FeatAView;\n",
        )
        self.write(
            "apps/workspace/src/ShellApp.tsx",
            "import { FeatAView } from './FeatAView';\nexport const ShellApp = FeatAView;\n",
        )
        # Two-hop non-feature importer (KitHop2 -> KitButton -> FeatAView): must NOT trigger.
        self.write(
            "apps/workspace/src/KitHop2.tsx",
            "import { KitButton } from './KitButton';\nexport const KitHop2 = KitButton;\n",
        )

        # Suites referencing or bundling the 1-hop non-feature importer files:
        self.write(
            "apps/workspace/test/kit-ref.mjs",
            "import path from 'node:path';\n"
            "const entry = path.join(here, '../src/KitButton.tsx');\n",
        )
        self.write(
            "apps/workspace/test/kit-bundle.mjs",
            "const re = /\\/*/;\n"
            "import { KitButton } from '../src/KitButton';\n"
            "/* end */\n"
            "export const x = [re, KitButton];\n",
        )
        self.write(
            "apps/workspace/test/core-bundle.mjs",
            "export const mods = import.meta.glob('../src/CoreHelper.*');\n",
        )
        self.write(
            "apps/workspace/test/shell-ref.mjs",
            "const src = 'src/ShellApp.tsx';\n",
        )
        # Two-hop suite and unrelated declared suites of kit/shell: must NOT be selected.
        self.write(
            "apps/workspace/test/kit-hop2.mjs",
            "const src = 'src/KitHop2.tsx';\n",
        )
        self.write("apps/workspace/test/kit-unrelated.mjs", "// unrelated kit suite\n")

        rc, data, _, err = self._run_for_files(["apps/workspace/src/FeatAView.tsx"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(data["python"], [])
        self.assertEqual(
            [e["suite"] for e in data["suites"]],
            [
                "core-bundle.mjs",
                "feat-a.mjs",
                "feat-b.mjs",
                "feat-c.mjs",
                "kit-bundle.mjs",
                "kit-ref.mjs",
                "shell-ref.mjs",
            ],
        )
        by_suite = dict((e["suite"], e["reasons"]) for e in data["suites"])
        self.assertIn(
            "apps/workspace/src/FeatAView.tsx (imported by apps/workspace/src/KitButton.tsx)",
            by_suite["kit-ref.mjs"],
        )
        self.assertIn(
            "apps/workspace/src/FeatAView.tsx (imported by apps/workspace/src/KitButton.tsx)",
            by_suite["kit-bundle.mjs"],
        )
        self.assertIn(
            "apps/workspace/src/FeatAView.tsx (imported by apps/workspace/src/CoreHelper.ts)",
            by_suite["core-bundle.mjs"],
        )
        self.assertIn(
            "apps/workspace/src/FeatAView.tsx (imported by apps/workspace/src/ShellApp.tsx)",
            by_suite["shell-ref.mjs"],
        )
        self.assertNotIn("kit-hop2.mjs", by_suite)
        self.assertNotIn("kit-unrelated.mjs", by_suite)
        self.assertNotIn("shell.mjs", by_suite)

        # Verify the bundle-spec scan selects bundling suites even without suite_references.
        with mock.patch.object(affected.module_map, "suite_references", return_value={}):
            rc, data_bundle, _, err = self._run_for_files(["apps/workspace/src/FeatAView.tsx"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_bundle["full_suites"])
        bundle_suites = dict((e["suite"], e["reasons"]) for e in data_bundle["suites"])
        self.assertIn("kit-bundle.mjs", bundle_suites)
        self.assertIn("core-bundle.mjs", bundle_suites)
        self.assertIn(
            "apps/workspace/src/FeatAView.tsx (imported by apps/workspace/src/KitButton.tsx)",
            bundle_suites["kit-bundle.mjs"],
        )
        self.assertIn(
            "apps/workspace/src/FeatAView.tsx (imported by apps/workspace/src/CoreHelper.ts)",
            bundle_suites["core-bundle.mjs"],
        )

    def test_feature_workspace_transitive_importers_cycle_and_shell_stop(self):
        def add_modules(mod_map):
            mod_map["modules"]["feat-other"]["workspace"].append(
                "apps/workspace/src/FeatOtherView.tsx"
            )
            mod_map["modules"]["feat-two-hop"] = {
                "layer": "feature",
                "description": "Two-hop feature importer",
                "depends": [],
                "python": [],
                "workspace": ["apps/workspace/src/FeatTwoHopView.tsx"],
                "scripts": [],
                "tests": [],
                "suites": ["feat-two-hop.mjs"],
            }
            mod_map["modules"]["feat-cycle-a"] = {
                "layer": "feature",
                "description": "Cycle feature A",
                "depends": [],
                "python": [],
                "workspace": ["apps/workspace/src/FeatCycleA.tsx"],
                "scripts": [],
                "tests": [],
                "suites": ["feat-cycle-a.mjs"],
            }
            mod_map["modules"]["feat-cycle-b"] = {
                "layer": "feature",
                "description": "Cycle feature B",
                "depends": [],
                "python": [],
                "workspace": ["apps/workspace/src/FeatCycleB.tsx"],
                "scripts": [],
                "tests": [],
                "suites": ["feat-cycle-b.mjs"],
            }
            mod_map["modules"]["feat-behind-shell"] = {
                "layer": "feature",
                "description": "Feature behind shell",
                "depends": [],
                "python": [],
                "workspace": ["apps/workspace/src/FeatBehindShell.tsx"],
                "scripts": [],
                "tests": [],
                "suites": ["behind-shell.mjs"],
            }
            mod_map["modules"]["kit"]["workspace"].extend(
                [
                    "apps/workspace/src/KitAfterHop.tsx",
                    "apps/workspace/src/KitHop2.tsx",
                ]
            )
            mod_map["modules"]["kit"]["suites"].extend(
                ["kit-after-hop.mjs", "kit-hop2.mjs"]
            )
            mod_map["modules"]["shell"]["suites"].append("shell-ref.mjs")

        def add_manifest(manifest):
            for name in (
                "feat-two-hop.mjs",
                "feat-cycle-a.mjs",
                "feat-cycle-b.mjs",
                "behind-shell.mjs",
                "kit-after-hop.mjs",
                "kit-hop2.mjs",
                "shell-ref.mjs",
            ):
                manifest["entries"][name] = {"kind": "suite"}

        self._enable_reference_rules(mutate_map=add_modules, mutate_manifest=add_manifest)
        # 2-hop chain: FeatTwoHopView -> FeatOtherView -> FeatAView
        # Plus cycle: FeatOtherView <-> FeatCycleA <-> FeatCycleB
        self.write(
            "apps/workspace/src/FeatOtherView.tsx",
            "import { FeatAView } from './FeatAView';\n"
            "import { FeatCycleA } from './FeatCycleA';\n"
            "export const X = [FeatAView, FeatCycleA];\n",
        )
        self.write(
            "apps/workspace/src/FeatTwoHopView.tsx",
            "import { X } from './FeatOtherView';\nexport const Y = X;\n",
        )
        self.write(
            "apps/workspace/src/FeatCycleA.tsx",
            "import { X } from './FeatOtherView';\n"
            "import { CB } from './FeatCycleB';\n"
            "export const CA = [X, CB];\n",
        )
        self.write(
            "apps/workspace/src/FeatCycleB.tsx",
            "import { CA } from './FeatCycleA';\nexport const CB = CA;\n",
        )
        # Shell boundary: ShellApp imports FeatOtherView, and FeatBehindShell imports ShellApp.
        self.write(
            "apps/workspace/src/ShellApp.tsx",
            "import { X } from './FeatOtherView';\nexport const ShellApp = X;\n",
        )
        self.write(
            "apps/workspace/src/FeatBehindShell.tsx",
            "import { ShellApp } from './ShellApp';\nexport const BS = ShellApp;\n",
        )
        self.write(
            "apps/workspace/test/shell-ref.mjs",
            "const target = 'src/ShellApp.tsx';\n",
        )
        # Non-feature importer of a 2-hop closure file (1-hop only for kit).
        self.write(
            "apps/workspace/src/KitAfterHop.tsx",
            "import { Y } from './FeatTwoHopView';\nexport const K = Y;\n",
        )
        self.write(
            "apps/workspace/src/KitHop2.tsx",
            "import { K } from './KitAfterHop';\nexport const K2 = K;\n",
        )
        self.write(
            "apps/workspace/test/kit-after-hop.mjs",
            "import { K } from '../src/KitAfterHop';\n",
        )
        self.write(
            "apps/workspace/test/kit-hop2.mjs",
            "const target = 'src/KitHop2.tsx';\n",
        )

        rc, data, _, err = self._run_for_files(["apps/workspace/src/FeatAView.tsx"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(data["python"], [])

        by_suite = dict((e["suite"], e["reasons"]) for e in data["suites"])
        self.assertIn("feat-other.mjs", by_suite)
        self.assertIn("feat-two-hop.mjs", by_suite)
        self.assertIn("feat-cycle-a.mjs", by_suite)
        self.assertIn("feat-cycle-b.mjs", by_suite)
        self.assertIn("kit-after-hop.mjs", by_suite)
        self.assertIn("shell-ref.mjs", by_suite)

        self.assertNotIn("behind-shell.mjs", by_suite)
        self.assertNotIn("shell.mjs", by_suite)
        self.assertNotIn("kit-hop2.mjs", by_suite)

        self.assertTrue(
            any(
                "imports feat-a via feat-two-hop (through apps/workspace/src/FeatOtherView.tsx)"
                in r
                for r in by_suite["feat-two-hop.mjs"]
            ),
            by_suite["feat-two-hop.mjs"],
        )
        self.assertTrue(
            any(
                "imports feat-a via feat-cycle-b (through apps/workspace/src/FeatOtherView.tsx)"
                in r
                for r in by_suite["feat-cycle-b.mjs"]
            ),
            by_suite["feat-cycle-b.mjs"],
        )
        self.assertIn(
            "apps/workspace/src/FeatAView.tsx (imported by apps/workspace/src/KitAfterHop.tsx)",
            by_suite["kit-after-hop.mjs"],
        )
        self.assertIn(
            "apps/workspace/src/FeatAView.tsx (imported by apps/workspace/src/ShellApp.tsx)",
            by_suite["shell-ref.mjs"],
        )

    def test_real_baselines_workspace_closure_selects_config_suite(self):
        files_list = self.out_dir / "baselines_changed.txt"
        files_list.write_text("apps/workspace/src/Baselines.tsx\n", encoding="utf-8")
        json_out = self.out_dir / "baselines_report.json"
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = affected.main(
                [
                    "--root", str(REPO),
                    "--files-from", str(files_list),
                    "--json-out", str(json_out),
                ]
            )
        self.assertEqual(rc, 0, err.getvalue())
        data = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(data["python"], [])
        by_suite = dict((e["suite"], e["reasons"]) for e in data["suites"])
        self.assertIn("config.mjs", by_suite)
        self.assertTrue(
            any(
                "imports workload via config (through apps/workspace/src/Health.tsx)"
                in r
                for r in by_suite["config.mjs"]
            ),
            by_suite["config.mjs"],
        )

    def test_real_ops_api_workspace_closure_selects_duration_text_suite(self):
        files_list = self.out_dir / "opsapi_changed.txt"
        files_list.write_text("apps/workspace/src/opsApi.ts\n", encoding="utf-8")
        json_out = self.out_dir / "opsapi_report.json"
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = affected.main(
                [
                    "--root", str(REPO),
                    "--files-from", str(files_list),
                    "--json-out", str(json_out),
                ]
            )
        self.assertEqual(rc, 0, err.getvalue())
        data = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(data["python"], [])
        by_suite = dict((e["suite"], e["reasons"]) for e in data["suites"])
        self.assertIn("duration-text.mjs", by_suite)
        self.assertIn(
            "apps/workspace/src/opsApi.ts (referenced by duration-text.mjs through apps/workspace/src/OpsShared.tsx)",
            by_suite["duration-text.mjs"],
        )
        self.assertIn(
            "apps/workspace/src/opsApi.ts (referenced by duration-text.mjs through apps/workspace/src/ReplicationTopology.tsx)",
            by_suite["duration-text.mjs"],
        )

    def test_feature_workspace_closure_selects_suites_referencing_or_bundling_seeds_and_closure(self):
        def add_modules(mod_map):
            mod_map["modules"]["feat-a"]["workspace"].append(
                "apps/workspace/src/FeatASeed.tsx"
            )
            mod_map["modules"]["feat-other"]["workspace"].append(
                "apps/workspace/src/FeatOtherView.tsx"
            )
            mod_map["modules"]["kit"]["suites"].extend(
                [
                    "kit-direct-bundle.mjs",
                    "kit-seed-ref.mjs",
                    "kit-seed-bundle.mjs",
                    "kit-closure-ref.mjs",
                    "kit-closure-bundle.mjs",
                    "kit-unrelated.mjs",
                ]
            )

        def add_manifest(manifest):
            for name in (
                "kit-direct-bundle.mjs",
                "kit-seed-ref.mjs",
                "kit-seed-bundle.mjs",
                "kit-closure-ref.mjs",
                "kit-closure-bundle.mjs",
                "kit-unrelated.mjs",
            ):
                manifest["entries"][name] = {"kind": "suite"}

        self._enable_reference_rules(mutate_map=add_modules, mutate_manifest=add_manifest)
        self.write(
            "apps/workspace/src/FeatASeed.tsx",
            "export const FeatASeed = () => null;\n",
        )
        self.write(
            "apps/workspace/src/FeatOtherView.tsx",
            "import { FeatAView } from './FeatAView';\nexport const FeatOtherView = FeatAView;\n",
        )
        self.write(
            "apps/workspace/test/kit-direct-bundle.mjs",
            "import { FeatAView } from '../src/FeatAView';\nexport const x = FeatAView;\n",
        )
        self.write(
            "apps/workspace/test/kit-seed-ref.mjs",
            "const target = 'src/FeatASeed.tsx';\n",
        )
        self.write(
            "apps/workspace/test/kit-seed-bundle.mjs",
            "const re = /\\/*/;\n"
            "import { FeatASeed } from '../src/FeatASeed';\n"
            "/* end */\n"
            "export const s = [re, FeatASeed];\n",
        )
        self.write(
            "apps/workspace/test/kit-closure-ref.mjs",
            "import path from 'node:path';\n"
            "const target = path.join(here, '../src/FeatOtherView.tsx');\n",
        )
        self.write(
            "apps/workspace/test/kit-closure-bundle.mjs",
            "export const mods = import.meta.glob('../src/FeatOtherView.*');\n",
        )
        self.write("apps/workspace/test/kit-unrelated.mjs", "// unrelated kit suite\n")

        rc, data, _, err = self._run_for_files(["apps/workspace/src/FeatAView.tsx"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(data["python"], [])
        by_suite = dict((e["suite"], e["reasons"]) for e in data["suites"])
        for suite_name in (
            "kit-direct-bundle.mjs",
            "kit-seed-ref.mjs",
            "kit-seed-bundle.mjs",
            "kit-closure-ref.mjs",
            "kit-closure-bundle.mjs",
        ):
            self.assertIn(suite_name, by_suite)
        self.assertNotIn("kit-unrelated.mjs", by_suite)
        self.assertIn("refers to apps/workspace/src/FeatAView.tsx", by_suite["kit-direct-bundle.mjs"])
        self.assertIn(
            "apps/workspace/src/FeatAView.tsx (referenced by kit-seed-ref.mjs through apps/workspace/src/FeatASeed.tsx)",
            by_suite["kit-seed-ref.mjs"],
        )
        self.assertIn(
            "apps/workspace/src/FeatAView.tsx (referenced by kit-seed-bundle.mjs through apps/workspace/src/FeatASeed.tsx)",
            by_suite["kit-seed-bundle.mjs"],
        )
        self.assertIn(
            "apps/workspace/src/FeatAView.tsx (referenced by kit-closure-ref.mjs through apps/workspace/src/FeatOtherView.tsx)",
            by_suite["kit-closure-ref.mjs"],
        )
        self.assertIn(
            "apps/workspace/src/FeatAView.tsx (referenced by kit-closure-bundle.mjs through apps/workspace/src/FeatOtherView.tsx)",
            by_suite["kit-closure-bundle.mjs"],
        )

        # Verify bundle-spec fallback selects bundling suites even without suite_references.
        with mock.patch.object(affected.module_map, "suite_references", return_value={}):
            rc, data_bundle, _, err = self._run_for_files(["apps/workspace/src/FeatAView.tsx"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_bundle["full_suites"])
        bundle_suites = dict((e["suite"], e["reasons"]) for e in data_bundle["suites"])
        self.assertIn("kit-direct-bundle.mjs", bundle_suites)
        self.assertIn("kit-seed-bundle.mjs", bundle_suites)
        self.assertIn("kit-closure-bundle.mjs", bundle_suites)
        self.assertIn("refers to apps/workspace/src/FeatAView.tsx", bundle_suites["kit-direct-bundle.mjs"])
        self.assertIn(
            "apps/workspace/src/FeatAView.tsx (referenced by kit-seed-bundle.mjs through apps/workspace/src/FeatASeed.tsx)",
            bundle_suites["kit-seed-bundle.mjs"],
        )
        self.assertIn(
            "apps/workspace/src/FeatAView.tsx (referenced by kit-closure-bundle.mjs through apps/workspace/src/FeatOtherView.tsx)",
            bundle_suites["kit-closure-bundle.mjs"],
        )

    def test_kit_workspace_lists_suite_references_reason_in_full_suites(self):
        self.write(
            "apps/workspace/test/feat-other.mjs",
            "import { KitButton } from '../src/KitButton';\n",
        )
        rc, data, _, err = self._run_for_files(["apps/workspace/src/KitButton.tsx"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertTrue(data["full_suites"])
        self.assertEqual([e["test"] for e in data["python"]], ["test/test_kit.py"])
        by_suite = dict((e["suite"], e["reasons"]) for e in data["suites"])
        self.assertTrue(
            any("refers to apps/workspace/src/KitButton.tsx" in r for r in by_suite["feat-other.mjs"]),
            by_suite["feat-other.mjs"],
        )
        self.assertTrue(
            any("platform/kit workspace" in r for r in by_suite["feat-other.mjs"]),
            by_suite["feat-other.mjs"],
        )

    def test_core_platform_shell_narrowed_with_impact_map(self):
        # test_feat_b directly imports core_util.py; test_feat_a executed it;
        # test_tooling has no impact record at all; other tests executed unrelated files.
        self.write("test/test_feat_b.py", "import unittest\nimport myflames.core_util\n")
        impact_path = self.out_dir / "narrow_impact.json"
        impact_path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "commit": "abc123",
                    "generated": "2026-12-14T16:00:00Z",
                    "python": {
                        "test/test_core.py": ["myflames/core_util.py"],
                        "test/test_feat_a.py": ["myflames/core_util.py"],
                        "test/test_feat_a_extra.py": ["myflames/feat_a_extra.py"],
                        "test/test_feat_b.py": ["myflames/feat_b.py"],
                        "test/test_feat_c.py": ["myflames/feat_c.py"],
                        "test/test_feat_other.py": ["myflames/feat_other.py"],
                        "test/test_kit.py": ["myflames/core_util.py"],
                        "test/test_platform.py": ["myflames/plat_conn.py"],
                        "test/test_shell.py": ["myflames/shell_ui.py"],
                    },
                    "suites": {
                        "feat-a.mjs": ["myflames/core_util.py"],
                        "feat-b.mjs": ["myflames/plat_conn.py"],
                        "feat-c.mjs": ["myflames/feat_c.py"],
                        "feat-other.mjs": ["myflames/feat_other.py"],
                        "shell.mjs": ["myflames/shell_ui.py"],
                        "tooling.mjs": [],
                        "feat-a-live.mjs": ["myflames/feat_a.py"],
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        # Core Python file narrowed with --impact.
        rc, data_core, _, err = self._run_for_files(
            ["myflames/core_util.py"], "--impact", str(impact_path)
        )
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_core["full_python"])
        self.assertTrue(data_core["narrowed"])
        self.assertFalse(data_core["full_suites"])
        self.assertEqual(
            [e["test"] for e in data_core["python"]],
            [
                "test/test_core.py",
                "test/test_feat_a.py",
                "test/test_feat_b.py",
                "test/test_kit.py",
                "test/test_tooling.py",
            ],
        )
        self.assertEqual([e["suite"] for e in data_core["suites"]], ["feat-a.mjs"])
        by_test = dict((e["test"], e["reasons"]) for e in data_core["python"])
        self.assertTrue(any("executed myflames/core_util.py" in r for r in by_test["test/test_feat_a.py"]))
        self.assertTrue(any("imports myflames/core_util.py" in r for r in by_test["test/test_feat_b.py"]))
        self.assertTrue(any("no impact record" in r for r in by_test["test/test_tooling.py"]))
        self.assertTrue(any("core/core" in r for r in by_test["test/test_core.py"]))

        # Platform Python file narrowed with --impact.
        rc, data_plat, _, err = self._run_for_files(
            ["myflames/plat_conn.py"], "--impact", str(impact_path)
        )
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_plat["full_python"])
        self.assertTrue(data_plat["narrowed"])
        self.assertFalse(data_plat["full_suites"])
        self.assertEqual(
            [e["test"] for e in data_plat["python"]],
            ["test/test_platform.py", "test/test_tooling.py"],
        )
        self.assertEqual([e["suite"] for e in data_plat["suites"]], ["feat-b.mjs"])

        # Shell Python file narrowed for Python, but suites stay full.
        rc, data_shell, _, err = self._run_for_files(
            ["myflames/shell_ui.py"], "--impact", str(impact_path)
        )
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_shell["full_python"])
        self.assertTrue(data_shell["narrowed"])
        self.assertTrue(data_shell["full_suites"])
        self.assertEqual(
            [e["test"] for e in data_shell["python"]],
            ["test/test_shell.py", "test/test_tooling.py"],
        )
        self.assertEqual([e["suite"] for e in data_shell["suites"]], ALL_SUITES)

        # Full-run file alongside core file disables narrowed flag.
        rc, data_both, _, err = self._run_for_files(
            ["myflames/core_util.py", "pyproject.toml"], "--impact", str(impact_path)
        )
        self.assertEqual(rc, 0, err)
        self.assertTrue(data_both["full_python"])
        self.assertFalse(data_both["narrowed"])

    def test_narrowed_platform_selects_no_record_suites_and_excludes_recorded_unrelated(self):
        impact_path = self.out_dir / "v2_suites.json"
        impact_path.write_text(
            json.dumps(
                {
                    "version": 2,
                    "commit": "abc123",
                    "generated": "2026-12-14T16:00:00Z",
                    "python": dict(
                        (t, {"executed": [], "imported": []}) for t in ALL_TESTS
                    ),
                    "suites": {
                        "feat-a.mjs": {
                            "executed": ["myflames/plat_conn.py"],
                            "imported": ["myflames/plat_conn.py"],
                        },
                        "feat-b.mjs": {
                            "executed": ["myflames/feat_b.py"],
                            "imported": ["myflames/feat_b.py"],
                        },
                        "feat-c.mjs": {"executed": [], "imported": []},
                        "shell.mjs": {"executed": ["myflames/shell_ui.py"], "imported": []},
                        "tooling.mjs": {"executed": [], "imported": []},
                        # feat-other.mjs (suite) and feat-a-live.mjs (live) have NO record.
                    },
                    "dropped": {"python": [], "suites": ["feat-other.mjs", "feat-a-live.mjs"]},
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        suites_out = self.out_dir / "narrow_suites.txt"
        rc, data, _, err = self._run_for_files(
            ["myflames/plat_conn.py"],
            "--impact", str(impact_path),
            "--suites-out", str(suites_out),
        )
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_suites"])
        self.assertEqual(
            [e["suite"] for e in data["suites"]],
            ["feat-a.mjs", "feat-other.mjs"],
        )
        self.assertEqual(
            suites_out.read_text(encoding="utf-8").splitlines(),
            ["feat-a.mjs", "feat-other.mjs"],
        )
        by_suite = dict((e["suite"], e["reasons"]) for e in data["suites"])
        self.assertIn("myflames/plat_conn.py (no impact record)", by_suite["feat-other.mjs"])
        self.assertEqual(data["live_suites"], ["feat-a-live.mjs"])

        # Once feat-a-live.mjs is recorded as unrelated, it is no longer selected.
        recorded_live = json.loads(impact_path.read_text(encoding="utf-8"))
        recorded_live["suites"]["feat-a-live.mjs"] = {"executed": [], "imported": []}
        impact_path.write_text(json.dumps(recorded_live, indent=2) + "\n", encoding="utf-8")
        rc, data2, _, err = self._run_for_files(
            ["myflames/plat_conn.py"], "--impact", str(impact_path)
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(data2["live_suites"], [])

    def test_feature_selects_unrecorded_and_dropped_labels_and_skips_recorded_unrelated(self):
        # Record all tests/suites EXCEPT test_tooling (unrecorded), test_kit (dropped),
        # feat-other.mjs (unrecorded), and feat-a-live.mjs (dropped live suite).
        # test_core and feat-b.mjs are recorded as unrelated and must NOT be selected.
        py_records = dict(
            (t, {"executed": [], "imported": []})
            for t in ALL_TESTS
            if t not in ("test/test_tooling.py", "test/test_kit.py")
        )
        suite_records = dict(
            (s, {"executed": [], "imported": []})
            for s in ALL_SUITES
            if s != "feat-other.mjs"
        )
        impact_path = self.out_dir / "feature_v2_gaps.json"
        impact_path.write_text(
            json.dumps(
                {
                    "version": 2,
                    "commit": "abc123",
                    "generated": "2026-12-14T16:00:00Z",
                    "python": py_records,
                    "suites": suite_records,
                    "dropped": {
                        "python": ["test/test_kit.py"],
                        "suites": ["feat-a-live.mjs"],
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        suites_out = self.out_dir / "feature_suites.txt"
        rc, data, out, err = self._run_for_files(
            ["myflames/feat_a.py"],
            "--impact",
            str(impact_path),
            "--suites-out",
            str(suites_out),
        )
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(
            [e["test"] for e in data["python"]],
            [
                "test/test_feat_a.py",
                "test/test_feat_a_extra.py",
                "test/test_feat_b.py",
                "test/test_feat_c.py",
                "test/test_kit.py",
                "test/test_tooling.py",
            ],
        )
        by_test = dict((e["test"], e["reasons"]) for e in data["python"])
        self.assertNotIn("test/test_core.py", by_test)
        self.assertNotIn("test/test_platform.py", by_test)
        self.assertIn("myflames/feat_a.py (no impact record)", by_test["test/test_tooling.py"])
        self.assertIn("myflames/feat_a.py (no impact record)", by_test["test/test_kit.py"])

        self.assertEqual(
            [e["suite"] for e in data["suites"]],
            ["feat-a.mjs", "feat-b.mjs", "feat-c.mjs", "feat-other.mjs"],
        )
        self.assertEqual(
            suites_out.read_text(encoding="utf-8").splitlines(),
            ["feat-a.mjs", "feat-b.mjs", "feat-c.mjs", "feat-other.mjs"],
        )
        by_suite = dict((e["suite"], e["reasons"]) for e in data["suites"])
        self.assertIn("myflames/feat_a.py (no impact record)", by_suite["feat-other.mjs"])
        self.assertNotIn("shell.mjs", by_suite)
        self.assertNotIn("tooling.mjs", by_suite)
        # Dropped live suite is selected in live_suites with no impact record, kept out of --suites-out.
        self.assertEqual(data["live_suites"], ["feat-a-live.mjs"])
        self.assertNotIn("feat-a-live.mjs", suites_out.read_text(encoding="utf-8").splitlines())
        self.assertIn("live-suite: feat-a-live.mjs <- ", out)
        self.assertIn("myflames/feat_a.py (no impact record)", out)

        # Editing an unrelated feature module (feat-other) still selects dropped/unrecorded
        # live suite feat-a-live.mjs only via no impact record, and keeps it out of --suites-out.
        suites_out_other = self.out_dir / "feature_other_suites.txt"
        rc_other, data_other, out_other, err_other = self._run_for_files(
            ["myflames/feat_other.py"],
            "--impact",
            str(impact_path),
            "--suites-out",
            str(suites_out_other),
        )
        self.assertEqual(rc_other, 0, err_other)
        self.assertEqual(data_other["live_suites"], ["feat-a-live.mjs"])
        self.assertNotIn(
            "feat-a-live.mjs",
            suites_out_other.read_text(encoding="utf-8").splitlines(),
        )
        self.assertIn(
            "live-suite: feat-a-live.mjs <- myflames/feat_other.py (no impact record)",
            out_other,
        )

        # Once test_kit.py, feat-other.mjs, and feat-a-live.mjs are recorded as empty,
        # none of them are selected for feat_other.py (except feat-other's own suite/test).
        impact_complete = json.loads(impact_path.read_text(encoding="utf-8"))
        impact_complete["python"]["test/test_kit.py"] = {"executed": [], "imported": []}
        impact_complete["suites"]["feat-other.mjs"] = {"executed": [], "imported": []}
        impact_complete["suites"]["feat-a-live.mjs"] = {"executed": [], "imported": []}
        impact_path.write_text(json.dumps(impact_complete, indent=2) + "\n", encoding="utf-8")
        rc, data2, _, err = self._run_for_files(
            ["myflames/feat_a.py"], "--impact", str(impact_path)
        )
        self.assertEqual(rc, 0, err)
        self.assertNotIn("test/test_kit.py", [e["test"] for e in data2["python"]])
        self.assertNotIn("feat-other.mjs", [e["suite"] for e in data2["suites"]])
        rc_o2, data_o2, _, err_o2 = self._run_for_files(
            ["myflames/feat_other.py"], "--impact", str(impact_path)
        )
        self.assertEqual(rc_o2, 0, err_o2)
        self.assertEqual(data_o2["live_suites"], [])

    def test_changed_test_selects_transitive_importers_and_handles_cycles_and_strings(self):
        # Direct importers (import, from test., importlib), 2-hop importer, cycle, and string-only mention.
        self.write("test/test_feat_a.py", "import unittest\nimport test_core\nNAME = 'base'\n")
        # Direct importers of test_feat_a:
        self.write("test/test_feat_b.py", "import unittest\nfrom test_feat_a import NAME\n")
        self.write("test/test_feat_c.py", "import unittest\nimport test.test_feat_a\n")
        self.write(
            "test/test_feat_a_extra.py",
            "import importlib\nimport unittest\nMOD = importlib.import_module('test_feat_a')\n",
        )
        # Importer of an importer (test_feat_other -> test_feat_b -> test_feat_a):
        self.write("test/test_feat_other.py", "import unittest\nimport test_feat_b\n")
        # Cycle among importers (test_kit <-> test_platform, with test_kit importing test_feat_c):
        self.write("test/test_kit.py", "import unittest\nimport test_feat_c\nimport test_platform\n")
        self.write("test/test_platform.py", "import unittest\nimport test_kit\n")
        # Cycle back to changed test (test_core <-> test_feat_a):
        self.write("test/test_core.py", "import unittest\nfrom test import test_feat_a\n")
        # String/comment-only mention must NOT be selected:
        self.write(
            "test/test_shell.py",
            "import unittest\n# import test_feat_a\nTEXT = 'from test_feat_a import NAME'\n",
        )

        rc, data, _, err = self._run_for_files(["test/test_feat_a.py"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(data["suites"], [])
        self.assertEqual(
            [e["test"] for e in data["python"]],
            [
                "test/test_core.py",
                "test/test_feat_a.py",
                "test/test_feat_a_extra.py",
                "test/test_feat_b.py",
                "test/test_feat_c.py",
                "test/test_feat_other.py",
                "test/test_kit.py",
                "test/test_platform.py",
            ],
        )
        by_test = dict((e["test"], e["reasons"]) for e in data["python"])
        self.assertNotIn("test/test_shell.py", by_test)
        self.assertEqual(by_test["test/test_feat_a.py"], ["test/test_feat_a.py (changed test)"])
        self.assertIn("imports test/test_feat_a.py", by_test["test/test_core.py"])
        self.assertIn("imports test/test_feat_a.py", by_test["test/test_feat_b.py"])
        self.assertIn("imports test/test_feat_a.py", by_test["test/test_feat_c.py"])
        self.assertIn("imports test/test_feat_a.py", by_test["test/test_feat_a_extra.py"])
        self.assertIn(
            "imports test/test_feat_b.py -> test/test_feat_a.py",
            by_test["test/test_feat_other.py"],
        )
        self.assertIn(
            "imports test/test_feat_c.py -> test/test_feat_a.py",
            by_test["test/test_kit.py"],
        )
        self.assertIn(
            "imports test/test_kit.py -> test/test_feat_c.py -> test/test_feat_a.py",
            by_test["test/test_platform.py"],
        )

    def test_changed_test_selects_importers_through_helpers_and_handles_cycles(self):
        # A = test/test_feat_a.py; helper _h imports A; helper _h2 <-> _h cycle;
        # test B (test_feat_b) imports _h; test C (test_feat_c) imports _h2;
        # test D (test_feat_other) imports test_feat_b.
        self.write("test/test_feat_a.py", "import unittest\nBASE = 1\n")
        self.write("test/_h.py", "from test_feat_a import BASE\nimport _h2\n")
        self.write("test/_h2.py", "import _h\nVAL = 2\n")
        self.write("test/test_feat_b.py", "import unittest\nimport _h\n")
        self.write("test/test_feat_c.py", "import unittest\nfrom _h2 import VAL\n")
        self.write("test/test_feat_other.py", "import unittest\nimport test_feat_b\n")

        rc, data, _, err = self._run_for_files(["test/test_feat_a.py"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data["full_python"])
        self.assertFalse(data["full_suites"])
        self.assertEqual(data["suites"], [])
        by_test = dict((e["test"], e["reasons"]) for e in data["python"])
        self.assertEqual(
            sorted(by_test),
            [
                "test/test_feat_a.py",
                "test/test_feat_b.py",
                "test/test_feat_c.py",
                "test/test_feat_other.py",
            ],
        )
        self.assertNotIn("test/_h.py", by_test)
        self.assertNotIn("test/_h2.py", by_test)
        self.assertIn("imports test/_h.py -> test/test_feat_a.py", by_test["test/test_feat_b.py"])
        self.assertIn(
            "imports test/_h2.py -> test/_h.py -> test/test_feat_a.py",
            by_test["test/test_feat_c.py"],
        )
        self.assertIn(
            "imports test/test_feat_b.py -> test/_h.py -> test/test_feat_a.py",
            by_test["test/test_feat_other.py"],
        )

    def test_real_accounts_test_selects_all_grant_coverage_through_helper(self):
        files_list = self.out_dir / "accounts_changed.txt"
        files_list.write_text("test/test_accounts.py\n", encoding="utf-8")
        json_out = self.out_dir / "accounts_report.json"
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = affected.main(
                [
                    "--root", str(REPO),
                    "--files-from", str(files_list),
                    "--json-out", str(json_out),
                ]
            )
        self.assertEqual(rc, 0, err.getvalue())
        data = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertFalse(data["full_python"])
        by_test = dict((e["test"], e["reasons"]) for e in data["python"])
        self.assertIn("test/test_all_grant_coverage.py", by_test)
        self.assertIn(
            "imports test/_all_grant_cases.py -> test/test_accounts.py",
            by_test["test/test_all_grant_coverage.py"],
        )

    def test_launcher_rule_with_map_without_map_non_py_and_boundaries(self):
        # Add myflames/io.py (feature feat-a) and myflames/lock.json (platform non-.py).
        def add_files(mod_map):
            mod_map["modules"]["feat-a"]["python"].append("myflames/io.py")
            mod_map["modules"]["platform"]["python"].append("myflames/lock.json")

        self._enable_reference_rules(mutate_map=add_files)
        self.write("myflames/io.py", "IO = 1\n")
        self.write("myflames/lock.json", '{"version": 1}\n')
        # plat_conn.py names core_util.py and lock.json in code strings.
        self.write(
            "myflames/plat_conn.py",
            "WATCHDOG = 'core_util.py'\nLOCK = 'lock.json'\n",
        )
        # feat_other.py names myflames.feat_a as a dotted module string,
        # and mentions audio.py, myflames.io.extra, and io.py only in a docstring (non-matches for io.py).
        self.write(
            "myflames/feat_other.py",
            '"""Mentions io.py in a docstring only."""\n'
            "SUB = 'python -m myflames.feat_a'\n"
            "AUDIO = 'audio.py'\n"
            "OTHER_MOD = 'myflames.io.extra'\n",
        )
        self.write("test/test_kit.py", "import unittest\nimport myflames.feat_other\n")

        impact_path = self.out_dir / "launcher_v2.json"
        impact_path.write_text(
            json.dumps(
                {
                    "version": 2,
                    "python": dict(
                        list((t, {"executed": [], "imported": []}) for t in ALL_TESTS)
                        + [
                            (
                                "test/test_feat_other.py",
                                {
                                    "executed": ["myflames/plat_conn.py"],
                                    "imported": ["myflames/plat_conn.py"],
                                },
                            ),
                            (
                                "test/test_shell.py",
                                {
                                    "executed": [],
                                    "imported": ["myflames/plat_conn.py"],
                                },
                            ),
                        ]
                    ),
                    "suites": dict(
                        list((s, {"executed": [], "imported": []}) for s in ALL_SUITES + ALL_LIVE_SUITES)
                        + [
                            (
                                "feat-other.mjs",
                                {
                                    "executed": ["myflames/plat_conn.py"],
                                    "imported": ["myflames/plat_conn.py"],
                                },
                            ),
                        ]
                    ),
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        # 1) With a map: core_util.py launched by plat_conn.py selects tests/suites having plat_conn.py
        #    in executed OR imported.
        rc, data_core, _, err = self._run_for_files(
            ["myflames/core_util.py"], "--impact", str(impact_path)
        )
        self.assertEqual(rc, 0, err)
        by_test = dict((e["test"], e["reasons"]) for e in data_core["python"])
        self.assertEqual(
            sorted(by_test),
            ["test/test_core.py", "test/test_feat_other.py", "test/test_shell.py"],
        )
        for t in ("test/test_feat_other.py", "test/test_shell.py"):
            self.assertIn(
                "myflames/plat_conn.py launches or reads myflames/core_util.py",
                by_test[t],
            )
        by_suite = dict((e["suite"], e["reasons"]) for e in data_core["suites"])
        self.assertEqual(sorted(by_suite), ["feat-other.mjs"])
        self.assertIn(
            "myflames/plat_conn.py launches or reads myflames/core_util.py",
            by_suite["feat-other.mjs"],
        )

        # 2) Non-.py platform file (myflames/lock.json) with a map: launcher + declared tests + no-record fallback.
        rc, data_lock, _, err = self._run_for_files(
            ["myflames/lock.json"], "--impact", str(impact_path)
        )
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_lock["full_python"])
        self.assertTrue(data_lock["narrowed"])
        self.assertFalse(data_lock["full_suites"])
        by_test = dict((e["test"], e["reasons"]) for e in data_lock["python"])
        self.assertEqual(
            sorted(by_test),
            ["test/test_feat_other.py", "test/test_platform.py", "test/test_shell.py"],
        )
        self.assertIn(
            "myflames/plat_conn.py launches or reads myflames/lock.json",
            by_test["test/test_feat_other.py"],
        )
        self.assertEqual([e["suite"] for e in data_lock["suites"]], ["feat-other.mjs"])

        # 3) Without a map: dotted module name ('myflames.feat_a' in feat_other.py) selects
        #    tests importing L (test_kit.py) and L's module tests (test_feat_other.py).
        rc, data_nomap, _, err = self._run_for_files(["myflames/feat_a.py"])
        self.assertEqual(rc, 0, err)
        by_test = dict((e["test"], e["reasons"]) for e in data_nomap["python"])
        for t in ("test/test_feat_other.py", "test/test_kit.py"):
            self.assertIn(
                "myflames/feat_other.py launches or reads myflames/feat_a.py",
                by_test[t],
            )

        # 4) Boundary non-match: io.py must NOT match 'audio.py', 'myflames.io.extra', or docstring 'io.py'.
        rc, data_io, _, err = self._run_for_files(["myflames/io.py"])
        self.assertEqual(rc, 0, err)
        selected_io = [e["test"] for e in data_io["python"]]
        self.assertNotIn("test/test_feat_other.py", selected_io)
        self.assertNotIn("test/test_kit.py", selected_io)

    def test_static_transitive_importers_and_shell_stop(self):
        # Feature A (feat-a) imported by platform P (plat_conn.py, via function-level import)
        # imported by feature B (feat-other); test_kit imports only feat_other.
        # Shell S (shell_ui.py) also imports feat_a, and feature feat-behind-shell imports shell_ui.py.
        def add_behind_shell(mod_map):
            mod_map["modules"]["feat-behind-shell"] = {
                "layer": "feature",
                "description": "Feature behind shell",
                "depends": [],
                "python": ["myflames/feat_behind_shell.py"],
                "workspace": [],
                "scripts": [],
                "tests": ["test/test_behind_shell.py"],
                "suites": ["behind-shell.mjs"],
            }

        def add_manifest(manifest):
            manifest["entries"]["behind-shell.mjs"] = {"kind": "suite"}

        self._enable_reference_rules(mutate_map=add_behind_shell, mutate_manifest=add_manifest)
        self.write("myflames/feat_behind_shell.py", "import myflames.shell_ui\nX = 1\n")
        self.write("test/test_behind_shell.py", "import unittest\nimport myflames.feat_behind_shell\n")
        self.write("apps/workspace/test/behind-shell.mjs", "// suite\n")

        self.write(
            "myflames/plat_conn.py",
            "def connect():\n"
            "    from . import feat_a\n"
            "    return feat_a.A\n",
        )
        self.write("myflames/feat_other.py", "from . import plat_conn\nOTHER = 1\n")
        self.write("test/test_kit.py", "import unittest\nimport myflames.feat_other\n")
        self.write("myflames/shell_ui.py", "from . import feat_a\nUI = feat_a.A\n")
        self.write("test/test_shell.py", "import unittest\nimport myflames.shell_ui\n")

        # Static mode (no impact map): follows feat_a <- plat_conn <- feat_other transitively,
        # selects test_kit (imports feat_other) and feat-other's declared test/suite,
        # names first hop myflames/plat_conn.py, and stops at shell_ui.py.
        rc, data_static, _, err = self._run_for_files(["myflames/feat_a.py"])
        self.assertEqual(rc, 0, err)
        self.assertFalse(data_static["full_python"])
        self.assertFalse(data_static["full_suites"])
        by_test = dict((e["test"], e["reasons"]) for e in data_static["python"])
        by_suite = dict((e["suite"], e["reasons"]) for e in data_static["suites"])

        self.assertIn("test/test_kit.py", by_test)
        self.assertIn("test/test_feat_other.py", by_test)
        self.assertIn("feat-other.mjs", by_suite)
        self.assertTrue(
            any("myflames/plat_conn.py" in r for r in by_test["test/test_kit.py"]),
            by_test["test/test_kit.py"],
        )
        self.assertTrue(
            any("myflames/plat_conn.py" in r for r in by_test["test/test_feat_other.py"]),
            by_test["test/test_feat_other.py"],
        )
        self.assertTrue(
            any("myflames/plat_conn.py" in r for r in by_suite["feat-other.mjs"]),
            by_suite["feat-other.mjs"],
        )
        # Expansion stops at shell_ui.py: neither shell nor feat-behind-shell is selected.
        self.assertNotIn("test/test_shell.py", by_test)
        self.assertNotIn("test/test_behind_shell.py", by_test)
        self.assertNotIn("shell.mjs", by_suite)
        self.assertNotIn("behind-shell.mjs", by_suite)

        # With an impact map loaded, keep one-hop importer rule (do not expand past plat_conn).
        empty_v2 = self.out_dir / "empty_v2.json"
        empty_v2.write_text(
            json.dumps(
                {
                    "version": 2,
                    "python": dict(
                        (t, {"executed": [], "imported": []})
                        for t in ALL_TESTS + ["test/test_behind_shell.py"]
                    ),
                    "suites": dict(
                        (s, {"executed": [], "imported": []})
                        for s in ALL_SUITES + ALL_LIVE_SUITES + ["behind-shell.mjs"]
                    ),
                }
            ),
            encoding="utf-8",
        )
        rc, data_map, _, err = self._run_for_files(
            ["myflames/feat_a.py"], "--impact", str(empty_v2)
        )
        self.assertEqual(rc, 0, err)
        map_tests = [e["test"] for e in data_map["python"]]
        map_suites = [e["suite"] for e in data_map["suites"]]
        self.assertNotIn("test/test_kit.py", map_tests)
        self.assertNotIn("test/test_feat_other.py", map_tests)
        self.assertNotIn("feat-other.mjs", map_suites)

    def test_lazy_graph_computation_skipped_for_docs_changes(self):
        self._enable_reference_rules()
        with mock.patch.object(
            affected.module_map, "python_imports", side_effect=AssertionError("python_imports called")
        ), mock.patch.object(
            affected.module_map, "workspace_imports", side_effect=AssertionError("workspace_imports called")
        ), mock.patch.object(
            affected.module_map, "test_imports", side_effect=AssertionError("test_imports called")
        ), mock.patch.object(
            affected.module_map, "suite_references", side_effect=AssertionError("suite_references called")
        ):
            rc, data, _, err = self._run_for_files(["docs/guide.md", ".claude/scratch.txt"])
            self.assertEqual(rc, 0, err)
            self.assertEqual(data["python"], [])
            self.assertEqual(data["suites"], [])

    def test_sanitize_stdout_replaces_control_chars_and_neutralizes_workflow_commands(self):
        self.assertEqual(affected.sanitize_stdout("::warning::boom"), ": :warning: :boom")
        self.assertEqual(affected.sanitize_stdout(":::"), ": : :")
        self.assertEqual(affected.sanitize_stdout("##[warning]boom"), "# #[warning]boom")
        self.assertEqual(
            affected.sanitize_stdout("a\x00b\tc\nd\re\x1bf\x7fg\u0085h\u2028i\u2029j"),
            "a?b?c?d?e?f?g?h?i?j",
        )
        self.assertEqual(affected.sanitize_stdout("\n::warning::x"), "?: :warning: :x")
        self.assertEqual(affected.sanitize_stdout("normal/path.py"), "normal/path.py")

        note_path = "docs/x\n::warning::note.md"
        unmapped_path = "src/y\n::warning::unmapped\x7f.py"
        py_out = self.out_dir / "py_sanitized.txt"
        suites_out = self.out_dir / "suites_sanitized.txt"
        with mock.patch.object(
            affected,
            "_git_changed_files",
            return_value=("HEAD", [note_path, unmapped_path]),
        ):
            rc, data, out, err = self.run_json(
                "--python-out", str(py_out),
                "--suites-out", str(suites_out),
            )
        self.assertEqual(rc, 0, err)
        self.assertNotIn("::", out)
        self.assertNotIn("##[", out)
        for line in out.splitlines():
            self.assertFalse(line.startswith("::"), "workflow command leaked to stdout: %r" % line)
        self.assertIn("docs/x?: :warning: :note.md: docs only", out)
        self.assertIn("src/y?: :warning: :unmapped?.py (unmapped)", out)
        # JSON and output files keep the exact names.
        self.assertEqual(data["changed"], [note_path, unmapped_path])
        self.assertIn("%s: docs only" % note_path, data["notes"])
        self.assertTrue(
            all("%s (unmapped)" % unmapped_path in e["reasons"] for e in data["python"])
        )
        self.assertEqual(py_out.read_text(encoding="utf-8").splitlines(), ALL_TESTS)
        self.assertEqual(suites_out.read_text(encoding="utf-8").splitlines(), ALL_SUITES)

    def test_sanitize_stdout_handles_command_markers_and_unicode_line_separators(self):
        changed_paths = [
            "docs/a\u2028::warning::x.md",
            "src/b\u0085##[warning]x\u2029.py",
        ]
        py_out = self.out_dir / "py_unicode.txt"
        suites_out = self.out_dir / "suites_unicode.txt"
        gh_out = self.out_dir / "gh_unicode.txt"
        with mock.patch.object(
            affected,
            "_git_changed_files",
            return_value=("HEAD", changed_paths),
        ):
            rc, data, out, err = self.run_json(
                "--python-out", str(py_out),
                "--suites-out", str(suites_out),
                "--github-output", str(gh_out),
            )
        self.assertEqual(rc, 0, err)
        self.assertNotIn("::", out)
        self.assertNotIn("##[", out)
        self.assertNotIn("\u2028", out)
        self.assertNotIn("\u0085", out)
        self.assertNotIn("\u2029", out)
        self.assertIn("docs/a?: :warning: :x.md: docs only", out)
        self.assertIn("src/b?# #[warning]x?.py (unmapped)", out)
        # Machine-readable outputs stay exact.
        self.assertEqual(data["changed"], changed_paths)
        self.assertIn("%s: docs only" % changed_paths[0], data["notes"])
        self.assertTrue(
            all("%s (unmapped)" % changed_paths[1] in e["reasons"] for e in data["python"])
        )
        self.assertEqual(py_out.read_text(encoding="utf-8").splitlines(), ALL_TESTS)
        self.assertEqual(suites_out.read_text(encoding="utf-8").splitlines(), ALL_SUITES)
        self.assertIn("full_python=true", gh_out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
