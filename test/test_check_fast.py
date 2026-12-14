"""Contract tests for scripts/check_fast.sh, the fast pre-handback check.

Each case names the patch defect it catches: a broken shell file or a
changed module whose own test module fails. The snippets are built by string
concatenation so this file itself stays clean for the script's line-based
heuristics when ``scripts/check_fast.sh scripts/check_fast.sh
test/test_check_fast.py`` runs.
"""

import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "check_fast.sh"

_PRIVATE_ROOT_SCRIPTS = (
    "check_fast.sh",
    "affected.py",
    "module_map.py",
    "modules.json",
    "workspace-suites.json",
    "run_tests_parallel.py",
)
_PRIVATE_ROOT_OPTIONAL_SCRIPTS = (
    "test_durations.json",
    "workspace_suite_durations.json",
)
_MODULE_ROOT_SNAPSHOT = None


def _link_or_copy_dir(src, dst):
    """Symlink directory *src* to *dst*, falling back to a copy when symlinks fail."""
    try:
        os.symlink(str(src), str(dst), target_is_directory=True)
    except OSError:
        shutil.copytree(
            str(src),
            str(dst),
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )


def _cleanup_private_root(root_path):
    """Remove a temporary check_fast root without ever traversing symlink targets."""
    root = Path(root_path)
    for rel in ("myflames", os.path.join("test", "fixtures")):
        link = root / rel
        if link.is_symlink():
            try:
                link.unlink()
            except OSError:
                pass
    shutil.rmtree(str(root), ignore_errors=True)


# Files this module wrote into the live tree before its cases moved to private
# roots. The guard checks only these, so a maintainer editing local/ or another
# session adding untracked files during a run never fails this module.
_LIVE_PROBE_GLOBS = ("test/test_checkfast_*.py", "scripts/checkfast_case_*")
_LIVE_LOCAL_MAP = "local/test_impact.json"


def _live_probe_state(root=ROOT):
    """Return (probe files present, local map (size, mtime) or None) under *root*."""
    root = Path(root)
    probes = tuple(sorted(
        path.relative_to(root).as_posix()
        for pattern in _LIVE_PROBE_GLOBS
        for path in root.glob(pattern)
    ))
    try:
        st = (root / _LIVE_LOCAL_MAP).stat()
        local_map = (st.st_size, st.st_mtime_ns)
    except OSError:
        local_map = None
    return probes, local_map


def _live_probe_diffs(before, after):
    """Return readable lines for probe files that appeared and a changed local map."""
    diffs = ["%s added" % rel for rel in sorted(set(after[0]) - set(before[0]))]
    if before[1] != after[1]:
        diffs.append("%s changed" % _LIVE_LOCAL_MAP)
    return diffs


def setUpModule():
    global _MODULE_ROOT_SNAPSHOT
    _MODULE_ROOT_SNAPSHOT = _live_probe_state(ROOT)


def tearDownModule():
    global _MODULE_ROOT_SNAPSHOT
    if _MODULE_ROOT_SNAPSHOT is None:
        return
    before = _MODULE_ROOT_SNAPSHOT
    _MODULE_ROOT_SNAPSHOT = None
    diffs = _live_probe_diffs(before, _live_probe_state(ROOT))
    if diffs:
        raise AssertionError(
            "test_check_fast wrote into the live repository:\n"
            + "\n".join("  - " + line for line in diffs)
        )


class CheckFastTests(unittest.TestCase):
    def make_private_root(self, real_tests=()):
        """Build an isolated temporary root with only what check_fast.sh reads."""
        private_root = Path(tempfile.mkdtemp(prefix="myflames-checkfast-")).resolve()
        self.addCleanup(_cleanup_private_root, private_root)

        shutil.copy2(str(ROOT / "run-tests.sh"), str(private_root / "run-tests.sh"))

        scripts_dir = private_root / "scripts"
        scripts_dir.mkdir()
        for name in _PRIVATE_ROOT_SCRIPTS:
            shutil.copy2(str(ROOT / "scripts" / name), str(scripts_dir / name))
        for name in _PRIVATE_ROOT_OPTIONAL_SCRIPTS:
            src = ROOT / "scripts" / name
            if src.is_file():
                shutil.copy2(str(src), str(scripts_dir / name))

        _link_or_copy_dir(ROOT / "myflames", private_root / "myflames")

        test_dir = private_root / "test"
        test_dir.mkdir()
        allowlist = ROOT / "test" / "skip_allowlist.txt"
        if allowlist.is_file():
            shutil.copy2(str(allowlist), str(test_dir / "skip_allowlist.txt"))
        for helper in (ROOT / "test").glob("_*.py"):
            if helper.is_file() and helper.name != "__init__.py":
                shutil.copy2(str(helper), str(test_dir / helper.name))
        fixtures = ROOT / "test" / "fixtures"
        if fixtures.is_dir():
            _link_or_copy_dir(fixtures, test_dir / "fixtures")

        real_set = set(real_tests)
        for test_file in (ROOT / "test").glob("test_*.py"):
            if not test_file.is_file():
                continue
            dst = test_dir / test_file.name
            if test_file.name in real_set:
                shutil.copy2(str(test_file), str(dst))
            else:
                dst.write_text("", encoding="utf-8")

        return private_root

    def run_check(self, *args, root=None, **env):
        target_root = Path(root) if root is not None else ROOT
        script = target_root / "scripts" / "check_fast.sh"
        merged = dict(os.environ)
        merged.pop("MYFLAMES_CHECK_FAST_ACTIVE", None)
        merged.pop("MYFLAMES_LIVE_DOCKER", None)
        merged["MYFLAMES_CHECK_FAST_IMPACT"] = "none"
        merged.setdefault("PYTHONDONTWRITEBYTECODE", "1")
        for key, value in env.items():
            if value is None:
                merged.pop(key, None)
            else:
                merged[key] = value
        proc = subprocess.Popen(
            ["/bin/sh", str(script)] + list(args),
            cwd=str(target_root),
            env=merged,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
            start_new_session=True,
        )
        try:
            stdout, _ = proc.communicate(timeout=180)
        except subprocess.TimeoutExpired:
            if os.name == "nt":
                proc.kill()
            else:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    try:
                        proc.kill()
                    except OSError:
                        pass
            try:
                stdout, _ = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout = ""
            self.fail("check_fast.sh timed out:\n" + (stdout or ""))
        return subprocess.CompletedProcess(
            proc.args, proc.returncode, stdout=stdout, stderr=""
        )

    def temp_script_file(self, name, content, root=None):
        # Under scripts/ in a private root so affected.py reports full selection
        # and only the name-matched step runs (no module matches it).
        target_root = self.make_private_root() if root is None else Path(root)
        path = target_root / "scripts" / name
        path.write_text(content, encoding="utf-8")
        return target_root, "scripts/" + name

    def test_clean_python_file_passes(self):
        private_root, rel = self.temp_script_file("checkfast_case_clean.py", "value = 1\n")
        result = self.run_check(rel, root=private_root)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("check_fast: PASS", result.stdout)

    def test_broken_shell_file_fails(self):
        # Catches a patch shipping a shell file sh -n rejects.
        private_root, rel = self.temp_script_file("checkfast_case_broken.sh", "if true; then\n")
        result = self.run_check(rel, root=private_root)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("FAIL shell " + rel, result.stdout)

    def test_no_args_no_git_exits_2(self):
        # With no arguments and no git on PATH the script prints usage.
        with tempfile.TemporaryDirectory() as empty:
            result = subprocess.run(
                ["/bin/sh", str(SCRIPT)],
                cwd=str(ROOT), env={"PATH": empty},
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                universal_newlines=True, timeout=60)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("usage", result.stdout.lower())

    def test_scripts_file_full_selection_runs_fast_without_progress(self):
        private_root, rel = self.temp_script_file("checkfast_case_scripts.py", "value = 1\n")
        started = time.monotonic()
        result = self.run_check(rel, root=private_root)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 60.0, result.stdout)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(
            "NOTE python-tests: the change reaches the full Python suite",
            result.stdout,
        )
        self.assertIn("SKIP python-tests (no name-matched modules)", result.stdout)
        self.assertNotIn("/ done;", result.stdout)
        self.assertIn("check_fast: PASS", result.stdout)

    def test_core_file_runs_only_name_matched_module(self):
        result = self.run_check("myflames/tls.py")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(
            "NOTE python-tests: the change reaches the full Python suite",
            result.stdout,
        )
        self.assertIn("1 test modules selected", result.stdout)
        self.assertIn("test_tls", result.stdout)
        self.assertIn("PASS python-tests (1 name-matched modules)", result.stdout)
        self.assertIn("check_fast: PASS", result.stdout)

    def test_nested_check_fast_skips_python_tests_only(self):
        private_root, rel = self.temp_script_file("checkfast_case_nested_broken.sh", "if true; then\n")
        result = self.run_check(rel, root=private_root, MYFLAMES_CHECK_FAST_ACTIVE="1")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("SKIP python-tests (nested check_fast run)", result.stdout)
        self.assertNotIn("NOTE python-tests", result.stdout)
        self.assertNotIn("/ done;", result.stdout)
        self.assertIn("FAIL shell " + rel, result.stdout)
        self.assertIn("check_fast: FAIL", result.stdout)

    def test_live_docker_defaults_to_zero_and_respects_caller_override(self):
        private_root = self.make_private_root()
        probe_path = private_root / "test" / "test_checkfast_env_probe.py"
        probe_code = (
            "import os\n"
            "import unittest\n"
            "from pathlib import Path\n\n"
            "class Probe(unittest.TestCase):\n"
            "    def test_env(self):\n"
            "        Path(os.environ['MYFLAMES_CHECKFAST_PROBE_OUT']).write_text(\n"
            "            os.environ.get('MYFLAMES_LIVE_DOCKER', ''), encoding='utf-8'\n"
            "        )\n"
        )
        probe_path.write_text(probe_code, encoding="utf-8")

        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "live_docker.txt"

            res_default = self.run_check(
                "test/test_checkfast_env_probe.py",
                root=private_root,
                MYFLAMES_CHECKFAST_PROBE_OUT=str(out_file),
            )
            self.assertEqual(res_default.returncode, 0, res_default.stdout)
            self.assertEqual(out_file.read_text(encoding="utf-8"), "0")

            res_override = self.run_check(
                "test/test_checkfast_env_probe.py",
                root=private_root,
                MYFLAMES_CHECKFAST_PROBE_OUT=str(out_file),
                MYFLAMES_LIVE_DOCKER="1",
            )
            self.assertEqual(res_override.returncode, 0, res_override.stdout)
            self.assertEqual(out_file.read_text(encoding="utf-8"), "1")

    def _build_impact_map(self, recorded_map, root=ROOT):
        all_tests = sorted(
            "test/" + path.name for path in (Path(root) / "test").glob("test_*.py")
        )
        python_entries = {
            test_path: {"executed": [], "imported": []} for test_path in all_tests
        }
        for test_path, sources in recorded_map.items():
            python_entries[test_path] = {
                "executed": list(sources),
                "imported": list(sources),
            }
        return {"version": 2, "python": python_entries, "suites": {}}

    def test_local_impact_map_ignored_by_default_in_run_check(self):
        private_root = self.make_private_root(real_tests=("test_tls.py",))
        local_dir = private_root / "local"
        local_dir.mkdir(exist_ok=True)
        impact_path = local_dir / "test_impact.json"
        payload = self._build_impact_map(
            {
                "test/test_tls.py": ["myflames/tls.py"],
                "test/test_check_fast.py": ["myflames/tls.py"],
            },
            root=private_root,
        )
        impact_path.write_text(json.dumps(payload), encoding="utf-8")

        started = time.monotonic()
        result = self.run_check("myflames/tls.py", root=private_root)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 60.0, result.stdout)
        self.assertIn(
            "NOTE python-tests: the change reaches the full Python suite",
            result.stdout,
        )
        self.assertIn("1 test modules selected", result.stdout)
        self.assertIn("test_tls", result.stdout)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("PASS python-tests (1 name-matched modules)", result.stdout)
        self.assertIn("check_fast: PASS", result.stdout)

    def test_explicit_impact_map_env_narrows_core_file(self):
        # A private root: the core module's other test modules are empty
        # placeholders there, so the narrowed run stays a few seconds long.
        private_root = self.make_private_root(real_tests=("test_labels.py",))
        with tempfile.TemporaryDirectory() as tmpdir:
            map_path = Path(tmpdir) / "temp_impact.json"
            payload = self._build_impact_map(
                {"test/test_labels.py": ["myflames/_labels.py"]},
                root=private_root,
            )
            map_path.write_text(json.dumps(payload), encoding="utf-8")

            started = time.monotonic()
            result = self.run_check(
                "myflames/_labels.py",
                root=private_root,
                MYFLAMES_CHECK_FAST_IMPACT=str(map_path),
            )
            self.assertLess(time.monotonic() - started, 60.0, result.stdout)
            self.assertRegex(
                result.stdout,
                r"python-tests selection: \d+ modules \((?:partial|narrowed)\)",
            )
            self.assertNotIn(
                "NOTE python-tests: the change reaches the full Python suite",
                result.stdout,
            )
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn("check_fast: PASS", result.stdout)

    def test_explicit_impact_map_missing_file_fails(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_result = self.run_check(
                "myflames/_labels.py",
                MYFLAMES_CHECK_FAST_IMPACT=str(Path(tmpdir) / "missing.json"),
            )
            self.assertNotEqual(missing_result.returncode, 0, missing_result.stdout)
            self.assertIn("FAIL python-tests", missing_result.stdout)

    def test_live_probe_guard_flags_probe_files_and_local_map_only(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fake_root = Path(tmpdir).resolve()
            for name in ("test", "scripts", "local"):
                (fake_root / name).mkdir()
            before = _live_probe_state(fake_root)
            self.assertEqual(_live_probe_diffs(before, _live_probe_state(fake_root)), [])

            # Unrelated activity in a shared checkout is ignored.
            (fake_root / "local" / "ledger.md").write_text("x\n", encoding="utf-8")
            (fake_root / "test" / "test_other.py").write_text("x = 1\n", encoding="utf-8")
            (fake_root / "stray.txt").write_text("x\n", encoding="utf-8")
            self.assertEqual(_live_probe_diffs(before, _live_probe_state(fake_root)), [])

            probe = fake_root / "test" / "test_checkfast_env_probe.py"
            probe.write_text("y = 2\n", encoding="utf-8")
            case = fake_root / "scripts" / "checkfast_case_clean.py"
            case.write_text("value = 1\n", encoding="utf-8")
            diffs = _live_probe_diffs(before, _live_probe_state(fake_root))
            self.assertIn("test/test_checkfast_env_probe.py added", diffs)
            self.assertIn("scripts/checkfast_case_clean.py added", diffs)
            probe.unlink()
            case.unlink()

            (fake_root / "local" / "test_impact.json").write_text("{}", encoding="utf-8")
            diffs = _live_probe_diffs(before, _live_probe_state(fake_root))
            self.assertEqual(diffs, ["local/test_impact.json changed"])

if __name__ == "__main__":
    unittest.main()
