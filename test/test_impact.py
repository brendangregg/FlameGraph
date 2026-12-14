"""The impact hook (scripts/impact/sitecustomize.py) and scripts/impact_map.py."""

import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / "scripts" / "impact" / "sitecustomize.py"
MAP = ROOT / "scripts" / "impact_map.py"
spec = importlib.util.spec_from_file_location("impact_map_under_test", str(MAP))
impact_map = importlib.util.module_from_spec(spec)
spec.loader.exec_module(impact_map)

MODERN = sys.version_info >= (3, 12)


class HookTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="impact-hook-")
        self.addCleanup(self.temporary.cleanup)
        self.repo = Path(self.temporary.name) / "repo"
        (self.repo / "scripts" / "impact").mkdir(parents=True)
        shutil.copy(str(HOOK), str(self.repo / "scripts" / "impact" / "sitecustomize.py"))
        (self.repo / "myflames").mkdir()
        (self.repo / "myflames" / "inside.py").write_text("def f():\n    return 1\n", encoding="utf-8")
        (self.repo / "other.py").write_text("def g():\n    return 2\n", encoding="utf-8")
        self.out = Path(self.temporary.name) / "out"

    def run_python(self, code, set_out=True, set_label=True, label="test/test_demo.py", timeout=60):
        env = os.environ.copy()
        for key in ("MYFLAMES_IMPACT_OUT", "MYFLAMES_IMPACT_LABEL"):
            env.pop(key, None)
        if set_out:
            env["MYFLAMES_IMPACT_OUT"] = str(self.out)
        if set_label:
            env["MYFLAMES_IMPACT_LABEL"] = label
        env["PYTHONPATH"] = os.pathsep.join(
            [str(self.repo / "scripts" / "impact"), str(self.repo)])
        process = subprocess.run([sys.executable, "-c", textwrap.dedent(code)], env=env, cwd=str(self.repo),
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        self.assertEqual(process.returncode, 0, process.stdout.decode())
        return process.stdout.decode()

    def records(self):
        return sorted(self.out.glob("*.txt")) if self.out.exists() else []

    @unittest.skipUnless(MODERN, "needs sys.monitoring (Python 3.12+)")
    def test_records_exactly_the_executed_repository_file(self):
        self.run_python("""
            import json, other
            import myflames.inside as inside
            inside.f()
            other.g()
        """)
        files = self.records()
        self.assertEqual(len(files), 1, files)
        self.assertRegex(files[0].name, r"^test__test_demo\.py~\d+\.txt$")
        self.assertEqual(
            files[0].read_text(encoding="utf-8").splitlines(),
            ["# label test/test_demo.py", "i myflames/inside.py", "e myflames/inside.py"],
        )

    @unittest.skipUnless(MODERN, "needs sys.monitoring (Python 3.12+)")
    def test_each_file_is_recorded_once_per_process(self):
        self.run_python("""
            import myflames.inside as inside
            for _ in range(5):
                inside.f()
            import importlib
            importlib.reload(inside)
        """)
        lines = self.records()[0].read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines, ["# label test/test_demo.py", "i myflames/inside.py", "e myflames/inside.py"])

    @unittest.skipUnless(MODERN, "needs sys.monitoring (Python 3.12+)")
    def test_dotdot_and_relative_import_paths_are_normalized(self):
        (self.repo / "tests").mkdir()
        self.run_python("""
            import os, sys
            sys.path.insert(0, os.path.join(os.getcwd(), "tests", ".."))
            import myflames.inside as inside
            inside.f()
        """)
        self.assertEqual(
            self.records()[0].read_text(encoding="utf-8").splitlines(),
            ["# label test/test_demo.py", "i myflames/inside.py", "e myflames/inside.py"],
        )

    def test_no_op_without_the_environment(self):
        code = "import myflames.inside as inside; inside.f()"
        self.run_python(code, set_out=False, set_label=True)
        self.assertEqual(self.records(), [])
        self.run_python(code, set_out=True, set_label=False)
        self.assertEqual(self.records(), [])
        self.assertFalse(self.out.exists())

    @unittest.skipUnless(MODERN, "needs sys.monitoring (Python 3.12+)")
    def test_import_only_records_i_and_calling_function_records_e(self):
        (self.repo / "myflames" / "imported_only.py").write_text(
            "VALUE = 42\n"
            "class Box:\n"
            "    TAG = 'box'\n"
            "    def get(self):\n"
            "        return self.TAG\n"
            "def run():\n"
            "    return VALUE\n",
            encoding="utf-8",
        )
        # Reading a module-level constant and class attribute records only i.
        self.run_python("""
            import myflames.imported_only as imported_only
            assert imported_only.VALUE == 42
            assert imported_only.Box.TAG == 'box'
        """)
        files = self.records()
        self.assertEqual(len(files), 1, files)
        self.assertEqual(
            files[0].read_text(encoding="utf-8").splitlines(),
            ["# label test/test_demo.py", "i myflames/imported_only.py"],
        )

        # Calling a function in inside.py while only reading constants from
        # imported_only.py records i for both and e only for inside.py.
        self.out = Path(self.temporary.name) / "out_mixed"
        self.run_python("""
            import myflames.imported_only as imported_only
            import myflames.inside as inside
            assert imported_only.VALUE == 42
            inside.f()
        """)
        files = self.records()
        self.assertEqual(len(files), 1, files)
        self.assertEqual(
            set(files[0].read_text(encoding="utf-8").splitlines()),
            {
                "# label test/test_demo.py",
                "i myflames/imported_only.py",
                "i myflames/inside.py",
                "e myflames/inside.py",
            },
        )

        # Calling a function in imported_only.py records both i and e for it.
        self.out = Path(self.temporary.name) / "out_called"
        self.run_python("""
            import myflames.imported_only as imported_only
            assert imported_only.run() == 42
        """)
        files = self.records()
        self.assertEqual(len(files), 1, files)
        self.assertEqual(
            files[0].read_text(encoding="utf-8").splitlines(),
            ["# label test/test_demo.py", "i myflames/imported_only.py", "e myflames/imported_only.py"],
        )

    @unittest.skipUnless(MODERN, "needs sys.monitoring (Python 3.12+)")
    def test_class_body_alone_records_i(self):
        class_file = self.repo / "myflames" / "class_only.py"
        class_file.write_text("class Box:\n    TAG = 'box'\n", encoding="utf-8")
        self.run_python("""
            import types
            path = %r
            mod_code = compile(open(path, encoding="utf-8").read(), path, "exec")
            cls_code = next(
                c for c in mod_code.co_consts
                if isinstance(c, types.CodeType) and c.co_name == "Box"
            )
            ns = {}
            exec(cls_code, ns)
            assert ns["TAG"] == "box"
        """ % str(class_file))
        files = self.records()
        self.assertEqual(len(files), 1, files)
        self.assertEqual(
            files[0].read_text(encoding="utf-8").splitlines(),
            ["# label test/test_demo.py", "i myflames/class_only.py"],
        )

    @unittest.skipUnless(MODERN and hasattr(os, "fork"), "needs sys.monitoring and fork")
    def test_a_forked_child_writes_its_own_file(self):
        (self.repo / "myflames" / "child_only.py").write_text(
            "VALUE = 3\ndef read_value():\n    return VALUE\n",
            encoding="utf-8",
        )
        self.run_python("""
            import os, sys
            import myflames.inside as inside
            inside.f()
            pid = os.fork()
            if pid == 0:
                import myflames.child_only
                myflames.child_only.read_value()
                os._exit(0)
            os.waitpid(pid, 0)
        """)
        files = self.records()
        self.assertEqual(len(files), 2, files)
        contents = sorted(path.read_text(encoding="utf-8").splitlines() for path in files)
        self.assertEqual(
            contents,
            [
                ["# label test/test_demo.py", "i myflames/child_only.py", "e myflames/child_only.py"],
                ["# label test/test_demo.py", "i myflames/inside.py", "e myflames/inside.py"],
            ],
        )

    @unittest.skipUnless(MODERN and os.name != "nt", "needs sys.monitoring and POSIX symlinks")
    def test_refuses_symlink_at_record_path(self):
        self.out.mkdir(parents=True, exist_ok=True)
        target = Path(self.temporary.name) / "target.txt"
        target.write_text("untouched\n", encoding="utf-8")
        self.run_python("""
            import os
            link = os.path.join(os.environ["MYFLAMES_IMPACT_OUT"], "test__test_demo.py~%%d.txt" %% os.getpid())
            os.symlink(%r, link)
            import myflames.inside as inside
            assert inside.f() == 1
        """ % str(target))
        self.assertEqual(target.read_text(encoding="utf-8"), "untouched\n")
        links = list(self.out.glob("*.txt"))
        self.assertEqual(len(links), 1)
        self.assertTrue(links[0].is_symlink())

    @unittest.skipUnless(
        MODERN and os.name != "nt" and hasattr(os, "mkfifo"),
        "needs sys.monitoring and POSIX FIFOs",
    )
    def test_refuses_fifo_at_record_path(self):
        self.out.mkdir(parents=True, exist_ok=True)
        self.run_python("""
            import os
            fifo = os.path.join(os.environ["MYFLAMES_IMPACT_OUT"], "test__test_demo.py~%d.txt" % os.getpid())
            os.mkfifo(fifo)
            import myflames.inside as inside
            assert inside.f() == 1
        """, timeout=20)
        fifos = list(self.out.glob("*.txt"))
        self.assertEqual(len(fifos), 1, fifos)
        self.assertTrue(stat.S_ISFIFO(fifos[0].lstat().st_mode))

        # Even with an active reader (so O_NONBLOCK open succeeds), fstat S_ISREG
        # must refuse the FIFO and write nothing to it.
        self.out = Path(self.temporary.name) / "out_fifo_reader"
        self.out.mkdir(parents=True, exist_ok=True)
        self.run_python("""
            import errno, os
            fifo = os.path.join(os.environ["MYFLAMES_IMPACT_OUT"], "test__test_demo.py~%d.txt" % os.getpid())
            os.mkfifo(fifo)
            reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
            try:
                import myflames.inside as inside
                assert inside.f() == 1
                try:
                    data = os.read(reader, 4096)
                except OSError as exc:
                    assert exc.errno == errno.EAGAIN, exc
                    data = b""
                assert data == b"", data
            finally:
                os.close(reader)
        """, timeout=20)
        fifos = list(self.out.glob("*.txt"))
        self.assertEqual(len(fifos), 1, fifos)
        self.assertTrue(stat.S_ISFIFO(fifos[0].lstat().st_mode))

    @unittest.skipUnless(MODERN and os.name != "nt", "needs sys.monitoring and POSIX hard links")
    def test_refuses_hardlink_at_record_path(self):
        self.out.mkdir(parents=True, exist_ok=True)
        target = Path(self.temporary.name) / "target.txt"
        target.write_text("untouched\n", encoding="utf-8")
        self.run_python("""
            import os
            link = os.path.join(os.environ["MYFLAMES_IMPACT_OUT"], "test__test_demo.py~%%d.txt" %% os.getpid())
            os.link(%r, link)
            import myflames.inside as inside
            assert inside.f() == 1
        """ % str(target))
        self.assertEqual(target.read_text(encoding="utf-8"), "untouched\n")
        links = list(self.out.glob("*.txt"))
        self.assertEqual(len(links), 1, links)
        self.assertEqual(links[0].stat().st_nlink, 2)

    @unittest.skipUnless(MODERN, "needs sys.monitoring (Python 3.12+)")
    def test_sanitizes_label_and_keeps_record_inside_output_dir(self):
        before_parent = set(os.listdir(str(self.out.parent)))
        self.run_python("""
            import myflames.inside as inside
            assert inside.f() == 1
        """, label="../escape:dir\\sub")
        files = self.records()
        self.assertEqual(len(files), 1, files)
        record_file = files[0]
        self.assertEqual(record_file.resolve().parent, self.out.resolve())
        self.assertRegex(record_file.name, r"^\.\.__escape_dir_sub~\d+\.txt$")
        self.assertEqual(
            record_file.read_text(encoding="utf-8").splitlines(),
            ["# label ../escape:dir\\sub", "i myflames/inside.py", "e myflames/inside.py"],
        )
        after_parent = set(os.listdir(str(self.out.parent)))
        self.assertEqual(after_parent - before_parent, {self.out.name})
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(record_file.stat().st_mode), 0o600)

    @unittest.skipUnless(MODERN, "needs sys.monitoring (Python 3.12+)")
    def test_double_underscore_label_survives_record_and_map(self):
        (self.repo / "myflames" / "other_mod.py").write_text("def g():\n    return 2\n", encoding="utf-8")
        self.run_python("""
            import myflames.inside as inside
            assert inside.f() == 1
        """, label="test/test_a__b.py")
        self.run_python("""
            import myflames.other_mod as other_mod
            assert other_mod.g() == 2
        """, label="test/test_a/b.py")
        files = self.records()
        self.assertEqual(len(files), 2, files)
        for path in files:
            self.assertRegex(path.name, r"^test__test_a__b\.py~\d+\.txt$")
        mapped = impact_map.build(str(self.out))
        self.assertEqual(mapped["python"], {
            "test/test_a__b.py": {
                "executed": ["myflames/inside.py"],
                "imported": ["myflames/inside.py"],
            },
            "test/test_a/b.py": {
                "executed": ["myflames/other_mod.py"],
                "imported": ["myflames/other_mod.py"],
            },
        })

    @unittest.skipUnless(MODERN, "needs sys.monitoring (Python 3.12+)")
    def test_newline_and_control_chars_in_label_written_with_question_mark_and_map(self):
        self.run_python("""
            import myflames.inside as inside
            assert inside.f() == 1
        """, label="test/test_line\nbreak.py")
        files = self.records()
        self.assertEqual(len(files), 1, files)
        self.assertEqual(
            files[0].read_text(encoding="utf-8").splitlines(),
            ["# label test/test_line?break.py", "i myflames/inside.py", "e myflames/inside.py"],
        )
        mapped = impact_map.build(str(self.out))
        self.assertEqual(mapped["python"], {
            "test/test_line?break.py": {
                "executed": ["myflames/inside.py"],
                "imported": ["myflames/inside.py"],
            },
        })

        self.out = Path(self.temporary.name) / "out_ctrl"
        bad_chars = "\x01\x09\x0a\x0d\x1f\x7f\x85\u2028\u2029"
        self.run_python("""
            import myflames.inside as inside
            assert inside.f() == 1
        """, label="test/test_café_%send.py" % bad_chars)
        ctrl_files = self.records()
        self.assertEqual(len(ctrl_files), 1, ctrl_files)
        expected_label = "test/test_café_%send.py" % ("?" * len(bad_chars))
        self.assertEqual(
            ctrl_files[0].read_text(encoding="utf-8").splitlines(),
            ["# label " + expected_label, "i myflames/inside.py", "e myflames/inside.py"],
        )
        self.assertEqual(
            impact_map.build(str(self.out))["python"],
            {expected_label: {"executed": ["myflames/inside.py"], "imported": ["myflames/inside.py"]}},
        )

        hook_spec = importlib.util.spec_from_file_location("impact_hook_helper", str(HOOK))
        hook_mod = importlib.util.module_from_spec(hook_spec)
        hook_spec.loader.exec_module(hook_mod)
        self.assertEqual(hook_mod._header_label("a\x00b\x1fc\x7fd\x85e\u2028f\u2029g"), "a?b?c?d?e?f?g")


class MapTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="impact-map-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)

    def write(self, name, text):
        path = self.directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_build_merges_v2_and_v1_records_without_result_flags(self):
        self.write("test__test_a.py~100.txt", "i myflames/a.py\ne myflames/a.py\ni myflames/b.py\n")
        self.write("test__test_a.py~101.txt", "i myflames/b.py\ne myflames/c.py\n")
        self.write("test__test_v1.py~102.txt", "myflames/legacy.py\n")
        self.write("locks.mjs~200.txt", "i myflames/locks.py\ne myflames/locks.py\n")
        self.write("test__test_empty.py~300.txt", "")
        self.write("notalabel~400.txt", "e myflames/x.py\n")
        (self.directory / "test__test_bad.py~500.txt").write_bytes(b"\xff\xfe\x00bad\n")
        output = self.directory / "map.json"
        process = subprocess.run(
            [sys.executable, str(MAP), "build", str(self.directory), "-o", str(output),
             "--commit", "abc123"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(process.returncode, 0, process.stderr.decode())
        data = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(data["version"], 2)
        self.assertEqual(data["commit"], "abc123")
        self.assertRegex(data["generated"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(data["python"], {
            "test/test_a.py": {
                "executed": ["myflames/a.py", "myflames/c.py"],
                "imported": ["myflames/a.py", "myflames/b.py"],
            },
            "test/test_empty.py": {"executed": [], "imported": []},
            "test/test_v1.py": {"executed": ["myflames/legacy.py"], "imported": []},
        })
        self.assertEqual(data["suites"], {
            "locks.mjs": {"executed": ["myflames/locks.py"], "imported": ["myflames/locks.py"]},
        })
        self.assertEqual(data["dropped"], {"python": [], "suites": []})
        warnings = process.stderr.decode()
        self.assertIn("results not checked", warnings)
        self.assertIn("test__test_bad.py~500.txt", warnings)
        self.assertIn("notalabel", warnings)

    def test_python_results_keeps_passing_and_drops_failed_timeout_and_missing(self):
        traces = self.directory / "traces"
        traces.mkdir()
        self.write("traces/python/test__test_ok.py~1.txt", "i myflames/a.py\ne myflames/a.py\n")
        self.write("traces/python/test__test_empty_ok.py~2.txt", "")
        self.write("traces/python/test__test_fail.py~3.txt", "e myflames/b.py\n")
        self.write("traces/python/test__test_timeout.py~4.txt", "i myflames/c.py\n")
        self.write("traces/python/test__test_error.py~5.txt", "e myflames/d.py\n")
        self.write("traces/python/test__test_missing.py~6.txt", "e myflames/e.py\n")
        results_path = self.directory / "python-results.json"
        results_path.write_text(json.dumps({
            "version": 1,
            "exit": 1,
            "modules": {
                "test/test_ok.py": {"status": "ok", "tests": 2, "failures": 0, "errors": 0, "skipped": 0, "seconds": 0.1},
                "test/test_empty_ok.py": {"status": "ok", "tests": 1, "failures": 0, "errors": 0, "skipped": 0, "seconds": 0.1},
                "test/test_fail.py": {"status": "failed", "tests": 1, "failures": 1, "errors": 0, "skipped": 0, "seconds": 0.1},
                "test/test_timeout.py": {"status": "timeout", "tests": 0, "failures": 0, "errors": 0, "skipped": 0, "seconds": 900.0},
                "test/test_error.py": {"status": "error", "tests": 1, "failures": 0, "errors": 1, "skipped": 0, "seconds": 0.1},
            },
        }), encoding="utf-8")
        output = self.directory / "map.json"
        process = subprocess.run(
            [sys.executable, str(MAP), "build", str(traces), "-o", str(output),
             "--python-results", str(results_path)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(process.returncode, 0, process.stderr.decode())
        data = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(data["version"], 2)
        self.assertEqual(data["python"], {
            "test/test_empty_ok.py": {"executed": [], "imported": []},
            "test/test_ok.py": {"executed": ["myflames/a.py"], "imported": ["myflames/a.py"]},
        })
        self.assertEqual(data["suites"], {})
        self.assertEqual(data["dropped"], {
            "python": ["test/test_error.py", "test/test_fail.py", "test/test_missing.py", "test/test_timeout.py"],
            "suites": [],
        })
        stderr = process.stderr.decode()
        for name in ("test/test_error.py", "test/test_fail.py", "test/test_missing.py", "test/test_timeout.py"):
            self.assertIn(name, stderr)

    def test_python_results_drops_inventory_mismatch_and_run_errors_labels(self):
        traces = self.directory / "traces_mismatch"
        traces.mkdir()
        self.write("traces_mismatch/test__test_ok.py~1.txt", "e myflames/a.py\n")
        self.write("traces_mismatch/test__test_mismatched_failed.py~2.txt", "e myflames/b.py\n")
        self.write("traces_mismatch/test__test_mismatched_run_error.py~3.txt", "e myflames/c.py\n")
        self.write("traces_mismatch/test__test_mismatched_legacy_name.py~4.txt", "e myflames/d.py\n")
        results_path = self.directory / "mismatch-python-results.json"
        results_path.write_text(json.dumps({
            "version": 1,
            "exit": 1,
            "modules": {
                "test/test_ok.py": {
                    "status": "ok", "tests": 1, "failures": 0, "errors": 0, "skipped": 0, "seconds": 0.1,
                },
                "test/test_mismatched_failed.py": {
                    "status": "failed", "reason": "inventory mismatch",
                    "tests": 1, "failures": 0, "errors": 0, "skipped": 0, "seconds": 0.1,
                },
                "test/test_mismatched_run_error.py": {
                    "status": "ok", "tests": 1, "failures": 0, "errors": 0, "skipped": 0, "seconds": 0.1,
                },
                "test/test_mismatched_legacy_name.py": {
                    "status": "ok", "tests": 1, "failures": 0, "errors": 0, "skipped": 0, "seconds": 0.1,
                },
            },
            "run_errors": [
                "inventory mismatch: test/test_mismatched_run_error.py: inventory discovered 3, worker discovered 1",
                "inventory mismatch: test_mismatched_legacy_name did not report a discovery count",
                "Test runner error: unrelated",
                123,
            ],
        }), encoding="utf-8")
        data = impact_map.build(str(traces), python_results=str(results_path))
        self.assertEqual(data["python"], {
            "test/test_ok.py": {"executed": ["myflames/a.py"], "imported": []},
        })
        self.assertEqual(data["dropped"], {
            "python": [
                "test/test_mismatched_failed.py",
                "test/test_mismatched_legacy_name.py",
                "test/test_mismatched_run_error.py",
            ],
            "suites": [],
        })

    def test_suite_receipts_keeps_passed_and_flaky_and_drops_failed_timeout_and_missing(self):
        traces = self.directory / "traces"
        receipts = self.directory / "receipts"
        traces.mkdir()
        receipts.mkdir()
        self.write("traces/suites-1/ok.mjs~1.txt", "i myflames/a.py\ne myflames/a.py\n")
        self.write("traces/suites-1/flaky.mjs~2.txt", "i myflames/b.py\n")
        self.write("traces/suites-1/fail.mjs~3.txt", "e myflames/c.py\n")
        self.write("traces/suites-2/qpass.mjs~4.txt", "e myflames/d.py\n")
        self.write("traces/suites-2/qfail.mjs~5.txt", "e myflames/e.py\n")
        self.write("traces/suites-2/timeout.mjs~6.txt", "e myflames/f.py\n")
        self.write("traces/suites-2/empty_ok.mjs~7.txt", "")
        self.write("traces/suites-2/missing.mjs~8.txt", "e myflames/g.py\n")
        (receipts / "shard-1.json").write_text(json.dumps({
            "exit_status": 1,
            "suites": [
                {"file": "ok.mjs", "seconds": 1.0, "status": "passed", "attempts": 1},
                {"file": "flaky.mjs", "seconds": 2.0, "status": "flaky", "attempts": 2},
                {"file": "fail.mjs", "seconds": 1.0, "status": "failed", "attempts": 2},
            ],
        }), encoding="utf-8")
        (receipts / "shard-2.json").write_text(json.dumps({
            "exit_status": 1,
            "suites": [
                {"file": "qpass.mjs", "seconds": 1.0, "status": "quarantined-passed", "attempts": 1},
                {"file": "qfail.mjs", "seconds": 1.0, "status": "quarantined-failed", "attempts": 1},
                {"file": "timeout.mjs", "seconds": 5.0, "status": "timed_out", "attempts": 1},
                {"file": "empty_ok.mjs", "seconds": 0.5, "status": "passed", "attempts": 1},
            ],
        }), encoding="utf-8")
        (receipts / "shard-3.json").write_text(json.dumps({
            "exit_status": 0,
            "suites": [],
        }), encoding="utf-8")
        output = self.directory / "map.json"
        process = subprocess.run(
            [sys.executable, str(MAP), "build", str(traces), "-o", str(output),
             "--suite-receipts", str(receipts)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(process.returncode, 0, process.stderr.decode())
        data = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(data["version"], 2)
        self.assertEqual(data["suites"], {
            "empty_ok.mjs": {"executed": [], "imported": []},
            "flaky.mjs": {"executed": [], "imported": ["myflames/b.py"]},
            "ok.mjs": {"executed": ["myflames/a.py"], "imported": ["myflames/a.py"]},
            "qpass.mjs": {"executed": ["myflames/d.py"], "imported": []},
        })
        self.assertEqual(data["dropped"], {
            "python": [],
            "suites": ["fail.mjs", "missing.mjs", "qfail.mjs", "timeout.mjs"],
        })
        stderr = process.stderr.decode()
        for name in ("fail.mjs", "missing.mjs", "qfail.mjs", "timeout.mjs"):
            self.assertIn(name, stderr)

    def test_commit_defaults_to_null_and_invalid_inputs_are_usage_errors(self):
        self.write("test__test_a.py~1.txt", "myflames/a.py\n")
        self.assertIsNone(impact_map.build(str(self.directory))["commit"])
        for extra in (
            ["--python-results", str(self.directory / "missing.json")],
            ["--suite-receipts", str(self.directory / "missing-dir")],
        ):
            process = subprocess.run(
                [sys.executable, str(MAP), "build", str(self.directory), "-o", str(self.directory / "o.json"), *extra],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
            self.assertEqual(process.returncode, 2)
        empty_receipts = self.directory / "empty-receipts"
        empty_receipts.mkdir()
        process = subprocess.run(
            [sys.executable, str(MAP), "build", str(self.directory), "-o", str(self.directory / "o.json"), "--suite-receipts", str(empty_receipts)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(process.returncode, 2)
        process = subprocess.run(
            [sys.executable, str(MAP), "build", str(self.directory / "nope"), "-o", str(self.directory / "o.json")],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(process.returncode, 2)

    def test_header_label_overrides_filename_and_fallback_handles_legacy_and_empty_headers(self):
        self.write("test__test_a__b.py~1.txt", "# label test/test_a__b.py\ni myflames/a.py\ne myflames/a.py\n")
        self.write("opaque~2.txt", "# label suite__one.mjs\ni myflames/ui.py\n")
        self.write("test__test_no_hdr_v2.py~3.txt", "i myflames/b.py\ne myflames/b.py\n")
        self.write("test__test_no_hdr_v1.py~4.txt", "myflames/c.py\n")
        self.write("test__test_empty_hdr.py~5.txt", "# label   \ne myflames/d.py\n")
        self.write("test__test_bare_hdr.py~6.txt", "# label\ne myflames/e.py\n")
        self.write("test__test_blank_first.py~7.txt", "\n# label test/wrong.py\ne myflames/f.py\n")
        self.write("test__test_late_hdr.py~8.txt", "i myflames/g.py\n# label test/wrong.py\n")
        data = impact_map.build(str(self.directory))
        self.assertEqual(data["python"], {
            "test/test_a__b.py": {"executed": ["myflames/a.py"], "imported": ["myflames/a.py"]},
            "test/test_bare_hdr.py": {"executed": ["myflames/e.py"], "imported": []},
            "test/test_blank_first.py": {"executed": ["myflames/f.py"], "imported": []},
            "test/test_empty_hdr.py": {"executed": ["myflames/d.py"], "imported": []},
            "test/test_late_hdr.py": {"executed": [], "imported": ["myflames/g.py"]},
            "test/test_no_hdr_v1.py": {"executed": ["myflames/c.py"], "imported": []},
            "test/test_no_hdr_v2.py": {"executed": ["myflames/b.py"], "imported": ["myflames/b.py"]},
        })
        self.assertEqual(data["suites"], {
            "suite__one.mjs": {"executed": [], "imported": ["myflames/ui.py"]},
        })

    def test_hash_lines_never_become_paths_and_emit_no_warnings(self):
        self.write(
            "test__test_a__b.py~10.txt",
            "# label test/test_a__b.py\n"
            "# header comment\n"
            "#nospace\n"
            "#\n"
            "  # indented comment\n"
            "# label test/should_not_override.py\n"
            "i myflames/a.py\n"
            "e myflames/b.py\n",
        )
        for line in ("#", "#nospace", "# comment", "# label test/x.py"):
            self.assertIsNone(impact_map._parse_record_line(line))
        output = self.directory / "map.json"
        process = subprocess.run(
            [sys.executable, str(MAP), "build", str(self.directory), "-o", str(output)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(process.returncode, 0, process.stderr.decode())
        data = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(data["python"], {
            "test/test_a__b.py": {
                "executed": ["myflames/b.py"],
                "imported": ["myflames/a.py"],
            },
        })
        stderr = process.stderr.decode()
        self.assertNotIn("malformed", stderr)
        self.assertNotIn("#", stderr)


if __name__ == "__main__":
    unittest.main()
