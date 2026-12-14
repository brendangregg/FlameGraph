"""Security invariants for the CI test-selection action and workflows.

Reads .github/actions/selection/action.yml, .github/workflows/test.yml and
.github/workflows/workspace.yml as text (stdlib only, no PyYAML) and also
exercises the real impact-download shell step against a canned `gh` shim.

Run:
  python3 -m unittest discover -s test -p "test_ci_selection_workflow.py" -v
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

REPO = Path(__file__).resolve().parents[1]
ACTION_YML = REPO / ".github" / "actions" / "selection" / "action.yml"
TEST_YML = REPO / ".github" / "workflows" / "test.yml"
WORKSPACE_YML = REPO / ".github" / "workflows" / "workspace.yml"

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _workflow_scan as workflow_scan  # noqa: E402


def _top_section(text, key):
    """Return the lines belonging to a top-level YAML mapping key."""
    lines = text.splitlines()
    marker = key + ":"
    start = None
    for idx, line in enumerate(lines):
        if line == marker:
            start = idx + 1
            break
    if start is None:
        return None
    body = []
    for line in lines[start:]:
        if line.strip() and not line.startswith(" ") and not line.startswith("#"):
            break
        body.append(line)
    return "\n".join(body)


def _split_jobs(text):
    """Return dict[job_id, job_body_text] from a workflow file."""
    jobs_block = _top_section(text, "jobs")
    if jobs_block is None:
        return {}
    jobs = {}
    current_name = None
    current_lines = []
    for line in jobs_block.splitlines():
        match = re.match(r"^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$", line)
        if match:
            if current_name is not None:
                jobs[current_name] = "\n".join(current_lines)
            current_name = match.group(1)
            current_lines = []
        elif current_name is not None:
            current_lines.append(line)
    if current_name is not None:
        jobs[current_name] = "\n".join(current_lines)
    return jobs


def _job_permissions(job_text):
    """Return sorted list of permission entries on a job, or None if omitted."""
    lines = job_text.splitlines()
    start = None
    for idx, line in enumerate(lines):
        if line.strip() == "permissions:" and line.startswith("    "):
            start = idx + 1
            break
    if start is None:
        return None
    entries = []
    for line in lines[start:]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= 4:
            break
        entries.append(stripped)
    return sorted(entries)


def _workflow_permissions(text):
    """Return sorted list of top-level permission entries, or None if omitted."""
    section = _top_section(text, "permissions")
    if section is None:
        return None
    return sorted(
        line.strip()
        for line in section.splitlines()
        if line.strip() and not line.strip().startswith("#")
    )


def _split_steps(block_text, step_indent=6):
    """Split a `steps:` section into individual step text chunks."""
    lines = block_text.splitlines()
    prefix = " " * step_indent + "- "
    in_steps = False
    steps = []
    current = None
    for line in lines:
        if not in_steps:
            if line.strip() == "steps:":
                in_steps = True
            continue
        if line.startswith(prefix):
            if current is not None:
                steps.append("\n".join(current))
            current = [line]
        elif current is not None:
            current.append(line)
    if current is not None:
        steps.append("\n".join(current))
    return steps


def _action_step_run_script(text, step_name):
    """Extract the `run: |` shell script of *step_name* from a composite action."""
    for step in _split_steps(text, step_indent=4):
        if ("- name: " + step_name) in step:
            blocks = workflow_scan.run_blocks(step)
            if blocks:
                return textwrap.dedent(blocks[0])
    raise AssertionError("step %r not found in %s" % (step_name, ACTION_YML))


class SelectionActionInvariantsTest(unittest.TestCase):
    """Static invariants on .github/actions/selection/action.yml (S1)."""

    def setUp(self):
        self.text = ACTION_YML.read_text(encoding="utf-8")

    def test_lists_database_id_event_and_head_branch_and_filters_events(self):
        script = _action_step_run_script(self.text, "Download latest impact map")
        self.assertIn("--workflow impact.yml", script)
        self.assertIn("--branch master", script)
        self.assertIn("--json databaseId,event,headBranch", script)
        self.assertIn('"schedule"', script)
        self.assertIn('"workflow_dispatch"', script)
        self.assertIn('headBranch', script)
        self.assertNotIn("pull_request", script)
        self.assertIn("python3 -I ", script)

    def test_impact_step_keeps_non_failing_fallback(self):
        script = _action_step_run_script(self.text, "Download latest impact map")
        self.assertIn("note_no_impact()", script)
        self.assertIn("exit 0", script)
        self.assertNotIn("set -e", script)


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class SelectionActionBehaviorTest(unittest.TestCase):
    """Run the real Download latest impact map step against a fake `gh` shim (S1)."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory(prefix="myflames-selection-action-")
        self.addCleanup(self._tmpdir.cleanup)
        self.tmp = Path(self._tmpdir.name)
        self.log = self.tmp / "gh.jsonl"
        self.script = _action_step_run_script(
            ACTION_YML.read_text(encoding="utf-8"),
            "Download latest impact map",
        )
        shim = self.tmp / "gh"
        shim.write_text(
            "#!" + sys.executable + "\n"
            + textwrap.dedent("""\
                import json
                import os
                import pathlib
                import sys

                args = sys.argv[1:]
                with open(os.environ["GH_SHIM_LOG"], "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(args) + "\\n")
                if args[:2] == ["run", "list"]:
                    rc = int(os.environ.get("GH_SHIM_LIST_EXIT", "0"))
                    if rc:
                        sys.stderr.write("simulated list failure\\n")
                        sys.exit(rc)
                    sys.stdout.write(os.environ["GH_SHIM_RUNS"])
                elif args[:2] == ["run", "download"]:
                    rc = int(os.environ.get("GH_SHIM_DOWNLOAD_EXIT", "0"))
                    if rc:
                        sys.stderr.write("simulated download failure\\n")
                        sys.exit(rc)
                    out_dir = pathlib.Path(args[args.index("--dir") + 1])
                    out_dir.mkdir(parents=True, exist_ok=True)
                    (out_dir / "test_impact.json").write_text(
                        json.dumps({"version": 1, "python": {}, "suites": {}}),
                        encoding="utf-8",
                    )
                else:
                    sys.exit("unexpected gh args: " + repr(args))
                """),
            encoding="utf-8",
        )
        shim.chmod(0o755)

    def _run_step(self, runs, list_exit=0, download_exit=0):
        out_dir = self.tmp / "out"
        gh_out = self.tmp / "github_output.txt"
        if out_dir.exists():
            shutil.rmtree(str(out_dir))
        if gh_out.exists():
            gh_out.unlink()
        if self.log.exists():
            self.log.unlink()
        env = {
            "PATH": os.pathsep.join((
                str(self.tmp),
                str(Path(sys.executable).parent),
                os.defpath,
            )),
            "HOME": str(self.tmp),
            "GH_TOKEN": "fake-token",
            "GITHUB_REPOSITORY": "vgrippa/myflames",
            "GITHUB_OUTPUT": str(gh_out),
            "OUT_DIR": str(out_dir),
            "GH_SHIM_LOG": str(self.log),
            "GH_SHIM_RUNS": runs if isinstance(runs, str) else json.dumps(runs),
            "GH_SHIM_LIST_EXIT": str(list_exit),
            "GH_SHIM_DOWNLOAD_EXIT": str(download_exit),
        }
        proc = subprocess.run(
            ["bash", "--noprofile", "--norc", "-c", self.script],
            cwd=str(self.tmp),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=20,
        )
        calls = (
            [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]
            if self.log.exists()
            else []
        )
        outputs = gh_out.read_text(encoding="utf-8") if gh_out.exists() else ""
        return proc, calls, outputs

    def test_skips_fork_pull_request_run_and_picks_schedule_run(self):
        proc, calls, outputs = self._run_step([
            {"databaseId": 999, "event": "pull_request", "headBranch": "master"},
            {"databaseId": 100, "event": "schedule", "headBranch": "master"},
        ])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("has_impact=true", outputs)
        downloads = [c for c in calls if c[:2] == ["run", "download"]]
        self.assertEqual(len(downloads), 1, calls)
        self.assertEqual(downloads[0][2], "100")

    def test_ignores_only_pull_request_or_non_master_runs_without_failing(self):
        proc, calls, outputs = self._run_step([
            {"databaseId": 999, "event": "pull_request", "headBranch": "master"},
            {"databaseId": 888, "event": "workflow_dispatch", "headBranch": "fork-branch"},
        ])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("has_impact=false", outputs)
        downloads = [c for c in calls if c[:2] == ["run", "download"]]
        self.assertEqual(downloads, [], calls)

    def test_accepts_workflow_dispatch_on_master(self):
        proc, calls, outputs = self._run_step([
            {"databaseId": 200, "event": "workflow_dispatch", "headBranch": "master"},
        ])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("has_impact=true", outputs)
        downloads = [c for c in calls if c[:2] == ["run", "download"]]
        self.assertEqual(len(downloads), 1, calls)
        self.assertEqual(downloads[0][2], "200")

    def test_gh_failures_and_bad_json_are_non_failing(self):
        for label, kwargs in (
            ("list exit 1", {"runs": [], "list_exit": 1}),
            ("invalid json", {"runs": "not-json"}),
            ("download exit 1", {
                "runs": [{"databaseId": 300, "event": "schedule", "headBranch": "master"}],
                "download_exit": 1,
            }),
        ):
            with self.subTest(label):
                proc, _, outputs = self._run_step(**kwargs)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("has_impact=false", outputs)


class SelectionWorkflowInvariantsTest(unittest.TestCase):
    """Security invariants on .github/workflows/test.yml and workspace.yml (S1, S4)."""

    def setUp(self):
        self.test_yml = TEST_YML.read_text(encoding="utf-8")
        self.workspace_yml = WORKSPACE_YML.read_text(encoding="utf-8")

    def _assert_pr_trigger_safe(self, text, label):
        on_section = _top_section(text, "on")
        self.assertIsNotNone(on_section, label)
        self.assertIsNotNone(re.search(r"(?m)^  pull_request:", on_section), label)
        self.assertIsNone(re.search(r"(?m)^  pull_request_target:", on_section), label)
        self.assertNotIn("pull_request_target", text, label)

    def _assert_checkout_disables_persist_credentials(self, job_text, label):
        checkouts = [
            step for step in _split_steps(job_text)
            if "uses: actions/checkout@" in step
        ]
        self.assertEqual(len(checkouts), 1, "%s: expected 1 checkout step" % label)
        self.assertRegex(
            checkouts[0],
            r"(?m)^\s+persist-credentials:\s*false\s*$",
            "%s checkout must set persist-credentials: false" % label,
        )

    def _assert_all_checkouts_disable_persist_credentials(self, workflow_text, label):
        jobs = _split_jobs(workflow_text)
        job_ids = workflow_scan.job_names(workflow_text)
        self.assertEqual(sorted(jobs), sorted(job_ids), label)
        checked = 0
        for job_name in job_ids:
            for step in _split_steps(jobs[job_name]):
                if re.search(r"(?m)^\s*(?:-\s+)?uses:\s*actions/checkout(?:@|\s|$)", step):
                    checked += 1
                    self.assertRegex(
                        step,
                        r"(?m)^\s+persist-credentials:\s*false\s*(?:#.*)?$",
                        "%s:%s checkout must set persist-credentials: false" % (label, job_name),
                    )
        total_mentions = len(re.findall(r"actions/checkout", workflow_text))
        self.assertGreater(checked, 0, "%s: expected at least one actions/checkout step" % label)
        self.assertEqual(
            checked,
            total_mentions,
            "%s: found %d actions/checkout mentions but checked %d steps"
            % (label, total_mentions, checked),
        )

    def _assert_selection_steps_continue_on_error(self, job_text, expected_names, label):
        steps = _split_steps(job_text)
        found = []
        for step in steps:
            if (
                "./.github/actions/selection" in step
                or "scripts/shadow_misses.py" in step
                or "selection (shadow mode)" in step
            ):
                match = re.search(r"- name:\s*(.+)", step)
                name = match.group(1).strip() if match else step.splitlines()[0]
                found.append(name)
                self.assertRegex(
                    step,
                    r"(?m)^\s+continue-on-error:\s*true\s*$",
                    "%s step %r must set continue-on-error: true" % (label, name),
                )
        self.assertEqual(found, expected_names, label)

    def test_triggers_use_pull_request_and_never_pull_request_target(self):
        self._assert_pr_trigger_safe(self.test_yml, "test.yml")
        self._assert_pr_trigger_safe(self.workspace_yml, "workspace.yml")

    def test_selection_steps_keep_continue_on_error_true(self):
        test_jobs = _split_jobs(self.test_yml)
        self._assert_selection_steps_continue_on_error(
            test_jobs["test"],
            [
                "Compute test selection (shadow mode)",
                "Report selection misses (shadow mode)",
            ],
            "test.yml:test",
        )
        ws_jobs = _split_jobs(self.workspace_yml)
        self._assert_selection_steps_continue_on_error(
            ws_jobs["suites"],
            [
                "Set up Python for selection (shadow mode)",
                "Compute test selection (shadow mode)",
                "Report selection misses (shadow mode)",
            ],
            "workspace.yml:suites",
        )

    def test_job_names_are_preserved(self):
        self.assertEqual(
            workflow_scan.job_names(self.test_yml),
            ["test", "live", "windows", "module-map"],
        )
        self.assertEqual(
            workflow_scan.job_names(self.workspace_yml),
            ["shard", "suites"],
        )

    def test_test_yml_permissions_and_checkout_credentials(self):
        self.assertEqual(_workflow_permissions(self.test_yml), ["contents: read"])
        jobs = _split_jobs(self.test_yml)
        self.assertEqual(_job_permissions(jobs["test"]), ["actions: read", "contents: read"])
        for job_name in ("live", "windows", "module-map"):
            self.assertIsNone(_job_permissions(jobs[job_name]), job_name)
            self.assertNotIn("actions: read", jobs[job_name], job_name)
        self._assert_all_checkouts_disable_persist_credentials(self.test_yml, "test.yml")

    def test_workspace_yml_permissions_and_checkout_credentials(self):
        self.assertEqual(_workflow_permissions(self.workspace_yml), ["contents: read"])
        jobs = _split_jobs(self.workspace_yml)
        self.assertIsNone(_job_permissions(jobs["shard"]))
        self.assertNotIn("actions: read", jobs["shard"])
        self.assertEqual(_job_permissions(jobs["suites"]), ["actions: read", "contents: read"])
        self._assert_checkout_disables_persist_credentials(jobs["shard"], "workspace.yml:shard")
        self._assert_checkout_disables_persist_credentials(jobs["suites"], "workspace.yml:suites")

    def test_invariant_checks_catch_regressions(self):
        # Abuse cases on mutated workflow copies to verify the checkers fail when guards drop.
        bad_trigger = self.test_yml.replace("pull_request:", "pull_request_target:", 1)
        with self.assertRaises(AssertionError):
            self._assert_pr_trigger_safe(bad_trigger, "mutated trigger")

        bad_coe = _split_jobs(self.test_yml)["test"].replace("continue-on-error: true\n", "", 1)
        with self.assertRaises(AssertionError):
            self._assert_selection_steps_continue_on_error(
                bad_coe,
                [
                    "Compute test selection (shadow mode)",
                    "Report selection misses (shadow mode)",
                ],
                "mutated continue-on-error",
            )

        bad_checkout = _split_jobs(self.test_yml)["module-map"].replace(
            "          persist-credentials: false\n", ""
        )
        with self.assertRaises(AssertionError):
            self._assert_checkout_disables_persist_credentials(bad_checkout, "mutated checkout")

        bad_workflow_checkout = self.test_yml.replace(
            "          persist-credentials: false\n", "", 1
        )
        with self.assertRaises(AssertionError):
            self._assert_all_checkouts_disable_persist_credentials(
                bad_workflow_checkout, "mutated workflow checkout"
            )

        bad_perms = self.workspace_yml.replace(
            "permissions:\n  contents: read\n",
            "permissions:\n  contents: read\n  actions: read\n",
            1,
        )
        self.assertNotEqual(_workflow_permissions(bad_perms), ["contents: read"])


if __name__ == "__main__":
    unittest.main()
