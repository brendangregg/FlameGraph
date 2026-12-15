"""Security invariants for the CI test-selection action and workflows.

Reads .github/actions/selection/action.yml and the test.yml, workspace.yml,
docs-sync.yml and integration.yml workflows as text (stdlib only, no PyYAML), and also
exercises the real impact-download shell step against a canned `gh` shim.

Run:
  python3 -m unittest discover -s test -p "test_ci_selection_workflow.py" -v
"""
import hashlib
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
DOCS_SYNC_YML = REPO / ".github" / "workflows" / "docs-sync.yml"
INTEGRATION_YML = REPO / ".github" / "workflows" / "integration.yml"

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


# Workflow structure the line-based owner scan can read: a document whose
# first key is at column 0, plain known keys, plain job ids with the first at
# two spaces under jobs:, job keys at four spaces and one-line job names. YAML has
# other spellings of the same key or value (block scalars, tags, anchors,
# aliases, escapes, explicit "? " keys, flow mappings, Unicode line breaks)
# that this scan would not see, so any of them in any workflow fails here.
# The keys GitHub's workflow syntax reference documents at each level.
_WORKFLOW_TOP_KEYS = ("name", "run-name", "on", "permissions", "env", "defaults", "concurrency", "cache-mode", "jobs")
_WORKFLOW_JOB_KEYS = (
    "name", "runs-on", "needs", "if", "permissions", "environment", "concurrency", "outputs", "env",
    "defaults", "steps", "timeout-minutes", "strategy", "continue-on-error", "container", "services",
    "uses", "with", "secrets", "cache-mode", "snapshot",
)
# One line, plain (starting with a letter or digit) or simply quoted, with
# no backslash (double-quoted escapes, escaped line breaks).
_WORKFLOW_JOB_NAME = re.compile(r"^    name: (?:[A-Za-z0-9][^\\]*|'[^'\\]*'|\"[^\"\\]*\")$")


def _workflow_structure_problems(text):
    """Why the owner scan cannot trust this workflow's job ids and names (empty: it can)."""
    problems = []
    if re.search(r"[\x00-\x09\x0b-\x1f\x7f\x85\u2028\u2029\ufeff]", text):
        problems.append("control character, tab, CR, BOM or Unicode line separator")
    lines = text.split("\n")
    if lines.count("jobs:") != 1:
        problems.append("not exactly one 'jobs:' line")
    in_jobs = first_key_due = first_job_due = started = False
    for number, line in enumerate(lines, 1):
        body = line.lstrip(" ")
        if not body or body.startswith("#"):
            continue
        depth = len(line) - len(body)
        where = "%d: %r" % (number, line[:60])
        # An indented first line can open a document (block or flow) whose
        # real keys sit deeper than this scan reads.
        if not started:
            started = True
            if depth:
                problems.append("the first line with content is indented " + where)
        if depth == 0:
            match = re.match(r"^([a-z][a-z-]*):(?: |$)", line)
            if not match or match.group(1) not in _WORKFLOW_TOP_KEYS:
                problems.append("top-level line is not a plain known key " + where)
            if in_jobs or first_key_due:
                problems.append("a top-level key after jobs: " + where)
            if match and match.group(1) == "jobs":
                if line != "jobs:":
                    problems.append("jobs: with an inline value " + where)
                in_jobs = first_job_due = True
            continue
        if not in_jobs:
            continue
        # A jobs block that starts deeper than two spaces puts every job id
        # where this scan reads only job keys.
        if first_job_due and depth != 2:
            problems.append("the first line under jobs: is not a job id at two spaces " + where)
        first_job_due = False
        if depth == 2:
            if first_key_due:
                problems.append("a job without keys before " + where)
            if not re.match(r"^  [a-z][a-z0-9_-]*:$", line):
                problems.append("job id line is not a plain id " + where)
            first_key_due = True
        elif first_key_due or depth == 4:
            first_key_due = False
            match = re.match(r"^    ([a-z-]+):(?: |$)", line)
            if not match or match.group(1) not in _WORKFLOW_JOB_KEYS:
                problems.append("job key is not a plain known key at 4 spaces " + where)
            elif match.group(1) == "name" and not _WORKFLOW_JOB_NAME.match(line):
                problems.append("job name is not a one-line plain or simply quoted value " + where)
        elif depth < 6:
            problems.append("indentation between job keys " + where)
    if first_key_due:
        problems.append("the last job has no keys")
    return problems


class SelectionWorkflowInvariantsTest(unittest.TestCase):
    """Security invariants on selection and all required CI checks (S1, S4)."""

    def setUp(self):
        self.test_yml = TEST_YML.read_text(encoding="utf-8")
        self.workspace_yml = WORKSPACE_YML.read_text(encoding="utf-8")
        self.docs_sync_yml = DOCS_SYNC_YML.read_text(encoding="utf-8")
        self.integration_yml = INTEGRATION_YML.read_text(encoding="utf-8")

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

    def _named_step(self, text, job, name):
        steps = _split_steps(_split_jobs(text)[job])
        matches = [step for step in steps
                   if re.search(r"(?m)^\s+- name: " + re.escape(name) + r"$", step)]
        self.assertEqual(len(matches), 1, name)
        return steps, matches[0]

    def _assert_full_test_run(self, text, job, name, expected):
        _, step = self._named_step(text, job, name)
        blocks = workflow_scan.run_blocks(step)
        self.assertEqual(len(blocks), 1, name)
        self.assertEqual(textwrap.dedent(blocks[0]).strip(), expected, name)

    def _assert_no_selection_flags(self, text):
        # Ignore full-line and inline YAML/shell comments. Keep quoted '#' text
        # so a literal hash cannot hide a subsequent selection flag.
        lines = []
        for line in text.splitlines():
            quote = None
            escaped = False
            for index, char in enumerate(line):
                if escaped:
                    escaped = False
                elif char == "\\" and quote != "'":
                    escaped = True
                elif char in ("'", '"'):
                    if quote == char:
                        quote = None
                    elif quote is None:
                        quote = char
                elif char == "#" and quote is None and (index == 0 or line[index - 1].isspace()):
                    line = line[:index]
                    break
            lines.append(line)
        # Any --o or --on... spelling: the runners take no other flag that
        # starts so, and run_tests_parallel refuses abbreviations as well.
        self.assertNotRegex("\n".join(lines), r"--o(?:n|(?![A-Za-z0-9_-]))")

    # Jobs that run the whole Python suite, with the step that runs it.
    RECEIPT_JOBS = (
        ("test", "Run Python tests"),
        ("live", "Run Python tests with live servers required"),
    )

    def _assert_python_receipts_required(self, text):
        name = "Check Python receipts"
        for job, run_name in self.RECEIPT_JOBS:
            steps, receipt = self._named_step(text, job, name)
            _, run = self._named_step(text, job, run_name)
            self.assertEqual(steps.index(receipt), steps.index(run) + 1, job)
            self._assert_full_test_run(
                text, job, name,
                "python3 -I scripts/check_python_receipts.py local/py-results.json",
            )
            self.assertNotRegex(receipt, r"(?m)^\s+continue-on-error:", job)
            self.assertNotRegex(receipt, r"(?m)^\s+if:", job)
        jobs = dict(self.RECEIPT_JOBS)
        for job, body in _split_jobs(text).items():
            if job not in jobs:
                self.assertNotIn("scripts/check_python_receipts.py", body)

    # The critical steps of every required check, pinned whole: a selection
    # flag, an if:, continue-on-error, shell:, env: or a folded run: block in
    # any of them must be a deliberate edit of this test.
    GATING_STEPS = (
        ("test_yml", "test", "Run Python tests",
         '      - name: Run Python tests\n'
         '        env:\n'
         '          # Live Docker classes belong to the integration workflow; the\n'
         '          # skip budget fails the run on any other unlisted skip.\n'
         '          MYFLAMES_LIVE_DOCKER: "0"\n'
         '          MYFLAMES_SKIP_BUDGET: "1"\n'
         '        run: |\n'
         '          mkdir -p local\n'
         '          ./run-tests.sh --result-json local/py-results.json'),
        ("test_yml", "test", "Check Python receipts",
         '      - name: Check Python receipts\n'
         '        run: python3 -I scripts/check_python_receipts.py local/py-results.json'),
        ("test_yml", "live", "Run Python tests with live servers required",
         '      - name: Run Python tests with live servers required\n'
         '        env:\n'
         '          MYFLAMES_REQUIRE_LIVE: "1"\n'
         '          MYFLAMES_SKIP_BUDGET: "1"\n'
         '        run: |\n'
         '          mkdir -p local\n'
         '          ./run-tests.sh --result-json local/py-results.json'),
        ("test_yml", "live", "Check Python receipts",
         '      - name: Check Python receipts\n'
         '        run: python3 -I scripts/check_python_receipts.py local/py-results.json'),
        ("workspace_yml", "shard", "Run workspace suites",
         '      - name: Run workspace suites\n'
         '        working-directory: apps/workspace\n'
         '        # Fixed waits in several suites fail under parallel load on 4-vCPU runners (measured locally).\n'
         '        run: |\n'
         '          npm run test:suites -- --jobs 1 --retries 1 --shard ${{ matrix.shard }}/6 \\\n'
         '            --receipt "${{ github.workspace }}/local/workspace-suites/shard-${{ matrix.shard }}.json" \\\n'
         '            --log-dir "${{ github.workspace }}/local/workspace-suites/logs-${{ matrix.shard }}"'),
        ("workspace_yml", "suites", "Prove complete suite coverage",
         '      - name: Prove complete suite coverage\n'
         '        if: always()\n'
         '        # The checker also appends flaky suite names and shards to the run summary.\n'
         '        run: node scripts/check_workspace_receipts.mjs local/workspace-suite-receipts'),
        ("workspace_yml", "suites", "Require every shard to succeed",
         '      - name: Require every shard to succeed\n'
         '        if: always()\n'
         '        env:\n'
         '          SHARD_RESULT: ${{ needs.shard.result }}\n'
         '        run: |\n'
         '          if [ "$SHARD_RESULT" != "success" ]; then\n'
         '            echo "Workspace shards finished with: $SHARD_RESULT"\n'
         '            exit 1\n'
         '          fi'),
        ("test_yml", "windows", "Credential Manager and vault tests",
         '      - name: Credential Manager and vault tests\n'
         '        run: python -m unittest discover -s test -p "test_secret_store.py" -v'),
        ("test_yml", "windows", "Connector defaults file tests",
         '      - name: Connector defaults file tests\n'
         '        run: python -m unittest discover -s test -p "test_connector.py" -v'),
        ("test_yml", "windows", "Platform-neutral server view tests",
         '      - name: Platform-neutral server view tests\n'
         '        env:\n'
         '          MYFLAMES_SECRET_BACKEND: vault\n'
         '        run: |\n'
         '          export HOME="$(mktemp -d)"\n'
         '          export USERPROFILE="$HOME"\n'
         '          for t in test_health.py test_sessions.py test_innodb_status.py test_locks.py \\\n'
         '                   test_waits.py test_io_stats.py test_indexes.py test_schema_health.py \\\n'
         '                   test_config_review.py test_ps_instruments.py test_discover.py test_report.py \\\n'
         '                   test_variables.py test_replication.py test_schema_browser.py test_live.py \\\n'
         '                   test_workspace_store.py test_editor_session.py; do\n'
         '            python -m unittest discover -s test -p "$t" -v || exit 1\n'
         '          done'),
        ("test_yml", "windows", "Workspace listener port exclusivity tests",
         '      - name: Workspace listener port exclusivity tests\n'
         '        env:\n'
         '          MYFLAMES_SECRET_BACKEND: vault\n'
         '        run: |\n'
         '          export HOME="$(mktemp -d)"\n'
         '          export USERPROFILE="$HOME"\n'
         '          python -m unittest discover -s test -p "test_ui.py" -k TestWorkspaceListenerPort -v'),
        ("test_yml", "windows", "Backend entry smoke test",
         '      - name: Backend entry smoke test\n'
         '        run: |\n'
         '          python -m myflames --version\n'
         '          python -m myflames ui --help\n'
         '          rc=0; python -m myflames frobnicate 2> /dev/null || rc=$?\n'
         '          [ "$rc" -eq 2 ] || { echo "unknown command exited $rc, expected 2"; exit 1; }'),
        ("docs_sync_yml", "changelog", "CHANGELOG entry for user-facing changes",
         '      - name: CHANGELOG entry for user-facing changes\n'
         '        env:\n'
         "          NO_CHANGELOG: ${{ contains(github.event.pull_request.labels.*.name, 'no-changelog') }}\n"
         '        run: |\n'
         '          # Both sides of a rename (--no-renames), each name whole (-z): a name\n'
         '          # holding a newline cannot pass for CHANGELOG.md.\n'
         '          changed=$(mktemp)\n'
         '          git diff --name-only --no-renames -z HEAD^1 HEAD > "$changed"\n'
         '          user_facing=()\n'
         '          changelog=no\n'
         "          while IFS= read -r -d '' file; do\n"
         '            case "$file" in\n'
         '              CHANGELOG.md|docs/release-notes/*.md) changelog=yes ;;\n'
         '            esac\n'
         '            case "$file" in\n'
         '              apps/desktop/test/*) continue ;;\n'
         '              apps/workspace/src/*|apps/desktop/*|myflames/*) ;;\n'
         '              *) continue ;;\n'
         '            esac\n'
         '            if [[ /$file =~ /tests?/ || /$file =~ /test_[^/]*\\.py$ ]]; then continue; fi\n'
         '            user_facing+=("$file")\n'
         '          done < "$changed"\n'
         '          if [ "${#user_facing[@]}" -eq 0 ]; then\n'
         '            echo "No user-facing code changed."\n'
         '          elif [ "$changelog" = "yes" ]; then\n'
         '            echo "User-facing code changed and CHANGELOG.md has an entry."\n'
         '          elif [ "$NO_CHANGELOG" = "true" ]; then\n'
         '            echo "User-facing code changed without a CHANGELOG.md entry; the PR has the no-changelog label."\n'
         '          else\n'
         '            echo "::error file=CHANGELOG.md::User-facing code changed without a CHANGELOG.md entry. Add one under [Unreleased], or label the PR no-changelog when users see no difference."\n'
         '            # Shell-quoted, one per line: a name cannot print a workflow command.\n'
         '            printf \'%q\\n\' "${user_facing[@]}"\n'
         '            exit 1\n'
         '          fi'),
        ("docs_sync_yml", "changelog", "A version change is a complete release",
         '      - name: A version change is a complete release\n'
         '        run: |\n'
         '          read_version() { python3 -c \'import json, sys; print(json.load(sys.stdin)["version"])\'; }\n'
         '          before=$(git show HEAD^1:apps/desktop/package.json | read_version)\n'
         '          after=$(read_version < apps/desktop/package.json)\n'
         '          if [ "$before" = "$after" ]; then\n'
         '            echo "The desktop version stays $after."\n'
         '          else\n'
         '            echo "The desktop version changes from $before to $after."\n'
         '            python3 scripts/check_release_sync.py "$after"\n'
         '            python3 scripts/check_release_verification.py "$after"\n'
         '          fi'),
        ("integration_yml", "integration", "Run live tests (${{ matrix.engine.name }})",
         '      - name: Run live tests (${{ matrix.engine.name }})\n'
         '        env:\n'
         '          MYFLAMES_REQUIRE_LIVE: "1"\n'
         '        run: |\n'
         '          python3 -m unittest discover -s test -p "test_connector_integration.py" -k "${{ matrix.engine.connector_class }}" -v\n'
         '          python3 -m unittest discover -s test -p "test_schema_versions_live.py" -k "${{ matrix.engine.schema_class }}" -v'),
    )
    # Job-level guards allowed on the jobs that hold those steps.
    GATING_JOBS = (
        ("test_yml", "test", []),
        ("test_yml", "live", []),
        ("test_yml", "windows", ["    defaults:"]),
        ("workspace_yml", "shard", []),
        ("workspace_yml", "suites", ["    needs: shard", "    if: always()"]),
        ("docs_sync_yml", "changelog", ["    if: github.event_name == 'pull_request'"]),
        ("integration_yml", "integration", []),
    )
    # Exact text each job holds once: the shard job's name and its whole
    # six-shard strategy (no include or exclude can drop a shard), and the
    # Windows job's intentional bash default.
    GATING_JOB_BLOCKS = (
        ("test_yml", "windows",
         "    defaults:\n"
         "      run:\n"
         "        shell: bash\n"
         "    steps:\n"),
        ("workspace_yml", "suites",
         "    needs: shard\n"
         "    if: always()\n"
         "    runs-on: ubuntu-24.04\n"),
        ("docs_sync_yml", "changelog",
         "    if: github.event_name == 'pull_request'\n"
         "    runs-on: ubuntu-latest\n"),
        ("integration_yml", "integration",
         "    strategy:\n"
         "      fail-fast: false\n"
         "      matrix:\n"
         "        engine:\n"
         "          - { name: mysql,   connector_class: TestLiveMySQL84,    schema_class: TestLiveSchemaVersionsMySQL84 }\n"
         "          - { name: mariadb, connector_class: TestLiveMariaDB114, schema_class: TestLiveSchemaVersionsMariaDB114 }\n"
         "\n"
         "    steps:\n"),
        ("workspace_yml", "shard", "    name: suites (${{ matrix.shard }}/6)\n"),
        ("workspace_yml", "shard",
         "    strategy:\n"
         "      fail-fast: false\n"
         "      matrix:\n"
         "        shard: [1, 2, 3, 4, 5, 6]\n"
         "    env:\n"),
    )

    # SHA-256 of each gating job's whole text and of each workflow's text
    # before jobs: (name, triggers, concurrency, permissions). An added step,
    # env:, container:, needs:, services:, a checkout option or a trigger
    # filter changes one of these, so any edit of the required test gate is a
    # deliberate edit of this table. The failure prints the new digest.
    GATING_TEXT_SHA256 = (
        ("test_yml", "header", "ae5d1e42e2b32fcdc6bdb80cef1f23994902505a9b516c2169c08a0a18ddf5b8"),
        ("test_yml", "test", "998408d85448529f414a5601a06b41e396c520f7d07d7856ab4e0c5410c840bb"),
        ("test_yml", "live", "32f8d0d506da4c93d6d31e2a589664cfcae6a839c35dee960364a72692358095"),
        ("test_yml", "windows", "89aa46e97887cc063b24e40d353676597ec75e4c7a4f5e92c18f6412982a66bf"),
        ("workspace_yml", "header", "3d685598a7721faf2c7b77f194b31833f4cf80647a9679f1b456407083ace536"),
        ("workspace_yml", "shard", "1c167d825401005454dd0ee2894c77779d01c3d80250b4b9cf62aa03441abe43"),
        ("workspace_yml", "suites", "016490daba0cc1b5ccfbf08d2007848632bf763d4f2462f19cfa3b9ac9a84361"),
        ("docs_sync_yml", "header", "7a8eca786e03e53491c6836c19c5ec25d11d7a1bde08d78dec30535562ad25c9"),
        ("docs_sync_yml", "changelog", "12b76b6267739034c9c6538c68297f955efcb97a7d4aa47f142d4dee767c9071"),
        ("integration_yml", "header", "49443cd00cb5fda688d89af4e343a48d53d998749f5a749b873066480a4ae2b5"),
        ("integration_yml", "integration", "f9e5cae5060779f7af9d6ad4c639eec521bdc680c7409de40cf8b58a0a68c34b"),
    )

    @staticmethod
    def _gating_text(text, part):
        if part == "header":
            return text.partition("\njobs:\n")[0]
        # The job's own lines: blank lines and the comments at job-id depth
        # that introduce the next job belong to no job.
        lines = _split_jobs(text).get(part, "").split("\n")
        while lines and (not lines[-1].strip() or re.match(r"^ {0,2}#", lines[-1])):
            lines.pop()
        return "\n".join(lines)

    def _assert_gating_text_pinned(self, texts):
        for attr, ids in (("test_yml", ["test", "live", "windows", "module-map"]),
                          ("workspace_yml", ["shard", "suites"]),
                          ("docs_sync_yml", ["changelog", "release", "store"]),
                          ("integration_yml", ["integration"])):
            text = texts[attr]
            # Printable ASCII and LF only: YAML also breaks lines at U+0085,
            # U+2028 and U+2029, which would hide keys from these line-based
            # checks (read_text already turns CRLF into LF).
            self.assertNotRegex(text, r"[^\n\x20-\x7e]", attr)
            # jobs: is the last top-level key, so nothing after the jobs can
            # add workflow env:, defaults: or a second jobs: mapping.
            top = re.findall(r"(?m)^[^\s#].*$", text)
            self.assertEqual(top[-1:], ["jobs:"], attr)
            self.assertEqual(top.count("jobs:"), 1, attr)
            # Every line at job-id depth names one of the known jobs with a
            # plain key (no quoted, escaped or explicit "? " key the split
            # would miss), and the jobs block opens with the first job.
            block = text.partition("\njobs:\n")[2].split("\n")
            content = [line for line in block if line.strip() and not line.lstrip().startswith("#")]
            self.assertTrue(content and re.match(r"^  [A-Za-z0-9_-]+:\s*(?:#.*)?$", content[0]), attr)
            shallow = [line for line in content if not line.startswith("   ")]
            self.assertTrue(all(re.match(r"^  [A-Za-z0-9_-]+:\s*(?:#.*)?$", line) for line in shallow),
                            "%s: %r" % (attr, shallow))
            self.assertEqual([line.split(":")[0].strip() for line in shallow], ids, attr)
        for attr, part, digest in self.GATING_TEXT_SHA256:
            text = texts[attr]
            if part != "header":
                ids = re.findall(r"(?m)^  [\"']?%s[\"']?\s*:" % re.escape(part), text)
                self.assertEqual(len(ids), 1, "%s %s: one job with this id" % (attr, part))
            actual = hashlib.sha256(self._gating_text(text, part).encode("utf-8")).hexdigest()
            self.assertEqual(
                actual, digest,
                "%s %s changed: a change to the required test gate needs a security review; "
                "then set its GATING_TEXT_SHA256 entry to %s" % (attr, part, actual))

    def _texts(self):
        return {"test_yml": self.test_yml, "workspace_yml": self.workspace_yml,
                "docs_sync_yml": self.docs_sync_yml, "integration_yml": self.integration_yml}

    def _assert_shadow_mode(self, texts, pinned_text=True):
        self._assert_gating_steps_pinned(texts)
        self._assert_gating_jobs_unguarded(texts)
        self._assert_no_selection_flags(texts["test_yml"])
        self._assert_no_selection_flags(texts["workspace_yml"])
        if pinned_text:
            self._assert_gating_text_pinned(texts)

    @staticmethod
    def _without_trailing_comments(step):
        # A comment after a step's last line introduces the next step.
        lines = step.rstrip("\n").split("\n")
        while lines and (not lines[-1].strip() or lines[-1].lstrip().startswith("#")):
            lines.pop()
        return "\n".join(lines)

    def _assert_gating_steps_pinned(self, texts):
        for attr, job, name, expected in self.GATING_STEPS:
            _, step = self._named_step(texts[attr], job, name)
            self.assertEqual(self._without_trailing_comments(step), expected, "%s %s: %s" % (attr, job, name))

    def _assert_gating_jobs_unguarded(self, texts):
        for attr in texts:
            self.assertIsNone(_top_section(texts[attr], "defaults"), attr)
            self.assertNotRegex(texts[attr], r"(?m)^[\"']?defaults[\"']?\s*:", attr)
        for attr, job, allowed in self.GATING_JOBS:
            body = _split_jobs(texts[attr])[job]
            label = "%s %s" % (attr, job)
            # Job keys sit at four spaces wherever they appear, after steps:
            # included (YAML mappings are unordered); step keys sit deeper.
            guards = re.findall(
                r"(?m)^ {4}[\"']?(?:if|continue-on-error|defaults|needs)[\"']?\s*:.*$", body)
            self.assertEqual(guards, allowed, label)
            # Only an exact, pinned defaults stanza may supply a shell.
            # Removing it here still leaves any duplicate or step override.
            without_defaults = body
            for block_attr, block_job, block in self.GATING_JOB_BLOCKS:
                if (attr, job) == (block_attr, block_job) and block.startswith("    defaults:\n"):
                    without_defaults = without_defaults.replace(block, "", 1)
            # A step's first key follows its "- " ("- shell: sh").
            self.assertNotRegex(without_defaults, r"(?m)^\s*-?\s*[\"']?(?:shell|defaults)[\"']?\s*:", label)
            self.assertNotRegex(body, r"(?m)^\s*-?\s*[\"']?(?:include|exclude)[\"']?\s*:", label)
            self.assertLessEqual(len(re.findall(r"(?m)^ {4}[\"']?strategy[\"']?\s*:", body)), 1, label)
        for attr, job, block in self.GATING_JOB_BLOCKS:
            body = _split_jobs(texts[attr])[job] + "\n"
            self.assertEqual(body.count(block), 1, "%s %s: %r" % (attr, job, block))

    def test_shadow_mode_runs_every_python_test_and_workspace_suite(self):
        self._assert_shadow_mode(self._texts())

    def test_python_receipts_are_required_after_tests(self):
        self._assert_python_receipts_required(self.test_yml)

    def _assert_mutant_caught(self, attr, mutant, pinned_text=False):
        texts = self._texts()
        self.assertNotEqual(texts[attr], mutant)
        texts[attr] = mutant
        with self.assertRaises(AssertionError):
            self._assert_shadow_mode(texts, pinned_text=pinned_text)

    def test_shadow_mode_checks_catch_selection_and_receipt_regressions(self):
        # Exercise the exact workflow mutants reported by the security gate.
        for attr, old, new in (
            ("test_yml", "./run-tests.sh --result-json local/py-results.json",
             "./run-tests.sh --only-from local/selection/python.txt --result-json local/py-results.json"),
            ("workspace_yml", "npm run test:suites -- --jobs 1 --retries 1 --shard",
             "npm run test:suites -- --jobs 1 --retries 1 --only-from local/selection/suites.txt --shard"),
        ):
            mutant = getattr(self, attr).replace(old, new, 1)
            with self.subTest(workflow=attr):
                self._assert_mutant_caught(attr, mutant)
                with self.assertRaises(AssertionError):
                    self._assert_no_selection_flags(mutant)
        test_step = dict((n, e) for _, _, n, e in self.GATING_STEPS)
        receipts_pin = test_step["Check Python receipts"]
        python_pin = test_step["Run Python tests"]
        coverage_pin = test_step["Prove complete suite coverage"]
        for attr, old, new in (
            ("test_yml", python_pin, python_pin.replace("run: |", "run: >-")),
            ("test_yml", receipts_pin, receipts_pin + "\n        if: false"),
            ("test_yml", receipts_pin, receipts_pin + '\n        "if": false'),
            ("test_yml", receipts_pin, receipts_pin + "\n        if : false"),
            ("test_yml", receipts_pin, receipts_pin + "\n        continue-on-error : true"),
            ("test_yml", receipts_pin, receipts_pin + "\n        shell: true {0}"),
            ("test_yml", "  test:\n    runs-on:", "  test:\n    if: false\n    runs-on:"),
            ("test_yml", "  test:\n    runs-on:", "  test:\n    continue-on-error: true\n    runs-on:"),
            ("test_yml", "  test:\n    runs-on:",
             "  test:\n    defaults:\n      run:\n        shell: true {0}\n    runs-on:"),
            ("test_yml", "\njobs:\n", "\ndefaults:\n  run:\n    shell: true {0}\njobs:\n"),
            ("workspace_yml", coverage_pin, coverage_pin + "\n        continue-on-error: true"),
            ("workspace_yml", "        shard: [1, 2, 3, 4, 5, 6]", "        shard: [1]"),
            ("workspace_yml", "    needs: shard\n    if: always()", "    needs: shard\n    if: false"),
            ("workspace_yml", "        shard: [1, 2, 3, 4, 5, 6]\n",
             "        shard: [1, 2, 3, 4, 5, 6]\n        exclude:\n          - shard: 6\n"),
            ("workspace_yml", "        shard: [1, 2, 3, 4, 5, 6]\n",
             "        shard: [1, 2, 3, 4, 5, 6]\n        include:\n          - extra: 1\n"),
        ) + tuple(
            # Job-level guards after the last step (YAML keys are unordered).
            (attr, body, body.rstrip("\n") + "\n" + guard)
            for attr, job in (("test_yml", "test"), ("test_yml", "live"),
                              ("test_yml", "windows"),
                              ("workspace_yml", "shard"), ("workspace_yml", "suites"),
                              ("docs_sync_yml", "changelog"), ("integration_yml", "integration"))
            for body in [_split_jobs(getattr(self, attr))[job]]
            for guard in ("    if: false", "    continue-on-error: true")
        ) + tuple(
            # A second strategy after the steps would replace the pinned one.
            (attr, body, body.rstrip("\n") + "\n    strategy:\n      matrix:\n        shard: [1]")
            for attr, job in (("test_yml", "test"), ("workspace_yml", "shard"))
            for body in [_split_jobs(getattr(self, attr))[job]]
        ):
            mutant = getattr(self, attr).replace(old, new, 1)
            with self.subTest(mutant=new):
                self._assert_mutant_caught(attr, mutant)
        for flag in ("--only x", "--only=x", "--only-from x", "--only-from=x",
                     "--only; echo x", "--only-from; echo x", "--only-f x", "--onl x", "--o x"):
            with self.subTest(flag=flag):
                self._assert_no_selection_flags("run: echo ok # " + flag)
                with self.assertRaises(AssertionError):
                    self._assert_no_selection_flags("run: echo " + flag)
                with self.assertRaises(AssertionError):
                    self._assert_no_selection_flags('run: echo "#" ' + flag)
        steps, receipt = self._named_step(self.test_yml, "test", "Check Python receipts")
        _, run = self._named_step(self.test_yml, "test", "Run Python tests")
        live = _split_jobs(self.test_yml)["live"]
        _, live_receipt = self._named_step(self.test_yml, "live", "Check Python receipts")
        for mutant in (
            self.test_yml.replace(receipt, "", 1),
            self.test_yml.replace(receipt, receipt + "\n        continue-on-error: true", 1),
            self.test_yml.replace(receipt, receipt + "\n        if: false", 1),
            self.test_yml.replace(live, live.replace(live_receipt, ""), 1),
            self.test_yml.replace(live, live.replace(live_receipt, live_receipt + "\n        if: false"), 1),
            self.test_yml.replace(live, live.replace(" -I scripts/", " scripts/"), 1),
        ):
            with self.assertRaises(AssertionError):
                self._assert_python_receipts_required(mutant)
        swapped = self.test_yml.replace(run, "__TEST_STEP__", 1).replace(receipt, run, 1).replace("__TEST_STEP__", receipt, 1)
        with self.assertRaises(AssertionError):
            self._assert_python_receipts_required(swapped)

    def test_required_check_pins_catch_skipped_or_removed_work(self):
        from unittest import mock

        for attr, job, name in (
            ("test_yml", "windows", "Credential Manager and vault tests"),
            ("docs_sync_yml", "changelog", "CHANGELOG entry for user-facing changes"),
            ("integration_yml", "integration", "Run live tests (${{ matrix.engine.name }})"),
        ):
            text = getattr(self, attr)
            body = _split_jobs(text)[job]
            _, step = self._named_step(text, job, name)
            # Replace the changelog job's existing guard, rather than adding
            # a duplicate key whose YAML interpretation could be ambiguous.
            without_if = re.sub(r"(?m)^    if:.*\n", "", body)
            for label, changed_body in (
                ("step if", body.replace(step, step.replace("\n", "\n        if: false\n", 1), 1)),
                ("job if", "    if: false\n" + without_if),
                ("job continue-on-error", "    continue-on-error: true\n" + body),
                ("removed main step", body.replace(step, "", 1)),
            ):
                mutant = text.replace(body, changed_body, 1)
                with self.subTest(workflow=attr, job=job, mutant=label):
                    # Exercise both the clearer step/guard checks and the
                    # whole-job digest, independently, on every mutant.
                    self._assert_mutant_caught(attr, mutant)
                    texts = self._texts()
                    texts[attr] = mutant
                    with self.assertRaises(AssertionError):
                        self._assert_gating_text_pinned(texts)
                    with mock.patch.object(self, attr, mutant):
                        with self.assertRaises(AssertionError):
                            self.test_shadow_mode_runs_every_python_test_and_workspace_suite()

    def test_windows_shell_default_allows_only_the_pinned_stanza(self):
        body = _split_jobs(self.test_yml)["windows"]
        defaults = "    defaults:\n      run:\n        shell: bash\n"
        first = "      - uses: actions/checkout@v6\n"
        self.assertEqual(body.count(first), 1)
        for label, changed_body in (
            ("changed default", body.replace("shell: bash", "shell: true {0}", 1)),
            ("removed default", body.replace(defaults, "", 1)),
            ("folded default", body.replace("shell: bash\n", "shell: bash\n          -c true {0}\n", 1)),
            ("working directory", body.replace("        shell: bash\n",
                                               "        shell: bash\n        working-directory: apps/desktop\n", 1)),
            # Before the first step, so the pinned steps stay as they are.
            ("duplicate default", body.replace(first, "    defaults:\n      run:\n        shell: sh\n" + first, 1)),
            ("step shell", body.replace(first, first.replace("- uses:", "- shell: sh\n        uses:"), 1)),
        ):
            mutant = self.test_yml.replace(body, changed_body, 1)
            with self.subTest(mutant=label):
                self.assertNotEqual(mutant, self.test_yml)
                texts = self._texts()
                texts["test_yml"] = mutant
                # The step pins hold: the guard check is what refuses it.
                self._assert_gating_steps_pinned(texts)
                with self.assertRaises(AssertionError):
                    self._assert_gating_jobs_unguarded(texts)

    def test_job_guards_refuse_folded_conditions_needs_and_matrix_edits(self):
        for attr, job, old, new in (
            ("docs_sync_yml", "changelog", "    if: github.event_name == 'pull_request'\n",
             "    if: github.event_name == 'pull_request'\n      && false\n"),
            ("workspace_yml", "suites", "    needs: shard\n    if: always()\n",
             "    needs: shard\n    if: always()\n      && false\n"),
            ("docs_sync_yml", "changelog", "    runs-on: ubuntu-latest\n", "    needs: release\n    runs-on: ubuntu-latest\n"),
            ("test_yml", "windows", "    runs-on: windows-latest\n", "    needs: module-map\n    runs-on: windows-latest\n"),
            ("integration_yml", "integration", "    runs-on: ubuntu-24.04\n", "    needs: [other]\n    runs-on: ubuntu-24.04\n"),
            ("integration_yml", "integration",
             "          - { name: mariadb, connector_class: TestLiveMariaDB114, schema_class: TestLiveSchemaVersionsMariaDB114 }\n", ""),
            ("integration_yml", "integration", "        engine:\n", "        engine: []\n        unused:\n"),
            ("integration_yml", "integration", "connector_class: TestLiveMySQL84,", "connector_class: TestNothing,"),
        ):
            text = getattr(self, attr)
            body = _split_jobs(text)[job]
            self.assertEqual(body.count(old), 1, (attr, job, old))
            mutant = text.replace(body, body.replace(old, new, 1), 1)
            with self.subTest(workflow=attr, mutant=new or "dropped engine"):
                self.assertNotEqual(mutant, text)
                texts = self._texts()
                texts[attr] = mutant
                with self.assertRaises(AssertionError):
                    self._assert_gating_jobs_unguarded(texts)
                self._assert_mutant_caught(attr, mutant, pinned_text=True)

    def test_gating_text_pins_catch_job_and_workflow_edits(self):
        from unittest import mock

        test_jobs = _split_jobs(self.test_yml)
        live = test_jobs["live"]
        bash_env = "      BASH_ENV: ./local/env.sh\n"
        for attr, old, new in (
            # Job and workflow env:, before or after the jobs.
            ("test_yml", "  test:\n    runs-on: ubuntu-24.04\n",
             "  test:\n    runs-on: ubuntu-24.04\n    env:\n" + bash_env),
            ("test_yml", "\njobs:\n", "\nenv:\n  BASH_ENV: ./local/env.sh\njobs:\n"),
            ("workspace_yml", "\njobs:\n", "\nenv:\n  BASH_ENV: ./local/env.sh\njobs:\n"),
            # An added step before the tests (GITHUB_ENV, deleted test files,
            # a rewritten checker, an edited package.json).
            ("test_yml", "      - name: Run Python tests\n",
             '      - run: echo "BASH_ENV=./local/env.sh" >> "$GITHUB_ENV"\n      - name: Run Python tests\n'),
            ("test_yml", "      - name: Run Python tests\n",
             "      - run: rm test/test_ui*.py\n      - name: Run Python tests\n"),
            ("workspace_yml", "      - name: Run workspace suites\n",
             "      - run: sed -i 's/suites.mjs/suites.mjs --only-from x/' apps/workspace/package.json\n"
             "      - name: Run workspace suites\n"),
            ("workspace_yml", "      - name: Prove complete suite coverage\n",
             "      - run: echo 'process.exit(0)' > scripts/check_workspace_receipts.mjs\n"
             "      - name: Prove complete suite coverage\n"),
            # Checkout options, a container, needs: and trigger filters.
            ("test_yml", "          fetch-depth: 2\n",
             "          fetch-depth: 2\n          sparse-checkout: myflames\n"),
            ("test_yml", "  test:\n    runs-on: ubuntu-24.04\n",
             "  test:\n    runs-on: ubuntu-24.04\n    container: python:3.14\n"),
            ("test_yml", "  test:\n    runs-on: ubuntu-24.04\n",
             "  test:\n    runs-on: ubuntu-24.04\n    needs: module-map\n"),
            ("workspace_yml", "\n  shard:\n", "\n  shard:\n    needs: gate\n"),
            ("test_yml", "  pull_request:\n    branches: [master]\n",
             "  pull_request:\n    branches: [master]\n    paths: ['docs/**']\n"),
            # The live job: a shell-split selection flag.
            ("test_yml", live, live.replace(
                "./run-tests.sh --result-json", "./run-tests.sh --''only-from local/s.txt --result-json")),
        ) + tuple(
            # The new files' headers are pinned as well as their gating jobs.
            (attr, "\njobs:\n", "\nenv:\n  BASH_ENV: ./local/env.sh\njobs:\n")
            for attr in ("docs_sync_yml", "integration_yml")
        ) + tuple(
            (attr, "  pull_request:\n    branches: [master]\n",
             "  pull_request:\n    branches: [master]\n    paths: ['docs/**']\n")
            for attr in ("docs_sync_yml", "integration_yml")
        ):
            mutant = getattr(self, attr).replace(old, new, 1)
            with self.subTest(mutant=new):
                texts = self._texts()
                texts[attr] = mutant
                self.assertNotEqual(texts[attr], getattr(self, attr))
                with self.assertRaises(AssertionError):
                    self._assert_gating_text_pinned(texts)
                # The required test itself must fail, so the digests stay
                # wired into it.
                with mock.patch.object(self, attr, mutant):
                    with self.assertRaises(AssertionError):
                        self.test_shadow_mode_runs_every_python_test_and_workspace_suite()
        # Keys after the jobs, a second jobs: mapping or a second job with a
        # gating id.
        for attr, tail in (
            ("test_yml", "env:\n  BASH_ENV: ./local/env.sh\n"),
            ("test_yml", "defaults:\n  run:\n    shell: true {0}\n"),
            ("workspace_yml", "jobs:\n  other:\n    runs-on: ubuntu-24.04\n"),
            ("test_yml", "  test:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: true\n"),
            ("test_yml", '  "live":\n    runs-on: ubuntu-24.04\n    steps:\n      - run: true\n'),
            ("test_yml", '  "bypass":\n    runs-on: ubuntu-24.04\n    permissions: write-all\n'),
            ("test_yml", "  ? extra\n  : runs-on: ubuntu-24.04\n"),
            ("test_yml", '  "test (3.14)":\n    runs-on: ubuntu-24.04\n    steps:\n      - run: true\n'),
        ) + tuple(
            (attr, tail)
            for attr, job in (("docs_sync_yml", "changelog"), ("integration_yml", "integration"))
            for tail in ("env:\n  BASH_ENV: ./local/env.sh\n",
                         "jobs:\n  other:\n    runs-on: ubuntu-24.04\n",
                         "  %s:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: true\n" % job,
                         "  extra:\n    runs-on: ubuntu-24.04\n")
        ) + tuple(
            # Keys hidden behind a comment and a Unicode line separator.
            (attr, "# note" + sep + "env:" + sep + "  BASH_ENV: ./local/env.sh\n")
            for attr in self._texts() for sep in ("\u2028", "\u2029", "\u0085")
        ) + tuple(
            (attr, '# note\u2028"defaults": {run: {shell: "true {0}"}}\n')
            for attr in self._texts()
        ):
            with self.subTest(tail=tail):
                texts = self._texts()
                texts[attr] = texts[attr].rstrip("\n") + "\n" + tail
                self.assertNotEqual(texts[attr], getattr(self, attr))
                with self.assertRaises(AssertionError):
                    self._assert_gating_text_pinned(texts)
                with mock.patch.object(self, attr, texts[attr]):
                    with self.assertRaises(AssertionError):
                        self.test_shadow_mode_runs_every_python_test_and_workspace_suite()
        # Only the digests catch a job-level env: the other checks accept it.
        texts = self._texts()
        texts["test_yml"] = self.test_yml.replace(
            "  test:\n    runs-on: ubuntu-24.04\n",
            "  test:\n    runs-on: ubuntu-24.04\n    env:\n" + bash_env, 1)
        self._assert_shadow_mode(texts, pinned_text=False)

    def test_line_separators_inside_a_pinned_step_are_refused(self):
        from unittest import mock

        # U+2028 in place of a line break: the job split sees the same lines
        # (so the digest holds), while bash would read one line.
        old = 'finished with: $SHARD_RESULT"\n            exit 1'
        mutant = self.workspace_yml.replace(old, old.replace("\n", "\u2028"), 1)
        self.assertNotEqual(mutant, self.workspace_yml)
        with mock.patch.object(self, "workspace_yml", mutant):
            with self.assertRaises(AssertionError):
                self.test_shadow_mode_runs_every_python_test_and_workspace_suite()

    def test_jobs_block_refuses_keys_the_job_split_would_miss(self):
        from unittest import mock

        for attr, first in (("test_yml", "\njobs:\n  test:\n"), ("workspace_yml", "\njobs:\n  shard:\n"),
                            ("docs_sync_yml", "\njobs:\n  changelog:\n"),
                            ("integration_yml", "\njobs:\n  integration:\n")):
            for inserted in ('  "bypass":\n    runs-on: ubuntu-24.04\n    permissions: write-all\n',
                             '  "\\x74est":\n    runs-on: ubuntu-24.04\n',
                             "  ? suites\n  : runs-on: ubuntu-24.04\n",
                             "    stray: 1\n"):
                mutant = getattr(self, attr).replace(first, first.replace("\njobs:\n", "\njobs:\n" + inserted), 1)
                with self.subTest(attr=attr, inserted=inserted):
                    texts = self._texts()
                    texts[attr] = mutant
                    self.assertNotEqual(texts[attr], getattr(self, attr))
                    with self.assertRaises(AssertionError):
                        self._assert_gating_text_pinned(texts)
                    with mock.patch.object(self, attr, mutant):
                        with self.assertRaises(AssertionError):
                            self.test_shadow_mode_runs_every_python_test_and_workspace_suite()

    def test_comments_between_jobs_do_not_change_gating_digests(self):
        texts = self._texts()
        for attr, intro in (("test_yml", "  # Saved connection passwords use Windows Credential Manager"),
                            ("test_yml", "  # The whole suite with the live Docker classes required")):
            self.assertEqual(texts[attr].count(intro), 1, intro)
            texts[attr] = texts[attr].replace(intro, intro + " (edited)\n  # another comment line", 1)
        self._assert_gating_text_pinned(texts)

    # The jobs whose checks branch protection requires, by job id (a matrix
    # adds its values: "test (3.14)", "integration (mysql, ...)"). No other job
    # in any workflow may take one of these ids or a name that starts with one.
    REQUIRED_CHECK_OWNERS = (
        ("test.yml", "test"), ("test.yml", "live"), ("test.yml", "windows"),
        ("docs-sync.yml", "changelog"), ("integration.yml", "integration"),
    )

    def _wrapped_in_flow_document(self, text, jobs):
        # Every line of the real file kept verbatim inside quoted values of a
        # flow mapping that starts at six spaces; its jobs mapping is `jobs`.
        lines = text.split("\n")
        self.assertEqual(lines[-1], "")
        self.assertFalse([line for line in lines if "\\" in line or ("'" in line and '"' in line)])
        groups = []
        for line in lines[:-1]:
            quote = '"' if "'" in line else "'"
            if groups and groups[-1][0] == quote:
                groups[-1][1].append(line)
            else:
                groups.append((quote, [line]))
        out, close = [], ""
        for number, (quote, group) in enumerate(groups):
            out.append("      %sk%d: %s" % (close or "{name: x, on: pull_request, env: {", number, quote))
            out.extend(group)
            close = quote + ", "
        out.append("      %s}, jobs: %s}" % (close[0], jobs))
        return "\n".join(out) + "\n"

    def _jobs_moved_deeper(self, text, first):
        # The real jobs block moved four spaces deeper behind a first job.
        self.assertEqual(text.count("\njobs:\n"), 1)
        head, jobs = text.split("\njobs:\n", 1)
        return head + "\njobs:\n" + first + "".join(
            "    " + line if line.strip() else line for line in jobs.splitlines(True))

    def _assert_required_check_owners(self, workflows):
        for name, text in sorted(workflows.items()):
            self.assertEqual(_workflow_structure_problems(text), [], name)
        ids = set(job for _, job in self.REQUIRED_CHECK_OWNERS)
        seen = []
        for name, text in sorted(workflows.items()):
            for number, line in enumerate(text.split("\n"), 1):
                code = re.split(r"\s#", line, maxsplit=1)[0]
                where = "%s:%d: %r" % (name, number, line)
                for key in re.findall(r"(?:^\s*|[{,]\s*)[\"']?([A-Za-z0-9_ ()-]+?)[\"']?\s*:(?:\s|$)", code):
                    if key.split(" (")[0].strip().lower() in ids:
                        self.assertRegex(line, r"^  [a-z]+:$", where)
                        seen.append((name, key))
                # Every name: key on the line, flow mappings included, except
                # the workflow's own name at column 0 (not a check name).
                # A job's name (four spaces under its id, or inside a flow job
                # line) also keeps expressions out of the part before " (",
                # which becomes the check name: "suites (${{ matrix.shard }}/6)"
                # is fine, "t${{ 'est (3.14)' }}" is not.
                job_level = (re.match(r"^    [\"']?name[\"']?\s*:", code)
                             or re.match(r"^  [^\s#].*\{", code))
                for value in re.findall(
                        r"(?:^\s+|[{,\s-])[\"']?name[\"']?\s*:\s*(\"[^\"]*\"|'[^']*'|[^,}]*)", code):
                    value = value.strip().strip("\"'")
                    base = value.split(" (")[0].strip()
                    self.assertNotIn(base.lower(), ids, where)
                    self.assertFalse(value.startswith("${{"), where)
                    if job_level:
                        self.assertTrue(base and "${{" not in base, where)
        self.assertEqual(sorted(seen), sorted(self.REQUIRED_CHECK_OWNERS))

    def _workflow_texts(self):
        # Bytes as stored: read_text would turn a CR into a line break the
        # structure check could not see.
        return dict((path.name, path.read_bytes().decode("utf-8"))
                    for path in sorted(TEST_YML.parent.glob("*.y*ml")))

    def test_required_check_names_have_one_owner(self):
        workflows = self._workflow_texts()
        self.assertIn("integration.yml", workflows)
        self._assert_required_check_owners(workflows)
        module_map = "  module-map:\n    runs-on: ubuntu-24.04\n"
        self.assertEqual(workflows["test.yml"].count(module_map), 1)
        for name, old, new in (
            # A later job named like the required check, after the real one.
            ("test.yml", module_map,
             "  module-map:\n    name: test (3.14)\n    needs: [test]\n    if: always()\n    runs-on: ubuntu-24.04\n"),
            ("test.yml", module_map, "  module-map:\n    name: 'Test (3.14)'\n    runs-on: ubuntu-24.04\n"),
            ("test.yml", module_map, "  module-map:\n    name: ${{ 'test (3.14)' }}\n    runs-on: ubuntu-24.04\n"),
            ("test.yml", module_map, "  module-map:\n    name: t${{ 'est (3.14)' }}\n    runs-on: ubuntu-24.04\n"),
            ("test.yml", module_map, "  module-map:\n    name: t${{ matrix.suffix }}\n    runs-on: ubuntu-24.04\n"),
            ("test.yml", module_map, "  module-map:\n    name: ${{ matrix.check }} (3.14)\n    runs-on: ubuntu-24.04\n"),
            ("integration.yml", "\njobs:\n", '\njobs:\n  x: {name: "t${{ matrix.s }}", runs-on: ubuntu-24.04}\n'),
            ("docs-sync.yml", "\njobs:\n", "\njobs:\n  live:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: true\n"),
            ("integration.yml", "\njobs:\n", '\njobs:\n  x: {"name": "changelog", runs-on: ubuntu-24.04}\n'),
        ) + tuple(
            # Another workflow defines a job with a required id.
            ("impact.yml", "\njobs:\n", "\njobs:\n" + job)
            for job in ("  test:\n    runs-on: ubuntu-24.04\n", '  "windows":\n    runs-on: ubuntu-24.04\n',
                        "  other: {test: {runs-on: ubuntu-24.04}}\n")
        ):
            changed = dict(workflows)
            changed[name] = workflows[name].replace(old, new, 1)
            with self.subTest(workflow=name, new=new):
                self.assertNotEqual(changed[name], workflows[name])
                with self.assertRaises(AssertionError):
                    self._assert_required_check_owners(changed)
        # A new workflow file is scanned too.
        changed = dict(workflows, **{"extra.yml": "jobs:\n  smoke:\n    name: test (3.14)\n"})
        with self.assertRaises(AssertionError):
            self._assert_required_check_owners(changed)

    def test_required_check_owner_scan_accepts_every_documented_key(self):
        workflows = self._workflow_texts()
        mm = "  module-map:\n    runs-on: ubuntu-24.04\n"
        self.assertEqual(workflows["test.yml"].count(mm), 1)
        changed = dict(workflows)
        changed["test.yml"] = ("cache-mode: read\n" + workflows["test.yml"]).replace(
            mm, mm + "    cache-mode: read\n    snapshot: my-image\n", 1)
        self._assert_required_check_owners(changed)
        # Still the owner scan: a documented key next to a required name.
        changed["test.yml"] = changed["test.yml"].replace(mm, mm + "    name: windows\n", 1)
        with self.assertRaises(AssertionError):
            self._assert_required_check_owners(changed)
        # A small correct workflow, and comments or blank lines before the
        # first key and the first job, stay allowed.
        for text in (
            "name: x\non:\n  pull_request:\njobs:\n  zz:\n    name: smoke\n    runs-on: ubuntu-24.04\n",
            "# c\n\n  # indented comment\nname: x\non:\n  pull_request:\njobs:\n\n      # a comment at six spaces\n"
            "  zz:\n    runs-on: ubuntu-24.04\n",
        ):
            with self.subTest(text=text):
                self._assert_required_check_owners(dict(workflows, **{"extra.yml": text}))

    def test_required_check_owner_scan_refuses_yaml_spellings(self):
        # Each spelling makes a YAML reader see a job that is not the owner
        # under a required check's name (or id); the scan must refuse all.
        workflows = self._workflow_texts()
        mm = "  module-map:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 10\n"
        job = "    runs-on: ubuntu-24.04\n    steps:\n      - run: 'true'\n"
        self.assertEqual(workflows["test.yml"].count(mm), 1)
        mutants = [("test.yml", workflows["test.yml"].replace(mm, mm + lines, 1)) for lines in (
            "    name: >-\n      windows\n",
            "    name: >+\n      windows\n",
            "    name: >2-\n      windows\n",
            "    name: |-\n      windows\n",
            "    name: !!str windows\n",
            "    name: !<tag:yaml.org,2002:str> windows\n",
            "    name: &n windows\n",
            '    name: "\\x77indows"\n',
            '    name: "\\u0077indows"\n',
            '    name: "win\\\n      dows"\n',
            "    ? name\n    : windows\n",
            '    "na\\x6de": windows\n',
            "    !!str name: windows\n",
            "    &k name: windows\n",
            "    name : windows\n",
            "    name: >-\n      test (3.14)\n",
            "    name: >-\n      integration (mysql, TestLiveMySQL84, TestLiveSchemaVersionsMySQL84)\n",
            # The integration owner row: a plain spelling of its name elsewhere.
            "    name: integration (mysql)\n",
            "    <<: *m\n",
            "    {name: windows}\n",
            "    # x\u2028    name: >-\n      windows\n",
            "    # x\u0085    name: windows\n",
            "    # x\r    name: windows\n",
        )]
        for workflow in ("macos-desktop.yml", "windows-desktop.yml"):
            self.assertEqual(workflows[workflow].count("\njobs:\n"), 1)
            mutants.extend((workflow, workflows[workflow].replace("\njobs:\n", "\njobs:\n" + text, 1)) for text in (
                '  "\\x77indows":\n' + job,
                "  ? windows\n  :\n" + job,
                "  !!str windows:\n" + job,
                "  &k windows:\n" + job,
                "  zz:\n    name: >-\n      changelog\n" + job,
                "  zz:\n        name: >-\n          changelog\n        runs-on: ubuntu-24.04\n"
                "        steps:\n          - run: 'true'\n",
                "  zz:\n   name: >-\n     changelog\n   runs-on: ubuntu-24.04\n   steps:\n     - run: 'true'\n",
                '  zz: {"na\\x6de": changelog, runs-on: ubuntu-24.04, steps: [{run: "true"}]}\n',
                '  zz: {name: "\\x63hangelog", runs-on: ubuntu-24.04, steps: [{run: "true"}]}\n',
                "  zz: *j\n",
                '  zz: {if: "true #", name: changelog, runs-on: ubuntu-24.04, steps: [{run: "true"}]}\n',
                "  zz: {if: 'true #', name: windows, runs-on: ubuntu-24.04, steps: [{run: 'true'}]}\n",
                "  zz:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: &n windows\n        run: 'true'\n"
                "    name: *n\n",
                "  # x\u0085  zz:\u0085    name: windows\u0085    runs-on: ubuntu-24.04\u0085"
                "    steps:\u0085      - run: 'true'\n",
            ))
        for text in (
            "name: extra\non:\n  pull_request:\njobs:\n  zz:\n    name: >-\n      windows\n" + job,
            '{"name":"extra","on":"pull_request","jobs":{"zz":{"n\\u0061me":"windows",'
            '"runs-on":"ubuntu-24.04","steps":[{"run":"true"}]}}}\n',
            '{"name":"extra","on":"pull_request","jobs":{"\\u0077indows":{"runs-on":"ubuntu-24.04",'
            '"steps":[{"run":"true"}]}}}\n',
            'name: extra\non:\n  pull_request:\n"jo\\x62s":\n  "\\x77indows":\n' + job,
            "name: extra\non:\n  pull_request:\njobs: {windows: {runs-on: ubuntu-24.04, steps: [{run: 'true'}]}}\n",
            "name: extra\non:\n  pull_request:\njobs:\n  a:\n" + job + "---\njobs:\n  zz:\n    name: >-\n      windows\n" + job,
        ):
            mutants.append(("extra.yml", text))
        # A document or a jobs block that starts deeper than the scan reads.
        evil = '{zz: {env: {X: "a #"}, name: windows, runs-on: ubuntu-24.04, steps: [{run: "true"}]}}'
        deep = "          runs-on: ubuntu-24.04\n          steps:\n            - run: 'true'\n"
        mutants.append(("fixtures-drift.yml", self._wrapped_in_flow_document(workflows["fixtures-drift.yml"], evil)))
        for text in (
            '      {name: x, on: pull_request,\njobs:\n      {zz: {env: {X: "a #"}, name: windows, runs-on: ubuntu-24.04}}}\n',
            "      {name: x, on: pull_request, env: {A: '\njobs:\n  ok:\n    runs-on: ubuntu-24.04\n      '}, "
            'jobs: {zz: {env: {X: "a #"}, name: windows, runs-on: ubuntu-24.04}}}\n',
            '      name: x\n      on: pull_request\n      env:\n        A: "\njobs:\n  ok:\n    runs-on: ubuntu-24.04\n'
            '        "\n      jobs:\n        zz:\n          name: >-\n            windows\n          runs-on: ubuntu-24.04\n',
            'name: x\non:\n  pull_request:\njobs:\n      "\\x77indows":\n' + deep,
            "name: x\non:\n  pull_request:\njobs:\n      zz:\n          name: >-\n            changelog\n" + deep,
            'name: x\non:\n  pull_request:\njobs:\n      {zz: {env: {X: "a #"}, name: test (3.14), runs-on: ubuntu-24.04}}\n',
        ):
            mutants.append(("extra.yml", text))
        mutants.append(("macos-desktop.yml", self._jobs_moved_deeper(
            workflows["macos-desktop.yml"], "      zz:\n          name: >-\n            windows\n" + deep)))
        mutants.append(("windows-desktop.yml", self._jobs_moved_deeper(
            workflows["windows-desktop.yml"],
            '      zz: {env: {X: "a #"}, name: integration (mysql), runs-on: ubuntu-24.04}\n')))
        for name, text in mutants:
            changed = dict(workflows)
            with self.subTest(workflow=name, text=text[-160:]):
                self.assertNotEqual(changed.get(name), text)
                changed[name] = text
                with self.assertRaises(AssertionError):
                    self._assert_required_check_owners(changed)

    def test_triggers_use_pull_request_and_never_pull_request_target(self):
        self._assert_pr_trigger_safe(self.test_yml, "test.yml")
        self._assert_pr_trigger_safe(self.workspace_yml, "workspace.yml")
        self._assert_pr_trigger_safe(self.docs_sync_yml, "docs-sync.yml")
        self._assert_pr_trigger_safe(self.integration_yml, "integration.yml")

    def test_other_required_checks_checkout_without_persisted_credentials(self):
        self._assert_all_checkouts_disable_persist_credentials(self.docs_sync_yml, "docs-sync.yml")
        self._assert_all_checkouts_disable_persist_credentials(self.integration_yml, "integration.yml")
        for attr in ("docs_sync_yml", "integration_yml"):
            text = getattr(self, attr)
            mutant = text.replace("          persist-credentials: false\n", "", 1)
            with self.subTest(workflow=attr):
                self.assertNotEqual(mutant, text)
                with self.assertRaises(AssertionError):
                    self._assert_all_checkouts_disable_persist_credentials(mutant, attr)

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


class ImpactFailurePropagationTest(unittest.TestCase):
    def setUp(self):
        self.text = (REPO / ".github/workflows/impact.yml").read_text(encoding="utf-8")

    def test_shadow_run_never_triggers_on_pull_requests(self):
        triggers = _top_section(self.text, "on")
        self.assertIn("schedule:", triggers)
        self.assertIn("workflow_dispatch:", triggers)
        self.assertNotIn("pull_request", triggers)
        self.assertNotIn("workflow_call", triggers)

    def test_every_tolerated_test_failure_is_propagated_after_upload(self):
        tested = []
        for job_name, job in _split_jobs(self.text).items():
            steps = _split_steps(job)
            for index, step in enumerate(steps):
                if not re.search(r"continue-on-error:\s*true", step):
                    continue
                step_id = re.search(r"(?m)^\s+id:\s*(\w+)", step).group(1)
                tested.append(step_id)
                # Require the explicit outcome check, since conclusion becomes success with COE.
                condition = "if: always() && steps.%s.outcome == 'failure'" % step_id
                final = steps[-1]
                self.assertIn(condition, final, job_name)
                self.assertNotIn("continue-on-error:", final)
                script = textwrap.dedent(workflow_scan.run_blocks(final)[0])
                result = subprocess.run(["bash", "-c", script], capture_output=True)
                self.assertNotEqual(result.returncode, 0, job_name)
                uploads = [s for s in steps[index + 1:-1] if "actions/upload-artifact@" in s]
                self.assertTrue(uploads, job_name)
                self.assertTrue(all("if: always()" in s for s in uploads), job_name)
        self.assertEqual(sorted(tested), ["py_tests", "suite_run"])

    def test_reports_survive_missing_traces_without_running_on_cancellation(self):
        merge = _split_jobs(self.text)["merge"]
        self.assertIn("    if: ${{ !cancelled() }}", merge)
        self.assertNotIn("always()", merge)
        steps = _split_steps(merge)
        builds = {}
        for step in steps:
            if "Build impact map" in step or "Build module report" in step:
                name = "module" if "Build module report" in step else "impact"
                builds[name] = step
                self.assertIn("id: build_%s" % name, step)
                self.assertIn("if: ${{ !cancelled() }}", step)
            for label, producer in (("Summarize impact map", "impact"),
                                    ("Upload impact map", "impact"),
                                    ("Upload module report", "module")):
                if "name: " + label in step:
                    self.assertIn(
                        "if: ${{ !cancelled() && steps.build_%s.outcome == 'success' }}" % producer,
                        step, label)
        for label in ("Summarize impact map", "Upload impact map", "Upload module report"):
            self.assertEqual(sum("name: " + label in step for step in steps), 1, label)
        self.assertEqual(set(builds), {"impact", "module"})
        self.assertIn("--python-results local/impact/python-results.json", builds["impact"])
        self.assertIn("--suite-receipts local/impact/receipts", builds["impact"])
        self.assertNotIn("module_graph.py", builds["impact"])
        self.assertNotIn("impact_map.py", builds["module"])
        self.assertIn("mkdir -p local", builds["module"])
        self.assertIn("python3 scripts/module_graph.py report --json > local/module-report.json.tmp"
                      " && mv local/module-report.json.tmp local/module-report.json", builds["module"])
        self.assertNotIn("continue-on-error:", merge)

    def test_module_report_is_published_only_after_success(self):
        steps = _split_steps(_split_jobs(self.text)["merge"])
        build = next(step for step in steps if "name: Build module report" in step)
        script = textwrap.dedent(workflow_scan.run_blocks(build)[0])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "local").mkdir()
            shim_dir = root / "bin"
            shim_dir.mkdir()
            shim = shim_dir / "python3"
            # Emit partial output on failure, as the real generator could do.
            shim.write_text('#!/bin/sh\nprintf \'{"complete": true}\\n\'\nexit "$REPORT_EXIT"\n',
                            encoding="utf-8")
            shim.chmod(0o755)
            report = root / "local/module-report.json"
            for status in (1, 0):
                with self.subTest(generator_exit=status):
                    report.write_text("previous report\n", encoding="utf-8")
                    env = dict(os.environ, PATH=str(shim_dir) + os.pathsep + os.environ["PATH"],
                               REPORT_EXIT=str(status))
                    result = subprocess.run(["bash", "-e", "-c", script], cwd=str(root),
                                            env=env, capture_output=True)
                    self.assertEqual(result.returncode, status, result.stderr)
                    expected = "previous report\n" if status else '{"complete": true}\n'
                    self.assertEqual(report.read_text(encoding="utf-8"), expected)


if __name__ == "__main__":
    unittest.main()
