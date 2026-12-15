"""Security invariants for the CI test-selection action and workflows.

Reads .github/actions/selection/action.yml, .github/workflows/test.yml and
.github/workflows/workspace.yml as text (stdlib only, no PyYAML) and also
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

    # The steps that run every test and prove it, pinned whole: a selection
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
    )
    # Job-level guards allowed on the jobs that hold those steps.
    GATING_JOBS = (
        ("test_yml", "test", []),
        ("test_yml", "live", []),
        ("workspace_yml", "shard", []),
        ("workspace_yml", "suites", ["    if: always()"]),
    )
    # Exact text each job holds once: the shard job's name and its whole
    # six-shard strategy (no include or exclude can drop a shard).
    GATING_JOB_BLOCKS = (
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
        ("workspace_yml", "header", "3d685598a7721faf2c7b77f194b31833f4cf80647a9679f1b456407083ace536"),
        ("workspace_yml", "shard", "1c167d825401005454dd0ee2894c77779d01c3d80250b4b9cf62aa03441abe43"),
        ("workspace_yml", "suites", "016490daba0cc1b5ccfbf08d2007848632bf763d4f2462f19cfa3b9ac9a84361"),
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
                          ("workspace_yml", ["shard", "suites"])):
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
        return {"test_yml": self.test_yml, "workspace_yml": self.workspace_yml}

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
        for attr in ("test_yml", "workspace_yml"):
            self.assertIsNone(_top_section(texts[attr], "defaults"), attr)
            self.assertNotRegex(texts[attr], r"(?m)^[\"']?defaults[\"']?\s*:", attr)
        for attr, job, allowed in self.GATING_JOBS:
            body = _split_jobs(texts[attr])[job]
            label = "%s %s" % (attr, job)
            # Job keys sit at four spaces wherever they appear, after steps:
            # included (YAML mappings are unordered); step keys sit deeper.
            guards = re.findall(
                r"(?m)^ {4}[\"']?(?:if|continue-on-error|defaults)[\"']?\s*:.*$", body)
            self.assertEqual(guards, allowed, label)
            self.assertNotRegex(body, r"(?m)^\s*[\"']?(?:shell|defaults)[\"']?\s*:", label)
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
                              ("workspace_yml", "shard"), ("workspace_yml", "suites"))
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
            # Keys hidden behind a comment and a Unicode line separator.
            (attr, "# note" + sep + "env:" + sep + "  BASH_ENV: ./local/env.sh\n")
            for attr in ("test_yml", "workspace_yml") for sep in ("\u2028", "\u2029", "\u0085")
        ) + tuple(
            (attr, '# note\u2028"defaults": {run: {shell: "true {0}"}}\n')
            for attr in ("test_yml", "workspace_yml")
        ):
            with self.subTest(tail=tail):
                texts = self._texts()
                texts[attr] = texts[attr].rstrip("\n") + "\n" + tail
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

        for attr, first in (("test_yml", "\njobs:\n  test:\n"), ("workspace_yml", "\njobs:\n  shard:\n")):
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

    def _assert_required_check_owners(self, workflows):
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
        return dict((path.name, path.read_text(encoding="utf-8"))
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
