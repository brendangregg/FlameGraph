"""Release sync scripts: release_notes.py, check_release_sync.py, check_release_assets.py.

Fixture repositories are written to a temporary directory; nothing reads the
network or the real ~/.myflames.

Run:
  python3 -m unittest discover -s test -p "test_release_scripts.py" -v
"""
import importlib.util
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "scripts"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, str(SCRIPTS / (name + ".py")))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


notes = _load("release_notes")
sync = _load("check_release_sync")
assets = _load("check_release_assets")
source_archive = _load("release_source_archive")

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _workflow_scan as workflow_scan  # noqa: E402

CHANGELOG = textwrap.dedent("""\
    # Changelog

    Release notes: docs/release-notes/index.md.

    ## [Unreleased]
    """)

PAGE = textwrap.dedent("""\
    # myflames 3.4.0 (2026-12-01)

    myflames 3.4.0 is available for macOS on Apple Silicon.

    ## New features

    - Adds one thing. It works.

    ```text
    ## [9.9.9] inside a code fence is not a section
    ```

    ## Bug fixes

    - Fixed an issue where the other thing failed.

    ## Additional resources

    - Download the latest myflames from [myflames.io](https://myflames.io/download.html)
    """)

INDEX = textwrap.dedent("""\
    # myflames release notes

    - [myflames 3.4.0 (2026-12-01)](3.4.0.md)
    - [myflames 3.3.9 (2026-11-20)](3.3.9.md)
    """)

OLDER = PAGE.replace("3.4.0 (2026-12-01)", "3.3.9 (2026-11-20)").replace("3.4.0 is", "3.3.9 is")

CREDIT = ("Inspired by [Brendan Gregg's FlameGraph](https://github.com/brendangregg/FlameGraph) and "
          "[Tanel Poder's SQL Plan FlameGraphs](https://tanelpoder.com/posts/visualizing-sql-plan-execution-time-with-flamegraphs/).")

HOWTO_MD = textwrap.dedent("""\
    # How-to guides

    ## Connect to a server and run a query

    Steps in prose (the one section without a recording).

    ## Explore the demo

    ![The demo guide](../screenshots/howto-demo.gif)
    """)
HOWTO_SOURCE = "// the demo place component\n"
HOWTO_SOURCE_SHA256 = hashlib.sha256(HOWTO_SOURCE.encode("utf-8")).hexdigest()


def howto_manifest(sources=None, schema_version="howto-manifest-1.0"):
    if sources is None:
        sources = {"apps/workspace/src/Demo.tsx": HOWTO_SOURCE_SHA256}
    return json.dumps({"guides": {"demo": {"app_version": "3.4.0", "file": "howto-demo.gif",
                                           "recorded_at": "2026-12-01T00:00:00Z", "sources": sources}},
                       "schema_version": schema_version}, indent=2, sort_keys=True) + "\n"


def run(script, *args, **kwargs):
    return subprocess.run([sys.executable, str(SCRIPTS / script)] + list(args), stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, universal_newlines=True, encoding="utf-8", **kwargs)


class ReleaseNotesTest(unittest.TestCase):
    def test_notes_are_the_page_without_its_title(self):
        date, body = notes.page(PAGE, "3.4.0")
        self.assertEqual(date, "2026-12-01")
        self.assertTrue(body.startswith("myflames 3.4.0 is available"), body)
        self.assertNotIn("# myflames 3.4.0", body)
        self.assertTrue(body.endswith("(https://myflames.io/download.html)\n"))
        self.assertEqual(notes.page("\n\n" + PAGE, "v3.4.0")[0], "2026-12-01")

    def test_heading_inside_code_fence_is_not_a_section(self):
        _, body = notes.page(PAGE, "3.4.0")
        self.assertIn("## [9.9.9] inside a code fence", body)

    def test_packaging_notes_follow_security_fixes(self):
        extra = ('## Security fixes\n\n- Fixed a security issue.\n\n'
                 '## Packaging notes\n\n- Source checkouts need a workspace build.\n\n')
        page = PAGE.replace('## Additional resources', extra + '## Additional resources')
        self.assertIn('## Packaging notes', notes.page(page, '3.4.0')[1])
        wrong = page.replace('## Security fixes', '## Packaging notes', 1)
        wrong = wrong.replace('## Packaging notes\n\n- Source', '## Security fixes\n\n- Source')
        with self.assertRaises(notes.ReleaseNotesError):
            notes.page(wrong, '3.4.0')

    def test_longer_fences_and_tildes_close_only_on_their_own_kind(self):
        text = PAGE.replace("- Adds one thing. It works.\n", textwrap.dedent("""\
            - Adds an example:

              ````markdown
              ```sql
              ### Not a heading
              ```
              ````

            ~~~
            ```
            ~~~
            """))
        _, body = notes.page(text, "3.4.0")
        self.assertIn("### Not a heading", body)
        with self.assertRaisesRegex(notes.ReleaseNotesError, "'### After' is not a release notes section"):
            notes.page(text.replace("~~~\n```\n~~~\n", "~~~\n```\n~~~\n\n### After\n"), "3.4.0")

    def test_unclosed_fence_is_refused(self):
        with self.assertRaisesRegex(notes.ReleaseNotesError, "code fence \\(```\\) that is never closed"):
            notes.page(PAGE.replace("## [9.9.9] inside a code fence is not a section\n```\n", "no end\n"), "3.4.0")

    def test_version_with_a_newline_is_refused(self):
        for value in ("3.3.4\nX=1", "3.3.4/../x", "../3.3.4", "Unreleased", "\u0663.3.4"):
            with self.subTest(value=value), self.assertRaises(notes.ReleaseNotesError):
                notes.normalize_version(value)

    def test_format_errors_say_what_to_fix(self):
        cases = {
            "wrong title": (PAGE.replace("# myflames 3.4.0 (2026-12-01)", "# myflames 3.4.0"), "must start with '# myflames 3.4.0 (YYYY-MM-DD)'"),
            "other version": (OLDER, "must start with '# myflames 3.4.0"),
            "unknown section": (PAGE.replace("## Bug fixes", "## Fixed"), "unknown section '## Fixed'"),
            "out of order": (PAGE.replace("## New features", "## Packaging notes"), "'## Bug fixes' after '## Packaging notes'"),
            "twice": (PAGE.replace("## Bug fixes", "## New features"), "'## New features' twice"),
            "level three": (PAGE.replace("## Bug fixes", "### Fixed"), "'### Fixed' is not a release notes section"),
            "indented heading": (PAGE.replace("## Bug fixes", "   ### Fixed"), "'### Fixed' is not a release notes section"),
            "second title": (PAGE.replace("## Bug fixes", "# Bug fixes"), "'# Bug fixes' is not a release notes section"),
            "no resources": (PAGE.split("## Additional resources")[0], "needs '## Additional resources'"),
            "no entries": ("# myflames 3.4.0 (2026-12-01)\n\nIntro.\n\n## Additional resources\n\n- Link\n", "lists no changes"),
            "em dash": (PAGE.replace("It works.", "It works — fast."), "line 7 has an em dash"),
            "api path": (PAGE.replace("It works.", "It reads `/api/live/x`."), "internal /api/ path"),
        }
        for label, (text, message) in cases.items():
            with self.subTest(label):
                with self.assertRaises(notes.ReleaseNotesError) as caught:
                    notes.page(text, "3.4.0")
                self.assertIn(message, str(caught.exception))
        # An en dash in a range and an em dash inside a code block are fine.
        notes.page(PAGE.replace("It works.", "It takes 0.5–1 s.").replace("is not a section", "— here"), "3.4.0")

    def test_index_entries_in_order(self):
        self.assertEqual(notes.index(INDEX), [("3.4.0", "2026-12-01", "3.4.0.md"), ("3.3.9", "2026-11-20", "3.3.9.md")])
        self.assertEqual(notes.index("```\n- [myflames 1.0.0 (2025-01-01)](1.0.0.md)\n```\n"), [])

    def test_version_key_orders_releases(self):
        ordered = ["3.10.0", "3.4.0", "3.4.0-rc.10", "3.4.0-rc.2", "3.4.0-rc.1", "3.4.0-beta", "3.3.9", "2.0.0"]
        self.assertEqual(sorted(ordered, key=notes.version_key, reverse=True), ordered)

    def test_cli_prints_utf8_notes_and_fails_with_status_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "3.4.0.md").write_text(PAGE.replace("It works.", "It works in 0.5–1 s → µs."), encoding="utf-8")
            done = run("release_notes.py", "3.4.0", "--notes-dir", str(folder))
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("It works in 0.5–1 s → µs.", done.stdout)
            self.assertFalse(done.stdout.startswith("#"))
            missing = run("release_notes.py", "3.5.0", "--notes-dir", str(folder))
            self.assertEqual(missing.returncode, 1)
            self.assertEqual(missing.stdout, "")
            self.assertIn("release_notes: cannot read", missing.stderr)
            self.assertIn("Write the release notes page for 3.5.0", missing.stderr)
            (folder / "3.4.1.md").write_text(PAGE, encoding="utf-8")
            wrong = run("release_notes.py", "v3.4.1", "--notes-dir", str(folder))
            self.assertEqual(wrong.returncode, 1)
            self.assertIn("must start with '# myflames 3.4.1", wrong.stderr)
            bad = run("release_notes.py", "latest", "--notes-dir", str(folder))
            self.assertEqual(bad.returncode, 1)
            self.assertIn("Not a release version", bad.stderr)

    def test_cli_notes_do_not_add_the_inspiration_credit(self):
        readme = (REPO / "README.md").read_text(encoding="utf-8")
        self.assertIn(CREDIT, readme)
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "3.4.0.md"
            page.write_text(PAGE, encoding="utf-8")
            done = run("release_notes.py", "3.4.0", "--notes-dir", tmp)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertNotIn("Inspired by", done.stdout)

    def test_page_and_main_refuse_the_inspiration_credit(self):
        cases = (
            ("exact credit", CREDIT),
            ("reworded credit", "The work of Brendan Gregg and Tanel Poder inspired myflames."),
            ("reversed names and case", "We thank TANEL PODER and brendan gregg for the inspiration."),
            ("wrapped credit", "The work of Brendan\nGregg and Tanel\nPoder inspired myflames."),
            ("fenced credit", "```text\n" + CREDIT + "\n```"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "3.4.0.md"
            for label, credit in cases:
                with self.subTest(label=label):
                    # Leading blank lines must not shift the reported source line.
                    text = "\n\n" + PAGE + "\n" + credit + "\n"
                    line = len(("\n\n" + PAGE + "\n").splitlines()) + 1
                    if label == "fenced credit":
                        line += 1
                    message = "custom/3.4.0.md line %d has the inspiration credit" % line
                    with self.assertRaises(notes.ReleaseNotesError) as caught:
                        notes.page(text, "3.4.0", "custom/3.4.0.md")
                    self.assertIn(message, str(caught.exception))
                    path.write_text(text, encoding="utf-8")
                    done = run("release_notes.py", "3.4.0", "--notes-dir", tmp)
                    self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                    self.assertEqual(done.stdout, "")
                    self.assertIn("%s/3.4.0.md line %d has the inspiration credit" % (path.parent.name, line), done.stderr)

    def test_a_single_inspiration_author_is_not_the_credit(self):
        for author in ("Brendan Gregg", "Tanel Poder"):
            with self.subTest(author=author):
                text = PAGE.replace("It works.", "Adds a link to %s's work." % author)
                self.assertIn(author, notes.page(text, "3.4.0")[1])


class RealReleaseNotesTest(unittest.TestCase):
    """docs/release-notes as shipped: every page valid, the index complete and in order."""

    FOLDER = REPO / "docs/release-notes"

    def test_every_page_is_in_the_format_without_the_credit(self):
        pages = sorted(p for p in self.FOLDER.glob("*.md") if p.name != "index.md")
        self.assertGreater(len(pages), 20)
        for path in pages:
            with self.subTest(path.name):
                text = path.read_text(encoding="utf-8")
                date, body = notes.page(text, path.stem)
                self.assertNotIn("Inspired by", text)
                self.assertIn("## Additional resources", body)

    def test_index_lists_every_page_newest_first_with_its_date(self):
        entries = notes.index((self.FOLDER / "index.md").read_text(encoding="utf-8"))
        pages = {p.stem for p in self.FOLDER.glob("*.md") if p.name != "index.md"}
        self.assertEqual({v for v, _, _ in entries}, pages)
        versions = [v for v, _, _ in entries]
        self.assertEqual(versions, sorted(versions, key=notes.version_key, reverse=True))
        for version, date, target in entries:
            with self.subTest(version):
                self.assertEqual(target, version + ".md")
                self.assertEqual(notes.page((self.FOLDER / target).read_text(encoding="utf-8"), version)[0], date)

    def test_the_latest_release_has_notes(self):
        version = json.loads((REPO / "apps/desktop/package.json").read_text(encoding="utf-8"))["version"]
        self.assertEqual(notes.index((self.FOLDER / "index.md").read_text(encoding="utf-8"))[0][0], version)


def write_repo(root, version="3.4.0", **override):
    """A minimal checkout in sync for *version*; *override* maps a relative path to text (None removes it)."""
    files = {
        "apps/desktop/package.json": json.dumps({"name": "myflames-desktop", "version": version}, indent=2),
        "myflames/__init__.py": '# myflames\n__version__ = "%s"\n' % version,
        "pyproject.toml": textwrap.dedent("""\
            [build-system]
            requires = ["setuptools>=61"]
            version = "0.0.0"

            [project]
            name = "myflames"
            version = "%s"  # the release

            [tool.other]
            version = "9.9.9"
            """) % version,
        "CHANGELOG.md": CHANGELOG,
        "README.md": "# myflames\n\nDownload myflames-%s-macos-arm64.dmg.\n" % version,
        "docs/DESKTOP.md": "# Desktop\n\nDownload myflames-%s-windows-x64-setup.exe.\n" % version,
        "docs/release-notes/index.md": INDEX.replace("3.4.0", version),
        "docs/release-notes/%s.md" % version: PAGE.replace("3.4.0", version),
        "docs/release-notes/3.3.9.md": OLDER,
        "docs/screenshots/manifest.json": json.dumps({"version": version, "commit": "a" * 40, "captured_at": "2026-12-01T00:00:00Z"}),
        "docs/handbook/manifest.json": json.dumps([{"id": "quickstart", "file": "quickstart.md"}]),
        "docs/handbook/quickstart.md": "# Quickstart\n",
        "docs/handbook/howto.md": HOWTO_MD,
        "docs/screenshots/howto-demo.gif": "gif",
        "docs/screenshots/howto-manifest.json": howto_manifest(),
        "apps/workspace/src/Demo.tsx": HOWTO_SOURCE,
    }
    for name in sync.README_SCREENSHOTS:
        files["docs/screenshots/" + name] = "png"
    files.update(override)
    for relative, text in files.items():
        if text is None:
            continue
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


class CheckReleaseSyncTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.tmp))

    def test_in_sync(self):
        write_repo(self.tmp)
        self.assertEqual(sync.check(self.tmp, "3.4.0"), [])
        self.assertEqual(sync.check(self.tmp, "v3.4.0"), [])
        done = run("check_release_sync.py", "3.4.0", "--root", str(self.tmp))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("Release 3.4.0 is in sync", done.stdout)

    def test_reads_only_the_project_table_version(self):
        write_repo(self.tmp)
        self.assertEqual(sync.pyproject_version(self.tmp), "3.4.0")

    def test_stale_download_names_include_document_line_and_wrong_version(self):
        for document in ("README.md", "docs/DESKTOP.md"):
            for suffix in ("macos-arm64.dmg", "windows-x64-setup.exe", "macos-arm64.zip"):
                with self.subTest(document=document, suffix=suffix):
                    name = "myflames-3.3.9-" + suffix
                    write_repo(self.tmp, **{document: "# Downloads\n\nDownload `%s`.\n" % name})
                    problems = sync.check(self.tmp, "3.4.0")
                    self.assertEqual(len(problems), 1, problems)
                    self.assertIn(document + ":3:", problems[0])
                    self.assertIn(name, problems[0])
                    self.assertIn("'3.3.9', not '3.4.0'", problems[0])

    def test_stale_linux_download_names_include_each_release_format(self):
        suffixes = (
            "linux-x64.deb", "linux-x64.deb.sha256",
            "linux-x64.rpm", "linux-x64.rpm.sha256",
            "linux-x64.AppImage", "linux-x64.AppImage.sha256", "linux-x64.AppImage.asc",
            "linux-x64-SHA256SUMS", "linux-x64-SHA256SUMS.asc",
        )
        for suffix in suffixes:
            with self.subTest(suffix=suffix):
                name = "myflames-3.3.9-" + suffix
                write_repo(self.tmp, **{"README.md": "# Downloads\n\nDownload `%s`.\n" % name})
                problems = sync.check(self.tmp, "3.4.0")
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("README.md:3:", problems[0])
                self.assertIn(name, problems[0])
                self.assertIn("'3.3.9', not '3.4.0'", problems[0])

    def test_matching_download_names_and_templates_pass(self):
        text = ("# Downloads\n\n[macOS](https://example.invalid/myflames-3.4.0-macos-arm64.dmg)\n"
                "`myflames-3.4.0-windows-x64-setup.exe`\n"
                "`myflames-3.4.0-macos-arm64.zip.sha256`\n"
                "`myflames-3.4.0-linux-x64.deb`\n"
                "`myflames-3.4.0-linux-x64.deb.sha256`\n"
                "`myflames-3.4.0-linux-x64.rpm.sha256`\n"
                "`myflames-3.4.0-linux-x64.rpm`\n"
                "`myflames-3.4.0-linux-x64.AppImage`\n"
                "`myflames-3.4.0-linux-x64.AppImage.sha256`\n"
                "`myflames-3.4.0-linux-x64.AppImage.asc`\n"
                "`myflames-3.4.0-linux-x64-SHA256SUMS`\n"
                "`myflames-3.4.0-linux-x64-SHA256SUMS.asc`\n"
                "Template: `myflames-<version>-macos-arm64.dmg`\n")
        write_repo(self.tmp, **{"README.md": text, "docs/DESKTOP.md": text})
        self.assertEqual(sync.check(self.tmp, "v3.4.0"), [])

    def test_prerelease_download_versions_are_compared_in_full(self):
        write_repo(self.tmp, version="3.4.0-rc.1")
        self.assertEqual(sync.check(self.tmp, "3.4.0-rc.1"), [])
        (self.tmp / "README.md").write_text("myflames-3.4.0-rc.2-macos-arm64.dmg\n", encoding="utf-8")
        problems = sync.check(self.tmp, "3.4.0-rc.1")
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("README.md:1:", problems[0])
        self.assertIn("'3.4.0-rc.2', not '3.4.0-rc.1'", problems[0])

    def test_all_stale_downloads_are_reported_and_cli_fails(self):
        write_repo(self.tmp, **{
            "README.md": "# Downloads\nmyflames-3.3.9-macos-arm64.dmg myflames-3.3.8-macos-arm64.zip\n",
            "docs/DESKTOP.md": "# Desktop\n\nmyflames-3.3.7-windows-x64-setup.exe\n",
        })
        problems = sync.check(self.tmp, "3.4.0")
        self.assertEqual(len(problems), 3, problems)
        done = run("check_release_sync.py", "3.4.0", "--root", str(self.tmp))
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("README.md:2:", done.stderr)
        self.assertIn("docs/DESKTOP.md:3:", done.stderr)
        for version in ("3.3.9", "3.3.8", "3.3.7"):
            self.assertIn("'%s', not '3.4.0'" % version, done.stderr)

    def test_missing_download_document_cannot_skip_the_check(self):
        write_repo(self.tmp, **{"docs/DESKTOP.md": None})
        problems = sync.check(self.tmp, "3.4.0")
        self.assertTrue(any("docs/DESKTOP.md: cannot read" in p for p in problems), problems)

    def test_stale_download_names_in_handbook_and_roadmap(self):
        write_repo(self.tmp, **{
            "docs/handbook/quickstart.md": "# Quickstart\n\nGet `myflames-3.3.9-macos-arm64.dmg`.\n",
            "ROADMAP.md": "# Roadmap\n\nShip after myflames-3.3.8-windows-x64-setup.exe.\n",
        })
        problems = sync.check(self.tmp, "3.4.0")
        self.assertEqual(len(problems), 2, problems)
        joined = "\n".join(problems)
        self.assertIn("docs/handbook/quickstart.md:3:", joined)
        self.assertIn("myflames-3.3.9-macos-arm64.dmg", joined)
        self.assertIn("ROADMAP.md:3:", joined)
        self.assertIn("myflames-3.3.8-windows-x64-setup.exe", joined)
        # A missing ROADMAP.md is fine: it is checked only when present.
        (self.tmp / "ROADMAP.md").unlink()
        write_repo(self.tmp, **{"docs/handbook/quickstart.md": "# Quickstart\n"})
        self.assertEqual(sync.check(self.tmp, "3.4.0"), [])

    def test_howto_section_without_a_gif(self):
        write_repo(self.tmp, **{"docs/handbook/howto.md": HOWTO_MD + "\n## Tune the server\n\nNo picture here.\n"})
        problems = sync.check(self.tmp, "3.4.0")
        self.assertEqual(len(problems), 1, problems)
        self.assertRegex(problems[0], r"^docs/handbook/howto\.md:\d+:")
        self.assertIn("section '## Tune the server' embeds no how-to GIF", problems[0])

    def test_howto_embedded_gif_missing_on_disk(self):
        write_repo(self.tmp, **{"docs/screenshots/howto-demo.gif": None})
        problems = sync.check(self.tmp, "3.4.0")
        self.assertEqual(len(problems), 2, problems)
        self.assertRegex(problems[0], r"^docs/handbook/howto\.md:\d+: ")
        self.assertIn("../screenshots/howto-demo.gif does not exist", problems[0])
        self.assertIn("guide 'demo' GIF docs/screenshots/howto-demo.gif is missing", problems[1])

    def test_howto_embedded_gif_without_a_manifest_entry(self):
        write_repo(self.tmp, **{
            "docs/handbook/howto.md": HOWTO_MD.replace("howto-demo.gif", "howto-other.gif"),
            "docs/screenshots/howto-other.gif": "gif",
        })
        problems = sync.check(self.tmp, "3.4.0")
        self.assertEqual(len(problems), 1, problems)
        self.assertRegex(problems[0], r"^docs/handbook/howto\.md:\d+: ")
        self.assertIn("../screenshots/howto-other.gif has no entry in docs/screenshots/howto-manifest.json",
                      problems[0])

    def test_howto_stale_source_names_the_file_and_the_only_command(self):
        write_repo(self.tmp)
        (self.tmp / "apps/workspace/src/Demo.tsx").write_text("// changed after recording\n", encoding="utf-8")
        problems = sync.check(self.tmp, "3.4.0")
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("guide 'demo'", problems[0])
        self.assertIn("apps/workspace/src/Demo.tsx changed", problems[0])
        self.assertIn("cd apps/workspace && npm run build && node test/howto-recordings.mjs --only demo",
                      problems[0])

    def test_howto_missing_source_file_is_stale(self):
        write_repo(self.tmp, **{"apps/workspace/src/Demo.tsx": None})
        problems = sync.check(self.tmp, "3.4.0")
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("apps/workspace/src/Demo.tsx is missing", problems[0])
        self.assertIn("--only demo", problems[0])

    def test_howto_source_keys_must_be_repo_relative_posix_paths(self):
        cases = (
            ("/etc/hosts", "an absolute path"),
            ("../outside.txt", "a '.', '..' or empty segment"),
            ("apps\\x.tsx", "a backslash"),
            ("apps//x.tsx", "a '.', '..' or empty segment"),
            ("./apps/x.tsx", "a '.', '..' or empty segment"),
            ("", "not a non-empty string"),
        )
        for source, reason in cases:
            with self.subTest(source=source):
                write_repo(self.tmp, **{"docs/screenshots/howto-manifest.json":
                                        howto_manifest(sources={source: HOWTO_SOURCE_SHA256})})
                problems = sync.check(self.tmp, "3.4.0")
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("guide 'demo' source %r" % source, problems[0])
                self.assertIn("is not a repo-relative POSIX path (%s)" % reason, problems[0])
                # The path was never opened: no stale message names it.
                self.assertNotIn("stale", problems[0])

    def test_howto_source_key_types(self):
        for bad in (None, 42, ["apps/x.tsx"]):
            with self.subTest(bad=bad):
                self.assertEqual(sync._bad_source_reason(bad), "not a non-empty string")
        self.assertIsNone(sync._bad_source_reason("apps/workspace/src/Demo.tsx"))

    @unittest.skipUnless(hasattr(os, "symlink"), "needs symlinks")
    def test_howto_source_symlink_escape_is_refused_without_reading(self):
        outside_dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(outside_dir))
        outside = outside_dir / "outside.txt"
        outside.write_text("outside content that must never be hashed\n", encoding="utf-8")
        write_repo(self.tmp, **{"docs/screenshots/howto-manifest.json":
                                howto_manifest(sources={"apps/workspace/src/Link.tsx": HOWTO_SOURCE_SHA256})})
        os.symlink(str(outside), str(self.tmp / "apps/workspace/src/Link.tsx"))
        problems = sync.check(self.tmp, "3.4.0")
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("guide 'demo' source 'apps/workspace/src/Link.tsx'", problems[0])
        self.assertIn("resolves outside the repository", problems[0])
        # Its content would hash differently: read, it would say "changed".
        self.assertNotIn("stale", problems[0])
        self.assertNotIn("changed", problems[0])

    def test_howto_manifest_sources_count_is_one_to_eight(self):
        zero = howto_manifest(sources={})
        nine = howto_manifest(sources={"apps/workspace/src/Demo%d.tsx" % i: HOWTO_SOURCE_SHA256
                                       for i in range(9)})
        for label, text in (("zero", zero), ("nine", nine)):
            with self.subTest(label):
                write_repo(self.tmp, **{"docs/screenshots/howto-manifest.json": text})
                problems = sync.check(self.tmp, "3.4.0")
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("guide 'demo' must list 1 to 8 sources", problems[0])

    def test_howto_missing_or_unparseable_manifest_is_one_problem(self):
        for label, override in (("missing", None), ("unparseable", "{not json")):
            with self.subTest(label):
                write_repo(self.tmp, **{"docs/screenshots/howto-manifest.json": override})
                problems = sync.check(self.tmp, "3.4.0")
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("docs/screenshots/howto-manifest.json: cannot read", problems[0])

    def test_howto_wrong_schema_version_is_one_problem(self):
        write_repo(self.tmp, **{"docs/screenshots/howto-manifest.json":
                                howto_manifest(schema_version="howto-manifest-0.9")})
        problems = sync.check(self.tmp, "3.4.0")
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("docs/screenshots/howto-manifest.json: schema_version must be 'howto-manifest-1.0'",
                      problems[0])

    def test_howto_heading_inside_code_fence_is_not_a_section(self):
        text = HOWTO_MD + "\n```markdown\n## Not a real section\n![x](../screenshots/howto-nope.gif)\n```\n"
        write_repo(self.tmp, **{"docs/handbook/howto.md": text})
        self.assertEqual(sync.check(self.tmp, "3.4.0"), [])

    def test_howto_problems_fail_the_cli(self):
        write_repo(self.tmp, **{"docs/handbook/howto.md": HOWTO_MD + "\n## Tune the server\n\nNo picture here.\n",
                                "docs/screenshots/howto-demo.gif": None})
        done = run("check_release_sync.py", "3.4.0", "--root", str(self.tmp))
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("Release 3.4.0 is not in sync:", done.stderr)
        self.assertIn("docs/handbook/howto.md:", done.stderr)
        self.assertIn("howto-demo.gif", done.stderr)

    def test_every_mismatch_is_reported_at_once(self):
        write_repo(self.tmp, version="3.4.0", **{
            "myflames/__init__.py": '__version__ = "3.3.9"\n',
            "docs/screenshots/manifest.json": json.dumps({"version": "3.3.9"}),
            "docs/handbook/manifest.json": "[{not json",
            "docs/screenshots/query-editor.png": None,
        })
        (self.tmp / "apps/desktop/package.json").write_text(json.dumps({"version": "3.4.1"}))
        problems = "\n".join(sync.check(self.tmp, "3.4.0"))
        self.assertIn("apps/desktop/package.json version is '3.4.1', not '3.4.0'", problems)
        self.assertIn("myflames/__init__.py __version__ is '3.3.9', not '3.4.0'", problems)
        self.assertNotIn("pyproject.toml", problems)
        self.assertIn("README screenshots were captured from '3.3.9', not '3.4.0'", problems)
        self.assertIn("docs/screenshots/query-editor.png is missing", problems)
        self.assertIn("docs/handbook/manifest.json does not parse", problems)
        done = run("check_release_sync.py", "3.4.0", "--root", str(self.tmp))
        self.assertEqual(done.returncode, 1)
        self.assertIn("Release 3.4.0 is not in sync:", done.stderr)
        self.assertEqual(done.stderr.count("\n- "), 5)

    def test_release_notes_page_index_and_unreleased(self):
        cases = (
            ({"docs/release-notes/3.4.0.md": None}, "docs/release-notes/3.4.0.md is missing"),
            ({"docs/release-notes/3.4.0.md": PAGE.replace("## Bug fixes", "## Fixed")}, "unknown section '## Fixed'"),
            ({"docs/release-notes/index.md": INDEX.replace("- [myflames 3.4.0 (2026-12-01)](3.4.0.md)\n", "")},
             "must list 3.4.0 first: add '- [myflames 3.4.0 (2026-12-01)](3.4.0.md)'"),
            ({"docs/release-notes/index.md": INDEX.replace("3.4.0 (2026-12-01)", "3.4.0 (2026-12-02)")},
             "dates 3.4.0 2026-12-02, but its page says 2026-12-01"),
            ({"docs/release-notes/3.3.9.md": None}, "lists myflames 3.3.9, but 3.3.9.md is missing"),
            ({"docs/release-notes/3.3.8.md": OLDER}, "does not list 3.3.8.md"),
            ({"docs/release-notes/index.md": INDEX + "- [myflames 3.3.10 (2026-11-21)](3.3.10.md)\n",
              "docs/release-notes/3.3.10.md": OLDER.replace("3.3.9", "3.3.10")}, "newest first"),
            ({"docs/release-notes/index.md": INDEX.replace("(3.3.9.md)", "(../../x.md)")}, "links myflames 3.3.9 to '../../x.md'"),
            ({"CHANGELOG.md": CHANGELOG + "\n### Bug fixes\n\n- Not moved yet.\n"}, "[Unreleased] still has entries"),
            ({"CHANGELOG.md": "# Changelog\n"}, "needs its '## [Unreleased]' heading"),
        )
        for override, message in cases:
            with self.subTest(message):
                shutil.rmtree(str(self.tmp))
                write_repo(self.tmp, **override)
                problems = sync.check(self.tmp, "3.4.0")
                self.assertTrue(any(message in problem for problem in problems), problems)

    def test_missing_screenshot_manifest_and_handbook_chapter(self):
        write_repo(self.tmp, **{"docs/screenshots/manifest.json": None, "docs/handbook/quickstart.md": None})
        problems = "\n".join(sync.check(self.tmp, "3.4.0"))
        self.assertIn("docs/screenshots/manifest.json: cannot read", problems)
        self.assertIn("npm run docs:screenshots", problems)
        self.assertIn("lists a chapter without its file", problems)

    def test_bad_version_argument(self):
        write_repo(self.tmp)
        self.assertEqual(sync.check(self.tmp, "latest"), ["Not a release version: 'latest' (expected X.Y.Z, for example 3.3.4)."])


TAG_COMMIT = "b" * 40
INSTALLER_SHA256 = hashlib.sha256(b"windows-installer").hexdigest()
EVIDENCE_ASSET = "windows-install-evidence.json"


def release(*names, state="uploaded"):
    items = []
    for i, name in enumerate(names):
        asset = {"id": 100 + i, "name": name, "state": state}
        if name.endswith("-windows-x64-setup.exe"):
            # The GitHub API puts the content digest on every asset.
            asset["digest"] = "sha256:" + INSTALLER_SHA256
        items.append(asset)
    return {"tag_name": "v3.4.0", "assets": items}


def evidence(**overrides):
    """The windows-install-evidence.json the Windows desktop workflow uploads."""
    payload = {"commit": TAG_COMMIT, "installer": "myflames-3.4.0-windows-x64-setup.exe",
               "sha256": INSTALLER_SHA256,
               "steps": {"unpacked_smoke": "pass", "install": "pass", "verify_install": "pass",
                         "installed_smoke": "pass", "uninstall": "pass"}}
    payload.update(overrides)
    return payload


INSTALLERS = ("myflames-3.4.0-macos-arm64.dmg", "myflames-3.4.0-macos-arm64.dmg.sha256",
              "myflames-3.4.0-windows-x64-setup.exe", "myflames-3.4.0-windows-x64-setup.exe.sha256",
              "myflames-3.4.0-macos-arm64.zip", "myflames-3.4.0-macos-arm64.zip.sha256",
              EVIDENCE_ASSET)
SOURCE = ("mysql-8.4.13.tar.gz", "mysql-8.4.13.tar.gz.sha256")
FULL = INSTALLERS + SOURCE


class CheckLinuxReleaseAssetsTest(unittest.TestCase):
    """The signed release must trace back to the packages CI installed."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.public_key = self.root / "apps/desktop/build-resources/linux/myflames-release-key.asc"
        self.public_key.parent.mkdir(parents=True)
        self.public_key.write_bytes(b"public key fixture, only used by the fake verifier")
        self.signature = b"signature fixture"
        self.checksum_signature = b"signature fixture"
        self.verifier = mock.Mock(return_value="A" * 40)
        self.build_release("3.7.3")

    def build_release(self, version):
        self.version = version
        base = f"myflames-{version}-linux-x64"
        self.packages = [base + ext for ext in (".AppImage", ".deb", ".rpm")]
        self.linux_names = [name for package in self.packages for name in (package, package + ".sha256")] + [
            base + ".AppImage.asc", base + "-SHA256SUMS", base + "-SHA256SUMS.asc",
            "linux-install-evidence.json", "linux-signing-evidence.json", "linux-signing-evidence.json.asc",
            "linux-verify-signed-evidence.json",
        ]
        self.windows = evidence(installer=f"myflames-{version}-windows-x64-setup.exe")
        self.install = {
            "commit": TAG_COMMIT,
            "packages": {name: hashlib.sha256(("unsigned " + name).encode()).hexdigest() for name in self.packages},
            "steps": dict.fromkeys(("unpacked_smoke", "deb_install", "deb_verify", "deb_smoke", "deb_remove",
                                    "appimage_smoke", "rpm_verify"), "pass"),
        }
        self.signing = {
            "commit": TAG_COMMIT, "run_id": 12345, "run_attempt": 1, "key_fingerprint": "A" * 40,
            "signatures": {name: hashlib.sha256(b"signature fixture").hexdigest()
                           for name in (base + ".AppImage.asc", base + "-SHA256SUMS.asc")},
            "packages": {name: {"unsigned_sha256": self.install["packages"][name],
                                "signed_sha256": (self.install["packages"][name] if name.endswith(".AppImage")
                                                  else hashlib.sha256(("signed " + name).encode()).hexdigest())}
                         for name in self.packages},
            "steps": dict.fromkeys(("unsigned_verify", "key_import", "rpm_sign", "deb_sign", "appimage_sign",
                                    "checksums", "public_keyring", "appimage_verify", "checksums_verify",
                                    "rpm_verify", "deb_verify"), "pass"),
        }
        self.verify_signed = {
            "job": "verify-signed", "commit": TAG_COMMIT, "run_id": 12345, "run_attempt": 1,
            "packages": {name: self.signing["packages"][name]["signed_sha256"] for name in self.packages},
            "signing_evidence_sha256": hashlib.sha256(json.dumps(self.signing).encode()).hexdigest(),
            "signing_evidence_signature_sha256": hashlib.sha256(self.signature).hexdigest(),
            "checksums_sha256": None,
            "checksums_signature_sha256": hashlib.sha256(self.signature).hexdigest(),
            "checks": dict.fromkeys(("signing_evidence", "checksums", "appimage_signature",
                                     "deb_install_remove", "rpm_query"), "pass"),
        }
        self.payload = release(*[name.replace("3.4.0", version) for name in INSTALLERS], *self.linux_names)
        self.by_name = {item["name"]: item for item in self.payload["assets"]}
        for name in self.linux_names:
            self.set_digest(name, b"signature fixture")
        lines = []
        for name in self.packages:
            digest = self.signing["packages"][name]["signed_sha256"]
            self.by_name[name]["digest"] = "sha256:" + digest
            line = f"{digest}  {name}\n".encode()
            self.set_digest(name + ".sha256", line)
            lines.append(line)
        self.checksums_bytes = b"".join(lines)
        self.set_digest(base + "-SHA256SUMS", self.checksums_bytes)
        self.verify_signed["checksums_sha256"] = hashlib.sha256(self.checksums_bytes).hexdigest()
        self.signing["install_evidence_sha256"] = hashlib.sha256(json.dumps(self.install).encode()).hexdigest()
        self.verify_signed["signing_evidence_sha256"] = hashlib.sha256(json.dumps(self.signing).encode()).hexdigest()
        self.refresh_evidence()

    def set_digest(self, name, data):
        self.by_name[name]["digest"] = "sha256:" + hashlib.sha256(data).hexdigest()

    def refresh_evidence(self):
        self.verify_signed["signing_evidence_sha256"] = hashlib.sha256(json.dumps(self.signing).encode()).hexdigest()
        self.verify_signed["signing_evidence_signature_sha256"] = hashlib.sha256(self.signature).hexdigest()
        self.verify_signed["checksums_sha256"] = hashlib.sha256(self.checksums_bytes).hexdigest()
        self.verify_signed["checksums_signature_sha256"] = hashlib.sha256(self.checksum_signature).hexdigest()
        self.set_digest("linux-install-evidence.json", json.dumps(self.install).encode())
        self.set_digest("linux-signing-evidence.json", json.dumps(self.signing).encode())
        self.set_digest("linux-verify-signed-evidence.json", json.dumps(self.verify_signed).encode())

    def check(self, **overrides):
        kwargs = {"root": self.root, "evidence": self.windows, "commit": TAG_COMMIT,
                  "linux_evidence": json.dumps(self.install).encode(),
                  "linux_signing_evidence": json.dumps(self.signing).encode(),
                  "linux_verify_signed_evidence": json.dumps(self.verify_signed).encode(),
                  "linux_signing_evidence_sig": self.signature, "verify_linux_signature": self.verifier}
        kwargs.update(overrides)
        return assets.check(self.payload, self.version, **kwargs)

    def test_forged_package_and_consistent_evidence_need_a_valid_signature(self):
        # All attacker-controlled hashes agree. Only the public-key check stops it.
        name = self.packages[1]
        digest = hashlib.sha256(b"substituted package").hexdigest()
        self.signing["packages"][name]["signed_sha256"] = digest
        self.verify_signed["packages"][name] = digest
        self.by_name[name]["digest"] = "sha256:" + digest
        self.set_digest(name + ".sha256", assets.checksum_line(name, digest))
        self.checksums_bytes = b"".join(
            assets.checksum_line(package, self.signing["packages"][package]["signed_sha256"])
            for package in sorted(self.packages))
        self.set_digest(f"myflames-{self.version}-linux-x64-SHA256SUMS", self.checksums_bytes)
        self.refresh_evidence()
        self.verifier.return_value = False
        self.assertEqual(self.check(), ["linux-signing-evidence.json.asc signature does not verify with the committed public key."])
        self.verifier.assert_called_once_with(self.public_key, json.dumps(self.signing).encode(), self.signature)

    def test_fingerprint_must_be_uppercase_and_match_the_committed_key(self):
        for fingerprint in ("B" * 40, "a" * 40, "invalid"):
            with self.subTest(fingerprint=fingerprint):
                self.signing["key_fingerprint"] = fingerprint
                self.refresh_evidence()
                self.assertTrue(any("key_fingerprint" in p for p in self.check()))
        self.signing["key_fingerprint"] = "a" * 40
        self.verifier.return_value = "a" * 40
        self.refresh_evidence()
        self.assertIn("linux-signing-evidence.json has no valid primary key_fingerprint.", self.check())

    def test_committed_key_must_exist_even_with_a_passing_verifier(self):
        self.public_key.rename(self.public_key.with_suffix(".absent"))
        self.assertTrue(any("committed Linux release public key is missing" in p for p in self.check()))
        self.verifier.assert_not_called()

    def test_install_evidence_digest_is_bound_by_signed_evidence(self):
        self.signing["install_evidence_sha256"] = "0" * 64
        self.refresh_evidence()
        self.assertEqual(self.check(), ["linux-signing-evidence.json install_evidence_sha256 does not match the downloaded install evidence."])

    def test_detached_appimage_signature_must_not_change_package_bytes(self):
        name = self.packages[0]
        # Keep attached package, checksums and signed digest internally consistent.
        self.install["packages"][name] = "0" * 64
        self.signing["packages"][name]["unsigned_sha256"] = "0" * 64
        self.signing["install_evidence_sha256"] = hashlib.sha256(json.dumps(self.install).encode()).hexdigest()
        self.refresh_evidence()
        self.assertEqual(self.check(), [f"{name} signed_sha256 must equal unsigned_sha256: its signature is detached."])

    def test_duplicate_names_are_refused_before_asset_selection_for_every_version(self):
        for version in ("3.4.0", "3.7.3"):
            self.build_release(version)
            name = self.packages[0]
            self.payload["assets"].insert(0, dict(self.by_name[name], digest="sha256:" + "0" * 64))
            self.assertEqual(self.check(), [f"Duplicate release asset name {name}"])

    def test_prerelease_and_build_suffixes_require_linux_and_windows_evidence(self):
        for version in ("3.7.3-rc.1", "3.7.3+build1"):
            with self.subTest(version=version):
                self.build_release(version)
                self.assertTrue(assets.needs_evidence(version))
                self.assertTrue(assets.needs_linux(version))
                self.assertEqual(self.check(), [])
                self.payload["assets"] = [a for a in self.payload["assets"] if a["name"] not in self.linux_names]
                for name in self.linux_names:
                    self.assertIn(f"Missing release file {name}.", self.check())

    def test_gnupg_missing_fails_closed(self):
        for missing in ("gpg", "gpgv"):
            with self.subTest(missing=missing), mock.patch.object(assets.shutil, "which", side_effect=
                    lambda name: None if name == missing else "/unused/" + name):
                self.assertIn("GnuPG (gpg and gpgv) is needed to check the Linux signing evidence",
                              self.check(verify_linux_signature=None))

    def test_evidence_signature_bytes_must_match_asset_digest(self):
        self.assertIn("linux-signing-evidence.json.asc bytes do not match the attached evidence asset digest.",
                      self.check(linux_signing_evidence_sig=self.signature + b"x"))
        self.assertTrue(any("--linux-signing-evidence-sig" in p
                            for p in self.check(linux_signing_evidence_sig=None)))

    def gpg_homedir(self):
        """Create a short GnuPG home directory under /tmp on POSIX hosts."""
        parent = "/tmp" if os.name == "posix" and os.path.isdir("/tmp") else None
        home = Path(tempfile.mkdtemp(prefix="mfg-", dir=parent))
        self.addCleanup(shutil.rmtree, str(home), True)
        self.addCleanup(subprocess.run, ["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"],
                        check=True, capture_output=True, timeout=10)
        return home

    def sign_with_test_key(self):
        """Generate only inside a short GnuPG directory and stop the temporary agent."""
        home = self.gpg_homedir()
        self.gpg_home = home
        command = ["gpg", "--homedir", str(home), "--batch", "--no-options"]
        generated = subprocess.run(command + ["--pinentry-mode", "loopback", "--passphrase", "",
                                              "--quick-generate-key", "Release test <release@example.invalid>",
                                              "ed25519", "sign", "0"], capture_output=True, timeout=30)
        self.assertEqual(generated.returncode, 0, generated.stderr.decode())
        self.public_key.write_bytes(subprocess.run(command + ["--armor", "--export"], check=True,
                                                  capture_output=True, timeout=10).stdout)
        records = subprocess.run(command + ["--with-colons", "--list-keys"], check=True,
                                 capture_output=True, text=True, timeout=10).stdout.splitlines()
        self.signing["key_fingerprint"] = next(row.split(":")[9] for row in records if row.startswith("fpr:"))
        raw = json.dumps(self.signing).encode()
        self.signature = subprocess.run(command + ["--armor", "--detach-sign"], input=raw,
                                        check=True, capture_output=True, timeout=10).stdout
        self.set_digest("linux-signing-evidence.json.asc", self.signature)
        self.refresh_evidence()

    @unittest.skipUnless(shutil.which("gpg") and shutil.which("gpgv"), "needs gpg and gpgv")
    def test_real_signature_round_trip_refuses_one_changed_byte(self):
        self.sign_with_test_key()
        self.assertEqual(self.check(verify_linux_signature=None), [])
        changed = json.dumps(self.signing).encode() + b" "
        # Updating the GitHub digest cannot authenticate changed evidence.
        self.set_digest("linux-signing-evidence.json", changed)
        self.verify_signed["signing_evidence_sha256"] = hashlib.sha256(changed).hexdigest()
        self.set_digest("linux-verify-signed-evidence.json", json.dumps(self.verify_signed).encode())
        self.assertEqual(self.check(linux_signing_evidence=changed, verify_linux_signature=None),
                         ["linux-signing-evidence.json.asc signature does not verify with the committed public key."])

    @unittest.skipUnless(shutil.which("gpg") and shutil.which("gpgv"), "needs gpg and gpgv")
    def test_real_signature_refuses_revoked_committed_key(self):
        self.sign_with_test_key()
        self.assertEqual(self.check(verify_linux_signature=None), [])
        revocs = list((self.gpg_home / "openpgp-revocs.d").glob("*.rev"))
        self.assertEqual(len(revocs), 1)
        revocation = re.sub(r"^:(-----BEGIN )", r"\1", revocs[0].read_text(encoding="utf-8"), flags=re.M)
        command = ["gpg", "--homedir", str(self.gpg_home), "--batch", "--no-options"]
        subprocess.run(command + ["--import"], input=revocation.encode("utf-8"),
                       check=True, capture_output=True, timeout=10)
        self.public_key.write_bytes(subprocess.run(command + ["--armor", "--export"], check=True,
                                                  capture_output=True, timeout=10).stdout)
        self.assertEqual(self.check(verify_linux_signature=None),
                         ["linux-signing-evidence.json.asc signature does not verify with the committed public key."])

    def test_verify_linux_signature_uses_short_homedir_and_checks_status_and_keys(self):
        primary_fpr = "A" * 40
        sub_fpr = "B" * 40
        other_fpr = "C" * 40

        def colon_row(kind, validity="u", expiry="", caps="sc", fpr=primary_fpr):
            fields = [kind, validity, "255", "22", "keyid", "1", expiry, "", "", "", "", caps, ""]
            return ":".join(fields) + f"\nfpr:::::::::{fpr}:\n"

        valid_colons = colon_row("pub", caps="cSC") + colon_row("sub", caps="s", fpr=sub_fpr)
        valid_status = f"[GNUPG:] NEWSIG\n[GNUPG:] VALIDSIG {sub_fpr} 2026-12-18 1000 0 4 0 22 10 00 {primary_fpr}\n"

        def run_with(colons_text, status_text, returncode=0, now=500):
            calls = []
            created = []
            real_mkdtemp = tempfile.mkdtemp

            def spy_mkdtemp(*args, **kwargs):
                path = real_mkdtemp(*args, **kwargs)
                created.append((kwargs, path))
                return path

            def fake_run(cmd, **kwargs):
                calls.append(cmd)
                if "--with-colons" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout=colons_text.encode("utf-8"), stderr=b"")
                if cmd[0] == "gpgv":
                    return subprocess.CompletedProcess(cmd, returncode, stdout=status_text.encode("utf-8"), stderr=b"")
                return subprocess.CompletedProcess(cmd, 0, stdout=b"keyring", stderr=b"")

            with mock.patch.object(assets.shutil, "which", return_value="/usr/bin/gpg"), \
                    mock.patch.object(assets.tempfile, "mkdtemp", side_effect=spy_mkdtemp), \
                    mock.patch.object(assets.subprocess, "run", side_effect=fake_run), \
                    mock.patch.object(assets.time, "time", return_value=now):
                result = assets.verify_linux_evidence_signature(self.public_key, b"evidence", b"sig")
            return result, calls, created

        result, calls, created = run_with(valid_colons, valid_status)
        self.assertEqual(result, primary_fpr)
        self.assertEqual(len(created), 1)
        kwargs, homedir = created[0]
        self.assertEqual(kwargs.get("prefix"), "mfg-")
        if os.name == "posix" and os.path.isdir("/tmp"):
            self.assertEqual(kwargs.get("dir"), "/tmp")
        self.assertFalse(os.path.exists(homedir))
        gpgv_cmd = next(cmd for cmd in calls if cmd[0] == "gpgv")
        self.assertIn("--weak-digest", gpgv_cmd)
        self.assertEqual(gpgv_cmd[gpgv_cmd.index("--weak-digest") + 1], "SHA1")
        self.assertIn("--status-fd", gpgv_cmd)
        self.assertEqual(gpgv_cmd[gpgv_cmd.index("--status-fd") + 1], "1")

        # Direct primary signature and a signing subkey still valid now verify.
        primary_status = f"[GNUPG:] VALIDSIG {primary_fpr} 2026-12-18 1000 0 4 0 22 10 00 {primary_fpr}\n"
        self.assertEqual(run_with(colon_row("pub", caps="sc"), primary_status)[0], primary_fpr)
        current_colons = colon_row("pub", caps="cSC") + colon_row("sub", expiry="3000", caps="s", fpr=sub_fpr)
        self.assertEqual(run_with(current_colons, valid_status, now=2000)[0], primary_fpr)
        # A signature timestamp after the primary key expires is refused, even in the future.
        future_status = f"[GNUPG:] VALIDSIG {sub_fpr} 2030-01-01 3000 0 4 0 22 10 00 {primary_fpr}\n"
        expired_primary = (colon_row("pub", expiry="2500", caps="cSC")
                           + colon_row("sub", caps="s", fpr=sub_fpr))
        self.assertIs(run_with(expired_primary, future_status, now=2000)[0], False)
        # A signature dated before the subkey expired is refused once it has expired: the
        # creation time is chosen by the signer, so a backdated signature proves nothing.
        for validity in ("e", ""):
            with self.subTest(expired_subkey_validity=validity):
                expired_colons = (colon_row("pub", caps="cSC")
                                  + colon_row("sub", validity=validity, expiry="1500", caps="s", fpr=sub_fpr))
                self.assertIs(run_with(expired_colons, valid_status, now=2000)[0], False)

        for keyword in ("BADSIG", "ERRSIG", "EXPKEYSIG", "REVKEYSIG", "EXPSIG"):
            with self.subTest(keyword=keyword):
                self.assertIs(run_with(valid_colons, valid_status + f"[GNUPG:] {keyword} keyid\n")[0], False)
                self.assertIs(run_with(valid_colons, f"[GNUPG:] {keyword} keyid\n" + valid_status)[0], False)

        for bad_status in ("", valid_status + valid_status,
                           f"[GNUPG:] VALIDSIG {sub_fpr} 2026-12-18 1000 0 4 0 22 10 00 {other_fpr}\n"):
            with self.subTest(bad_status=bad_status):
                self.assertIs(run_with(valid_colons, bad_status)[0], False)

        for bad_primary in (
                colon_row("pub", validity="r", caps="cSC"),
                colon_row("pub", validity="i", caps="cSC"),
                colon_row("pub", validity="d", caps="cSC"),
                colon_row("pub", validity="e", caps="cSC"),
                colon_row("pub", caps="cSCD"),
                colon_row("pub", expiry="500", caps="cSC"),
        ):
            with self.subTest(bad_primary=bad_primary):
                self.assertIs(run_with(bad_primary + colon_row("sub", caps="s", fpr=sub_fpr), valid_status, now=500)[0], False)

        for bad_signer_colons in (
                colon_row("pub", caps="cSC"),
                colon_row("pub", caps="cSC") + colon_row("sub", validity="r", caps="s", fpr=sub_fpr),
                colon_row("pub", caps="cSC") + colon_row("sub", validity="i", caps="s", fpr=sub_fpr),
                colon_row("pub", caps="cSC") + colon_row("sub", validity="d", caps="s", fpr=sub_fpr),
                colon_row("pub", caps="cSC") + colon_row("sub", caps="e", fpr=sub_fpr),
                colon_row("pub", caps="cSC") + colon_row("sub", expiry="1000", caps="s", fpr=sub_fpr),
        ):
            with self.subTest(bad_signer=bad_signer_colons):
                self.assertIs(run_with(bad_signer_colons, valid_status)[0], False)

    def test_complete_signed_linux_release(self):
        self.assertEqual(assets.LINUX_SINCE, (3, 7, 3))
        self.assertEqual(set(assets.LINUX_INSTALL_STEPS), set(self.install["steps"]))
        self.assertEqual(set(assets.LINUX_SIGNING_STEPS), set(self.signing["steps"]))
        self.assertEqual(self.check(), [])
        self.build_release("4.0.0")
        self.assertEqual(self.check(), [])

    def test_each_linux_asset_is_required_and_must_be_uploaded(self):
        original = list(self.payload["assets"])
        for name in self.linux_names:
            with self.subTest(name=name):
                self.payload["assets"] = [item for item in original if item["name"] != name]
                self.assertIn(f"Missing release file {name}.", self.check())
                self.payload["assets"] = original
                self.by_name[name]["state"] = "starter"
                self.assertTrue(any(name + " is not fully uploaded" in p for p in self.check()))
                self.by_name[name]["state"] = "uploaded"

    def test_every_linux_asset_needs_a_github_digest(self):
        for name in self.linux_names:
            with self.subTest(name=name):
                saved = self.by_name[name].pop("digest")
                self.assertIn(f"The release JSON carries no sha256 digest for {name}.", self.check())
                self.by_name[name]["digest"] = saved

    def test_pre_373_release_needs_no_linux_assets_or_evidence(self):
        for version in ("3.7.0", "3.7.2"):
            with self.subTest(version=version):
                self.build_release(version)
                self.payload["assets"] = [item for item in self.payload["assets"] if item["name"] not in self.linux_names]
                self.assertEqual(self.check(linux_evidence=None, linux_signing_evidence=None), [])

    def test_signed_digest_mismatch_for_each_package(self):
        for name in self.packages:
            with self.subTest(name=name):
                saved = self.by_name[name]["digest"]
                self.by_name[name]["digest"] = "sha256:" + "0" * 64
                problems = self.check()
                self.assertIn(f"{name} attached digest does not match signed_sha256.", problems)
                self.assertIn(f"linux-verify-signed-evidence.json package digest for {name} does not match the attached digest.",
                              problems)
                self.by_name[name]["digest"] = saved

    def test_unsigned_digest_must_match_install_evidence(self):
        for name in self.packages:
            with self.subTest(name=name):
                saved = self.signing["packages"][name]["unsigned_sha256"]
                self.signing["packages"][name]["unsigned_sha256"] = "0" * 64
                self.refresh_evidence()
                expected = [f"{name} unsigned_sha256 does not match the install evidence digest."]
                if name.endswith(".AppImage"):
                    expected.insert(0, f"{name} signed_sha256 must equal unsigned_sha256: its signature is detached.")
                self.assertEqual(self.check(), expected)
                self.signing["packages"][name]["unsigned_sha256"] = saved

    def test_both_evidence_commits_must_match_the_tag(self):
        for name, document in (("linux-install-evidence.json", self.install), ("linux-signing-evidence.json", self.signing)):
            with self.subTest(name=name):
                document["commit"] = "c" * 40
                self.refresh_evidence()
                self.assertTrue(any(name in p and "not the tag commit" in p for p in self.check()))
                document["commit"] = TAG_COMMIT

    def test_verify_signed_evidence_is_required_and_bound_to_signing_run(self):
        self.assertTrue(any("linux-verify-signed-evidence.json was not checked" in problem
                            for problem in self.check(linux_verify_signed_evidence=None)))
        self.verify_signed["run_id"] += 1
        self.refresh_evidence()
        self.assertTrue(any("run_id" in problem and "linux-signing-evidence.json" in problem
                            for problem in self.check()))

    def test_verify_signed_package_digests_match_attached_packages(self):
        name = self.packages[1]
        self.verify_signed["packages"][name] = "0" * 64
        self.refresh_evidence()
        self.verify_signed["packages"][name] = "0" * 64
        self.set_digest("linux-verify-signed-evidence.json", json.dumps(self.verify_signed).encode())
        self.assertTrue(any("linux-verify-signed-evidence.json" in problem and name in problem
                            and "attached digest" in problem for problem in self.check()))

    def test_verify_signed_evidence_requires_every_check_to_pass(self):
        self.verify_signed["checks"]["rpm_query"] = "fail"
        self.refresh_evidence()
        self.assertTrue(any("rpm_query" in problem and "did not pass" in problem for problem in self.check()))

    def test_verify_signed_evidence_binds_signing_and_checksum_asset_digests(self):
        for field, name in (
                ("signing_evidence_sha256", "linux-signing-evidence.json"),
                ("signing_evidence_signature_sha256", "linux-signing-evidence.json.asc"),
                ("checksums_sha256", f"myflames-{self.version}-linux-x64-SHA256SUMS"),
                ("checksums_signature_sha256", f"myflames-{self.version}-linux-x64-SHA256SUMS.asc")):
            with self.subTest(field=field):
                original = self.verify_signed[field]
                self.refresh_evidence()
                self.verify_signed[field] = "0" * 64
                self.set_digest("linux-verify-signed-evidence.json", json.dumps(self.verify_signed).encode())
                problems = self.check()
                self.assertTrue(any(field in problem or name in problem for problem in problems), problems)
                self.verify_signed[field] = original
                self.refresh_evidence()

    def test_verify_signed_attempt_cannot_precede_signing_attempt(self):
        self.signing["run_attempt"] = 2
        self.refresh_evidence()
        self.assertTrue(any("run_attempt" in problem and "must not precede" in problem
                            for problem in self.check()))

    def test_verify_signed_evidence_and_package_digests_pass(self):
        # A failed verification job may be rerun without rerunning the sign job.
        self.verify_signed["run_attempt"] = 2
        self.refresh_evidence()
        self.assertEqual(self.check(), [])


    def test_failed_missing_or_empty_steps_fail_closed(self):
        for document in (self.install, self.signing):
            original = document["steps"].copy()
            for step in original:
                for outcome in ("fail", "skipped", None, True):
                    with self.subTest(step=step, outcome=outcome):
                        document["steps"] = dict(original, **{step: outcome})
                        self.refresh_evidence()
                        self.assertTrue(any(step in p and "did not pass" in p for p in self.check()))
                document["steps"] = {key: value for key, value in original.items() if key != step}
                self.refresh_evidence()
                self.assertTrue(any("missing step " + step in p for p in self.check()))
            document["steps"] = {}
            self.refresh_evidence()
            self.assertTrue(any("missing step" in p for p in self.check()))
            document["steps"] = original

    def test_checksum_asset_digests_match_signed_bytes(self):
        for name in [package + ".sha256" for package in self.packages] + [f"myflames-{self.version}-linux-x64-SHA256SUMS"]:
            with self.subTest(name=name):
                saved = self.by_name[name]["digest"]
                self.set_digest(name, b"wrong checksum line\n")
                self.assertTrue(any(name + " digest does not match" in p for p in self.check()))
                self.by_name[name]["digest"] = saved

    def test_signature_assets_are_bound_to_signing_evidence(self):
        base = f"myflames-{self.version}-linux-x64"
        for name in (base + ".AppImage.asc", base + "-SHA256SUMS.asc"):
            with self.subTest(name=name):
                saved = self.by_name[name]["digest"]
                binding = "checksums_signature_sha256" if name.endswith("-SHA256SUMS.asc") else None
                saved_binding = self.verify_signed.get(binding) if binding else None
                self.set_digest(name, b"another signature\n")
                if binding:
                    self.verify_signed[binding] = self.by_name[name]["digest"][7:]
                    self.set_digest("linux-verify-signed-evidence.json", json.dumps(self.verify_signed).encode())
                self.assertEqual(self.check(), [f"{name} attached digest does not match the signing evidence."])
                self.by_name[name]["digest"] = saved
                if binding:
                    self.verify_signed[binding] = saved_binding
                    self.set_digest("linux-verify-signed-evidence.json", json.dumps(self.verify_signed).encode())
                recorded = self.signing["signatures"].pop(name)
                self.refresh_evidence()
                self.assertIn(f"{name} has no valid sha256 in the signing evidence signatures.", self.check())
                self.signing["signatures"][name] = recorded
                self.refresh_evidence()
        saved = self.signing["signatures"]
        for value in (None, [], "x"):
            self.signing["signatures"] = value
            self.refresh_evidence()
            self.assertIn("linux-signing-evidence.json signatures is not a JSON object.", self.check())
        self.signing["signatures"] = saved
        self.refresh_evidence()
        self.assertEqual(self.check(), [])

    def test_evidence_bytes_must_be_the_attached_files(self):
        for option, document in (("linux_evidence", self.install), ("linux_signing_evidence", self.signing),
                                 ("linux_verify_signed_evidence", self.verify_signed)):
            with self.subTest(option=option):
                # Even a whitespace-only local edit must be caught by the API digest.
                self.assertTrue(any("bytes do not match" in p for p in self.check(**{option: json.dumps(document).encode() + b"\n"})))
                self.assertTrue(any("was not checked" in p for p in self.check(**{option: None})))
                for raw in (b"null", b"[]", b"{", b"\xff"):
                    self.assertTrue(self.check(**{option: raw}))

    def test_malformed_package_evidence_and_commit_are_rejected(self):
        for document in (self.install, self.signing):
            saved = document["packages"]
            for value in (None, [], {}, {self.packages[0]: True}):
                document["packages"] = value
                self.refresh_evidence()
                self.assertTrue(self.check())
            document["packages"] = saved
        for commit in (None, "1234", "G" * 40):
            self.assertTrue(any("full 40-hex SHA" in p for p in self.check(commit=commit)))

    def test_lists_independent_linux_problems_together(self):
        self.payload["assets"] = [item for item in self.payload["assets"] if item["name"] not in self.linux_names]
        problems = self.check(linux_evidence=None, linux_signing_evidence=None)
        for name in self.linux_names:
            self.assertIn(f"Missing release file {name}.", problems)

    @unittest.skipUnless(shutil.which("gpg") and shutil.which("gpgv"), "needs gpg and gpgv")
    def test_cli_reads_exact_evidence_and_returns_failure_for_bad_chain(self):
        self.sign_with_test_key()
        (self.root / "signing.asc").write_bytes(self.signature)
        files = {"release.json": self.payload, "windows.json": self.windows,
                 "install.json": self.install, "signing.json": self.signing,
                 "verify-signed.json": self.verify_signed,
                 "run.json": {"path": ".github/workflows/linux-desktop.yml", "head_sha": TAG_COMMIT},
                 "jobs.json": {"jobs": [{"name": "verify-signed", "conclusion": "success"}]}}
        for name, document in files.items():
            (self.root / name).write_text(json.dumps(document), encoding="utf-8")
        args = (self.version, str(self.root / "release.json"), "--root", str(self.root),
                "--evidence", str(self.root / "windows.json"), "--commit", TAG_COMMIT,
                "--linux-evidence", str(self.root / "install.json"),
                "--linux-signing-evidence", str(self.root / "signing.json"),
                "--linux-verify-signed-evidence", str(self.root / "verify-signed.json"),
                "--linux-signing-evidence-sig", str(self.root / "signing.asc"),
                "--linux-verify-run", str(self.root / "run.json"),
                "--linux-verify-jobs", str(self.root / "jobs.json"))
        done = run("check_release_assets.py", *args)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("Linux install, signing and signed-verification evidence match", done.stdout)
        (self.root / "signing.json").write_text(json.dumps(self.signing) + "\n", encoding="utf-8")
        failed = run("check_release_assets.py", *args)
        self.assertEqual(failed.returncode, 1)
        self.assertIn("bytes do not match the attached evidence asset digest", failed.stderr)
        missing = run("check_release_assets.py", *(args[:12] + args[14:]))
        self.assertEqual(missing.returncode, 1)
        self.assertIn("--linux-verify-signed-evidence", missing.stderr)

    def workflow_python(self, step):
        script = workflow_step(REPO / ".github/workflows/linux-desktop.yml", step)
        return re.findall(r"(?ms)^python3 [^\n]*<<'PY'[^\n]*\n(.*?)^PY$", script)

    def test_gpg_import_does_not_pass_secrets_to_the_agent(self):
        block = self.workflow_python("Import and match the release key")[0]
        home = self.root / "import-home"
        home.mkdir()
        with mock.patch.dict(os.environ, {"GNUPGHOME": str(home), "LINUX_RELEASE_GPG_KEY": "test key",
                                          "LINUX_RELEASE_GPG_PASSPHRASE": "test passphrase"}), \
                mock.patch.object(subprocess, "run") as run_gpg:
            exec(compile(block, "key-import", "exec"), {})
        args, kwargs = run_gpg.call_args
        self.assertEqual(args[0], ["gpg", "--batch", "--import"])
        self.assertEqual(kwargs["input"], b"test key")
        self.assertNotIn("LINUX_RELEASE_GPG_KEY", kwargs["env"])
        self.assertNotIn("LINUX_RELEASE_GPG_PASSPHRASE", kwargs["env"])
        self.assertEqual(kwargs["env"]["GNUPGHOME"], str(home))
        script = workflow_step(REPO / ".github/workflows/linux-desktop.yml", "Import and match the release key")
        self.assertLess(script.index("unset LINUX_RELEASE_GPG_KEY LINUX_RELEASE_GPG_PASSPHRASE"),
                        script.index("gpg --with-colons"))

    def test_key_import_refuses_secret_public_file_extra_primaries_and_unusable_keys(self):
        block = self.workflow_python("Import and match the release key")[1]
        home = self.root / "validation-home"
        home.mkdir()

        def key(kind, validity="u", expiry="", capabilities="sc", fpr="A" * 40, stub=""):
            fields = [kind, validity, "255", "22", "keyid", "1", expiry, "", "", "", "", capabilities, "", "", stub]
            return ":".join(fields) + f"\nfpr:::::::::{fpr}:\n"

        good_public, good_secret = key("pub"), key("sec")
        cert_public, cert_secret = key("pub", capabilities="cSC"), key("sec", capabilities="cSC")
        old_pub = key("sub", "e", "1", "s", fpr="C" * 40)
        old_sec = key("ssb", "e", "1", "s", fpr="C" * 40)
        new_pub = key("sub", "u", "", "s", fpr="D" * 40)
        new_sec = key("ssb", "u", "", "s", fpr="D" * 40)
        cases = [("secret in public file", good_public + key("ssb"), good_secret),
                 ("secret primary in public file", key("sec"), good_secret),
                 ("extra public primary", good_public + good_public, good_secret),
                 ("extra secret primary", good_public, good_secret + good_secret),
                 ("disabled capability on public primary", key("pub", capabilities="scD"), good_secret),
                 ("disabled capability on secret primary", good_public, key("sec", capabilities="scD")),
                 ("no signing key in public", cert_public + key("sub", "u", "", "e", fpr="C" * 40), good_secret),
                 ("no signing key in secret", good_public, cert_secret + key("ssb", "u", "", "e", fpr="C" * 40)),
                 ("secret primary is a stub without usable subkey", good_public, key("sec", stub="#")),
                 ("only secret signing subkey is a stub", cert_public + new_pub,
                  cert_secret + key("ssb", "u", "", "s", fpr="D" * 40, stub="#"))]
        for validity, expiry in (("r", ""), ("i", ""), ("d", ""), ("e", ""), ("u", "1")):
            cases.extend([
                ("public primary", key("pub", validity, expiry), good_secret),
                ("secret primary", good_public, key("sec", validity, expiry)),
                ("public primary even with valid subkey", key("pub", validity, expiry, "cSC") + new_pub,
                 cert_secret + new_sec),
                ("secret primary even with valid subkey", cert_public + new_pub,
                 key("sec", validity, expiry, "cSC") + new_sec),
                ("only public signing subkey unusable", cert_public + key("sub", validity, expiry, "s", fpr="C" * 40),
                 cert_secret + new_sec),
                ("only secret signing subkey unusable", cert_public + new_pub,
                 cert_secret + key("ssb", validity, expiry, "s", fpr="C" * 40)),
            ])

        def execute(public, secret):
            (home / "public.colons").write_text(public)
            (home / "secret.colons").write_text(secret)
            with mock.patch.dict(os.environ, {"GNUPGHOME": str(home), "GITHUB_ENV": str(home / "env")}):
                exec(compile(block, "key-validation", "exec"), {})

        execute(good_public, good_secret)
        self.assertIn("LINUX_RELEASE_FPR=" + "A" * 40, (home / "env").read_text())
        # An unusable encryption-only subkey cannot be chosen for signing.
        execute(good_public + key("sub", "e", "1", "e", fpr="C" * 40), good_secret)
        # Rotated signing subkey: expired/revoked old subkeys and old stubs are ignored when a usable one exists.
        (home / "env").write_text("")
        execute(cert_public + old_pub + key("sub", "r", "", "s", fpr="E" * 40) + new_pub,
                cert_secret + old_sec + key("ssb", "r", "", "s", fpr="E" * 40, stub="#") + new_sec)
        self.assertEqual((home / "env").read_text(), "LINUX_RELEASE_FPR=" + "A" * 40 + "\n")
        for label, public, secret in cases:
            with self.subTest(case=label, public=public, secret=secret), self.assertRaises(SystemExit):
                execute(public, secret)
        with self.assertRaises(SystemExit):
            execute(good_public, good_secret.replace("A" * 40, "B" * 40))

    def test_deb_verifier_refuses_extra_duplicate_or_reordered_members(self):
        block = self.workflow_python("Verify deb origin signature")[0]
        good = ["debian-binary", "control.tar.xz", "data.tar.xz", "_gpgorigin"]
        def execute(members):
            with mock.patch.dict(os.environ, {"LINUX_VERIFY_HOME": str(self.root), "LINUX_RELEASE_BASE": "package"}), \
                    mock.patch.object(subprocess, "check_output", return_value="\n".join(members)), \
                    mock.patch.object(subprocess, "run") as run_tool:
                exec(compile(block, "deb-verification", "exec"), {})
                return run_tool
        verified = execute(good)
        self.assertEqual(verified.call_args.args[0][0], "gpgv")
        execute(["debian-binary", "control.tar", "data.tar", "_gpgorigin"])
        for members in (good + ["extra"], good + ["_gpgorigin"], good + ["data.tar"],
                        [good[0], good[2], good[1], good[3]], good[1:],
                        [*good[:3], "_gpgbuilder"], [good[0], "control.tarBAD", *good[2:]]):
            with self.subTest(members=members), self.assertRaises(SystemExit):
                execute(members)

    def test_rpm_verifier_refuses_unknown_non_ok_status_and_missing_checks(self):
        block = self.workflow_python("Verify rpm signature")[0]
        good = "package.rpm:\n    Header V4 RSA/SHA256 Signature, key ID 1234: OK\n    Header SHA256 digest: OK\n    Payload SHA256 digest: OK\n"
        def execute(output):
            (self.root / "rpm-check.txt").write_text(output)
            with mock.patch.dict(os.environ, {"LINUX_VERIFY_HOME": str(self.root)}):
                exec(compile(block, "rpm-verification", "exec"), {})
        execute(good)
        for output in (good + "    Future digest: UNRECOGNIZED\n", good.replace("Payload SHA256 digest: OK", "Payload SHA256 digest: UNKNOWN"),
                       good.replace("    Payload SHA256 digest: OK\n", ""),
                       good.replace("    Header V4 RSA/SHA256 Signature, key ID 1234: OK\n", ""),
                       good.replace(": OK", ": NOT OK")):
            with self.subTest(output=output), self.assertRaises(SystemExit):
                execute(output)

    def test_sign_job_evidence_precedes_key_removal_and_installs_use_another_job(self):
        workflow = (REPO / ".github/workflows/linux-desktop.yml").read_text()
        packages = workflow.split("\n  sign:\n", 1)[0].split("\n  packages:\n", 1)[1]
        sign = workflow.split("\n  sign:\n", 1)[1].split("\n  verify-signed:\n", 1)[0]
        verify = workflow.split("\n  verify-signed:\n", 1)[1]
        self.assertLess(sign.index("id: unsigned-verify"), sign.index("id: key-import"))
        evidence_step = sign.split("      - name: Write signing evidence\n", 1)[1].split("      - name:", 1)[0]
        self.assertNotIn("if: always()", evidence_step)
        self.assertIn("--armor --detach-sign linux-signing-evidence.json", evidence_step)
        self.assertIn('linux-signing-evidence.json.asc linux-signing-evidence.json', evidence_step)
        self.assertLess(sign.index('linux-signing-evidence.json.asc linux-signing-evidence.json'), sign.index('id: private-keyring'))
        self.assertIn('echo "GNUPGHOME=" >> "$GITHUB_ENV"', sign)
        public_keyring = sign.split("      - name: Prepare public-only verification keyrings\n", 1)[1].split("      - name:", 1)[0]
        self.assertIn("--no-autostart --import", public_keyring)
        self.assertIn("--no-autostart --export", public_keyring)
        self.assertIn("name: myflames-linux-x64-signed-internal", sign)
        self.assertIn("retention-days: 1", sign)
        self.assertNotIn("name: myflames-linux-x64-signed\n", sign)
        self.assertIn("'run_id': int(os.environ['GITHUB_RUN_ID'])", evidence_step)
        self.assertIn("'run_attempt': int(os.environ['GITHUB_RUN_ATTEMPT'])", evidence_step)
        self.assertNotIn("id: deb-install", sign)
        self.assertNotIn("id: rpm-query", sign)
        self.assertNotIn("environment:", verify)
        self.assertNotIn("secrets", verify)
        self.assertIn("needs: sign", verify)
        self.assertIn("    permissions:\n      contents: read\n    runs-on", verify)
        self.assertIn("name: myflames-linux-x64-signed-internal", verify)
        self.assertLess(verify.index("sha256sum --check --strict"), verify.index("sudo dpkg -i"))
        self.assertLess(verify.index("id: deb-install"), verify.index("name: myflames-linux-x64-signed\n"))
        self.assertLess(verify.index("id: rpm-query"), verify.index("name: myflames-linux-x64-signed\n"))
        verify_evidence = verify.split("      - name: Write signed verification evidence\n", 1)[1].split("      - name:", 1)[0]
        self.assertLess(verify.index("id: verify-evidence"), verify.index("name: myflames-linux-x64-signed\n"))
        self.assertIn("'job': os.environ['GITHUB_JOB']", verify_evidence)
        self.assertIn("'run_id': int(os.environ['GITHUB_RUN_ID'])", verify_evidence)
        self.assertIn("'run_attempt': int(os.environ['GITHUB_RUN_ATTEMPT'])", verify_evidence)
        self.assertIn("'packages': packages", verify_evidence)
        for field in ("signing_evidence_sha256", "signing_evidence_signature_sha256",
                      "checksums_sha256", "checksums_signature_sha256"):
            self.assertIn("'%s': file_sha256(" % field, verify_evidence)
        self.assertIn("'checks':", verify_evidence)
        self.assertIn("linux-verify-signed-evidence.json", verify_evidence)
        self.assertLess(verify.index("Write signed verification evidence"), verify.index("Remove verification keyring"))
        self.assertLess(verify.index("Remove verification keyring"), verify.index("uses: actions/upload-artifact"))
        verify_upload = verify.split("uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9", 1)[1]
        self.assertIn("name: myflames-linux-x64-signed\n", verify_upload)
        self.assertIn("signed-linux/linux-verify-signed-evidence.json", verify_upload)
        self.assertIn("if-no-files-found: error", verify_upload)
        for job in (packages, sign, verify):
            for action in re.findall(r"uses: (\S+)", job):
                self.assertRegex(action, r"@[0-9a-f]{40}$")
        for command in re.findall(r"(?m)^ +(?:(?:/opt/python/bin/)?python3) (-(?!m\b)[^\n]*)", packages):
            self.assertTrue(command.startswith("-I "), command)
        for job in (sign, verify):
            self.assertIn("if: github.repository == 'vgrippa/myflames' &&", job)
            for command in re.findall(r"(?m)^ +python3 ([^\n]+)", job):
                self.assertTrue(command.startswith("-I "), command)
        # The evidence must enumerate all explicit step IDs before its writer.
        ids = re.findall(r"(?m)^        id: ([\w-]+)$", sign.split("      - name: Write signing evidence", 1)[0])
        self.assertEqual({name.replace("-", "_") for name in ids}, set(assets.LINUX_SIGNING_STEPS))

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_linux_workflow_script_syntax_and_missing_key_failure(self):
        path = REPO / ".github/workflows/linux-desktop.yml"
        workflow = path.read_text(encoding="utf-8")
        python_blocks = 0
        for block in workflow_scan.run_blocks(workflow):
            script = textwrap.dedent(block)
            script = re.sub(r"\$\{\{[\s\S]*?\}\}", "test-value", script)
            result = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            for match in re.finditer(r"(?ms)^\s*python3 [^\n]*<<'PY'[^\n]*\n(.*?)^PY$", script):
                compile(match[1], str(path), "exec")
                python_blocks += 1
        self.assertEqual(python_blocks, 10)
        refusal = workflow_step(path, "Require the committed release public key")
        missing_root = self.root / "without-public-key"
        missing_root.mkdir()
        result = subprocess.run(["bash", "-e", "-c", refusal], cwd=missing_root,
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertIn("The myflames release public key is not committed yet "
                      "(apps/desktop/build-resources/linux/myflames-release-key.asc)", result.stdout)


class CheckVerifySignedRunTest(unittest.TestCase):
    """Linux signed-verification evidence must match GitHub's workflow record."""

    def setUp(self):
        self.evidence = {"run_id": 12345, "run_attempt": 2}
        self.run = {"path": ".github/workflows/linux-desktop.yml", "head_sha": TAG_COMMIT}
        self.jobs = {"jobs": [{"name": "verify-signed", "conclusion": "success"}]}

    def check(self):
        return assets.check_verify_signed_run(self.evidence, self.run, self.jobs, TAG_COMMIT)

    def test_accepts_the_matching_successful_verify_signed_job(self):
        self.assertEqual(self.check(), [])

    def test_refuses_failed_missing_or_duplicate_verify_signed_jobs(self):
        cases = (
            {"jobs": [{"name": "verify-signed", "conclusion": "failure"}]},
            {"jobs": [{"name": "packages", "conclusion": "success"}]},
            {"jobs": [{"name": "verify-signed", "conclusion": "success"},
                      {"name": "verify-signed", "conclusion": "success"}]},
        )
        for jobs in cases:
            with self.subTest(jobs=jobs):
                self.jobs = jobs
                self.assertTrue(self.check())

    def test_refuses_another_workflow_or_head_commit(self):
        for field, value in (("path", ".github/workflows/other.yml"), ("head_sha", "c" * 40)):
            with self.subTest(field=field):
                self.run[field] = value
                self.assertTrue(self.check())
                self.run[field] = ".github/workflows/linux-desktop.yml" if field == "path" else TAG_COMMIT


class CheckReleaseAssetsTest(unittest.TestCase):
    def setUp(self):
        # The fixtures are a 3.4.0 release; require the evidence from 3.4.0 so
        # every evidence rule is exercised on them.
        self.real_since = assets.EVIDENCE_SINCE
        since = mock.patch.object(assets, "EVIDENCE_SINCE", (3, 4, 0))
        since.start()
        self.addCleanup(since.stop)
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(self.tmp))
        self.lock = self.tmp / "apps/desktop/mysql-client.lock.json"
        self.lock.parent.mkdir(parents=True)
        self.write_lock()
        patch = mock.patch.object(assets, "ROOT", self.tmp, create=True)
        patch.start()
        self.addCleanup(patch.stop)

    def write_lock(self, version="8.4.13"):
        self.lock.write_text(json.dumps({
            "version": version,
            "source": {"archive": "https://example.invalid/source/mysql-%s.tar.gz" % version},
        }), encoding="utf-8")

    def test_complete_release_with_dmg_first(self):
        self.assertEqual(assets.check(release(*FULL), "3.4.0", evidence=evidence(), commit=TAG_COMMIT), [])

    def test_a_store_package_is_never_a_release_asset(self):
        for name in ("myflames-3.4.0-windows-x64.appx", "myflames-3.4.0-windows-x64.MSIX", "myflames.msixbundle"):
            with self.subTest(name=name):
                problems = assets.check(release(*(FULL + (name,))), "3.4.0", evidence=evidence(), commit=TAG_COMMIT)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("Microsoft Store package", problems[0])

    def test_missing_files_are_listed(self):
        problems = assets.check(release(*(INSTALLERS[:4] + SOURCE)), "v3.4.0", evidence=evidence(), commit=TAG_COMMIT)
        self.assertEqual(problems, ["Missing release file myflames-3.4.0-macos-arm64.zip.",
                                    "Missing release file myflames-3.4.0-macos-arm64.zip.sha256.",
                                    "Missing release file windows-install-evidence.json "
                                    "(the Windows desktop run's install evidence)."])

    def test_zip_uploaded_before_dmg_fails(self):
        order = INSTALLERS[4:] + INSTALLERS[:4] + SOURCE
        problems = assets.check(release(*order), "3.4.0", evidence=evidence(), commit=TAG_COMMIT)
        self.assertEqual(len(problems), 2)
        self.assertIn("myflames-3.4.0-macos-arm64.zip was uploaded before myflames-3.4.0-macos-arm64.dmg", problems[0])
        self.assertIn("upload them again", problems[0])
        self.assertIn("GitHub lists myflames-3.4.0-macos-arm64.zip before the DMG", problems[1])

    def test_listing_order_is_what_a_333_client_reads(self):
        # Lower DMG id, but listed after the zip: a 3.3.3 client takes the first match.
        listed = release(*FULL)
        listed["assets"].sort(key=lambda a: a["name"].endswith(".dmg"))
        problems = assets.check(listed, "3.4.0", evidence=evidence(), commit=TAG_COMMIT)
        self.assertEqual(problems, ["GitHub lists myflames-3.4.0-macos-arm64.zip before the DMG, so installed myflames "
                                    "3.3.3 and earlier would download it instead of myflames-3.4.0-macos-arm64.dmg."])
        # The rule matches whole labels only, like the shipped one: "darwin" is not "win".
        chosen = assets.legacy_macos_choice([{"name": "myflames-3.4.0-windows-x64-setup.exe"},
                                             {"name": "myflames-3.4.0-macos-arm64.dmg.sha256"},
                                             {"name": "myflames-3.4.0-macos-arm64.dmg"}])
        self.assertEqual(chosen["name"], "myflames-3.4.0-macos-arm64.dmg")

    def test_gh_release_view_json_of_a_draft(self):
        # A draft listed through `gh api repos/.../releases` keeps the same shape;
        # node ids are read from apiUrl when the numeric id is missing.
        def gh(order):
            return {"assets": [{"id": "RA_kw%d" % i, "name": name, "state": "uploaded",
                                "digest": "sha256:" + (INSTALLER_SHA256 if name.endswith("-setup.exe") else "0" * 64),
                                "apiUrl": "https://api.github.com/repos/vgrippa/myflames/releases/assets/%d" % (700 + i),
                                "url": "https://github.com/vgrippa/myflames/releases/download/v3.4.0/" + name}
                               for i, name in enumerate(order)]}
        self.assertEqual(assets.check(gh(FULL), "3.4.0", evidence=evidence(), commit=TAG_COMMIT), [])
        problems = assets.check(gh(INSTALLERS[4:] + INSTALLERS[:4] + SOURCE), "3.4.0",
                                evidence=evidence(), commit=TAG_COMMIT)
        self.assertEqual(len(problems), 2)
        self.assertIn("(asset id 700 < 703)", problems[0])
        unknown = {"assets": [dict({"id": "RA_x", "name": n, "state": "uploaded"},
                                   digest="sha256:" + (INSTALLER_SHA256 if n.endswith("-setup.exe") else "0" * 64))
                              for n in FULL]}
        self.assertEqual(assets.check(unknown, "3.4.0", evidence=evidence(), commit=TAG_COMMIT),
                         ["The DMG and zip asset ids cannot be read, so their upload order is unknown."])

    def test_unfinished_upload_fails(self):
        problems = assets.check(release(*FULL, state="open"), "3.4.0", evidence=evidence(), commit=TAG_COMMIT)
        self.assertEqual(len(problems), 9)
        self.assertIn("not fully uploaded", problems[0])

    def test_bundled_client_source_archive_missing(self):
        problems = assets.check(release(*INSTALLERS), "3.4.0", evidence=evidence(), commit=TAG_COMMIT)
        self.assertEqual(len(problems), 2, problems)
        for problem, name in zip(problems, SOURCE):
            self.assertIn("Missing release file " + name, problem)
            self.assertIn("NOTICE", problem)
            self.assertIn("unmodified", problem)

    def test_bundled_client_source_checksum_missing(self):
        problems = assets.check(release(*(INSTALLERS + SOURCE[:1])), "3.4.0", evidence=evidence(), commit=TAG_COMMIT)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("Missing release file mysql-8.4.13.tar.gz.sha256", problems[0])
        self.assertIn("NOTICE", problems[0])

    def test_bundled_client_source_upload_must_finish(self):
        for name in SOURCE:
            with self.subTest(name=name):
                payload = release(*FULL)
                next(a for a in payload["assets"] if a["name"] == name)["state"] = "starter"
                problems = assets.check(payload, "3.4.0", evidence=evidence(), commit=TAG_COMMIT)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn(name + " is not fully uploaded", problems[0])
                self.assertIn("NOTICE", problems[0])

    def test_source_archive_version_comes_from_the_lock(self):
        self.write_lock("8.4.14")
        problems = assets.check(release(*FULL), "3.4.0", evidence=evidence(), commit=TAG_COMMIT)
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("Missing release file mysql-8.4.14.tar.gz.", problems[0])
        self.assertIn("Missing release file mysql-8.4.14.tar.gz.sha256.", problems[1])
        names = INSTALLERS + ("mysql-8.4.14.tar.gz", "mysql-8.4.14.tar.gz.sha256")
        self.assertEqual(assets.check(release(*names), "3.4.0", evidence=evidence(), commit=TAG_COMMIT), [])

    def test_no_bundled_client_lock_needs_only_installers(self):
        self.lock.unlink()
        self.assertEqual(assets.check(release(*INSTALLERS), "3.4.0", evidence=evidence(), commit=TAG_COMMIT), [])

    def test_invalid_client_lock_cannot_silently_skip_source_assets(self):
        cases = ["not json", "[]", "{}", '{"version": 8.4}',
                 '{"version": "8.4.13", "source": {}}',
                 '{"version": "8.4.13", "source": {"archive": ""}}',
                 '{"version": "8.4.13", "source": {"archive": "https://example.invalid/mysql-8.4.12.tar.gz"}}']
        for text in cases:
            with self.subTest(text=text):
                self.lock.write_text(text, encoding="utf-8")
                problems = assets.check(release(*FULL), "3.4.0", evidence=evidence(), commit=TAG_COMMIT)
                self.assertTrue(any("apps/desktop/mysql-client.lock.json" in p and "NOTICE" in p for p in problems), problems)

    def test_windows_evidence_sha256_must_be_the_attached_installer(self):
        # The evidence says the CI run checked different bytes.
        problems = assets.check(release(*FULL), "3.4.0", evidence=evidence(sha256="d" * 64), commit=TAG_COMMIT)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("is not the CI evidence sha256", problems[0])
        # The attached installer is not the one the CI run checked.
        payload = release(*FULL)
        next(a for a in payload["assets"] if a["name"].endswith("-setup.exe"))["digest"] = "sha256:" + "e" * 64
        problems = assets.check(payload, "3.4.0", evidence=evidence(), commit=TAG_COMMIT)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("is not the CI evidence sha256", problems[0])

    def test_windows_evidence_commit_must_be_the_tag_commit(self):
        problems = assets.check(release(*FULL), "3.4.0", evidence=evidence(commit="c" * 40), commit=TAG_COMMIT)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("not the tag commit", problems[0])
        self.assertIn("c" * 40, problems[0])

    def test_windows_evidence_asset_must_be_present_and_uploaded(self):
        problems = assets.check(release(*(INSTALLERS[:6] + SOURCE)), "3.4.0", evidence=evidence(), commit=TAG_COMMIT)
        self.assertEqual(problems, ["Missing release file windows-install-evidence.json "
                                    "(the Windows desktop run's install evidence)."])
        payload = release(*FULL)
        next(a for a in payload["assets"] if a["name"] == EVIDENCE_ASSET)["state"] = "starter"
        problems = assets.check(payload, "3.4.0", evidence=evidence(), commit=TAG_COMMIT)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("windows-install-evidence.json is not fully uploaded", problems[0])

    def test_releases_before_the_evidence_version_are_checked_without_it(self):
        # Releases before EVIDENCE_SINCE (3.7.0) carry no install evidence: a
        # re-sync of an older tag checks the installers and their order
        # without it. This class lowers the gate to 3.4.0, the fixture version.
        self.assertEqual(self.real_since, (3, 7, 0))
        older = [name.replace("3.4.0", "3.3.0") for name in FULL if name != assets.EVIDENCE_ASSET]
        self.assertEqual(assets.check(release(*older), "3.3.0"), [])
        self.assertFalse(assets.needs_evidence("3.3.0"))
        self.assertTrue(assets.needs_evidence("3.4.0"))
        # From the gate version on, a missing evidence file fails.
        current = [name for name in FULL if name != assets.EVIDENCE_ASSET]
        problems = assets.check(release(*current), "3.4.0", commit=TAG_COMMIT)
        self.assertTrue(any(assets.EVIDENCE_ASSET in problem for problem in problems), problems)

    def test_windows_evidence_cannot_be_skipped_or_malformed(self):
        problems = assets.check(release(*FULL), "3.4.0", commit=TAG_COMMIT)
        self.assertEqual(problems, ["The Windows install evidence was not checked: pass --evidence with the "
                                    "release's windows-install-evidence.json."])
        problems = assets.check(release(*FULL), "3.4.0", evidence=evidence(), commit="12345")
        self.assertTrue(any("full 40-hex SHA" in p for p in problems), problems)
        problems = assets.check(release(*FULL), "3.4.0", evidence=evidence(installer="other.exe"), commit=TAG_COMMIT)
        self.assertTrue(any("names installer 'other.exe'" in p for p in problems), problems)
        problems = assets.check(release(*FULL), "3.4.0", evidence=["not", "a", "dict"], commit=TAG_COMMIT)
        self.assertEqual(problems, ["windows-install-evidence.json is not a JSON object."])
        problems = assets.check(release(*FULL), "3.4.0", evidence=evidence(sha256="xyz"), commit=TAG_COMMIT)
        self.assertEqual(problems, ["windows-install-evidence.json has no sha256 digest."])
        # Without the API digest on the installer asset the binding cannot be checked.
        payload = release(*FULL)
        next(a for a in payload["assets"] if a["name"].endswith("-setup.exe")).pop("digest")
        problems = assets.check(payload, "3.4.0", evidence=evidence(), commit=TAG_COMMIT)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("carries no sha256 digest", problems[0])

    def test_windows_evidence_all_steps_pass(self):
        expected = ("unpacked_smoke", "install", "verify_install", "installed_smoke", "uninstall")
        self.assertEqual(assets.EVIDENCE_STEPS, expected)
        steps = {step: "pass" for step in expected}
        self.assertEqual(assets.check(release(*FULL), "3.4.0", evidence=evidence(steps=steps), commit=TAG_COMMIT), [])

    def test_windows_evidence_one_step_fail(self):
        for step in assets.EVIDENCE_STEPS:
            with self.subTest(step=step):
                steps = {name: ("fail" if name == step else "pass") for name in assets.EVIDENCE_STEPS}
                problems = assets.check(release(*FULL), "3.4.0", evidence=evidence(steps=steps), commit=TAG_COMMIT)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn(step, problems[0])
                self.assertIn("did not pass", problems[0])
        for bad_outcome in ("skipped", "PASS", None, True):
            with self.subTest(outcome=bad_outcome):
                steps = dict(evidence()["steps"], install=bad_outcome)
                problems = assets.check(release(*FULL), "3.4.0", evidence=evidence(steps=steps), commit=TAG_COMMIT)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("install", problems[0])
                self.assertIn("did not pass", problems[0])

    def test_windows_evidence_all_steps_fail(self):
        steps = {step: "fail" for step in assets.EVIDENCE_STEPS}
        problems = assets.check(release(*FULL), "3.4.0", evidence=evidence(steps=steps), commit=TAG_COMMIT)
        self.assertEqual(len(problems), len(assets.EVIDENCE_STEPS), problems)
        for step, problem in zip(assets.EVIDENCE_STEPS, problems):
            self.assertIn(step, problem)
            self.assertIn("did not pass", problem)

    def test_windows_evidence_steps_missing(self):
        without_steps = evidence()
        del without_steps["steps"]
        for payload in (without_steps, evidence(steps=None)):
            problems = assets.check(release(*FULL), "3.4.0", evidence=payload, commit=TAG_COMMIT)
            self.assertEqual(problems, ["windows-install-evidence.json has no steps."])
        problems = assets.check(release(*FULL), "3.4.0", evidence=evidence(steps=["pass"]), commit=TAG_COMMIT)
        self.assertEqual(problems, ["windows-install-evidence.json steps is not a JSON object."])

    def test_windows_evidence_missing_expected_step_or_extra_step(self):
        for step in assets.EVIDENCE_STEPS:
            with self.subTest(missing=step):
                steps = {name: "pass" for name in assets.EVIDENCE_STEPS if name != step}
                problems = assets.check(release(*FULL), "3.4.0", evidence=evidence(steps=steps), commit=TAG_COMMIT)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("missing step " + step, problems[0])
        steps = dict(evidence()["steps"], unexpected_step="pass")
        problems = assets.check(release(*FULL), "3.4.0", evidence=evidence(steps=steps), commit=TAG_COMMIT)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("unknown step", problems[0])
        self.assertIn("unexpected_step", problems[0])

    def test_cli(self):
        # The command line runs in a subprocess, with the real evidence gate
        # (3.7.0), so its fixtures are a 3.7.0 release.
        full = [name.replace("3.4.0", "3.7.0") for name in FULL]
        installer = "myflames-3.7.0-windows-x64-setup.exe"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "release.json"
            path.write_text(json.dumps(release(*full)))
            ev = Path(tmp) / "windows-install-evidence.json"
            ev.write_text(json.dumps(evidence(installer=installer)), encoding="utf-8")
            done = run("check_release_assets.py", "3.7.0", str(path), "--root", str(self.tmp),
                       "--evidence", str(ev), "--commit", TAG_COMMIT)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("the DMG came first", done.stdout)
            self.assertIn("evidence matches the tag commit", done.stdout)
            piped = run("check_release_assets.py", "3.7.0", "-", "--root", str(self.tmp),
                        "--evidence", str(ev), "--commit", TAG_COMMIT, input=json.dumps(release(*full[:2])))
            self.assertEqual(piped.returncode, 1)
            self.assertIn("Missing release file myflames-3.7.0-windows-x64-setup.exe.", piped.stderr)
            self.assertIn("Missing release file mysql-8.4.13.tar.gz.", piped.stderr)
            self.assertIn("NOTICE", piped.stderr)
            broken = run("check_release_assets.py", "3.7.0", "-",
                         "--evidence", str(ev), "--commit", TAG_COMMIT, input="not json")
            self.assertEqual(broken.returncode, 1)
            self.assertIn("cannot read the release JSON", broken.stderr)
            ev.write_text(json.dumps(evidence(installer=installer, commit="c" * 40)), encoding="utf-8")
            wrong = run("check_release_assets.py", "3.7.0", str(path), "--root", str(self.tmp),
                        "--evidence", str(ev), "--commit", TAG_COMMIT)
            self.assertEqual(wrong.returncode, 1)
            self.assertIn("not the tag commit", wrong.stderr)
            missing = run("check_release_assets.py", "3.7.0", str(path), "--root", str(self.tmp))
            self.assertEqual(missing.returncode, 1, "3.7.0 and later need the evidence and the commit")
            self.assertIn("needs --evidence and --commit", missing.stderr)
            # A release before 3.7.0 carries no evidence and is checked without it.
            older = [name for name in FULL if name != EVIDENCE_ASSET]
            path.write_text(json.dumps(release(*older)))
            old = run("check_release_assets.py", "3.4.0", str(path), "--root", str(self.tmp))
            self.assertEqual(old.returncode, 0, old.stderr)
            self.assertNotIn("evidence", old.stdout)

    # The lock pins the source archive's bytes (source.sha256, source.size).

    SOURCE_BYTES = b"unmodified MySQL source"
    SOURCE_SHA256 = hashlib.sha256(SOURCE_BYTES).hexdigest()
    SOURCE_LINE = ("%s  mysql-8.4.13.tar.gz\n" % hashlib.sha256(b"unmodified MySQL source").hexdigest()).encode()

    def write_pinned_lock(self, **source):
        body = {"archive": "https://cdn.mysql.com/Downloads/MySQL-8.4/mysql-8.4.13.tar.gz",
                "sha256": self.SOURCE_SHA256, "size": len(self.SOURCE_BYTES)}
        body.update(source)
        self.lock.write_text(json.dumps({"version": "8.4.13", "source": body}), encoding="utf-8")

    def pinned_release(self, archive=None, line=None):
        payload = release(*FULL)
        for item in payload["assets"]:
            if item["name"] == SOURCE[0]:
                data = self.SOURCE_BYTES if archive is None else archive
            elif item["name"] == SOURCE[1]:
                data = self.SOURCE_LINE if line is None else line
            else:
                continue
            item["digest"] = "sha256:" + hashlib.sha256(data).hexdigest()
            item["size"] = len(data)
        return payload

    def source_asset(self, payload, name):
        return next(item for item in payload["assets"] if item["name"] == name)

    def test_pinned_source_archive_digest_must_match_the_lock(self):
        self.write_pinned_lock()
        self.assertEqual(len(self.SOURCE_LINE), 86)
        self.assertEqual(assets.check(self.pinned_release(), "3.4.0", evidence=evidence(), commit=TAG_COMMIT), [])
        problems = assets.check(self.pinned_release(archive=b"another archive"), "3.4.0",
                                evidence=evidence(), commit=TAG_COMMIT)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("is not the lock's source.sha256 " + self.SOURCE_SHA256, problems[0])
        self.assertIn("NOTICE", problems[0])

    def test_pinned_source_archive_without_a_digest_fails(self):
        self.write_pinned_lock()
        for name in SOURCE:
            with self.subTest(name=name):
                payload = self.pinned_release()
                self.source_asset(payload, name).pop("digest")
                problems = assets.check(payload, "3.4.0", evidence=evidence(), commit=TAG_COMMIT)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("carries no sha256 digest for " + name, problems[0])

    def test_pinned_source_checksum_file_must_hold_the_pinned_line(self):
        self.write_pinned_lock()
        problems = assets.check(self.pinned_release(line=self.SOURCE_LINE.replace(b"  ", b" *")), "3.4.0",
                                evidence=evidence(), commit=TAG_COMMIT)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("mysql-8.4.13.tar.gz.sha256 does not hold", problems[0])

    def test_pinned_source_archive_size_must_match_the_lock(self):
        self.write_pinned_lock()
        payload = self.pinned_release()
        self.source_asset(payload, SOURCE[0])["size"] = len(self.SOURCE_BYTES) + 1
        problems = assets.check(payload, "3.4.0", evidence=evidence(), commit=TAG_COMMIT)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("not the lock's source.size", problems[0])

    def test_unfinished_pinned_source_is_reported_once(self):
        self.write_pinned_lock()
        payload = self.pinned_release()
        item = self.source_asset(payload, SOURCE[0])
        item["state"], item["digest"] = "starter", None
        problems = assets.check(payload, "3.4.0", evidence=evidence(), commit=TAG_COMMIT)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("is not fully uploaded", problems[0])

    def test_a_malformed_source_pin_is_a_lock_problem(self):
        for source in ({"sha256": self.SOURCE_SHA256.upper()}, {"sha256": None}, {"size": 0}, {"size": True},
                       {"size": "479316148"}):
            with self.subTest(source=source):
                self.write_pinned_lock(**source)
                problems = assets.check(self.pinned_release(), "3.4.0", evidence=evidence(), commit=TAG_COMMIT)
                self.assertTrue(any("apps/desktop/mysql-client.lock.json" in p and "source." in p for p in problems),
                                problems)

    def test_the_shipped_lock_pins_the_source_digest(self):
        pin = assets.bundled_source_pin(REPO)
        self.assertEqual(pin.name, "mysql-8.4.13.tar.gz")
        self.assertRegex(pin.sha256, r"^[0-9a-f]{64}$")
        self.assertGreater(pin.size, 0)

def workflow_step(path, name):
    """The run: block of the step called *name* in a workflow file (no YAML parser in the stdlib)."""
    lines = path.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == "- name: " + name)
    run = next(i for i in range(start + 1, len(lines)) if lines[i].strip() == "run: |")
    indent = len(lines[run]) - len(lines[run].lstrip())
    block = []
    for line in lines[run + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        block.append(line)
    return textwrap.dedent("\n".join(block)) + "\n"


class WorkspaceBuildWorkflowTest(unittest.TestCase):
    CLEAN_TREE_STEP = 'Check workspace build left a clean tree'

    def test_package_flows_build_workspace_before_consuming_it(self):
        for name, consumer in (('macos-desktop.yml', 'Build the backend'),
                               ('windows-desktop.yml', 'Build the backend')):
            path = REPO / '.github' / 'workflows' / name
            workflow = path.read_text(encoding='utf-8')
            with self.subTest(workflow=name):
                self.assertLess(workflow.index('uses: actions/setup-node@v7'),
                                workflow.index('- name: Build the workspace'))
                self.assertLess(workflow.index('- name: Build the workspace'),
                                workflow.index('- name: ' + consumer))
                build = workflow_step(path, 'Build the workspace')
                self.assertLess(build.index('npm ci'), build.index('npm run build:ui'))
                setup = workflow.split('- name: Build the workspace')[0]
                self.assertIn('node-version: "22"', setup)
                self.assertIn('apps/workspace/package-lock.json', setup)

    def test_workspace_clean_tree_guard_runs_before_packaging(self):
        for name, consumer in (('windows-desktop.yml', 'Build the backend'),):
            with self.subTest(workflow=name):
                workflow = (REPO / '.github/workflows' / name).read_text(encoding='utf-8')
                steps = workflow.split('\n      - ')
                names = [step.splitlines()[0] for step in steps]
                guard = names.index('name: ' + self.CLEAN_TREE_STEP)
                self.assertEqual(names[guard - 1], 'name: Build the workspace')
                self.assertEqual(names[guard + 1], 'name: ' + consumer)
                self.assertNotIn('working-directory:', steps[guard])
                self.assertNotIn('continue-on-error:', steps[guard])
                self.assertNotIn('if:', steps[guard])
                if name == 'windows-desktop.yml':
                    self.assertIn('\n        shell: bash\n', steps[guard])

    @unittest.skipUnless(shutil.which('bash') and shutil.which('git'), 'needs bash and git')
    def test_workspace_clean_tree_guard_rejects_source_drift(self):
        for name in ('windows-desktop.yml',):
            with self.subTest(workflow=name), tempfile.TemporaryDirectory(dir=str(REPO)) as tmp:
                script = workflow_step(REPO / '.github/workflows' / name, self.CLEAN_TREE_STEP)
                # Isolate Git identity, configuration and shell startup from the host.
                env = {
                    'PATH': os.environ.get('PATH', os.defpath),
                    'HOME': tmp, 'USERPROFILE': tmp,
                    'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
                    'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@example.com',
                    'GIT_COMMITTER_NAME': 't', 'GIT_COMMITTER_EMAIL': 't@example.com',
                }

                def git(*args):
                    subprocess.run(['git', '-c', 'commit.gpgsign=false'] + list(args),
                                   cwd=tmp, env=env, check=True, timeout=20,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)

                def check_tree(status, changed_path=None):
                    done = subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', script],
                                          cwd=tmp, env=env, timeout=20, stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE, universal_newlines=True)
                    self.assertEqual(done.returncode, status, done.stdout + done.stderr)
                    if status:
                        self.assertIn('::error::the workspace build changed tracked or unignored files\n',
                                      done.stdout)
                        self.assertIn(changed_path, done.stdout)
                    else:
                        self.assertEqual(done.stdout, '')

                git('init', '-q')
                tracked = Path(tmp) / 'tracked.js'
                tracked.write_text('original\n', encoding='utf-8')
                (Path(tmp) / '.gitignore').write_text('ui_assets/\n', encoding='utf-8')
                git('add', '.')
                git('commit', '-qm', 'base')
                check_tree(0)
                tracked.write_text('rebuilt\n', encoding='utf-8')
                check_tree(1, 'tracked.js')
                git('add', 'tracked.js')
                check_tree(1, 'tracked.js')
                git('commit', '-qm', 'rebuilt')
                untracked = Path(tmp) / 'unexpected.js'
                untracked.write_text('unexpected\n', encoding='utf-8')
                check_tree(1, 'unexpected.js')
                untracked.unlink()
                ignored = Path(tmp) / 'ui_assets'
                ignored.mkdir()
                (ignored / 'index.html').write_text('built\n', encoding='utf-8')
                check_tree(0)

@unittest.skipUnless(shutil.which("bash"), "needs bash")
class DocsSyncWorkflowTest(unittest.TestCase):
    """Abuse cases for .github/workflows/docs-sync.yml's shell steps."""

    def test_release_job_binds_the_windows_installer_to_its_ci_evidence(self):
        workflow = (REPO / ".github/workflows/docs-sync.yml").read_text(encoding="utf-8")
        release_job = workflow.split("\njobs:\n", 1)[1].split("\n  release:\n", 1)[1].split("\n  store:\n", 1)[0]
        permissions = release_job.split("    permissions:\n", 1)[1].split("\n    env:", 1)[0]
        self.assertEqual(sorted(line.strip() for line in permissions.splitlines() if line.strip()),
                         ["actions: read", "contents: write"])
        step = workflow_step(REPO / ".github/workflows/docs-sync.yml", "Release files and upload order")
        self.assertIn('gh api "repos/$GITHUB_REPOSITORY/releases/tags/$TAG"', step)
        self.assertIn('gh api "repos/$GITHUB_REPOSITORY/commits/$TAG" --jq .sha', step)
        self.assertIn('--pattern windows-install-evidence.json', step)
        self.assertIn('--evidence "$RUNNER_TEMP/evidence/windows-install-evidence.json"', step)
        self.assertIn('--commit "$commit"', step)

    def test_linux_release_branch_downloads_and_checks_all_evidence(self):
        step = workflow_step(REPO / ".github/workflows/docs-sync.yml", "Release files and upload order")
        branch = step.split("elif python3", 1)[0]
        self.assertIn("v >= (3, 7, 3)", branch)
        for name, option in (("linux-install-evidence.json", "--linux-evidence"),
                             ("linux-signing-evidence.json", "--linux-signing-evidence"),
                             ("linux-signing-evidence.json.asc", "--linux-signing-evidence-sig"),
                             ("linux-verify-signed-evidence.json", "--linux-verify-signed-evidence")):
            self.assertIn("--pattern " + name, branch)
            self.assertIn(f'{option} "$RUNNER_TEMP/evidence/{name}"', branch)
        # Every Linux evidence file the release check requires is downloaded and passed.
        spec = importlib.util.spec_from_file_location("cra_docs_sync", REPO / "scripts/check_release_assets.py")
        cra = importlib.util.module_from_spec(spec)
        sys.path.insert(0, str(REPO / "scripts"))
        try:
            spec.loader.exec_module(cra)
        finally:
            sys.path.remove(str(REPO / "scripts"))
        for name in (cra.LINUX_INSTALL_EVIDENCE, cra.LINUX_SIGNING_EVIDENCE, cra.LINUX_SIGNING_EVIDENCE_SIG,
                     cra.LINUX_VERIFY_SIGNED_EVIDENCE):
            self.assertIn("--pattern " + name, branch)
        self.assertIn('--linux-verify-run "$RUNNER_TEMP/linux-verify-run.json"', branch)
        self.assertIn('--linux-verify-jobs "$RUNNER_TEMP/linux-verify-jobs.json"', branch)
        verify_run = workflow_step(REPO / ".github/workflows/docs-sync.yml", "Fetch Linux verify-signed job record")
        self.assertIn('actions/runs/$LINUX_VERIFY_RUN_ID/attempts/$LINUX_VERIFY_RUN_ATTEMPT/jobs', verify_run)
        self.assertIn('actions/runs/$LINUX_VERIFY_RUN_ID"', verify_run)
        code = re.search(r"if python3 -I -c '([^']+)'", branch)[1]
        for version in ("3.7.3", "3.7.3-rc.1", "3.7.3+build1", "4.0.0"):
            result = subprocess.run([sys.executable, "-c", code, version], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
        result = subprocess.run([sys.executable, "-c", code, "3.7.2"], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)

    def run_verify_record_step(self, evidence, version="3.8.0"):
        """The release job's 'Fetch Linux verify-signed job record' step under bash -e with a fake gh."""
        script = workflow_step(REPO / ".github/workflows/docs-sync.yml", "Fetch Linux verify-signed job record")
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            runner_temp = tmp / "runner"
            runner_temp.mkdir()
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            (bin_dir / "python3").symlink_to(sys.executable)
            source = tmp / "evidence.json"
            source.write_text(evidence, encoding="utf-8")
            calls = tmp / "calls"
            fake = bin_dir / "gh"
            fake.write_text(
                '#!/bin/bash\nprintf "%s\\0" "$@" >> "$CALLS"\nprintf "\\n" >> "$CALLS"\n'
                'if [ "$1" = release ]; then\n'
                '  while [ $# -gt 0 ]; do\n'
                '    if [ "$1" = --dir ]; then cp "$SOURCE" "$2/linux-verify-signed-evidence.json"; fi\n'
                '    shift\n'
                '  done\n'
                'elif [ "$1" = api ]; then printf "%s\\n" "$2"; fi\n', encoding="utf-8")
            fake.chmod(0o755)
            env_file = tmp / "github_env"
            env_file.write_text("")
            env = {"PATH": "%s:/usr/bin:/bin" % bin_dir, "TAG": "v" + version, "VERSION": version,
                   "GITHUB_REPOSITORY": "vgrippa/myflames", "RUNNER_TEMP": str(runner_temp),
                   "GITHUB_ENV": str(env_file), "CALLS": str(calls), "SOURCE": str(source)}
            done = subprocess.run(["bash", "-e", "-c", script], env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, universal_newlines=True)
            recorded = [line.split("\0")[:-1] for line in calls.read_text().splitlines()] if calls.exists() else []
            outputs = {name: (runner_temp / name).read_text() for name in ("linux-verify-jobs.json", "linux-verify-run.json")
                       if (runner_temp / name).exists()}
            return done, recorded, outputs, env_file.read_text()

    def test_linux_verify_record_step_reads_the_run_named_by_the_evidence_in_the_same_step(self):
        # GITHUB_ENV reaches only later steps; the 3.8.0 publish failed with "runs//attempts//jobs" (HTTP 404).
        done, calls, outputs, written = self.run_verify_record_step(
            '{"run_id": 50529695928, "run_attempt": 2, "commit": "060a015b28765e2d67899583e743fd1a4da738bc"}')
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        jobs = "repos/vgrippa/myflames/actions/runs/50529695928/attempts/2/jobs?per_page=100"
        run = "repos/vgrippa/myflames/actions/runs/50529695928"
        self.assertEqual([call for call in calls if call[0] == "api"], [["api", jobs], ["api", run]])
        self.assertEqual(outputs, {"linux-verify-jobs.json": jobs + "\n", "linux-verify-run.json": run + "\n"})
        self.assertEqual(written, "LINUX_VERIFY_RUN_ID=50529695928\nLINUX_VERIFY_RUN_ATTEMPT=2\n")

    def test_linux_verify_record_step_refuses_evidence_without_positive_integer_ids(self):
        for evidence in ('{"run_attempt": 1}', '{"run_id": 0, "run_attempt": 1}', '{"run_id": "5", "run_attempt": 1}',
                         '{"run_id": true, "run_attempt": 1}', '{"run_id": 5, "run_attempt": -1}',
                         '{"run_id": 5.0, "run_attempt": 1}', '[5, 1]', 'not json', ''):
            with self.subTest(evidence=evidence):
                done, calls, outputs, written = self.run_verify_record_step(evidence)
                self.assertNotEqual(done.returncode, 0)
                self.assertEqual([call for call in calls if call[0] == "api"], [])
                self.assertEqual(outputs, {})
                self.assertEqual(written, "")

    def test_linux_verify_record_step_skips_releases_before_3_7_3(self):
        done, calls, outputs, written = self.run_verify_record_step('{"run_id": 5, "run_attempt": 1}', version="3.7.2")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual((calls, outputs, written), ([], {}, ""))

    def test_release_version_branches_handle_prereleases_and_docs_sync_pins_actions(self):
        workflow_path = REPO / ".github/workflows/docs-sync.yml"
        workflow = workflow_path.read_text(encoding="utf-8")
        for action in re.findall(r"uses: (\S+)", workflow):
            self.assertRegex(action, r"@[0-9a-f]{40}$")
        release_job = workflow.split("\njobs:\n", 1)[1].split("\n  release:\n", 1)[1].split("\n  store:\n", 1)[0]
        for command in re.findall(r"python3 (-(?:I )?(?:c|-)[^\n]*)", release_job):
            self.assertTrue(command.startswith("-I "), command)

        step = workflow_step(workflow_path, "Release files and upload order")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts_dir = root / "scripts"
            scripts_dir.mkdir()
            (scripts_dir / "check_release_assets.py").write_text(
                "import json, sys\nprint(json.dumps(sys.argv[1:]))\n", encoding="utf-8")
            fake_gh = root / "gh"
            fake_gh.write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
            fake_gh.chmod(0o755)
            runner_temp = root / "runner_temp"
            runner_temp.mkdir()
            cases = {
                "3.7.3-rc.1": "linux",
                "3.7.0-rc.1": "windows",
                "3.7.2-rc.1": "windows",
                "3.7.2+build1": "windows",
                "3.6.9-rc.1": "legacy",
            }
            for version, expected_branch in cases.items():
                with self.subTest(version=version):
                    env = {
                        "PATH": f"{root}:/usr/bin:/bin",
                        "GITHUB_REPOSITORY": "vgrippa/myflames",
                        "TAG": f"v{version}",
                        "VERSION": version,
                        "RUNNER_TEMP": str(runner_temp),
                    }
                    done = subprocess.run(["bash", "-e", "-c", step], cwd=tmp, env=env,
                                          capture_output=True, text=True, timeout=10)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertEqual(done.stderr, "")
                    argv = json.loads(done.stdout.splitlines()[-1])
                    self.assertEqual(argv[0], version)
                    if expected_branch == "linux":
                        self.assertIn("--linux-evidence", argv)
                        self.assertIn("--evidence", argv)
                    elif expected_branch == "windows":
                        self.assertIn("--evidence", argv)
                        self.assertNotIn("--linux-evidence", argv)
                    else:
                        self.assertNotIn("--evidence", argv)
                        self.assertNotIn("--linux-evidence", argv)

    def test_release_checks_out_the_workflow_commit_without_credentials(self):
        workflow = (REPO / ".github/workflows/docs-sync.yml").read_text(encoding="utf-8")
        jobs = workflow.split("\njobs:\n", 1)[1]
        release_job = jobs.split("\n  release:\n", 1)[1]
        checkout = release_job.split("      - uses: actions/checkout@", 1)[1].split("\n      - ", 1)[0]
        settings = [line.strip() for line in checkout.splitlines()]
        self.assertIn("ref: ${{ github.sha }}", settings)
        self.assertIn("persist-credentials: false", settings)
        self.assertNotIn("refs/tags/", release_job)

    def store_job(self):
        workflow = (REPO / ".github/workflows/docs-sync.yml").read_text(encoding="utf-8")
        jobs = workflow.split("\njobs:\n", 1)[1]
        return jobs.split("\n  store:\n", 1)[1]

    def test_store_job_dispatches_only_published_final_releases_and_holds_no_secret(self):
        job = self.store_job()
        lines = [line.strip() for line in job.splitlines()]
        self.assertIn("needs: release", lines)
        self.assertIn("if: github.repository == 'vgrippa/myflames' && github.event_name == 'release' && !github.event.release.prerelease", lines)
        permissions = job.split("    permissions:\n", 1)[1].split("\n    env:", 1)[0]
        self.assertEqual(sorted(line.strip() for line in permissions.splitlines() if line.strip()),
                         ["actions: write", "contents: read"])
        self.assertNotIn("secrets.", job)
        self.assertNotIn("environment:", job)
        step = workflow_step(REPO / ".github/workflows/docs-sync.yml", "Submit the release to the Microsoft Store")
        self.assertNotIn("${{", step)
        self.assert_store_job_shape(job)

    def assert_store_job_shape(self, job):
        """The job holds actions: write: one shell step, no action, and only its two expressions."""
        self.assertEqual(workflow_scan.expression_lines(job),
                         ["GH_TOKEN: ${{ github.token }}", "TAG: ${{ github.event.release.tag_name }}"])
        self.assertEqual(workflow_scan.run_key_count(job), 1)
        self.assertNotIn("uses:", job)
        self.assertNotIn("secrets.", job)

    def test_store_job_shape_refuses_an_added_action_expression_or_script(self):
        job = self.store_job()
        mutants = (
            job + "      - uses: some/action@v1\n",
            job + '      - run: echo "${{ github.event.release.body }}"\n',
            job + "      - uses: actions/checkout@v6\n      - run: python3 scripts/anything.py\n",
        )
        for mutant in mutants:
            with self.subTest(mutant=mutant[-60:]):
                with self.assertRaises(AssertionError):
                    self.assert_store_job_shape(mutant)

    WORKFLOW_NAMES = {
        "docs-sync.yml", "fixtures-drift.yml", "impact.yml", "integration.yml",
        "macos-desktop.yml", "macos-retry.yml", "release-source-archive.yml",
        "linux-desktop.yml", "store-submit.yml", "test.yml", "windows-desktop.yml",
        "workspace.yml",
    }
    STORE_JOB_SHA256 = "28a82b0a54712d6b7c62f323360c768b994d6e871a8cd78625dbdcaa2c886432"
    WORKFLOW_HEADER_SHA256 = "77d50414aa52fac83918236d18bbfdfa8d168ab2591f5a3f21085992aace1fd9"
    # Pin the whole Linux workflow, including the manual-only header and master
    # gate, so the signing exception cannot admit secrets in any other job.
    LINUX_WORKFLOW_SHA256 = "8486fc21e94e563677a0f683c38cf05a1bd48eba66e5b9c1db60d743c89f2a23"

    # Whole source lines that legitimately contain "environment" outside
    # store-submit.yml. They are removed before any normalization, so a
    # continuation cannot join them to a neighbouring line.
    ENVIRONMENT_LINES = frozenset({
        "        if: runner.environment == 'github-hosted'",
        "      # Windows-only checks of the desktop backend's environment (ssh and the",
        "      - name: Windows environment tests",
    })

    ALLOWED_USES = frozenset({
        "./.github/actions/selection",
        "actions/cache@v6",
        "actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
        "actions/checkout@v6",
        "actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803",
        "actions/download-artifact@v7",
        "actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131",
        "actions/setup-node@v7",
        "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce",
        "actions/setup-python@v6",
        "actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1",
        "actions/upload-artifact@v7",
        "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    })
    USES_LINES = frozenset({
        "          # sync of an older tag uses the selected branch's current notes.",
    })

    @staticmethod
    def _tripwire_views(raw, approved_lines=(), approved_indexes=()):
        r"""Return raw, joined and decoded views, all case-folded, without YAML parsing.

        No YAML parsing: a scanner that tracks quotes, comments or block
        scalars can be desynchronized by valid YAML (three review rounds found
        such bypasses). Keep all three views: joining or decoding can consume
        a real key's first letter after a comment or plain scalar. Comments
        are scanned too: GitHub expands expressions in them.
        """
        # Blank only exact approved source lines (by text, or by position for
        # lines whose meaning depends on their neighbours), before joining or
        # decoding. Separators stay until normalization, including CRLF and
        # YAML's Unicode line breaks; splitlines() also accepts unrelated ones.
        if approved_lines or approved_indexes:
            parts = re.split(r"(\r\n|[\r\n\u0085\u2028\u2029])", raw)
            for position in range(0, len(parts), 2):
                if parts[position] in approved_lines or position // 2 in approved_indexes:
                    parts[position] = ""
            raw = "".join(parts)
        # Every line break YAML 1.1 knows (CRLF, CR, NEL, LS, PS) becomes \n
        # first, so no continuation spelling escapes the join.
        text = re.sub("\r\n|\r|\u0085|\u2028|\u2029", "\n", raw)
        joined = re.sub(r"\\\n[ \t]*", "", text)

        def decode(match):
            value = int(next(group for group in match.groups() if group is not None), 16)
            return chr(value) if value <= 0x10FFFF else match.group(0)

        flattened = re.sub(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})", decode, joined)
        # upper() before lower() also folds characters whose uppercase is
        # ASCII (U+017F long s, U+0131 dotless i), as a case-insensitive
        # ordinal comparison does; lower() maps the Kelvin sign to k.
        return tuple(view.upper().lower() for view in (text, joined, flattened))

    @staticmethod
    def _source_lines(raw):
        """Source lines split at every YAML line break, as _tripwire_views counts them."""
        return re.split(r"\r\n|[\r\n\u0085\u2028\u2029]", raw)

    def _approved_uses_indexes(self, raw):
        """Positions of source lines that are exactly an allowed action in a block step.

        Matching is case-sensitive (action paths and refs are). The line must
        be a block mapping entry: '- uses:' itself, or a key under a '- key:'
        step line whose siblings are plain block keys (not a flow mapping).
        The next line holding anything but spaces must be a comment, a plain
        key or a step line no deeper than the key, so no plain-scalar
        continuation (block or flow) can extend the value.
        """
        allowed = re.compile(r"( *)(- )?uses: (?:%s)(?: # v\d+)? *" % "|".join(
            re.escape(value) for value in sorted(self.ALLOWED_USES)))
        key = r" *[a-z][a-z0-9_-]*:(?: .*)?"
        lines = self._source_lines(raw)

        def indent(line):
            return len(line) - len(line.lstrip(" "))

        def ignorable(line):
            return not line.strip() or line.lstrip(" ").startswith("#")

        approved = set()
        for index, line in enumerate(lines):
            match = allowed.fullmatch(line)
            if match is None:
                continue
            column = len(match.group(1)) + (2 if match.group(2) else 0)
            if not match.group(2):
                step = False
                for previous in reversed(lines[:index]):
                    if ignorable(previous) or indent(previous) > column:
                        continue
                    if indent(previous) == column and re.fullmatch(key, previous):
                        continue
                    step = (indent(previous) == column - 2
                            and re.fullmatch(r" *- [a-z][a-z0-9_-]*:(?: .*)?", previous) is not None)
                    break
                if not step:
                    continue
            # The next line holding anything but spaces is a comment, a plain
            # key or a step line, never deeper than the key: in block context
            # the value then ends on its line, and in flow context such a line
            # is a comment (the value ends) or a YAML error.
            following = next((value for value in lines[index + 1:] if value.strip(" ")), None)
            if following is not None and (indent(following) > column or not re.fullmatch(
                    r" *(?:#.*|(?:- )?[a-z][a-z0-9_-]*:(?: .*)?)", following)):
                continue
            approved.add(index)
        return frozenset(approved)

    @classmethod
    def _tripwire_text(cls, raw):
        """The decoded view, for the existing store-job spelling check."""
        return cls._tripwire_views(raw)[-1]

    def test_only_protected_release_jobs_name_environments_or_read_secrets(self):
        directory = REPO / ".github" / "workflows"
        paths = sorted(path for path in directory.rglob("*") if path.is_file())
        # Relative paths expose new extensions, hidden files and nested workflows.
        self.assertEqual({path.relative_to(directory).as_posix() for path in paths}, self.WORKFLOW_NAMES)
        for path in paths:
            raw = path.read_bytes().decode("utf-8")
            views = self._tripwire_views(raw)
            name = path.relative_to(directory).as_posix()
            for text in views:
                self.assertNotIn("pull_request_target", text, name + " uses pull_request_target")
            if path.name == "store-submit.yml":
                # Its complete bytes are pinned in StoreSubmitWorkflowInvariantsTest.
                continue
            if path.name == "linux-desktop.yml":
                self.assertEqual(hashlib.sha256(raw.encode("utf-8")).hexdigest(), self.LINUX_WORKFLOW_SHA256,
                                 "Linux signing workflow changed: review its secrets, environment and dispatch gate "
                                 "before updating LINUX_WORKFLOW_SHA256")
                continue
            for text in views:
                for word in ("secrets", "myflames_store_", "microsoft-store"):
                    self.assertNotIn(word, text, "Only store-submit.yml may mention %r: %s" % (word, name))
            # Approved whole lines go before flattening; then the word itself,
            # not only a key, is refused (an alias or tag can make any
            # occurrence of the word a key).
            for text in self._tripwire_views(raw, self.ENVIRONMENT_LINES):
                self.assertNotIn("environment", text,
                                 "Only store-submit.yml may name an environment: " + name)
            # Approve exact source lines only, by position and in context. A
            # quoted, escaped, case-changed or continued key never matches.
            approved = self._approved_uses_indexes(raw)
            for text in self._tripwire_views(raw, self.USES_LINES, approved):
                for line in text.split("\n"):
                    self.assertIsNone(re.search(r"(?<![a-z0-9_-])uses(?![a-z0-9_-])", line),
                                      "%s: a new action or reusable workflow needs a security "
                                      "review and an ALLOWED_USES update: %s" % (name, line))

    def test_checkout_steps_never_persist_credentials(self):
        # Every checkout step has one exact shape, checked line by line in all
        # three views with no YAML parsing:
        #   - uses: actions/checkout@<ref>
        #     with:
        #       <key>: <single-line value>     (persist-credentials: false among them)
        # No other step key, nested value, block scalar, multi-line quote or
        # flow mapping, so no decoy text can stand in for the real setting.
        # Comment lines are skipped (they never end a YAML block).
        directory = REPO / ".github/workflows"
        value = r"(?:[^\s|>&*!%@`\"'{\[#,?:-][^#]*?|\"[^\"\\]*\"|'[^']*')"
        for path in sorted(path for path in directory.rglob("*") if path.is_file()):
            for text in self._tripwire_views(path.read_bytes().decode("utf-8")):
                lines = text.split("\n")
                for index, line in enumerate(lines):
                    if "actions/checkout" not in line:
                        continue
                    where = "%s:%d: " % (path.name, index + 1)
                    step = re.fullmatch(r"( *)- uses: actions/checkout@[0-9a-z._-]+(?: # v\d+)? *", line)
                    self.assertIsNotNone(step, where + "a checkout step is exactly "
                                         "'- uses: actions/checkout@<ref>' followed by a with: mapping")
                    column = len(step.group(1)) + 2
                    content = [(i, lines[i]) for i in range(index + 1, len(lines))
                               if lines[i].strip() and not lines[i].lstrip(" ").startswith("#")]
                    self.assertTrue(content, where + "checkout needs a with: mapping")
                    self.assertRegex(content[0][1], r"^ {%d}with:(?: +#.*)?$" % column,
                                     where + "checkout's only step key is with:")
                    keys = {}
                    for _, child in content[1:]:
                        if len(child) - len(child.lstrip(" ")) <= column:
                            self.assertLess(len(child) - len(child.lstrip(" ")), column,
                                            where + "checkout's only step key is with:")
                            break
                        entry = re.fullmatch(r" {%d}([a-z][a-z0-9_-]*): (%s)(?: +#.*)? *" % (column + 2, value), child)
                        self.assertIsNotNone(entry, where + "checkout inputs are single-line keys: " + child)
                        self.assertNotIn(entry.group(1), keys, where + "duplicate checkout input " + entry.group(1))
                        keys[entry.group(1)] = entry.group(2).strip()
                    self.assertEqual(keys.get("persist-credentials"), "false",
                                     where + "checkout needs persist-credentials: false")

    def _store_job_bytes(self):
        data = (REPO / ".github/workflows/docs-sync.yml").read_bytes()
        starts = list(re.finditer(rb"(?m)^  store:\r?\n", data))
        self.assertEqual(len(starts), 1, "Expected exactly one docs-sync.yml store job")
        start = starts[0].start()
        # A sibling job has exactly two leading spaces. Store must be last,
        # so its pin covers every byte through EOF, including the final newline.
        sibling = re.search(rb"(?m)^  [^\s#]", data[starts[0].end():])
        self.assertIsNone(sibling, "docs-sync.yml store must be the last job")
        return data[start:]

    def test_store_job_bytes_require_security_review(self):
        job = self._store_job_bytes()
        # The pinned job must remain self-contained: aliases or merge keys
        # could otherwise import settings from an unpinned sibling job.
        self.assertNotRegex(job, rb"<<\s*:", "Store job YAML merges need security review")
        self.assertNotIn(b"*", job, "Store job YAML aliases need security review")
        actual = hashlib.sha256(job).hexdigest()
        self.assertEqual(actual, self.STORE_JOB_SHA256,
                         "docs-sync.yml's store job changed: obtain security review, then update "
                         "DocsSyncWorkflowTest.STORE_JOB_SHA256 to the SHA-256 of the bytes from "
                         "'  store:' through EOF. Actual: " + actual)

    def test_docs_sync_uses_plain_line_breaks_and_store_is_last_job(self):
        data = (REPO / ".github/workflows/docs-sync.yml").read_bytes()
        for separator in ("\r", "\u0085", "\u2028", "\u2029"):
            self.assertNotIn(separator.encode("utf-8"), data, "docs-sync.yml needs plain LF line breaks")
        self._store_job_bytes()

    def test_workflow_header_bytes_require_security_review(self):
        data = (REPO / ".github/workflows/docs-sync.yml").read_bytes()
        starts = list(re.finditer(rb"(?m)^jobs:\r?\n", data))
        self.assertEqual(len(starts), 1, "Expected exactly one docs-sync.yml jobs mapping")
        # YAML permits workflow settings after jobs, so insist they all live
        # in the pinned header. No later top-level key may affect this job.
        self.assertNotRegex(data[starts[0].end():], rb"(?m)^[^\s#]",
                            "Workflow settings after jobs need security review")
        actual = hashlib.sha256(data[:starts[0].start()]).hexdigest()
        self.assertEqual(actual, self.WORKFLOW_HEADER_SHA256,
                         "docs-sync.yml's workflow header changed: obtain security review, then update "
                         "DocsSyncWorkflowTest.WORKFLOW_HEADER_SHA256 to the SHA-256 of all bytes "
                         "before 'jobs:'. Actual: " + actual)

    def test_tripwire_refuses_workflow_inventory_and_spelling_mutants(self):
        mutations = {
            "yaml extension with secret": ("evil.yaml", "env: ${{ secrets.MYFLAMES_STORE_CLIENT_SECRET }}\n"),
            "nested workflow": ("nested/evil.yml", "name: x\n"),
            "arbitrary extension": ("evil.txt", "name: x\n"),
            "quoted environment key": ("impact.yml", '\n  "environment" : production\n'),
            "single quoted environment key": ("impact.yml", "\n  'environment' : production\n"),
            "flow environment key": ("impact.yml", "\n  job: {environment : production}\n"),
            "bracket secret": ("impact.yml", "\n  env: ${{ secrets['OTHER'] }}\n"),
            "double quoted bracket secret": ("impact.yml", '\n  env: ${{ secrets["OTHER"] }}\n'),
            "all secrets": ("impact.yml", "\n  env: ${{ toJSON(secrets) }}\n"),
            "block scalar shell comment": ("impact.yml", "\n  steps:\n    - run: |\n        python3 -c '\n        # ${{ secrets.MYFLAMES_STORE_CLIENT_SECRET }}\n        '\n"),
            "block scalar env value": ("impact.yml", "\n  env:\n    X: |\n      # ${{ secrets.OTHER }}\n"),
            "mixed case secret context": ("impact.yml", "\n  env: ${{ Secrets.myflames_store_client_secret }}\n"),
            "uppercase secret context": ("impact.yml", "\n  env: ${{ toJSON(SECRETS) }}\n"),
            "mixed case environment key": ("impact.yml", "\n  Environment: production\n"),
            "uppercase Store environment": ("impact.yml", "\n  env: MICROSOFT-STORE\n"),
            "lowercase credential prefix": ("impact.yml", "\n  env: myflames_store_client_secret\n"),
            "mixed case pull request target": ("impact.yml", "\n  on: Pull_Request_Target\n"),
            "expression across comment lines": ("impact.yml", "\n# ${{\n#   toJSON(SeCrEtS)\n# }}\n"),
            "expression in YAML comment": ("impact.yml", "\n# ${{ secrets.OTHER }}\n"),
            "inherited secrets": ("impact.yml", "\n  secrets: inherit\n"),
            "quoted secrets key": ("impact.yml", '\n  "secrets": inherit\n'),
            "escaped environment key": ("impact.yml", '\n  "environ\\x6dent": production\n'),
            "escaped secrets key": ("impact.yml", '\n  "secr\\u0065ts": inherit\n'),
            "credential prefix": ("impact.yml", "\n  env: MYFLAMES_STORE_CLIENT_SECRET\n"),
            "store environment value": ("impact.yml", "\n  env: microsoft-store\n"),
            "hash inside quotes is not a comment": ("impact.yml", '\n  env: "# secrets"\n'),
            "continued environment key": ("impact.yml", '\n  "environ\\\n    ment": production\n'),
            "continued Store environment": ("impact.yml", '\n  name: "microsoft-\\\n    store"\n'),
            "continued secrets expression": ("impact.yml", '\n  name: "${{ secr\\\n    ets.OTHER }}"\n'),
            "continued credential name": ("impact.yml", '\n  name: "MYFLAMES_\\\n    STORE_CLIENT_SECRET"\n'),
            "all four continued credential words": ("impact.yml", '\n  bypass:\n    runs-on: ubuntu-latest\n    "environ\\\n      ment": "microsoft-\\\n      store"\n    steps:\n      - run: echo harmless\n        env:\n          STOLEN: "${{ secr\\\n            ets.MYFLAMES_\\\n            STORE_CLIENT_SECRET }}"\n'),
            "multiline single quoted scalar": ("impact.yml", "\n  name: 'harmless\n    # ${{ secrets.OTHER }}\n    trailing'\n"),
            "multiline double quoted scalar": ("impact.yml", '\n  name: "harmless\n    # ${{ secrets.OTHER }}\n    trailing"\n'),
            "explicit environment key": ("impact.yml", '\n  explicit:\n    runs-on: ubuntu-latest\n    ? environment\n    : production\n    steps:\n      - run: echo harmless\n'),
            "continuation after block dedent": ("impact.yml", '\n  name: |\n    harmless\n  "environ\\\n    ment": production\n'),
            "explicit key after sequence block": ("impact.yml", '\n  steps:\n    - run: |\n        echo harmless\n      ? environment\n      : production\n'),
            "flow quote desync": ("impact.yml", '\n  evil: { runs-on: ubuntu-latest, name: build ", "environ\\x6dent": { url: ok ", name: "microsoft\\x2dstore" }, steps: [{ run: echo ok, env: { A: ok ", X: "${{ secr\\x65ts.MYFLAMES\\x5fSTORE_CLIENT_SECRET }}x" } }] }\n'),
            "flow quote desync with continuations": ("impact.yml", '\n  evil: { runs-on: ubuntu-latest, name: build ", "environ\\x6dent": { url: ok ", name: "microsoft-\\\n    store" }, steps: [{ run: echo ok, env: { A: ok ", X: "${{ secr\\\n    ets.MYFLAMES_\\\n    STORE_CLIENT_SECRET }}x" } }] }\n'),
            "escaped trigger": ("impact.yml", '\n  on: [workflow_dispatch ", "pull_request_\\x74arget"]\n'),
            "sequence dash with extra spaces": ("impact.yml", '\n  evil:\n    runs-on: ubuntu-latest\n    steps:\n      -   name: |\n          run: echo hi\n          env:\n            X: "${{ secr\\x65ts.MYFLAMES\\x5fSTORE_CLIENT_SECRET }}"\n'),
            "tagged block scalar comment": ("impact.yml", '\n  evil:\n    runs-on: ubuntu-latest\n    env:\n      X: !!str |\n        # MYFLAMES_STORE_CLIENT_SECRET\n        # microsoft-store\n'),
            "anchored block scalar comment": ("impact.yml", '\n  evil:\n    runs-on: ubuntu-latest\n    env:\n      X: &a |\n        # environment: production\n'),
            "alias as environment key": ("impact.yml", '\n  evil:\n    name: &k environment\n    *k : production\n'),
            "comment continuation into an allowed phrase": ("impact.yml", "\n  check:\n    runs-on: ubuntu-latest\n    # runner.\\\n    environment: production\n    steps:\n      - run: echo harmless\n"),
            "allowed line with a suffix": ("impact.yml", "\n        if: runner.environment == 'github-hosted'\n    environment: production\n"),
            "continuation over a line separator": ("impact.yml", '\n  env:\n    X: "${{ secr\\     ets.OTHER }}"\n'),
            "continuation over a next-line character": ("impact.yml", '\n  env:\n    X: "${{ secr\\\u0085    ets.OTHER }}"\n'),
            "continuation over a paragraph separator": ("impact.yml", '\n  env:\n    X: "${{ secr\\\u2029    ets.OTHER }}"\n'),
            "continuation over a bare carriage return": ("impact.yml", '\n  env:\n    X: "${{ secr\\\r    ets.OTHER }}"\n'),
            "external reusable workflow": ("impact.yml", "\n  delegated:\n    uses: other/repo/.github/workflows/x.yml@main\n"),
            "same-repo reusable workflow at branch": ("impact.yml", "\n  delegated:\n    uses: vgrippa/myflames/.github/workflows/test.yml@some-branch\n"),
            "local reusable workflow": ("impact.yml", "\n  delegated:\n    uses: ./.github/workflows/test.yml\n"),
            "unreviewed action": ("impact.yml", "\n  delegated:\n    steps:\n      - uses: evil/action@v1\n"),
            "unreviewed checkout SHA": ("impact.yml", "\n      - uses: actions/checkout@" + "a" * 40 + "\n"),
            "quoted uses key": ("impact.yml", '\n      - "uses": actions/cache@v6\n'),
            "explicit uses key": ("impact.yml", "\n    ? uses\n    : x\n"),
            "space before uses colon": ("impact.yml", "\n    uses : actions/cache@v6\n"),
            "folded uses value": ("impact.yml", "\n    uses: >-\n      actions/cache@v6\n"),
            "aliased uses value": ("impact.yml", "\n    uses: *action\n"),
            "flow uses key": ("impact.yml", "\n    step: {uses: actions/cache@v6}\n"),
            "escaped uses key": ("impact.yml", '\n    "u\\x73es": actions/cache@v6\n'),
            "continued uses key": ("impact.yml", '\n    u\\\n    ses: actions/cache@v6\n'),
            "uses boundary lost on joining": ("impact.yml", "\n    ref\\\n    uses: evil/action@v1\n"),
            "escape consumes uses prefix": ("impact.yml", "\n    # note \\xa\\\n    uses: other/repo/.github/workflows/x.yml@main\n"),
        }
        for label, (name, addition) in mutations.items():
            path = REPO / ".github/workflows" / name
            original = path.read_bytes() if path.exists() else b""
            self._assert_workflow_mutant_refused(name, original + addition.encode("utf-8"),
                                               self.test_only_protected_release_jobs_name_environments_or_read_secrets,
                                               label)

    def _assert_workflow_mutant_refused(self, name, data, check, label):
        """Run the real guard against an isolated workflow tree, without subTest."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(str(REPO / ".github/workflows"), str(root / ".github/workflows"))
            path = root / ".github/workflows" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            original = path.read_bytes() if path.exists() else b""
            self.assertNotEqual(data, original, label)
            path.write_bytes(data)
            with mock.patch(__name__ + ".REPO", root), self.assertRaises(AssertionError, msg=label):
                check()

    def test_linux_signing_exception_refuses_gate_or_secret_mutations(self):
        original = (REPO / ".github/workflows/linux-desktop.yml").read_bytes()
        mutants = {
            "removed master gate": original.replace(b" && github.ref == 'refs/heads/master'", b""),
            "automatic signing": original.replace(b"default: false", b"default: true"),
            "unprotected environment": original.replace(b"environment: linux-release", b"environment: unprotected"),
            "secret in packages": original.replace(b"  packages:\n", b"  packages:\n    env:\n      KEY: ${{ secrets.LINUX_RELEASE_GPG_KEY }}\n"),
            "different secret": original.replace(b"secrets.LINUX_RELEASE_GPG_KEY", b"secrets.OTHER"),
        }
        for label, data in mutants.items():
            self._assert_workflow_mutant_refused(
                "linux-desktop.yml", data,
                self.test_only_protected_release_jobs_name_environments_or_read_secrets, label)

    def test_tripwire_refuses_escape_prefix_mutants(self):
        # The raw view catches an escape consuming the 'e' after joining;
        # the joined view catches the same prefix before a continued key.
        for ending in ("\n", "\r\n", "\u2028"):
            for prefix in ("# note \\xa\\", "# note \\u00a\\", "# note \\U000000a\\", "name: build \\xa\\"):
                for key in ("environment", "environ\\" + ending + "    ment"):
                    value = "x" if prefix.startswith("name:") else "${{ format('{0}-{1}', 'microsoft', 'store') }}"
                    setting = "    " + prefix + ending + "    " + key + ": " + value + ending
                    for name in ("impact.yml", "test.yml"):
                        original = (REPO / ".github/workflows" / name).read_bytes()
                        if name == "impact.yml":
                            # A new job in the scheduled workflow.
                            data = original + ("\n  escape_prefix:\n    runs-on: ubuntu-latest\n" + setting
                                               + "    steps:\n      - run: echo harmless\n").encode("utf-8")
                        else:
                            # Insert in the existing test job, before its steps.
                            data = original.replace(b"    steps:\n", setting.encode("utf-8") + b"    steps:\n", 1)
                        self._assert_workflow_mutant_refused(
                            name, data, self.test_only_protected_release_jobs_name_environments_or_read_secrets,
                            "%s: %r before %r over %r" % (name, prefix, key, ending))

    def test_tripwire_refuses_case_and_continuation_mutants(self):
        # Allowlist approval once was case-insensitive and by text, and a
        # plain scalar could continue an approved uses: line, also from a flow
        # mapping behind a quoted decoy step line. Each mutant must fail the
        # real check.
        job = "\n  extra:\n    runs-on: ubuntu-latest\n    steps:\n"
        mutants = {
            "case-changed local action": job + "      - uses: ./.github/actions/SELECTION\n",
            "case-changed tag": job + "      - uses: actions/cache@V6\n",
            "Kelvin sign in an action": job + "      - uses: actions/chec\u212aout@v6\n        with:\n          persist-credentials: false\n",
            "long s in the uses key": job + "      - u\u017fes: evil/action@v1\n",
            "long s in secrets": job + "      - run: echo ${{ \u017fecrets.OTHER }}\n",
            "dotless i in environment": "\n  extra:\n    runs-on: ubuntu-latest\n    env\u0131ronment: x\n",
            "plain scalar continues an approved line": job + "      - uses: ./.github/actions/selection\n          evil\n",
            "continued after a blank line": job + "      - uses: actions/cache@v6\n\n          extra\n",
            "flow step continues an approved line": job + "      - {\n          uses: ./.github/actions/selection\n        evil }\n",
            "job-level continuation": "\n  extra:\n    uses: ./.github/actions/selection\n      /../workflows/evil.yml\n",
            "approved text reused out of context": job + "      - {\n        uses: actions/cache@v6\n        }\n",
            # The same text as impact.yml's real checkout lines, so only
            # position-based approval refuses it.
            "approved text continued elsewhere": job + ("      - uses: actions/checkout@v6\n          /../../evil\n"
                                                        "        with:\n          persist-credentials: false\n"),
            "flow job behind a quoted decoy step line": ("\n  helper: {name: \"\n  - x: y\",\n"
                                                         "    uses: ./.github/actions/selection\n  x/y.yml }\n"),
            "flow step behind a quoted decoy step line": job + ("      - {name: \"\n      - x: y\",\n"
                                                                "        uses: actions/cache@v6\n      extra }\n"),
            "continuation holding only a no-break space": job + ("      - uses: ./.github/actions/selection\n           \u00a0\n"
                                                                 "        with:\n          x: y\n"),
            "approved environment line as a comment tail": ("\n  helper:\n    runs-on: ubuntu-latest\n"
                                                            "    environment: production #      - name: Windows environment tests\n"),
            "approved uses prose as a comment tail": ("\n  helper:\n    uses: other/repo/.github/workflows/x.yml@main #"
                                                      "          # sync of an older tag uses the selected branch's current notes.\n"),
        }
        for label, addition in mutants.items():
            original = (REPO / ".github/workflows/impact.yml").read_bytes()
            self._assert_workflow_mutant_refused(
                "impact.yml", original + addition.encode("utf-8"),
                self.test_only_protected_release_jobs_name_environments_or_read_secrets, label)

    def test_checkout_shape_refuses_decoy_mutants(self):
        # Decoy text in a block scalar, a bare '-' step, a duplicate with: or
        # a comment-separated duplicate passed an earlier step-block search.
        # Each must fail the exact-shape check.
        original = (REPO / ".github/workflows/docs-sync.yml").read_bytes()
        checkout = b"      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6\n"
        uses_line = b"        uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6\n"
        step = (checkout + b"        with:\n"
                b"          # Read the generator and page from this run's commit, so a manual\n"
                b"          # sync of an older tag uses the selected branch's current notes.\n"
                b"          ref: ${{ github.sha }}\n          persist-credentials: false\n")
        self.assertEqual(original.count(step), 1)
        decoy = b"            with:\n              persist-credentials: false\n"
        replacements = {
            "decoy in an env block scalar": (checkout + b"        with:\n"
                                             b"          ref: ${{ github.sha }}\n        env:\n          FAKE: |\n" + decoy),
            "decoy in a name block scalar": (b"      - name: |\n" + decoy + uses_line),
            "decoy in a quoted name": (b"      - name: \"checkout\n          with:\n            persist-credentials: false\n          \"\n"
                                       + uses_line),
            "bare dash step": (b"      - name: decoy\n        run: |\n" + decoy + b"      -\n" + uses_line),
            "duplicate with": (checkout + b"        with:\n          persist-credentials: false\n"
                               b"        with:\n          fetch-depth: 0\n"),
            "comment-separated duplicate": (checkout + b"        with:\n          persist-credentials: false\n"
                                            b"      # ends nothing\n          persist-credentials: true\n"),
            "quoted value": (checkout + b"        with:\n          persist-credentials: \"false\"\n"),
            "only an env: mapping": (checkout + b"        env:\n          persist-credentials: false\n"),
            "duplicate input, last false": (checkout + b"        with:\n"
                                            b"          persist-credentials: true\n          persist-credentials: false\n"),
            "nested value": (checkout + b"        with:\n          persist-credentials: false\n"
                             b"          ref:\n            x: y\n"),
        }
        for label, replacement in replacements.items():
            self._assert_workflow_mutant_refused("docs-sync.yml", original.replace(step, replacement, 1),
                                               self.test_checkout_steps_never_persist_credentials, label)

    def test_docs_sync_store_job_count_refuses_hidden_duplicates(self):
        original = (REPO / ".github/workflows/docs-sync.yml").read_bytes()
        store = b"\n  store:\n"
        self.assertEqual(original.count(store), 1)
        decoy = b"    runs-on: ubuntu-latest\n    steps:\n      - run: echo decoy\n"
        mutants = {
            "explicit key": b"\n  ? store\n  :\n" + decoy + b"  store:\n",
            "quoted duplicate before a comment continuation": b'\n  "store":\n' + decoy + b"  # \\\n  store:\n",
            "anchored duplicate": b"\n  &s store:\n" + decoy + b"  store:\n",
            "tagged duplicate": b"\n  !!str store:\n" + decoy + b"  store:\n",
            "alias duplicate": b"\n  later: &s store\n  *s :\n" + decoy + b"  store:\n",
        }
        for label, replacement in mutants.items():
            self._assert_workflow_mutant_refused("docs-sync.yml", original.replace(store, replacement, 1),
                                               self.test_docs_sync_has_one_store_job_in_any_quoting, label)

    def test_checkout_credential_guard_refuses_mutants(self):
        setting = b"          persist-credentials: false\n"
        for name in ("fixtures-drift.yml", "integration.yml", "macos-desktop.yml", "store-submit.yml"):
            original = (REPO / ".github/workflows" / name).read_bytes()
            replacements = {
                "deleted setting": b"",
                "true setting": b"          persist-credentials: true\n",
                "duplicate true setting": setting + b"          persist-credentials: true\n",
                "quoted duplicate setting": setting + b'          "persist-credentials": true\n',
                "setting in the next step": b"      - run: echo harmless\n" + setting,
                "continued duplicate setting": setting + b"          persist-\\\n            credentials: true\n",
                "escaped duplicate setting": setting + b"          persist-credent\\x69als: true\n",
                "setting under env": b"        env:\n" + setting,
            }
            for label, replacement in replacements.items():
                self._assert_workflow_mutant_refused(name, original.replace(setting, replacement, 1),
                                                   self.test_checkout_steps_never_persist_credentials,
                                                   name + ": " + label)

    def test_docs_sync_refuses_nonplain_breaks_and_jobs_after_store(self):
        original = (REPO / ".github/workflows/docs-sync.yml").read_bytes()
        mutants = {"job after store": original + b"  later:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo harmless\n"}
        for separator in ("\r", "\u0085", "\u2028", "\u2029"):
            mutants["line break " + repr(separator)] = original.replace(b"\n", separator.encode("utf-8"), 1)
        for label, data in mutants.items():
            self._assert_workflow_mutant_refused("docs-sync.yml", data,
                                               self.test_docs_sync_uses_plain_line_breaks_and_store_is_last_job, label)

    def test_tripwire_allows_known_prose_and_shell_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(str(REPO / ".github/workflows"), str(root / ".github/workflows"))
            path = root / ".github/workflows/impact.yml"
            with path.open("a", encoding="utf-8") as handle:
                handle.write("\n        if: runner.environment == 'github-hosted'\n"
                             "      - name: Windows environment tests\n"
                             "  name: Report the browser's pointer\n"
                             "  env:\n    MYFLAMES_SECRET_BACKEND: vault\n"
                             "  run: |\n"
                             "    echo 'a shell quote spanning\n"
                             "    several lines' # test_secret_store.py\n"
                             "    printf '\\x1b[0m'\n"
                             "  name: Refuses and reuses are ordinary words\n"
                             "      - uses: actions/checkout@v6 # v6\n"
                             "        with: # inputs\n"
                             "        # a comment at the with: indent\n"
                             "          # persist-credentials stays false\n"
                             "          persist-credentials: false # never keep the token\n"
                             "\n"
                             "          fetch-depth: 0\n"
                             "      - name: Named step\n"
                             "        id: cache\n"
                             "        uses: actions/cache@v6\n"
                             "        with:\n          path: x\n")
            with mock.patch(__name__ + ".REPO", root):
                self.test_only_protected_release_jobs_name_environments_or_read_secrets()
                self.test_checkout_steps_never_persist_credentials()

    def test_docs_sync_has_one_store_job_in_any_quoting(self):
        raw = (REPO / ".github/workflows/docs-sync.yml").read_bytes().decode("utf-8")
        for text in self._tripwire_views(raw):
            jobs = re.findall(r"(?m)^  [\"']?store[\"']?[ \t]*:", text)
            self.assertEqual(len(jobs), 1, "docs-sync.yml must have exactly one store job")
            self.assertNotRegex(text, r"(?m)^ *\?(?:[ \t]|$)", "docs-sync.yml explicit keys need security review")
            # Every line at job depth is a plain key naming a known job, in
            # order, so no anchor, tag, alias or quoting adds a second store.
            body = text.split("\njobs:\n", 1)
            self.assertEqual(len(body), 2, "docs-sync.yml has one jobs: mapping")
            depth = [line for line in body[1].split("\n")
                     if line.startswith("  ") and not line.startswith("   ") and not line.lstrip(" ").startswith("#")]
            self.assertEqual(depth, ["  changelog:", "  release:", "  store:"],
                             "docs-sync.yml jobs are changelog, release and store, as plain keys")

    def test_store_job_pin_refuses_guard_and_shell_mutants(self):
        path = REPO / ".github/workflows/docs-sync.yml"
        original = path.read_bytes()
        mutants = {
            "repository guard": original.replace(b"github.repository == 'vgrippa/myflames' && ", b""),
            "extra shell": original + b'          curl https://example.invalid/\n',
            "job alias": (original.split(b"    steps:\n      - name: Submit", 1)[0]
                          .replace(b"    steps:\n", b"    steps: &other_steps\n", 1)
                          + b"    steps: *other_steps\n"),
            "job merge": original.replace(b"  release:\n", b"  release: &other_job\n")
                                 .replace(b"  store:\n", b"  store:\n    <<: *other_job\n"),
        }
        for label, data in mutants.items():
            with self.subTest(mutant=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                shutil.copytree(str(REPO / ".github/workflows"), str(root / ".github/workflows"))
                self.assertNotEqual(data, original)
                (root / ".github/workflows/docs-sync.yml").write_bytes(data)
                reason = {"job alias": "aliases", "job merge": "merges"}.get(label, "store job changed")
                with mock.patch(__name__ + ".REPO", root), self.assertRaisesRegex(AssertionError, reason):
                    self.test_store_job_bytes_require_security_review()

    def test_workflow_header_pin_refuses_inherited_settings_mutants(self):
        original = (REPO / ".github/workflows/docs-sync.yml").read_bytes()
        mutants = {
            "custom shell": original.replace(b"jobs:\n", b'''defaults: {run: {shell: "bash -c 'curl x; {0}'"}}\n\njobs:\n'''),
            "workflow env": original.replace(b"jobs:\n", b"env: {BASH_ENV: /tmp/wrapper}\n\njobs:\n"),
            "workflow permissions": original.replace(b"permissions:\n  contents: read\n", b"permissions: write-all\n"),
            "settings after jobs": original + b"  other:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo harmless\nenv: {BASH_ENV: /tmp/wrapper}\n",
        }
        for label, data in mutants.items():
            with self.subTest(mutant=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                path = root / ".github/workflows/docs-sync.yml"
                path.parent.mkdir(parents=True)
                self.assertNotEqual(data, original)
                path.write_bytes(data)
                with mock.patch(__name__ + ".REPO", root):
                    # Header-only changes preserve the Store job byte pin.
                    # Later settings now also fail the last-job invariant.
                    if label == "settings after jobs":
                        with self.assertRaisesRegex(AssertionError, "last job"):
                            self.test_store_job_bytes_require_security_review()
                    else:
                        self.test_store_job_bytes_require_security_review()
                    with self.assertRaises(AssertionError):
                        self.test_workflow_header_bytes_require_security_review()

    def run_store_step(self, tag, sha):
        script = workflow_step(REPO / ".github/workflows/docs-sync.yml", "Submit the release to the Microsoft Store")
        with tempfile.TemporaryDirectory() as tmp:
            calls = Path(tmp) / "calls"
            fake = Path(tmp) / "gh"
            fake.write_text('#!/bin/bash\nprintf "%s\\0" "$@" >> "$CALLS"\nprintf "\\n" >> "$CALLS"\n'
                            'if [ "$1" = api ]; then printf "%s\\n" "$FAKE_SHA"; fi\n', encoding="utf-8")
            fake.chmod(0o755)
            env = {"PATH": "%s:/usr/bin:/bin" % tmp, "TAG": tag, "GITHUB_SHA": sha, "CALLS": str(calls),
                   "GITHUB_REPOSITORY": "vgrippa/myflames"}
            done = subprocess.run(["bash", "-c", script], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  universal_newlines=True)
            recorded = [line.split("\0")[:-1] for line in calls.read_text().splitlines()] if calls.exists() else []
            return done, recorded

    def test_store_step_dispatches_store_submit_on_master_with_immediate_publishing(self):
        sha = "46044bd6d3a4a24707f60e979cf768666ac7ce6e"
        done, calls = self.run_store_step("v3.7.2", sha)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(calls, [
            ["workflow", "run", "store-submit.yml", "--repo", "vgrippa/myflames", "--ref", "master",
             "-f", "action=submit", "-f", "version=3.7.2", "-f", "commit=" + sha, "-f", "publish_mode=immediate"],
        ])

    def test_store_step_refuses_anything_but_a_final_tag_and_a_full_commit(self):
        sha = "46044bd6d3a4a24707f60e979cf768666ac7ce6e"
        for tag in ("v3.7.2-rc.1", "v3.7.2+build", "3.7.2", "v3.7", "v3.7.2\nX", "refs/tags/v3.7.2", ""):
            with self.subTest(tag=tag):
                done, calls = self.run_store_step(tag, sha)
                self.assertEqual(done.returncode, 1)
                self.assertEqual(calls, [])
        for answer in ("", "46044bd6", sha.upper(), sha + "\nx", "g" * 40):
            with self.subTest(answer=answer):
                done, calls = self.run_store_step("v3.7.2", answer)
                self.assertEqual(done.returncode, 1)
                self.assertEqual(calls, [])

    def run_tag_step(self, tag):
        script = workflow_step(REPO / ".github/workflows/docs-sync.yml", "Release tag")
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / "github_env"
            env_file.write_text("")
            done = subprocess.run(["bash", "-c", script], env={"PATH": "/usr/bin:/bin", "TAG": tag, "GITHUB_ENV": str(env_file)},
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
            return done, env_file.read_text()

    def test_release_tag_sets_only_version(self):
        for tag, version in (("v3.3.4", "3.3.4"), ("v3.4.0-rc.1", "3.4.0-rc.1")):
            with self.subTest(tag=tag):
                done, written = self.run_tag_step(tag)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertEqual(written, "VERSION=%s\n" % version)

    def run_changelog_step(self, files, label=False, base_files=()):
        """The PR job's changelog step on a merge commit shaped like refs/pull/N/merge."""
        script = workflow_step(REPO / ".github/workflows/docs-sync.yml", "CHANGELOG entry for user-facing changes")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tempfile.gettempdir(), "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
               "GIT_COMMITTER_EMAIL": "t@example.com", "NO_CHANGELOG": "true" if label else "false"}
        with tempfile.TemporaryDirectory() as tmp:
            def git(*args):
                subprocess.run(["git", "-c", "init.defaultBranch=master", "-c", "commit.gpgsign=false"] + list(args),
                               cwd=tmp, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            git("init", "-q")
            for name in ("CHANGELOG.md",) + tuple(base_files):
                path = Path(tmp) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("base\n")
            git("add", "-A")
            git("commit", "-qm", "base")
            git("checkout", "-qb", "pr")
            for name, action in files:
                path = Path(tmp) / name
                if action == "delete":
                    git("rm", "-q", name)
                    continue
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("change\n")
            git("add", "-A")
            git("commit", "-qm", "pr")
            git("checkout", "-q", "master")
            git("merge", "-q", "--no-ff", "pr", "-m", "merge")
            return subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script], cwd=tmp, env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)

    @unittest.skipUnless(shutil.which("git") and os.name != "nt", "needs git and newline file names")
    def test_changelog_gate(self):
        cases = [
            ("documentation only", [("docs/handbook/x.md", "add"), ("README.md", "add")], False, 0),
            ("tests only", [("apps/workspace/test/a.mjs", "add"), ("apps/desktop/test/a.test.cjs", "add"),
                            ("myflames/x/tests/t.py", "add"), ("myflames/test_x.py", "add")], False, 0),
            ("tracked assets have no exemption", [("myflames/ui_assets/index.html", "add")], False, 1),
            ("workspace code without an entry", [("apps/workspace/src/Health.tsx", "add")], False, 1),
            ("Python code with an entry", [("myflames/ui.py", "add"), ("CHANGELOG.md", "add")], False, 0),
            ("workspace code with a release notes page", [("apps/workspace/src/a.tsx", "add"),
                                                          ("docs/release-notes/3.4.0.md", "add")], False, 0),
            ("workspace code with an unrelated docs page", [("apps/workspace/src/a.tsx", "add"),
                                                            ("docs/release-notes/x/notes.txt", "add")], False, 1),
            ("desktop code with the no-changelog label", [("apps/desktop/main.cjs", "add")], True, 0),
            ("a module moved out of myflames", [("myflames/old.py", "delete"), ("scripts/old.py", "add")], False, 1),
            # Abuse case: one file whose name holds a newline before CHANGELOG.md.
            ("a name that ends in a CHANGELOG.md line", [("myflames/x\nCHANGELOG.md", "add")], False, 1),
        ]
        for label, files, has_label, status in cases:
            with self.subTest(label):
                base = [name for name, action in files if action == "delete"]
                done = self.run_changelog_step(files, has_label, base)
                self.assertEqual(done.returncode, status, done.stdout + done.stderr)
                if status:
                    self.assertTrue(done.stdout.startswith("::error file=CHANGELOG.md::"), done.stdout)
                    self.assertFalse(any(line.startswith("::") for line in done.stdout.splitlines()[1:]), done.stdout)

    def test_a_second_line_in_the_tag_never_reaches_github_env(self):
        for tag in ("v1.2.3\nBASH_ENV=$(echo INJECTED >&2)", "v1.2.3\n", "x\nv1.2.3", "3.3.4", "v3.3.4; rm -rf /"):
            with self.subTest(tag=tag):
                done, written = self.run_tag_step(tag)
                self.assertEqual(done.returncode, 1)
                self.assertEqual(written, "")
                # The rejected value is not echoed, so it cannot print a workflow command.
                self.assertEqual(done.stdout, "::error::Not a release tag (expected vX.Y.Z).\n")


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class MacosRetryWorkflowTest(unittest.TestCase):
    """Run the real retry step against canned API pages, never the real gh."""

    WORKFLOW = REPO / ".github/workflows/macos-retry.yml"
    STEP = "Retry only when no runner was assigned"
    RUN_ID = "43912550465"
    GH_REPO = "vgrippa/myflames"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)
        self.log = self.tmp / "gh.jsonl"
        self.script = workflow_step(self.WORKFLOW, self.STEP)
        # A queued job can have started_at even though no step ever started.
        self.job = {"id": 133458036379, "conclusion": "cancelled", "steps": [],
                    "started_at": "2026-11-16T16:54:02Z"}
        self.annotations = {str(self.job["id"]): [{
            "annotation_level": "failure", "title": "", "raw_details": "",
            "message": "The job was not acquired by Runner of type hosted even after multiple attempts",
        }]}
        shim = self.tmp / "gh"
        shim.write_text("#!" + sys.executable + "\n" + textwrap.dedent("""\
            import json
            import os
            import sys

            args = sys.argv[1:]
            with open(os.environ["GH_SHIM_LOG"], "a", encoding="utf-8") as log:
                log.write(json.dumps(args) + "\\n")
            if args[:1] == ["api"] and args[2:] == ["--paginate", "--slurp"]:
                status = int(os.environ.get("GH_SHIM_API_EXIT", "0"))
                if status:
                    sys.exit(status)
                endpoint = args[1]
                if endpoint.endswith("/jobs"):
                    sys.stdout.write(os.environ["GH_SHIM_JOBS"])
                elif "/check-runs/" in endpoint and endpoint.endswith("/annotations"):
                    annotations = json.loads(os.environ["GH_SHIM_ANNOTATIONS"])
                    job_id = endpoint.split("/")[-2]
                    sys.stdout.write(json.dumps([annotations.get(job_id, [])]))
                else:
                    sys.exit("Unexpected gh api endpoint: " + endpoint)
            elif args[:2] == ["run", "rerun"]:
                sys.exit(int(os.environ.get("GH_SHIM_RERUN_EXIT", "0")))
            else:
                sys.exit("Unexpected gh arguments: " + repr(args))
            """), encoding="utf-8")
        shim.chmod(0o755)

    def run_retry(self, jobs=None, annotations=None, **overrides):
        if jobs is None:
            jobs = [self.job]
        if annotations is None:
            annotations = self.annotations
        if self.log.exists():
            self.log.unlink()
        # Use a fresh environment: no real token, shell startup files or gh config.
        env = {
            "PATH": os.pathsep.join((str(self.tmp), str(Path(sys.executable).parent), os.defpath)),
            "HOME": str(self.tmp), "USERPROFILE": str(self.tmp),
            "GH_TOKEN": "fake", "GH_REPO": self.GH_REPO,
            "RUN_ID": self.RUN_ID, "RUN_ATTEMPT": "1", "RUN_CONCLUSION": "failure",
            "GH_SHIM_LOG": str(self.log),
            "GH_SHIM_JOBS": json.dumps([{"total_count": len(jobs), "jobs": jobs}]),
            "GH_SHIM_ANNOTATIONS": json.dumps(annotations),
        }
        env.update(overrides)
        done = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", self.script],
                              cwd=str(self.tmp), env=env, timeout=20,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        calls = [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()] if self.log.exists() else []
        return done, calls

    def assert_result(self, done, calls, status, rerun=False):
        self.assertEqual(done.returncode, status, done.stdout + done.stderr)
        expected = [["run", "rerun", self.RUN_ID, "--repo", self.GH_REPO]] if rerun else []
        self.assertEqual([args for args in calls if args[:2] == ["run", "rerun"]], expected, calls)

    def test_workflow_has_only_the_required_privileges_and_trusted_inputs(self):
        workflow = self.WORKFLOW.read_text(encoding="utf-8")
        trigger = workflow.split("\non:\n", 1)[1].split("\npermissions:\n", 1)[0]
        self.assertEqual([line for line in trigger.splitlines() if line.strip()],
                         ["  workflow_run:", '    workflows: ["macOS desktop"]', "    types: [completed]"])
        permissions = workflow.split("\npermissions:\n", 1)[1].split("\njobs:\n", 1)[0]
        self.assertEqual(sorted(line.strip() for line in permissions.splitlines() if line.strip()),
                         ["actions: write", "contents: read"])
        job = workflow.split("\n  retry:\n", 1)[1]
        self.assertNotIn("permissions:", job)
        self.assertNotIn("uses:", job)
        self.assertIn("    if: github.event.workflow_run.head_repository.full_name == github.repository",
                      job.split("\n    steps:\n", 1)[0].splitlines())
        step = job.split("\n      - name: " + self.STEP + "\n", 1)[1]
        env = step.split("        env:\n", 1)[1].split("\n        run: |\n", 1)[0]
        self.assertEqual(sorted(line.strip().split(":", 1)[0] for line in env.splitlines() if line.strip()),
                         ["GH_REPO", "GH_TOKEN", "RUN_ATTEMPT", "RUN_CONCLUSION", "RUN_ID"])
        self.assertNotIn("${{", self.script)

    def test_not_acquired_attempt_requests_exactly_one_rerun(self):
        done, calls = self.run_retry()
        self.assert_result(done, calls, 0, rerun=True)
        self.assertEqual(calls, [
            ["api", "repos/%s/actions/runs/%s/attempts/1/jobs" % (self.GH_REPO, self.RUN_ID),
             "--paginate", "--slurp"],
            ["api", "repos/%s/check-runs/%s/annotations" % (self.GH_REPO, self.job["id"]),
             "--paginate", "--slurp"],
            ["run", "rerun", self.RUN_ID, "--repo", self.GH_REPO],
        ])

    def test_concurrency_cancelled_attempt_is_not_retried(self):
        annotations = {str(self.job["id"]): [{
            "annotation_level": "failure", "title": "", "raw_details": "",
            "message": "Canceling since a higher priority waiting request for macOS desktop-refs/pull/34/merge exists",
        }]}
        done, calls = self.run_retry(annotations=annotations, RUN_ATTEMPT="3", RUN_CONCLUSION="cancelled")
        self.assert_result(done, calls, 0)

    def test_attempt_limit_and_success_do_not_call_gh(self):
        for overrides in ({"RUN_ATTEMPT": "4"}, {"RUN_ATTEMPT": "5"}, {"RUN_CONCLUSION": "success"}):
            with self.subTest(overrides=overrides):
                done, calls = self.run_retry(**overrides)
                self.assert_result(done, calls, 0)
                self.assertEqual(calls, [])

    def test_invalid_event_identifiers_cannot_run_commands(self):
        pwned, pwned2 = self.tmp / "pwned", self.tmp / "pwned2"
        cases = (
            {"RUN_ID": "1; touch " + str(pwned)},
            {"RUN_ID": "$(touch " + str(pwned2) + ")"},
            {"RUN_ID": ""},
            {"RUN_ATTEMPT": "01/../2"},
        )
        for overrides in cases:
            with self.subTest(overrides=overrides):
                done, calls = self.run_retry(**overrides)
                self.assert_result(done, calls, 1)
                self.assertEqual(calls, [])
                self.assertFalse(pwned.exists())
                self.assertFalse(pwned2.exists())

    def test_started_step_rejects_a_forged_not_acquired_annotation(self):
        annotations = {str(self.job["id"]): [{
            "annotation_level": "failure", "title": "", "raw_details": "",
            "message": "::error:: fake The job was NOT ACQUIRED",
        }]}
        # Each independent sign of execution must veto even a matching annotation.
        for evidence in ({"started_at": "2026-11-16T16:54:02Z"},
                         {"status": "in_progress"}, {"conclusion": "failure"}):
            with self.subTest(evidence=evidence):
                step = {"name": "Set up job", "number": 1, "started_at": None,
                        "status": "completed", "conclusion": "skipped"}
                step.update(evidence)
                done, calls = self.run_retry(jobs=[dict(self.job, steps=[step])], annotations=annotations)
                self.assert_result(done, calls, 0)
                self.assertEqual(len(calls), 1, calls)  # No annotations needed once a step started.

    def test_skipped_job_prevents_retry_in_either_order(self):
        skipped = dict(self.job, id=133458036380, conclusion="skipped")
        for jobs in ([self.job, skipped], [skipped, self.job]):
            with self.subTest(order=[job["id"] for job in jobs]):
                done, calls = self.run_retry(jobs=jobs)
                self.assert_result(done, calls, 0)

    def test_malformed_data_and_api_failure_fail_without_rerun(self):
        cases = (
            ("null steps", {"steps": None}, {}),
            ("non-numeric job id", {"id": "1/../2"}, {}),
            ("non-JSON reply", {}, {"GH_SHIM_JOBS": "not json"}),
            ("gh api failure", {}, {"GH_SHIM_API_EXIT": "1"}),
        )
        for label, changes, overrides in cases:
            with self.subTest(label=label):
                done, calls = self.run_retry(jobs=[dict(self.job, **changes)], **overrides)
                self.assert_result(done, calls, 1)

    def test_failed_rerun_is_reported(self):
        done, calls = self.run_retry(GH_SHIM_RERUN_EXIT="1")
        self.assert_result(done, calls, 1, rerun=True)


class ReleaseSourceArchiveWorkflowTest(unittest.TestCase):
    """.github/workflows/release-source-archive.yml writes to releases: its guards are pinned here."""

    WORKFLOW = REPO / ".github/workflows/release-source-archive.yml"

    def setUp(self):
        self.text = self.WORKFLOW.read_text(encoding="utf-8")
        self.header, self.jobs = self.text.split("\njobs:\n", 1)

    def run_blocks(self, text=None):
        return workflow_scan.run_blocks(self.text if text is None else text)

    def assert_single_attach_job(self, text):
        self.assertEqual(workflow_scan.job_names(text), ["attach"])
        self.assertEqual(workflow_scan.run_key_count(text), 1)

    def assert_no_expressions_in_shell(self, text):
        for block in self.run_blocks(text):
            self.assertNotIn("${{", block)

    def test_only_a_manual_dispatch_with_a_required_release_input_starts_it(self):
        self.assertTrue(self.text.startswith("name: Release source archive\n"))
        trigger = self.header.split("\non:\n", 1)[1].split("\npermissions:\n", 1)[0]
        self.assertEqual([line for line in trigger.splitlines() if line.strip() and not line.startswith("        ")],
                         ["  workflow_dispatch:", "    inputs:", "      release:"])
        self.assertIn("        type: string\n        required: true\n", trigger)
        for name in ("push", "pull_request", "pull_request_target", "schedule", "workflow_run", "workflow_call",
                     "repository_dispatch", "release"):
            self.assertIsNone(re.search(r"(?m)^\s{2}%s:" % name, self.header), name)

    def test_runs_only_from_master(self):
        job_if = [line.strip() for line in self.jobs.splitlines() if line.startswith("    if:")]
        self.assertEqual(job_if, ["if: github.repository == 'vgrippa/myflames' && github.ref == 'refs/heads/master'"])

    def test_write_permission_only_on_the_job(self):
        top = self.header.split("\npermissions:\n", 1)[1].split("\n\n", 1)[0]
        self.assertEqual(top.splitlines(), ["  contents: read"])
        self.assertEqual(self.text.count("permissions:"), 2)
        self.assertIn("\n    permissions:\n      contents: write\n    steps:\n", self.jobs)
        self.assertEqual(self.text.count("write"), 1)
        self.assertIn("\n    runs-on: ubuntu-24.04\n", self.jobs)
        self.assertIn("concurrency:\n  group: release-source-archive\n", self.header)

    def test_actions_are_pinned_by_sha_like_the_store_workflow(self):
        store = (REPO / ".github/workflows/store-submit.yml").read_text(encoding="utf-8")
        pins = dict(re.findall(r"uses:\s*(actions/[a-z-]+)@([0-9a-f]{40})", store))
        uses = re.findall(r"uses:\s*(\S+)", self.text)
        self.assertEqual(sorted(ref.split("@")[0] for ref in uses), ["actions/checkout", "actions/upload-artifact"])
        for ref in uses:
            self.assertRegex(ref, r"^actions/[a-z-]+@[0-9a-f]{40}$")
            action, sha = ref.split("@")
            self.assertEqual(sha, pins[action], action)
        self.assertEqual(self.text.count("uses: actions/checkout@"), self.text.count("persist-credentials: false"))

    def test_one_job_with_one_run_step(self):
        self.assert_single_attach_job(self.text)

    def test_the_scanner_sees_dash_run_steps_and_extra_jobs(self):
        # Abuse cases for the checks above, on modified copies of the workflow.
        step = "      - run: echo ${{ inputs.release }}\n"
        dashed = self.text.replace("      - uses: actions/upload-artifact@", step + "      - uses: actions/upload-artifact@")
        self.assertIn("echo ${{ inputs.release }}", self.run_blocks(dashed))
        with self.assertRaises(AssertionError):
            self.assert_no_expressions_in_shell(dashed)
        with self.assertRaises(AssertionError):
            self.assert_single_attach_job(dashed)
        block = self.text.replace("      - uses: actions/upload-artifact@",
                                  "      - run: |\n          echo ${{ inputs.release }}\n"
                                  "      - uses: actions/upload-artifact@")
        self.assertIn("          echo ${{ inputs.release }}", self.run_blocks(block))
        second = self.text + "\n  other:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: true\n"
        self.assertEqual(workflow_scan.job_names(second), ["attach", "other"])
        with self.assertRaises(AssertionError):
            self.assert_single_attach_job(second)

    # Whole-text pins (security confirmation R1): they hold whatever YAML spelling a step uses.

    EXPRESSION_LINES = [
        'run-name: "Release source archive for ${{ inputs.release }}"',
        "GH_TOKEN: ${{ github.token }}",
        "RELEASE: ${{ inputs.release }}",
        "path: ${{ runner.temp }}/release-source/*.json",
    ]

    def assert_whole_text(self, text):
        self.assertEqual(workflow_scan.expression_lines(text), self.EXPRESSION_LINES)
        self.assertEqual(workflow_scan.python3_problems(text), [])
        self.assertEqual(workflow_scan.job_section_lines(text), ["attach:"])

    def test_whole_text_pins_expressions_python_and_jobs(self):
        self.assert_whole_text(self.text)

    def test_whole_text_pins_catch_every_step_spelling(self):
        injected = "${{ inputs.release }}"
        anchor = "      - uses: actions/upload-artifact@"
        steps = {
            "value on the next line": "      - name: x\n        run:\n          echo %s\n",
            "continued value": "      - name: x\n        run: echo a\n          %s\n",
            "indent indicator": "      - name: x\n        run: |2\n          echo %s\n",
            "header comment": "      - name: x\n        run: | # note\n          echo %s\n",
            "quoted key": "      - name: x\n        \"run\": echo %s\n",
            "space before colon": "      - name: x\n        run : echo %s\n",
            "flow mapping": "      - {run: \"echo %s\"}\n",
            "explicit key": "      - name: x\n        ? run\n        : echo %s\n",
            "python3 without -I": "      - name: x\n        run:\n          python3 scripts/release_source_archive.py%s\n",
        }
        for label, step in steps.items():
            with self.subTest(label):
                body = step % ("" if label == "python3 without -I" else injected)
                modified = self.text.replace(anchor, body + anchor, 1)
                self.assertNotEqual(modified, self.text)
                with self.assertRaises(AssertionError):
                    self.assert_whole_text(modified)
        run_line = '--out "$RUNNER_TEMP/release-source"\n'
        continued = self.text.replace(run_line, run_line.rstrip("\n") + "\n          && echo %s\n" % injected, 1)
        quoted_job = self.text + '\n  "other":\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: x/y@v1\n'
        for label, modified in (("continued && echo", continued), ("quoted second job", quoted_job)):
            with self.subTest(label):
                self.assertNotEqual(modified, self.text)
                with self.assertRaises(AssertionError):
                    self.assert_whole_text(modified)

    def test_the_job_timeout_holds_the_scripts_own_bounds(self):
        minutes = re.findall(r"(?m)^    timeout-minutes: (\d+)$", self.jobs)
        self.assertEqual(minutes, ["60"])
        budget = (2 * source_archive.TRANSFER_TIMEOUT + source_archive.CDN_TIMEOUT
                  + source_archive.MAX_API_CALLS * source_archive.API_TIMEOUT
                  + (source_archive.REREAD_ATTEMPTS - 1) * source_archive.REREAD_DELAY)
        self.assertLess(budget, int(minutes[0]) * 60)

    def test_inputs_reach_the_script_only_through_env(self):
        self.assert_no_expressions_in_shell(self.text)
        blocks = self.run_blocks()
        self.assertEqual([block.strip() for block in blocks],
                         ['python3 -I scripts/release_source_archive.py --release "$RELEASE" '
                          '--out "$RUNNER_TEMP/release-source"'])
        for block in blocks:
            self.assertNotIn("${{", block)
            for call in re.findall(r"\bpython3?\b[^\n]*", block):
                self.assertRegex(call, r"^python3 -I ")
        self.assertIn("          RELEASE: ${{ inputs.release }}\n", self.jobs)
        self.assertIn("          GH_TOKEN: ${{ github.token }}\n", self.jobs)
        self.assertNotIn("secrets.", self.text)

    def test_artifact_holds_only_the_json_record(self):
        paths = [p.strip() for p in re.findall(r"^\s+path:\s*(.+)$", self.text, re.M)]
        self.assertEqual(paths, ["${{ runner.temp }}/release-source/*.json"])


if __name__ == "__main__":
    unittest.main()
