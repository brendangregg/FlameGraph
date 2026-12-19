#!/usr/bin/env python3
"""Fail unless everything a release names agrees on VERSION.

    python3 scripts/check_release_sync.py 3.3.4

Checks, all reported at once:

- apps/desktop/package.json "version", myflames/__init__.py __version__ and
  pyproject.toml [project] version all equal VERSION;
- docs/release-notes/VERSION.md is a release notes page in the release notes
  format (scripts/release_notes.py), and docs/release-notes/index.md lists it
  first with the same date, lists every page in the folder, newest first, and
  names only pages that exist;
- CHANGELOG.md's [Unreleased] holds no entries (they moved into the page);
- docs/screenshots/manifest.json (written by `npm run docs:screenshots` in
  apps/workspace) says the README screenshots were captured from VERSION, and
  the four README images exist;
- docs/handbook/manifest.json parses and every chapter file it lists exists
  (the website renders it);
- README.md, docs/DESKTOP.md, ROADMAP.md and every docs/handbook/*.md name
  only VERSION's macOS, Windows and Linux downloads, checksums and signatures;
- every '## ' section of docs/handbook/howto.md and docs/handbook/howto-*.md
  embeds a ../screenshots/howto-<id>.gif (except HOWTO_SECTIONS_WITHOUT_GIF),
  every embedded GIF exists in docs/screenshots and has an entry in
  docs/screenshots/howto-manifest.json (the howto-manifest-1.0 contract), and
  every entry's GIF exists, lists 1 to 8 sources (repo-relative POSIX paths,
  resolved inside the repository) and is not stale.

Exit status 0 when in sync, 1 otherwise. Stdlib only, Python 3.7+.
"""
import argparse
import ast
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import release_notes  # noqa: E402  (a sibling script, not a package)

ROOT = HERE.parent
README_SCREENSHOTS = ("home.png", "plan-visual-explain.png", "query-editor.png", "server-health.png")
DOWNLOAD_RE = re.compile(
    r"\bmyflames-(?P<version>[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?)-"
    r"(?:macos-arm64\.(?:dmg|zip)|windows-x64-setup\.exe|"
    r"linux-x64\.(?:deb|rpm)(?:\.sha256)?|linux-x64\.AppImage(?:\.sha256|\.asc)?|"
    r"linux-x64-SHA256SUMS(?:\.asc)?)(?![0-9A-Za-z_-])")


def _read(path):
    return path.read_text(encoding="utf-8")


def desktop_version(root):
    return json.loads(_read(root / "apps/desktop/package.json")).get("version")


def package_version(root):
    tree = ast.parse(_read(root / "myflames/__init__.py"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__version__" for t in node.targets):
            value = node.value
            # ast.Str before Python 3.8, ast.Constant after.
            return getattr(value, "value", getattr(value, "s", None))
    return None


def pyproject_version(root):
    """The [project] table's version (no tomllib before Python 3.11)."""
    table = None
    for line in _read(root / "pyproject.toml").splitlines():
        header = re.match(r"^\s*\[([^\[\]]+)\]\s*(?:#.*)?$", line)
        if header:
            table = header.group(1).strip()
            continue
        if table == "project":
            match = re.match(r"""^\s*version\s*=\s*(["'])([^"']*)\1\s*(?:#.*)?$""", line)
            if match:
                return match.group(2)
    return None


def release_notes_problems(root, version):
    """Problems with VERSION's release notes page, the index and [Unreleased]."""
    problems = []
    folder = root / "docs/release-notes"
    name = "docs/release-notes/%s.md" % version
    date = None
    try:
        date, _ = release_notes.page(_read(folder / (version + ".md")), version, name)
    except OSError:
        problems.append("%s is missing: write the release notes page for %s (DEVELOPER_REFERENCE "
                        "\"Release notes\"), from the entries under CHANGELOG.md [Unreleased]." % (name, version))
    except release_notes.ReleaseNotesError as exc:
        problems.append(str(exc))

    try:
        entries = release_notes.index(_read(folder / "index.md"))
    except OSError as exc:
        problems.append("docs/release-notes/index.md: cannot read (%s)." % exc)
    else:
        line = "- [myflames %s (%s)](%s.md)" % (version, date or "YYYY-MM-DD", version)
        if not entries or entries[0][0] != version:
            problems.append("docs/release-notes/index.md must list %s first: add '%s' at the top of the list."
                            % (version, line))
        elif date and entries[0][1] != date:
            problems.append("docs/release-notes/index.md dates %s %s, but its page says %s."
                            % (version, entries[0][1], date))
        listed = set()
        for listed_version, _, target in entries:
            listed.add(target)
            if target != listed_version + ".md":
                problems.append("docs/release-notes/index.md links myflames %s to %r, not %r."
                                % (listed_version, target, listed_version + ".md"))
            elif not (folder / target).is_file():
                problems.append("docs/release-notes/index.md lists myflames %s, but %s is missing."
                                % (listed_version, target))
        keys = [release_notes.version_key(v) for v, _, _ in entries]
        if keys != sorted(keys, reverse=True):
            problems.append("docs/release-notes/index.md must list versions newest first.")
        for path in sorted(folder.glob("*.md")):
            if path.name != "index.md" and path.name not in listed:
                problems.append("docs/release-notes/index.md does not list %s." % path.name)

    try:
        changelog = _read(root / "CHANGELOG.md").splitlines()
    except OSError as exc:
        problems.append("CHANGELOG.md: cannot read (%s)." % exc)
    else:
        unreleased = next((i for i, text in enumerate(changelog) if text.strip() == "## [Unreleased]"), None)
        if unreleased is None:
            problems.append("CHANGELOG.md needs its '## [Unreleased]' heading (new entries go under it).")
        else:
            rest = changelog[unreleased + 1:]
            end = next((i for i, text in enumerate(rest) if text.startswith("## ")), len(rest))
            if any(text.lstrip().startswith("- ") for text in rest[:end]):
                problems.append("CHANGELOG.md [Unreleased] still has entries: move them into %s." % name)
    return problems


def download_problems(root, version):
    """Check filenames in links, prose and examples, including checksum names.

    README.md and docs/DESKTOP.md are required; ROADMAP.md and every
    docs/handbook/*.md are checked when present."""
    problems = []
    names = ["README.md", "docs/DESKTOP.md"]
    if (root / "ROADMAP.md").is_file():
        names.append("ROADMAP.md")
    handbook = root / "docs/handbook"
    if handbook.is_dir():
        names.extend("docs/handbook/" + path.name for path in sorted(handbook.glob("*.md")))
    for name in names:
        try:
            lines = _read(root / name).splitlines()
        except (OSError, ValueError) as exc:
            problems.append("%s: cannot read (%s)." % (name, exc))
            continue
        for number, line in enumerate(lines, 1):
            for match in DOWNLOAD_RE.finditer(line):
                found = match.group("version")
                if found != version:
                    problems.append("%s:%d: download file %s names version %r, not %r."
                                    % (name, number, match.group(0), found, version))
    return problems


# '## ' sections that legitimately have no recording: exact (file, heading).
HOWTO_SECTIONS_WITHOUT_GIF = (
    ("docs/handbook/howto.md", "Connect to a server and run a query"),
)
# An embedded how-to recording: ![...](../screenshots/howto-<id>.gif).
HOWTO_GIF_RE = re.compile(r"\]\(\.\./screenshots/(?P<file>howto-(?P<id>[0-9A-Za-z-]+)\.gif)\)")
HOWTO_MANIFEST_SCHEMA = "howto-manifest-1.0"
HOWTO_RECORD = "cd apps/workspace && npm run build && node test/howto-recordings.mjs"


def _howto_sections(text):
    """[(line, heading, [(gif file, embed line)])] of each '## ' section.

    A line-based scan: '## ' inside a fenced code block is not a section, and
    an embed inside one is not an image."""
    sections = []
    current = None
    for index, line in release_notes._prose(text.splitlines()):
        heading = release_notes.HEADING_RE.match(line)
        if heading and len(heading.group("marks")) == 2:
            current = [index + 1, heading.group("text"), []]
            sections.append(current)
        elif current is not None:
            current[2].extend((match.group("file"), index + 1) for match in HOWTO_GIF_RE.finditer(line))
    return [(line, heading, gifs) for line, heading, gifs in sections]


def _bad_source_reason(source):
    """Why *source* is not a repo-relative POSIX path, or None when it is."""
    if not isinstance(source, str) or not source:
        return "not a non-empty string"
    if source.startswith("/") or re.match(r"^[A-Za-z]:", source):
        return "an absolute path"
    if "\\" in source:
        return "a backslash"
    if "\0" in source:
        return "a NUL byte"
    if any(segment in ("", ".", "..") for segment in source.split("/")):
        return "a '.', '..' or empty segment"
    return None


def howto_problems(root):
    """Problems with the how-to GIFs and docs/screenshots/howto-manifest.json."""
    problems = []
    shots = root / "docs/screenshots"
    guides = None
    try:
        manifest = json.loads(_read(shots / "howto-manifest.json"))
    except (OSError, ValueError) as exc:
        problems.append("docs/screenshots/howto-manifest.json: cannot read (%s). Re-record the how-to GIFs: %s."
                        % (exc, HOWTO_RECORD))
    else:
        if not isinstance(manifest, dict) or manifest.get("schema_version") != HOWTO_MANIFEST_SCHEMA:
            problems.append("docs/screenshots/howto-manifest.json: schema_version must be %r."
                            % HOWTO_MANIFEST_SCHEMA)
        elif not isinstance(manifest.get("guides"), dict):
            problems.append("docs/screenshots/howto-manifest.json: 'guides' must be an object of guide entries.")
        else:
            guides = manifest["guides"]

    handbook = root / "docs/handbook"
    docs = []
    if handbook.is_dir():
        docs = sorted(path for path in handbook.glob("howto*.md")
                      if path.name == "howto.md" or path.name.startswith("howto-"))
    for path in docs:
        name = "docs/handbook/" + path.name
        try:
            text = _read(path)
        except (OSError, ValueError) as exc:
            problems.append("%s: cannot read (%s)." % (name, exc))
            continue
        for line, heading, gifs in _howto_sections(text):
            if (name, heading) in HOWTO_SECTIONS_WITHOUT_GIF:
                continue
            if not gifs:
                problems.append("%s:%d: section '## %s' embeds no how-to GIF: record one with %s and embed "
                                "![...](../screenshots/howto-<id>.gif)." % (name, line, heading, HOWTO_RECORD))
            for gif, embed_line in gifs:
                if not (shots / gif).is_file():
                    problems.append("%s:%d: ../screenshots/%s does not exist: record it with %s."
                                    % (name, embed_line, gif, HOWTO_RECORD))
                elif guides is not None and gif[len("howto-"):-len(".gif")] not in guides:
                    problems.append("%s:%d: ../screenshots/%s has no entry in docs/screenshots/howto-manifest.json: "
                                    "re-record it with %s." % (name, embed_line, gif, HOWTO_RECORD))

    if guides is not None:
        for guide_id in sorted(guides):
            entry = guides[guide_id]
            expected = "howto-%s.gif" % guide_id
            if not isinstance(entry, dict):
                problems.append("docs/screenshots/howto-manifest.json: guide %r must be an object." % (guide_id,))
                continue
            gif = entry.get("file")
            if gif != expected:
                problems.append("docs/screenshots/howto-manifest.json: guide %r must use file %r, not %r."
                                % (guide_id, expected, gif))
            elif not (shots / gif).is_file():
                problems.append("docs/screenshots/howto-manifest.json: guide %r GIF docs/screenshots/%s is "
                                "missing: re-record it with %s --only %s." % (guide_id, gif, HOWTO_RECORD, guide_id))
            sources = entry.get("sources")
            if not isinstance(sources, dict) or not 1 <= len(sources) <= 8:
                found = len(sources) if isinstance(sources, dict) else sources
                problems.append("docs/screenshots/howto-manifest.json: guide %r must list 1 to 8 sources "
                                "(found %r)." % (guide_id, found))
                continue
            stale = []
            base = root.resolve()
            checked = []
            for source in sources:
                reason = _bad_source_reason(source)
                if reason is None:
                    try:
                        (base / source).resolve().relative_to(base)
                    except (OSError, RuntimeError, ValueError):
                        reason = "resolves outside the repository"
                if reason is None:
                    checked.append(source)
                else:
                    problems.append("docs/screenshots/howto-manifest.json: guide %r source %r is not a "
                                    "repo-relative POSIX path (%s)." % (guide_id, source, reason))
            for source in sorted(checked):
                recorded = sources[source]
                path = base / source
                if not path.is_file():
                    stale.append("%s is missing" % source)
                    continue
                try:
                    data = path.read_bytes()
                except OSError:
                    stale.append("%s cannot be read" % source)
                else:
                    if hashlib.sha256(data).hexdigest() != recorded:
                        stale.append("%s changed" % source)
            if stale:
                problems.append("how-to guide %r (%s) is stale: %s. Re-record it: %s --only %s."
                                % (guide_id, expected, "; ".join(stale), HOWTO_RECORD, guide_id))
    return problems


def check(root, version):
    """A list of problems (empty when everything agrees on *version*)."""
    problems = []
    try:
        version = release_notes.normalize_version(version)
    except release_notes.ReleaseNotesError as exc:
        return [str(exc)]

    for label, read in (("apps/desktop/package.json version", desktop_version),
                        ("myflames/__init__.py __version__", package_version),
                        ("pyproject.toml [project] version", pyproject_version)):
        try:
            found = read(root)
        except (OSError, ValueError, SyntaxError) as exc:
            problems.append("%s: cannot read (%s)." % (label, exc))
            continue
        if found != version:
            problems.append("%s is %r, not %r." % (label, found, version))

    problems.extend(release_notes_problems(root, version))
    problems.extend(download_problems(root, version))
    problems.extend(howto_problems(root))

    shots = root / "docs/screenshots"
    try:
        manifest = json.loads(_read(shots / "manifest.json"))
    except (OSError, ValueError) as exc:
        problems.append("docs/screenshots/manifest.json: cannot read (%s). Run `npm run docs:screenshots` in "
                        "apps/workspace from the release build." % exc)
    else:
        captured = manifest.get("version") if isinstance(manifest, dict) else None
        if captured != version:
            problems.append("README screenshots were captured from %r, not %r: run `npm run build` and "
                            "`npm run docs:screenshots` in apps/workspace, then commit docs/screenshots." % (captured, version))
    for name in README_SCREENSHOTS:
        if not (shots / name).is_file():
            problems.append("docs/screenshots/%s is missing." % name)

    try:
        chapters = json.loads(_read(root / "docs/handbook/manifest.json"))
    except (OSError, ValueError) as exc:
        problems.append("docs/handbook/manifest.json does not parse (%s)." % exc)
    else:
        if not isinstance(chapters, list) or not chapters:
            problems.append("docs/handbook/manifest.json must be a non-empty list of chapters.")
        else:
            for chapter in chapters:
                name = chapter.get("file") if isinstance(chapter, dict) else None
                if not isinstance(name, str) or not (root / "docs/handbook" / name).is_file():
                    problems.append("docs/handbook/manifest.json lists a chapter without its file: %r." % (chapter,))
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check that versions, release notes, download names, README screenshots and handbook agree on a release.")
    parser.add_argument("version", help="release version, for example 3.3.4 or v3.3.4")
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root (default: this checkout)")
    args = parser.parse_args(argv)
    problems = check(args.root.resolve(), args.version)
    if problems:
        print("Release %s is not in sync:" % args.version, file=sys.stderr)
        for problem in problems:
            print("- " + problem, file=sys.stderr)
        return 1
    print("Release %s is in sync: versions, release notes, download names, README screenshots, handbook manifest "
          "and how-to GIFs." % release_notes.normalize_version(args.version))
    return 0


if __name__ == "__main__":
    sys.exit(main())
