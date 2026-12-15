#!/usr/bin/env python3
"""Check a GitHub release's files: every installer with its checksum, DMG first.

    gh api repos/vgrippa/myflames/releases/tags/v3.3.4 > release.json
    gh release download v3.3.4 --pattern windows-install-evidence.json --dir local
    python3 scripts/check_release_assets.py 3.3.4 release.json \
        --evidence local/windows-install-evidence.json --commit "$(git rev-parse v3.3.4^{})"

A draft has no tag yet: `gh api repos/vgrippa/myflames/releases` lists drafts to
a maintainer; select the draft object (its assets carry the same digests) for
the same check before the draft is published.

A release of VERSION must carry, each with its ".sha256" beside it:

- myflames-VERSION-macos-arm64.dmg          (the download for new installs)
- myflames-VERSION-macos-arm64.zip          (the in-app update file)
- myflames-VERSION-windows-x64-setup.exe    (the Windows preview installer)

plus windows-install-evidence.json, written by the Windows desktop workflow:
its recorded commit must be the tag commit and its sha256 must be the attached
installer's digest (the "digest" field the GitHub API puts on each asset), so
the installer on the release is the one that passed the CI install checks.

When apps/desktop/mysql-client.lock.json pins a bundled client, the release
also needs its source.archive file and that file's .sha256, as promised in
NOTICE. The source filename must match the pinned MySQL version. When the lock
also pins source.sha256 (and source.size), the archive asset's GitHub digest
and size must equal them, and the .sha256 asset's digest must be that of the
line "<sha256>  <name>\n"; an asset without a digest fails. Nothing is
downloaded here: the contents are checked through GitHub's digests.

The DMG must be uploaded before the zip (a lower asset id): an installed
myflames up to 3.3.3 takes the first macOS asset GitHub lists, which must stay
the DMG it knows how to open. Exit status 0 when the release is complete, 1
otherwise, with every problem listed. Stdlib only, Python 3.7+.
"""
import argparse
import collections
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import release_notes  # noqa: E402  (a sibling script, not a package)

ROOT = HERE.parent
CLIENT_LOCK = "apps/desktop/mysql-client.lock.json"
SOURCE_PROMISE = "NOTICE promises the unmodified MySQL source archive with each release that bundles the client."
EVIDENCE_ASSET = "windows-install-evidence.json"
# Expected step keys written by .github/workflows/windows-desktop.yml ("Write install evidence").
EVIDENCE_STEPS = (
    "unpacked_smoke",
    "install",
    "verify_install",
    "installed_smoke",
    "uninstall",
)
# Releases before 3.7.0 carry no install evidence; a re-sync of their tags
# checks the installers without it.
EVIDENCE_SINCE = (3, 7, 0)


def needs_evidence(version):
    """True for releases that must carry the Windows install evidence."""
    return tuple(int(part) for part in version.split(".")[:3]) >= EVIDENCE_SINCE
COMMIT_RE = re.compile(r"[0-9a-f]{40}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")


#: Microsoft Store packages (from the Windows desktop run's separate store
#: artifact). The Store signs them; a GitHub release never carries one.
STORE_PACKAGE_SUFFIXES = (".appx", ".msix", ".appxbundle", ".msixbundle", ".appxupload", ".msixupload")


def required_assets(version):
    """The installer names a release of *version* carries, DMG before zip."""
    return ["myflames-%s-macos-arm64.dmg" % version,
            "myflames-%s-macos-arm64.zip" % version,
            "myflames-%s-windows-x64-setup.exe" % version]


SourcePin = collections.namedtuple("SourcePin", "name sha256 size")


def bundled_source_pin(root):
    """The pinned source archive: its name, and its sha256 and size when the
    lock pins them (None otherwise); no lock means no bundled-client requirement."""
    try:
        text = (root / CLIENT_LOCK).read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    lock = json.loads(text)
    version = lock.get("version") if isinstance(lock, dict) else None
    if not isinstance(version, str) or not release_notes.VERSION_RE.fullmatch(version):
        raise ValueError("version must pin the bundled MySQL client release")
    source = lock.get("source")
    archive = source.get("archive") if isinstance(source, dict) else None
    if not isinstance(archive, str) or not archive:
        raise ValueError("source.archive must name the unmodified source archive")
    parsed = urlsplit(archive)
    name = parsed.path.rsplit("/", 1)[-1]
    expected = "mysql-%s.tar.gz" % version
    if parsed.scheme not in ("http", "https") or not parsed.netloc or name != expected:
        raise ValueError("source.archive must name %s for the pinned client" % expected)
    digest, size = source.get("sha256"), source.get("size")
    if digest is None and size is None:
        return SourcePin(name, None, None)
    if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
        raise ValueError("source.sha256 must be 64 lowercase hex digits")
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        raise ValueError("source.size must be a positive byte count")
    return SourcePin(name, digest, size)


def checksum_line(name, digest):
    """The .sha256 file beside a release file, in sha256sum format."""
    return ("%s  %s\n" % (digest, name)).encode("ascii")


def check_source_digests(by_name, pin):
    """The pinned source archive and its .sha256 must be the pinned bytes.
    Missing or unfinished files are reported by the name checks, not here."""
    def finished(asset):
        return asset is not None and asset.get("state", "uploaded") == "uploaded"
    problems = []
    archive = by_name.get(pin.name)
    if finished(archive):
        attached = asset_digest(archive)
        if attached is None:
            problems.append("The release JSON carries no sha256 digest for %s, so it cannot be checked against the "
                            "lock's source.sha256; read it with `gh api repos/vgrippa/myflames/releases/tags/vX.Y.Z`."
                            % pin.name)
        elif attached != pin.sha256:
            problems.append("The attached %s digest %s is not the lock's source.sha256 %s: it is not the pinned "
                            "archive. %s" % (pin.name, attached, pin.sha256, SOURCE_PROMISE))
        elif archive.get("size") is not None and archive.get("size") != pin.size:
            problems.append("The attached %s is %r bytes, not the lock's source.size %d."
                            % (pin.name, archive.get("size"), pin.size))
    checksum_name = pin.name + ".sha256"
    checksum = by_name.get(checksum_name)
    if finished(checksum):
        expected = hashlib.sha256(checksum_line(pin.name, pin.sha256)).hexdigest()
        attached = asset_digest(checksum)
        if attached is None:
            problems.append("The release JSON carries no sha256 digest for %s, so its content cannot be checked."
                            % checksum_name)
        elif attached != expected:
            problems.append("The attached %s does not hold \"%s  %s\" (its digest is %s, not %s)."
                            % (checksum_name, pin.sha256, pin.name, attached, expected))
    return problems


def asset_id(asset):
    """The numeric asset id, from the REST answer ("id": 728250830) or from
    `gh release view --json assets` (a node id, with the number in apiUrl)."""
    value = asset.get("id")
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    for key in ("apiUrl", "url"):
        match = re.search(r"/releases/assets/(\d+)$", str(asset.get(key) or ""))
        if match:
            return int(match.group(1))
    raise ValueError("no numeric id")


def legacy_macos_choice(assets):
    """The asset an installed myflames 3.3.3 or earlier downloads on an Apple
    Silicon Mac: the first one, in the order GitHub lists them, whose name has
    a macOS label and an arm64 label and ends in .zip, .tar.gz, .dmg or .exe
    (app_update.match_asset_for_platform as released in 3.3.3; kept here
    because that rule ships in apps already installed)."""
    def named(name, labels):
        return re.search(r"(?<![a-z0-9])(?:" + "|".join(labels) + r")(?![a-z0-9])", name)
    for asset in assets:
        if not isinstance(asset, dict) or not isinstance(asset.get("name"), str):
            continue
        name = asset["name"].lower()
        if (named(name, ("mac", "macos", "darwin", "apple")) and named(name, ("arm64", "aarch64", "universal"))
                and name.endswith((".zip", ".tar.gz", ".dmg", ".exe"))):
            return asset
    return None


def asset_digest(asset):
    """The asset's sha256 hex digest, from the GitHub API "digest" field."""
    value = asset.get("digest") if isinstance(asset, dict) else None
    if isinstance(value, str) and value.startswith("sha256:") and SHA256_RE.fullmatch(value[7:]):
        return value[7:]
    return None


def _check_windows_evidence_steps(evidence):
    """Verify every expected Windows workflow step is recorded with outcome 'pass'."""
    if "steps" not in evidence or evidence["steps"] is None:
        return ["%s has no steps." % EVIDENCE_ASSET]
    steps = evidence["steps"]
    if not isinstance(steps, dict):
        return ["%s steps is not a JSON object." % EVIDENCE_ASSET]
    problems = []
    for step in EVIDENCE_STEPS:
        if step not in steps:
            problems.append("%s is missing step %s." % (EVIDENCE_ASSET, step))
        else:
            outcome = steps[step]
            if not isinstance(outcome, str) or outcome != "pass":
                problems.append("%s step %s did not pass (outcome %r)." % (EVIDENCE_ASSET, step, outcome))
    for step in sorted(steps, key=str):
        if step not in EVIDENCE_STEPS:
            problems.append("%s records unknown step %r." % (EVIDENCE_ASSET, step))
    return problems


def check_windows_evidence(by_name, installer, evidence, commit):
    """Bind the attached Windows installer to the CI run of the tag commit.

    windows-install-evidence.json is written by the Windows desktop workflow
    after the install checks pass. Its commit must be the tag commit, its
    sha256 the attached installer's digest, and every expected step must be
    recorded with outcome 'pass'; anything else means the installer on the
    release did not pass those checks on this commit.
    """
    problems = []
    if not isinstance(commit, str) or not COMMIT_RE.fullmatch(commit):
        problems.append("The tag commit must be the full 40-hex SHA (--commit); got %r." % (commit,))
        commit = None
    if evidence is None:
        problems.append("The Windows install evidence was not checked: pass --evidence with the release's "
                        "windows-install-evidence.json.")
        return problems
    if not isinstance(evidence, dict):
        return ["%s is not a JSON object." % EVIDENCE_ASSET]
    if commit is not None and evidence.get("commit") != commit:
        problems.append("%s records commit %r, not the tag commit %s: the installer came from another "
                        "commit's CI run." % (EVIDENCE_ASSET, evidence.get("commit"), commit))
    if evidence.get("installer") != installer:
        problems.append("%s names installer %r, not %s." % (EVIDENCE_ASSET, evidence.get("installer"), installer))
    recorded = evidence.get("sha256")
    if not isinstance(recorded, str) or not SHA256_RE.fullmatch(recorded):
        problems.append("%s has no sha256 digest." % EVIDENCE_ASSET)
    else:
        attached = asset_digest(by_name.get(installer) or {})
        if attached is None:
            problems.append("The release JSON carries no sha256 digest for %s; read it with "
                            "`gh api repos/vgrippa/myflames/releases/tags/vX.Y.Z`, which includes asset digests."
                            % installer)
        elif recorded != attached:
            problems.append("The attached %s digest %s is not the CI evidence sha256 %s: the installer on the "
                            "release is not the one the Windows desktop run checked." % (installer, attached, recorded))
    problems.extend(_check_windows_evidence_steps(evidence))
    return problems


def check(release, version, root=None, evidence=None, commit=None):
    """A list of problems with *release* (the GitHub API release object)."""
    version = release_notes.normalize_version(version)
    assets = release.get("assets") if isinstance(release, dict) else None
    if not isinstance(assets, list):
        return ["The release JSON has no assets list."]
    by_name = {}
    for asset in assets:
        if isinstance(asset, dict) and isinstance(asset.get("name"), str):
            by_name[asset["name"]] = asset
    problems = []
    for name in by_name:
        if name.lower().endswith(STORE_PACKAGE_SUFFIXES):
            problems.append("%s is a Microsoft Store package: it goes to Partner Center only, never to a GitHub "
                            "release. Delete it from the release." % name)
    required = required_assets(version)
    source = pin = None
    try:
        pin = bundled_source_pin(ROOT if root is None else root)
    except (OSError, ValueError) as exc:
        problems.append("%s: cannot read the pinned source archive (%s). %s" % (CLIENT_LOCK, exc, SOURCE_PROMISE))
    if pin is not None:
        source = pin.name
        required.append(source)
    for installer in required:
        reason = " " + SOURCE_PROMISE if installer == source else ""
        for name in (installer, installer + ".sha256"):
            asset = by_name.get(name)
            if asset is None:
                problems.append("Missing release file %s.%s" % (name, reason))
            elif asset.get("state", "uploaded") != "uploaded":
                problems.append("%s is not fully uploaded (state %r).%s" % (name, asset.get("state"), reason))
    if pin is not None and pin.sha256 is not None:
        problems.extend(check_source_digests(by_name, pin))
    if needs_evidence(version):
        evidence_asset = by_name.get(EVIDENCE_ASSET)
        if evidence_asset is None:
            problems.append("Missing release file %s (the Windows desktop run's install evidence)." % EVIDENCE_ASSET)
        elif evidence_asset.get("state", "uploaded") != "uploaded":
            problems.append("%s is not fully uploaded (state %r)." % (EVIDENCE_ASSET, evidence_asset.get("state")))
        problems.extend(check_windows_evidence(by_name, required_assets(version)[2], evidence, commit))
    dmg, update = (by_name.get(name) for name in required_assets(version)[:2])
    if dmg is not None and update is not None:
        try:
            dmg_id, update_id = asset_id(dmg), asset_id(update)
            if dmg_id > update_id:
                problems.append(
                    "%s was uploaded before %s (asset id %s < %s): installed myflames 3.3.3 and earlier would "
                    "download the zip. Delete the zip and its .sha256 from the release and upload them again "
                    "(`gh release upload`) so they come after the DMG." % (update["name"], dmg["name"], update_id, dmg_id))
        except ValueError:
            problems.append("The DMG and zip asset ids cannot be read, so their upload order is unknown.")
    if dmg is not None:
        chosen = legacy_macos_choice(assets)
        if chosen is not dmg:
            problems.append("GitHub lists %s before the DMG, so installed myflames 3.3.3 and earlier would download "
                            "it instead of %s." % (chosen["name"] if chosen else "no macOS file", dmg["name"]))
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check release installers, pinned MySQL source, checksums, the DMG "
                                                 "before the zip and the Windows install evidence.")
    parser.add_argument("version", help="release version, for example 3.3.4 or v3.3.4")
    parser.add_argument("release_json", help="the release from `gh api repos/OWNER/REPO/releases/tags/TAG` (asset "
                                             "digests required), or - for stdin")
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root for the client lock (default: this checkout)")
    parser.add_argument("--evidence", type=Path,
                        help="the release's windows-install-evidence.json, downloaded from the release "
                             "(required from 3.7.0)")
    parser.add_argument("--commit", help="the full 40-hex SHA of the tag commit (required from 3.7.0)")
    args = parser.parse_args(argv)
    try:
        version = release_notes.normalize_version(args.version)
        text = sys.stdin.read() if args.release_json == "-" else Path(args.release_json).read_text(encoding="utf-8")
        release = json.loads(text)
    except release_notes.ReleaseNotesError as exc:
        print("check_release_assets: %s" % exc, file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print("check_release_assets: cannot read the release JSON: %s" % exc, file=sys.stderr)
        return 1
    evidence = None
    if needs_evidence(version):
        if args.evidence is None or not args.commit:
            print("check_release_assets: release %s needs --evidence and --commit (the Windows install evidence)."
                  % version, file=sys.stderr)
            return 1
        try:
            evidence = json.loads(args.evidence.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print("check_release_assets: cannot read the evidence JSON: %s" % exc, file=sys.stderr)
            return 1
    problems = check(release, version, args.root.resolve(), evidence=evidence, commit=args.commit)
    if problems:
        print("Release %s files are incomplete or out of order:" % version, file=sys.stderr)
        for problem in problems:
            print("- " + problem, file=sys.stderr)
        return 1
    print("Release %s has every required installer and bundled-client source archive with its .sha256; the DMG came "
          "first%s." % (version, ", and the Windows install evidence matches the tag commit and the attached installer"
                        if needs_evidence(version) else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
