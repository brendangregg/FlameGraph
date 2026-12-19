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
- myflames-VERSION-windows-x64-setup.exe    (the Windows GitHub installer)

plus windows-install-evidence.json, written by the Windows desktop workflow:
its recorded commit must be the tag commit and its sha256 must be the attached
installer's digest (the "digest" field the GitHub API puts on each asset), so
the installer on the release is the one that passed the CI install checks.

From 3.7.3, Linux releases also carry myflames-VERSION-linux-x64.AppImage,
myflames-VERSION-linux-x64.deb and myflames-VERSION-linux-x64.rpm, each with
its .sha256, plus myflames-VERSION-linux-x64.AppImage.asc,
myflames-VERSION-linux-x64-SHA256SUMS and its .asc, linux-install-evidence.json,
linux-signing-evidence.json with its detached .asc signature, and
linux-verify-signed-evidence.json from the verify-signed job.
Pass the downloaded files with --linux-evidence, --linux-signing-evidence,
--linux-signing-evidence-sig and --linux-verify-signed-evidence. GnuPG verifies
the signing evidence against the committed public key. Their raw bytes must
match the GitHub asset digests; their commit and passing steps bind the
installed unsigned packages to the signed release packages and their checksum
files. The verify-signed evidence binds the attached package bytes and passing
checks to the signing workflow run, and records its own workflow attempt.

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
import os
import re
import shutil
import subprocess
import tempfile
import time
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
LINUX_SINCE = (3, 7, 3)
LINUX_INSTALL_EVIDENCE = "linux-install-evidence.json"
LINUX_SIGNING_EVIDENCE = "linux-signing-evidence.json"
LINUX_SIGNING_EVIDENCE_SIG = LINUX_SIGNING_EVIDENCE + ".asc"
LINUX_VERIFY_SIGNED_EVIDENCE = "linux-verify-signed-evidence.json"
LINUX_PUBLIC_KEY = "apps/desktop/build-resources/linux/myflames-release-key.asc"
LINUX_INSTALL_STEPS = (
    "unpacked_smoke", "deb_install", "deb_verify", "deb_smoke", "deb_remove",
    "appimage_smoke", "rpm_verify",
)
LINUX_SIGNING_STEPS = (
    "unsigned_verify", "key_import", "rpm_sign", "deb_sign", "appimage_sign",
    "checksums", "public_keyring", "appimage_verify", "checksums_verify",
    "rpm_verify", "deb_verify",
)
LINUX_VERIFY_SIGNED_CHECKS = (
    "signing_evidence", "checksums", "appimage_signature", "deb_install_remove", "rpm_query",
)
LINUX_VERIFY_WORKFLOW = ".github/workflows/linux-desktop.yml"


def numeric_version(version):
    """Compare release thresholds using only the numeric major.minor.patch."""
    return tuple(int(part) for part in re.split(r"[-+]", version, maxsplit=1)[0].split("."))


def needs_linux(version):
    """Older releases retain their original asset requirements."""
    return numeric_version(version) >= LINUX_SINCE


def linux_packages(version):
    return [f"myflames-{version}-linux-x64.{extension}" for extension in ("AppImage", "deb", "rpm")]


def linux_assets(version):
    base = f"myflames-{version}-linux-x64"
    return [name for package in linux_packages(version) for name in (package, package + ".sha256")] + [
        base + ".AppImage.asc", base + "-SHA256SUMS", base + "-SHA256SUMS.asc",
        LINUX_INSTALL_EVIDENCE, LINUX_SIGNING_EVIDENCE, LINUX_SIGNING_EVIDENCE_SIG,
        LINUX_VERIFY_SIGNED_EVIDENCE,
    ]


def needs_evidence(version):
    """True for releases that must carry the Windows install evidence."""
    return numeric_version(version) >= EVIDENCE_SINCE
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


def _gpg_homedir():
    """Create a short GnuPG home directory under /tmp on POSIX hosts."""
    parent = "/tmp" if os.name == "posix" and os.path.isdir("/tmp") else None
    return Path(tempfile.mkdtemp(prefix="mfg-", dir=parent))


def _valid_gpg_expiry(raw_expiry, cutoff):
    """Return True when a GnuPG colon expiry field is empty or strictly after cutoff."""
    if not raw_expiry:
        return True
    if not raw_expiry.isdigit():
        return False
    return int(raw_expiry) > cutoff


def _parse_gpgv_status(status_text):
    """Return (signer_fpr, sig_timestamp, primary_fpr) from gpgv --status-fd 1, or None."""
    refused = {
        "BADSIG", "ERRSIG", "EXPKEYSIG", "REVKEYSIG", "EXPSIG",
        "NO_PUBKEY", "FAILURE", "NODATA", "BADARMOR", "SIGEXPIRED",
    }
    validsigs = []
    for line in status_text.splitlines():
        if not line.startswith("[GNUPG:] "):
            continue
        fields = line[len("[GNUPG:] "):].split()
        if not fields:
            continue
        if fields[0] in refused:
            return None
        if fields[0] == "VALIDSIG":
            validsigs.append(fields)
    if len(validsigs) != 1:
        return None
    fields = validsigs[0]
    if len(fields) < 11:
        return None
    signer_fpr, sig_ts_raw, primary_fpr = fields[1], fields[3], fields[-1]
    fpr_re = r"[0-9A-F]{40}|[0-9A-F]{64}"
    if (not re.fullmatch(fpr_re, signer_fpr) or not re.fullmatch(fpr_re, primary_fpr)
            or not sig_ts_raw.isdigit() or int(sig_ts_raw) <= 0):
        return None
    return signer_fpr, int(sig_ts_raw), primary_fpr


def verify_linux_evidence_signature(public_key, evidence_bytes, signature_bytes):
    """Return the committed primary fingerprint after verifying exact bytes.

    A fresh public-only keyring, no user options, and no agent or network are
    used. False means an invalid signature; setup failures raise ValueError.
    This is the single GnuPG boundary injectable by check()'s unit tests.
    """
    if not shutil.which("gpg") or not shutil.which("gpgv"):
        raise ValueError("GnuPG (gpg and gpgv) is needed to check the Linux signing evidence")
    home = _gpg_homedir()
    try:
        gpg = ["gpg", "--batch", "--no-options", "--homedir", str(home), "--no-autostart"]
        try:
            shown = subprocess.run(gpg + ["--with-colons", "--import-options", "show-only",
                                          "--import", str(public_key)],
                                   check=True, capture_output=True, timeout=30).stdout.decode("utf-8")
            records = [line.split(":") for line in shown.splitlines()]
            if (sum(record[0] == "pub" for record in records) != 1
                    or any(record[0] in ("sec", "ssb") for record in records)):
                raise ValueError("The committed Linux public key must contain exactly one public primary key")
            keys, primary_record, current_record, primary_fpr = {}, None, None, None
            for record in records:
                if record[0] in ("pub", "sub"):
                    current_record = record
                    if record[0] == "pub":
                        primary_record = record
                elif record[0] == "fpr" and current_record is not None:
                    fpr = record[9] if len(record) > 9 else ""
                    if current_record is primary_record:
                        primary_fpr = fpr
                    if fpr and fpr not in keys:
                        keys[fpr] = current_record
                    current_record = None
            if not primary_fpr or not re.fullmatch(r"[0-9A-F]{40}|[0-9A-F]{64}", primary_fpr):
                raise ValueError("The committed Linux public key has no single primary fingerprint")
            now = time.time()
            primary_validity = primary_record[1] if len(primary_record) > 1 else ""
            primary_expiry = primary_record[6] if len(primary_record) > 6 else ""
            primary_caps = primary_record[11] if len(primary_record) > 11 else ""
            if (primary_validity in ("r", "i", "d", "e") or "D" in primary_caps
                    or not _valid_gpg_expiry(primary_expiry, now)):
                return False
            subprocess.run(gpg + ["--import", str(public_key)], check=True, capture_output=True, timeout=30)
            keyring = home / "trusted.gpg"
            keyring.write_bytes(subprocess.run(gpg + ["--export"], check=True,
                                              capture_output=True, timeout=30).stdout)
            evidence = home / LINUX_SIGNING_EVIDENCE
            signature = home / LINUX_SIGNING_EVIDENCE_SIG
            evidence.write_bytes(evidence_bytes)
            signature.write_bytes(signature_bytes)
            verified = subprocess.run(
                ["gpgv", "--homedir", str(home), "--keyring", str(keyring),
                 "--weak-digest", "SHA1", "--status-fd", "1", str(signature), str(evidence)],
                capture_output=True, timeout=30,
            )
            if verified.returncode != 0:
                return False
            parsed = _parse_gpgv_status(verified.stdout.decode("utf-8", "replace"))
            if parsed is None:
                return False
            signer_fpr, sig_ts, validsig_primary = parsed
            if validsig_primary != primary_fpr:
                return False
            if not _valid_gpg_expiry(primary_expiry, max(now, sig_ts)):
                return False
            signer_record = keys.get(signer_fpr)
            if signer_record is None:
                return False
            signer_validity = signer_record[1] if len(signer_record) > 1 else ""
            signer_expiry = signer_record[6] if len(signer_record) > 6 else ""
            signer_caps = signer_record[11] if len(signer_record) > 11 else ""
            # The signer must be unexpired now: the signature's own creation time is chosen
            # by the signer, so an expired key could backdate it. A signature dated after
            # the key's expiry is refused too.
            if (signer_validity in ("r", "i", "d", "e") or "s" not in signer_caps
                    or "D" in signer_caps or not _valid_gpg_expiry(signer_expiry, max(now, sig_ts))):
                return False
            return primary_fpr
        except FileNotFoundError as exc:
            raise ValueError("GnuPG (gpg and gpgv) is needed to check the Linux signing evidence") from exc
        except (OSError, subprocess.SubprocessError, UnicodeError, IndexError) as exc:
            raise ValueError("Cannot verify the Linux signing evidence with the committed public key") from exc
    finally:
        shutil.rmtree(str(home), ignore_errors=True)


def check_verify_signed_run(evidence, run_json, jobs_json, commit):
    """Bind verify-signed evidence to GitHub's record for that run attempt."""
    problems = []
    if not isinstance(evidence, dict):
        evidence = {}
    for field in ("run_id", "run_attempt"):
        value = evidence.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            problems.append("linux-verify-signed-evidence.json has no valid positive integer %s." % field)

    if not isinstance(run_json, dict):
        problems.append("GitHub's Linux workflow run record is not a JSON object.")
    else:
        if run_json.get("path") != LINUX_VERIFY_WORKFLOW:
            problems.append("GitHub's run record does not name %s." % LINUX_VERIFY_WORKFLOW)
        if run_json.get("head_sha") != commit:
            problems.append("GitHub's Linux workflow run head_sha does not match the tag commit.")

    jobs = jobs_json.get("jobs") if isinstance(jobs_json, dict) else None
    if not isinstance(jobs, list):
        problems.append("GitHub's Linux workflow jobs record has no jobs list.")
    else:
        verify_jobs = [job for job in jobs if isinstance(job, dict) and job.get("name") == "verify-signed"]
        if len(verify_jobs) != 1:
            problems.append("GitHub's Linux workflow run must have exactly one verify-signed job.")
        elif verify_jobs[0].get("conclusion") != "success":
            problems.append("GitHub's verify-signed job did not succeed.")
    return problems


def check_linux_evidence(by_name, version, install_bytes, signing_bytes, signature_bytes,
                         verify_signed_bytes, commit, root, verify_linux_signature):
    """Bind exact downloaded evidence bytes, installed packages and signed assets.

    Comparing raw evidence bytes with GitHub's digests also rejects locally
    edited evidence, including edits that leave otherwise plausible JSON.
    """
    problems = []
    for name in linux_assets(version):
        asset = by_name.get(name)
        if asset is None:
            problems.append(f"Missing release file {name}.")
        else:
            if asset.get("state", "uploaded") != "uploaded":
                problems.append(f"{name} is not fully uploaded (state {asset.get('state')!r}).")
            if asset_digest(asset) is None:
                problems.append(f"The release JSON carries no sha256 digest for {name}.")

    if not isinstance(commit, str) or not COMMIT_RE.fullmatch(commit):
        problems.append(f"The Linux tag commit must be the full 40-hex SHA (--commit); got {commit!r}.")

    def read_evidence(name, raw, expected_steps, option):
        if not isinstance(raw, bytes):
            problems.append(f"{name} was not checked: pass {option} with the downloaded evidence file.")
            return {}
        if asset_digest(by_name.get(name)) != hashlib.sha256(raw).hexdigest():
            problems.append(f"{name} bytes do not match the attached evidence asset digest.")
        try:
            document = json.loads(raw)
        except (ValueError, UnicodeError):
            problems.append(f"{name} is not valid JSON.")
            return {}
        if not isinstance(document, dict):
            problems.append(f"{name} is not a JSON object.")
            return {}
        if document.get("commit") != commit:
            problems.append(f"{name} records commit {document.get('commit')!r}, not the tag commit {commit}.")
        steps = document.get("steps")
        if not isinstance(steps, dict):
            problems.append(f"{name} steps is not a JSON object.")
        else:
            for step in expected_steps:
                if step not in steps:
                    problems.append(f"{name} is missing step {step}.")
            for step, outcome in steps.items():
                if outcome != "pass":
                    problems.append(f"{name} step {step} did not pass (outcome {outcome!r}).")
        if not isinstance(document.get("packages"), dict):
            problems.append(f"{name} packages is not a JSON object.")
            document["packages"] = {}
        return document

    install = read_evidence(LINUX_INSTALL_EVIDENCE, install_bytes, LINUX_INSTALL_STEPS, "--linux-evidence")
    signing = read_evidence(LINUX_SIGNING_EVIDENCE, signing_bytes, LINUX_SIGNING_STEPS, "--linux-signing-evidence")
    verify_signed = {}
    if not isinstance(verify_signed_bytes, bytes):
        problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} was not checked: pass --linux-verify-signed-evidence "
                        "with the downloaded evidence file.")
    else:
        if asset_digest(by_name.get(LINUX_VERIFY_SIGNED_EVIDENCE)) != hashlib.sha256(verify_signed_bytes).hexdigest():
            problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} bytes do not match the attached evidence asset digest.")
        try:
            document = json.loads(verify_signed_bytes)
        except (ValueError, UnicodeError):
            problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} is not valid JSON.")
            document = {}
        if not isinstance(document, dict):
            problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} is not a JSON object.")
            document = {}
        verify_signed = document
        if document.get("job") != "verify-signed":
            problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} must record job 'verify-signed'.")
        if document.get("commit") != commit:
            problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} records commit {document.get('commit')!r}, not the tag commit {commit}.")
        for field in ("run_id", "run_attempt"):
            run_value = document.get(field)
            signing_value = signing.get(field)
            if not isinstance(run_value, int) or isinstance(run_value, bool) or run_value <= 0:
                problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} has no valid positive integer {field}.")
            if not isinstance(signing_value, int) or isinstance(signing_value, bool) or signing_value <= 0:
                problems.append(f"{LINUX_SIGNING_EVIDENCE} has no valid positive integer {field}.")
            elif field == "run_id" and run_value != signing_value:
                problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} {field} does not match {LINUX_SIGNING_EVIDENCE}.")
            elif (field == "run_attempt" and isinstance(run_value, int) and not isinstance(run_value, bool)
                  and run_value > 0 and run_value < signing_value):
                problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} run_attempt must not precede "
                                f"{LINUX_SIGNING_EVIDENCE} run_attempt.")
        checks = document.get("checks")
        if not isinstance(checks, dict):
            problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} checks is not a JSON object.")
        else:
            for check_name in LINUX_VERIFY_SIGNED_CHECKS:
                if check_name not in checks:
                    problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} is missing check {check_name}.")
            for check_name, outcome in checks.items():
                if outcome != "pass":
                    problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} check {check_name} did not pass (outcome {outcome!r}).")
        if not isinstance(document.get("packages"), dict):
            problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} packages is not a JSON object.")
            document["packages"] = {}
        base = f"myflames-{version}-linux-x64"
        digest_bindings = (
            ("signing_evidence_sha256", LINUX_SIGNING_EVIDENCE),
            ("signing_evidence_signature_sha256", LINUX_SIGNING_EVIDENCE_SIG),
            ("checksums_sha256", base + "-SHA256SUMS"),
            ("checksums_signature_sha256", base + "-SHA256SUMS.asc"),
        )
        for field, name in digest_bindings:
            recorded = document.get(field)
            if not isinstance(recorded, str) or not SHA256_RE.fullmatch(recorded):
                problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} has no valid sha256 for {name} ({field}).")
                continue
            if asset_digest(by_name.get(name)) != recorded:
                problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} {field} does not match the attached {name} digest.")
            if field == "signing_evidence_sha256":
                if not isinstance(signing_bytes, bytes) or recorded != hashlib.sha256(signing_bytes).hexdigest():
                    problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} {field} does not match the downloaded "
                                    f"{LINUX_SIGNING_EVIDENCE} bytes.")
    public_key = root / LINUX_PUBLIC_KEY
    committed_fingerprint = None
    if not public_key.is_file():
        problems.append(f"The committed Linux release public key is missing: {public_key}")
    if not isinstance(signature_bytes, bytes):
        problems.append(f"{LINUX_SIGNING_EVIDENCE_SIG} was not checked: pass --linux-signing-evidence-sig "
                        "with the downloaded signature file.")
    else:
        if asset_digest(by_name.get(LINUX_SIGNING_EVIDENCE_SIG)) != hashlib.sha256(signature_bytes).hexdigest():
            problems.append(f"{LINUX_SIGNING_EVIDENCE_SIG} bytes do not match the attached evidence asset digest.")
        if public_key.is_file() and isinstance(signing_bytes, bytes):
            verifier = verify_linux_evidence_signature if verify_linux_signature is None else verify_linux_signature
            try:
                committed_fingerprint = verifier(public_key, signing_bytes, signature_bytes)
                if not committed_fingerprint:
                    problems.append(f"{LINUX_SIGNING_EVIDENCE_SIG} signature does not verify with the committed public key.")
            except ValueError as exc:
                problems.append(str(exc))
    if (not isinstance(install_bytes, bytes)
            or signing.get("install_evidence_sha256") != hashlib.sha256(install_bytes).hexdigest()):
        problems.append(f"{LINUX_SIGNING_EVIDENCE} install_evidence_sha256 does not match the downloaded install evidence.")
    fingerprint = signing.get("key_fingerprint")
    if not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9A-F]{40}|[0-9A-F]{64}", fingerprint):
        problems.append(f"{LINUX_SIGNING_EVIDENCE} has no valid primary key_fingerprint.")
    if committed_fingerprint and fingerprint != committed_fingerprint:
        problems.append(f"{LINUX_SIGNING_EVIDENCE} key_fingerprint does not match the committed public key.")
    signatures = signing.get("signatures")
    if not isinstance(signatures, dict):
        problems.append(f"{LINUX_SIGNING_EVIDENCE} signatures is not a JSON object.")
        signatures = {}
    base = f"myflames-{version}-linux-x64"
    for name in (base + ".AppImage.asc", base + "-SHA256SUMS.asc"):
        recorded = signatures.get(name)
        if not isinstance(recorded, str) or not SHA256_RE.fullmatch(recorded):
            problems.append(f"{name} has no valid sha256 in the signing evidence signatures.")
        elif asset_digest(by_name.get(name)) != recorded:
            problems.append(f"{name} attached digest does not match the signing evidence.")
    checksum_lines = []
    for name in sorted(linux_packages(version)):
        installed = install.get("packages", {}).get(name)
        recorded = signing.get("packages", {}).get(name)
        if not isinstance(recorded, dict):
            problems.append(f"{LINUX_SIGNING_EVIDENCE} has no package record for {name}.")
            recorded = {}
        unsigned, signed = recorded.get("unsigned_sha256"), recorded.get("signed_sha256")
        for label, digest in (("install sha256", installed), ("unsigned_sha256", unsigned), ("signed_sha256", signed)):
            if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
                problems.append(f"{name} has no valid {label} in the Linux evidence.")
        if name.endswith(".AppImage") and signed != unsigned:
            problems.append(f"{name} signed_sha256 must equal unsigned_sha256: its signature is detached.")
        if installed != unsigned:
            problems.append(f"{name} unsigned_sha256 does not match the install evidence digest.")
        if asset_digest(by_name.get(name)) != signed:
            problems.append(f"{name} attached digest does not match signed_sha256.")
        verified = verify_signed.get("packages", {}).get(name)
        if not isinstance(verified, str) or not SHA256_RE.fullmatch(verified):
            problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} has no valid sha256 for {name}.")
        elif asset_digest(by_name.get(name)) != verified:
            problems.append(f"{LINUX_VERIFY_SIGNED_EVIDENCE} package digest for {name} does not match the attached digest.")
        if isinstance(signed, str) and SHA256_RE.fullmatch(signed):
            line = checksum_line(name, signed)
            checksum_lines.append(line)
            if asset_digest(by_name.get(name + ".sha256")) != hashlib.sha256(line).hexdigest():
                problems.append(f"{name}.sha256 digest does not match the signed package checksum line.")
    sums = f"myflames-{version}-linux-x64-SHA256SUMS"
    if len(checksum_lines) == 3 and asset_digest(by_name.get(sums)) != hashlib.sha256(b"".join(checksum_lines)).hexdigest():
        problems.append(f"{sums} digest does not match the sorted signed package checksum lines.")
    return problems


def check(release, version, root=None, evidence=None, commit=None,
          linux_evidence=None, linux_signing_evidence=None, linux_signing_evidence_sig=None,
          linux_verify_signed_evidence=None, verify_linux_signature=None):
    """A list of problems with *release* (the GitHub API release object)."""
    version = release_notes.normalize_version(version)
    assets = release.get("assets") if isinstance(release, dict) else None
    if not isinstance(assets, list):
        return ["The release JSON has no assets list."]
    by_name, duplicates = {}, []
    for asset in assets:
        if isinstance(asset, dict) and isinstance(asset.get("name"), str):
            if asset["name"] in by_name:
                duplicates.append(f"Duplicate release asset name {asset['name']}")
            by_name[asset["name"]] = asset
    if duplicates:
        return duplicates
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
    if needs_linux(version):
        problems.extend(check_linux_evidence(by_name, version, linux_evidence, linux_signing_evidence,
                                             linux_signing_evidence_sig, linux_verify_signed_evidence,
                                             commit, ROOT if root is None else root,
                                             verify_linux_signature))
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
                                                 "before the zip, Windows install evidence and Linux signing and "
                                                 "signed-verification evidence.")
    parser.add_argument("version", help="release version, for example 3.3.4 or v3.3.4")
    parser.add_argument("release_json", help="the release from `gh api repos/OWNER/REPO/releases/tags/TAG` (asset "
                                             "digests required), or - for stdin")
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root for the client lock (default: this checkout)")
    parser.add_argument("--evidence", type=Path,
                        help="the release's windows-install-evidence.json, downloaded from the release "
                             "(required from 3.7.0)")
    parser.add_argument("--commit", help="the full 40-hex SHA of the tag commit (required from 3.7.0)")
    parser.add_argument("--linux-evidence", type=Path, help="downloaded linux-install-evidence.json (required from 3.7.3)")
    parser.add_argument("--linux-signing-evidence", type=Path,
                        help="downloaded linux-signing-evidence.json (required from 3.7.3)")
    parser.add_argument("--linux-signing-evidence-sig", type=Path,
                        help="downloaded linux-signing-evidence.json.asc (required from 3.7.3)")
    parser.add_argument("--linux-verify-signed-evidence", type=Path,
                        help="downloaded linux-verify-signed-evidence.json (required from 3.7.3)")
    parser.add_argument("--linux-verify-run", type=Path,
                        help="GitHub Actions run JSON for the verify-signed evidence (required from 3.7.3)")
    parser.add_argument("--linux-verify-jobs", type=Path,
                        help="GitHub Actions jobs JSON for the verify-signed attempt (required from 3.7.3)")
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
    linux_files, read_problems = {}, []
    verify_run_problems = []
    if needs_linux(version):
        for name in ("linux_evidence", "linux_signing_evidence", "linux_signing_evidence_sig",
                     "linux_verify_signed_evidence"):
            path = getattr(args, name)
            if path is not None:
                try:
                    linux_files[name] = path.read_bytes()
                except OSError as exc:
                    read_problems.append(f"Cannot read {path}: {exc}")
        if args.linux_verify_run is None or args.linux_verify_jobs is None:
            verify_run_problems.append("Linux verify-signed GitHub job record was not checked: pass both "
                                       "--linux-verify-run and --linux-verify-jobs.")
        else:
            try:
                run_json = json.loads(args.linux_verify_run.read_text(encoding="utf-8"))
                jobs_json = json.loads(args.linux_verify_jobs.read_text(encoding="utf-8"))
                signed_evidence = json.loads(linux_files.get("linux_verify_signed_evidence", b"{}"))
                verify_run_problems.extend(check_verify_signed_run(signed_evidence, run_json, jobs_json, args.commit))
            except (OSError, ValueError, UnicodeError) as exc:
                read_problems.append("Cannot read Linux verify-signed GitHub job record: %s" % exc)
    problems = read_problems + verify_run_problems + check(release, version, args.root.resolve(), evidence=evidence,
                                    commit=args.commit, **linux_files)
    if problems:
        print("Release %s files are incomplete or out of order:" % version, file=sys.stderr)
        for problem in problems:
            print("- " + problem, file=sys.stderr)
        return 1
    print("Release %s has every required installer and bundled-client source archive with its .sha256; the DMG came "
          "first%s." % (version, ", and the Windows install evidence matches the tag commit and the attached installer"
                        if needs_evidence(version) else ""))
    if needs_linux(version):
        print("Linux install, signing and signed-verification evidence match the tag commit, attached packages and checksums.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
