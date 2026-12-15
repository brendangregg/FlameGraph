"""Tests for scripts/store_submit.py (stdlib unittest; no network calls)."""
import base64
import contextlib
import hashlib
import http.client
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
import zlib

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _workflow_scan as workflow_scan  # noqa: E402
_spec = importlib.util.spec_from_file_location("store_submit", str(ROOT / "scripts" / "store_submit.py"))
submit = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(submit)

COMMIT = "a" * 40
OTHER_COMMIT = "b" * 40
TAG_SHA = "c" * 40
VERSION = "3.7.1"
TENANT_ID = "11111111-2222-3333-4444-555555555555"
CLIENT_ID = "client-id-secret-9999"
CLIENT_SECRET = "s3cr3t+value/with=chars&more"
ACCESS_TOKEN = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.fake-access-token-value"
SAS_SIG_RAW = "abc%2Bdef%2Fghi%3D"
SAS_URL = (
    "https://productingestionbin1.blob.core.windows.net/ingestion/"
    "387a9ea8-a412-43a9-8fb3-a38d03eb483d"
    "?sv=2019-12-12&sr=b&sig=%s&se=2026-12-09T00:00:00Z&sp=rwl" % SAS_SIG_RAW
)
REPO = {"full_name": "vgrippa/myflames"}
MANIFEST = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">'
    '<Identity Name="{name}" ProcessorArchitecture="x64" '
    'Publisher="CN=35BCFD17-431E-4B7E-96F0-26EA1AB52B4E" Version="{version}" />'
    "</Package>"
)


MASTER_SHA = "e" * 40


def wack_report_xml(overall="PASS", fail_names=(), doctype=False):
    """A wack-report.xml shaped like appcert.exe output."""
    tests = ['<TEST INDEX="1" NAME="Clean reversible install"><RESULT><![CDATA[PASS]]></RESULT></TEST>']
    for index, name in enumerate(fail_names, start=2):
        tests.append('<TEST INDEX="%d" NAME="%s"><RESULT><![CDATA[FAIL]]></RESULT></TEST>' % (index, name))
    overall_attr = "" if overall is None else ' OVERALL_RESULT="%s"' % overall
    head = '<?xml version="1.0" encoding="utf-8"?>'
    if doctype:
        head += '<!DOCTYPE REPORT [<!ENTITY x "PASS">]>'
    return (
        head + "<REPORT%s VERSION=\"10.0\"><REQUIREMENTS><REQUIREMENT NUMBER=\"1\">%s</REQUIREMENT>"
        "</REQUIREMENTS></REPORT>" % (overall_attr, "".join(tests))
    )


def _png_chunk(kind, payload):
    crc = zlib.crc32(kind + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", crc)


def png_bytes(width, height, payload=b""):
    """A small PNG whose IHDR states width x height (signature, IHDR, one IDAT, IEND)."""
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00" + payload))
        + _png_chunk(b"IEND", b"")
    )


FIXTURE_LISTING = {
    "schema_version": "store-listing-1.0",
    "language": "en-us",
    "shortDescription": "Fixture short description.",
    "description": "Fixture description, first line.\nSecond line of the fixture description.",
    "features": ["Fixture feature one", "Fixture feature two"],
    "copyrightAndTrademarkInfo": "Copyright 2026 fixture owner",
    "licenseTerms": "Fixture license terms.\nSecond line.",
    "icon": "icon-300.png",
    "screenshots": [
        {"file": "screenshots/01-landscape.png", "caption": "Landscape fixture caption"},
        {"file": "screenshots/02-portrait.png", "caption": ""},
    ],
}


def fixture_images():
    return {
        "icon-300.png": png_bytes(300, 300, b"icon"),
        "screenshots/01-landscape.png": png_bytes(1366, 768, b"landscape"),
        "screenshots/02-portrait.png": png_bytes(768, 1366, b"portrait"),
    }


def git_blob(data):
    return hashlib.sha1(b"blob %d\x00" % len(data) + data).hexdigest()


def fixture_store_files():
    """The bytes write_listing() puts in a folder by default, by path inside apps/desktop/store."""
    files = dict(fixture_images())
    files["listing.json"] = json.dumps(FIXTURE_LISTING, indent=2).encode("utf-8")
    return files


def store_files_in(folder):
    """Every regular file below folder (no symlinks), by '/'-joined path relative to folder."""
    files = {}
    for root, dirs, names in os.walk(folder):
        for name in names:
            full = os.path.join(root, name)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            rel = os.path.relpath(full, folder).replace(os.sep, "/")
            with open(full, "rb") as handle:
                files[rel] = handle.read()
    return files


def write_listing(folder, listing=None, images=None, raw=None):
    """Write listing.json (or raw bytes) and the named images into folder; return the listing path."""
    os.makedirs(folder, exist_ok=True)
    for name, data in (fixture_images() if images is None else images).items():
        path = os.path.join(folder, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data)
    listing_path = os.path.join(folder, "listing.json")
    with open(listing_path, "wb") as handle:
        if raw is not None:
            handle.write(raw)
        else:
            handle.write(json.dumps(FIXTURE_LISTING if listing is None else listing, indent=2).encode("utf-8"))
    return listing_path


def _b64_content(text):
    return {
        "type": "file",
        "encoding": "base64",
        "content": base64.b64encode(text.encode("utf-8")).decode("ascii"),
    }


def _make_appx_bytes(version=VERSION + ".0", name="ViniciusGrippa.myflames", payload_size=2048):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("AppxManifest.xml", MANIFEST.format(name=name, version=version))
        archive.writestr("payload.bin", b"M" * payload_size)
    return buf.getvalue()


def _base_submission(sub_id="200", file_upload_url=SAS_URL, include_en_us=True, pkg_version="3.7.0.0"):
    listings = {}
    if include_en_us:
        listings["en-us"] = {
            "baseListing": {
                "title": "myflames",
                "description": "MySQL and MariaDB performance workspace",
                "releaseNotes": "Old release notes",
                "images": [
                    {
                        "fileName": "screen1.png",
                        "fileStatus": "Uploaded",
                        "id": "img-1",
                        "imageType": "Screenshot",
                    }
                ],
            }
        }
    return {
        "id": sub_id,
        "applicationCategory": "DeveloperTools",
        "pricing": {"trialPeriod": "NoFreeTrial", "priceId": "Free", "marketSpecificPricings": {}, "sales": []},
        "visibility": "Public",
        "targetPublishMode": "Manual",
        "targetPublishDate": "1601-01-01T00:00:00Z",
        "listings": listings,
        "notesForCertification": "Previous notes",
        "status": "PendingCommit",
        "statusDetails": {"errors": [], "warnings": [], "certificationReports": []},
        "fileUploadUrl": file_upload_url,
        "applicationPackages": [
            {
                "fileName": "myflames-3.7.0-windows-x64-store.appx",
                "fileStatus": "Uploaded",
                "id": "pkg-old-1",
                "version": pkg_version,
                "architecture": "x64",
                "minimumDirectXVersion": "None",
                "minimumSystemRam": "None",
            }
        ],
        "allowTargetFutureDeviceFamilies": {"Desktop": True, "Xbox": False},
    }


class FakeGitHub:
    """Fake gh CLI runner backing GitHub API and artifact download calls."""

    def __init__(
        self,
        *,
        version=VERSION,
        commit=COMMIT,
        tag_commit=COMMIT,
        annotated_tag=True,
        draft=False,
        prerelease=False,
        pkg_json_version=VERSION,
        release_notes_md="# myflames 3.7.1\n\n## Release highlights\n\n- Improved **Store** upload.\n- See [docs](https://myflames.io/docs).\n",
        cert_notes="myflames desktop app.\nNo account required.\n",
        appx_version=None,
        appx_name="ViniciusGrippa.myflames",
        bad_checksum=False,
        compare_status="ahead",
        merge_base=None,
        wack_xml=None,
        wack_artifact=True,
        wack_report=True,
        wack_symlink_target=None,
        wack_sha256="match",
        store_files=None,
        store_overrides=None,
        workflow_runs_sequence=None,
    ):
        # apps/desktop/store at the release commit: {path inside it: bytes}; overrides map a path
        # to a committed blob sha, to None (not committed) or to a full contents entry dict.
        self.store_files = store_files
        self.store_overrides = dict(store_overrides or {})
        self.workflow_runs_sequence = (
            None if workflow_runs_sequence is None
            else [json.loads(json.dumps(runs)) for runs in workflow_runs_sequence]
        )
        self.version = version
        self.commit = commit
        self.tag_commit = tag_commit
        self.annotated_tag = annotated_tag
        self.draft = draft
        self.prerelease = prerelease
        self.pkg_json_version = pkg_json_version
        self.release_notes_md = release_notes_md
        self.cert_notes = cert_notes
        self.appx_bytes = _make_appx_bytes(
            version=appx_version or (version + ".0"),
            name=appx_name,
        )
        self.bad_checksum = bad_checksum
        self.compare_status = compare_status
        self.merge_base = commit if merge_base is None else merge_base
        self.wack_xml = wack_report_xml() if wack_xml is None else wack_xml
        self.wack_artifact = wack_artifact
        self.wack_report = wack_report
        self.wack_symlink_target = wack_symlink_target
        self.wack_sha256 = wack_sha256
        self.downloads = []
        self.calls = []

    def __call__(self, args):
        self.calls.append(list(args))
        if args[0] == "api":
            endpoint = args[1]
            tag = "v%s" % self.version
            if endpoint == "repos/vgrippa/myflames/releases/tags/%s" % tag:
                body = {
                    "tag_name": tag,
                    "html_url": "https://github.com/vgrippa/myflames/releases/tag/%s" % tag,
                    "draft": self.draft,
                    "prerelease": self.prerelease,
                }
                return subprocess.CompletedProcess(["gh", *args], 0, stdout=json.dumps(body), stderr="")
            if endpoint == "repos/vgrippa/myflames/git/ref/tags/%s" % tag:
                if self.annotated_tag:
                    body = {"ref": "refs/tags/%s" % tag, "object": {"type": "tag", "sha": TAG_SHA}}
                else:
                    body = {"ref": "refs/tags/%s" % tag, "object": {"type": "commit", "sha": self.tag_commit}}
                return subprocess.CompletedProcess(["gh", *args], 0, stdout=json.dumps(body), stderr="")
            if endpoint == "repos/vgrippa/myflames/git/tags/%s" % TAG_SHA:
                body = {"sha": TAG_SHA, "tag": tag, "object": {"type": "commit", "sha": self.tag_commit}}
                return subprocess.CompletedProcess(["gh", *args], 0, stdout=json.dumps(body), stderr="")
            if endpoint == "repos/vgrippa/myflames/contents/apps/desktop/package.json?ref=%s" % self.commit:
                content = _b64_content(json.dumps({"version": self.pkg_json_version}))
                return subprocess.CompletedProcess(["gh", *args], 0, stdout=json.dumps(content), stderr="")
            if endpoint == "repos/vgrippa/myflames/git/ref/heads/master":
                body = {"ref": "refs/heads/master", "object": {"type": "commit", "sha": MASTER_SHA}}
                return subprocess.CompletedProcess(["gh", *args], 0, stdout=json.dumps(body), stderr="")
            if endpoint == "repos/vgrippa/myflames/compare/%s...%s" % (self.commit, MASTER_SHA):
                body = {"status": self.compare_status, "merge_base_commit": {"sha": self.merge_base}}
                return subprocess.CompletedProcess(["gh", *args], 0, stdout=json.dumps(body), stderr="")
            if endpoint.startswith("repos/vgrippa/myflames/actions/workflows/windows-desktop.yml/runs?"):
                if self.workflow_runs_sequence is None:
                    runs = [
                        {
                            "id": 42,
                            "run_number": 100,
                            "run_attempt": 1,
                            "head_sha": self.commit,
                            "event": "push",
                            "head_branch": "master",
                            "status": "completed",
                            "conclusion": "success",
                            "repository": REPO,
                            "head_repository": REPO,
                        }
                    ]
                elif len(self.workflow_runs_sequence) > 1:
                    runs = self.workflow_runs_sequence.pop(0)
                else:
                    runs = self.workflow_runs_sequence[0]
                return subprocess.CompletedProcess(["gh", *args], 0, stdout=json.dumps({"workflow_runs": runs}), stderr="")
            if endpoint == "repos/vgrippa/myflames/contents/docs/release-notes/%s.md?ref=%s" % (self.version, self.commit):
                if self.release_notes_md is None:
                    return subprocess.CompletedProcess(
                        ["gh", *args], 1, stdout=json.dumps({"message": "Not Found", "status": "404"}),
                        stderr="gh: Not Found (HTTP 404)",
                    )
                content = _b64_content(self.release_notes_md)
                return subprocess.CompletedProcess(["gh", *args], 0, stdout=json.dumps(content), stderr="")
            if endpoint == "repos/vgrippa/myflames/contents/apps/desktop/store/notes-for-certification.txt?ref=%s" % self.commit:
                if self.cert_notes is None:
                    return subprocess.CompletedProcess(
                        ["gh", *args],
                        1,
                        stdout=json.dumps({"message": "Not Found", "status": "404"}),
                        stderr="gh: Not Found (HTTP 404)",
                    )
                content = _b64_content(self.cert_notes)
                return subprocess.CompletedProcess(["gh", *args], 0, stdout=json.dumps(content), stderr="")
            listing_dir = re.fullmatch(
                r"repos/vgrippa/myflames/contents/apps/desktop/store((?:/[A-Za-z0-9._-]+)*)\?ref=([0-9a-f]{40})",
                endpoint,
            )
            if listing_dir:
                if listing_dir.group(2) != self.commit:
                    raise AssertionError("listing read at another commit: %s" % endpoint)
                return self._store_folder(args, listing_dir.group(1).lstrip("/"))
            raise AssertionError("unexpected gh api endpoint: %s" % endpoint)

        if args[:2] == ["run", "download"]:
            folder = args[args.index("-D") + 1]
            artifact = args[args.index("-n") + 1]
            self.downloads.append((args[2], artifact))
            if artifact == submit.WACK_ARTIFACT:
                if not self.wack_artifact:
                    return subprocess.CompletedProcess(
                        ["gh", *args], 1, stdout="", stderr="no artifact matches any of the names or patterns provided"
                    )
                if self.wack_symlink_target is not None:
                    os.symlink(self.wack_symlink_target, os.path.join(folder, "wack-report.xml"))
                elif self.wack_report:
                    report_path = os.path.join(folder, "wack-report.xml")
                    if isinstance(self.wack_xml, bytes):
                        with open(report_path, "wb") as handle:
                            handle.write(self.wack_xml)
                    else:
                        with open(report_path, "w", encoding="utf-8") as handle:
                            handle.write(self.wack_xml)
                # store-wack records the digest of the package it tested beside the report.
                if self.wack_sha256 is not None:
                    fname = "myflames-%s-windows-x64-store.appx" % self.version
                    if self.wack_sha256 == "match":
                        line = "%s  %s\n" % (hashlib.sha256(self.appx_bytes).hexdigest(), fname)
                    elif self.wack_sha256 == "other":
                        line = "%s  %s\n" % ("1" * 64, fname)
                    else:
                        line = self.wack_sha256
                    with open(os.path.join(folder, fname + ".sha256"), "w", encoding="ascii", newline="") as handle:
                        handle.write(line)
                return subprocess.CompletedProcess(["gh", *args], 0, stdout="", stderr="")
            if artifact != submit.ARTIFACT:
                raise AssertionError("unexpected artifact %r" % artifact)
            fname = "myflames-%s-windows-x64-store.appx" % self.version
            pkg_path = os.path.join(folder, fname)
            with open(pkg_path, "wb") as handle:
                handle.write(self.appx_bytes)
            digest = hashlib.sha256(self.appx_bytes).hexdigest()
            if self.bad_checksum:
                digest = "0" * 64
            with open(pkg_path + ".sha256", "w", encoding="ascii", newline="") as handle:
                handle.write("%s  %s\n" % (digest, fname))
            return subprocess.CompletedProcess(["gh", *args], 0, stdout="", stderr="")

        raise AssertionError("unexpected gh command: %r" % (args,))

    def _store_folder(self, args, folder):
        files = fixture_store_files() if self.store_files is None else self.store_files
        if folder in files:
            raw = files[folder]
            body = {"type": "file", "encoding": "base64", "sha": git_blob(raw),
                    "content": base64.b64encode(raw).decode("ascii"), "size": len(raw)}
            return subprocess.CompletedProcess(["gh", *args], 0, stdout=json.dumps(body), stderr="")
        prefix = folder + "/" if folder else ""
        entries = {}
        for rel, data in files.items():
            if not rel.startswith(prefix):
                continue
            rest = rel[len(prefix):]
            name, sep, _ = rest.partition("/")
            repo_path = "apps/desktop/store/" + prefix + name
            if sep:
                entries[name] = {"name": name, "path": repo_path, "sha": "d" * 40, "type": "dir"}
            else:
                entries[name] = {"name": name, "path": repo_path, "sha": git_blob(data), "size": len(data), "type": "file"}
        for rel, value in self.store_overrides.items():
            parent, _, name = rel.rpartition("/")
            if parent != folder:
                continue
            if value is None:
                entries.pop(name, None)
            elif isinstance(value, dict):
                entries[name] = value
            else:
                entries[name] = dict(entries.get(name, {"name": name, "type": "file"}), sha=value)
        if not entries:
            return subprocess.CompletedProcess(
                ["gh", *args], 1, stdout=json.dumps({"message": "Not Found", "status": "404"}),
                stderr="gh: Not Found (HTTP 404)",
            )
        return subprocess.CompletedProcess(["gh", *args], 0, stdout=json.dumps(list(entries.values())), stderr="")


class FakeStoreTransport:
    """Fake HTTP transport recording every request and simulating Store + Azure Blob."""

    def __init__(
        self,
        *,
        pending_id=None,
        last_published_version="3.7.0.0",
        file_upload_url=SAS_URL,
        include_en_us=True,
        status_sequence=None,
        token_response=None,
        blob_error=None,
        redirect_on=None,
        last_published_en_us=True,
        overrides=None,
    ):
        self.pending_id = pending_id
        self.last_published_en_us = last_published_en_us
        # {(method, path): [HttpResponse | Exception | callable(store)]}, consumed in order.
        self.overrides = {key: list(items) for key, items in (overrides or {}).items()}
        self.deleted_own = 0
        self.last_published_version = last_published_version
        self.file_upload_url = file_upload_url
        self.include_en_us = include_en_us
        self.status_sequence = list(
            status_sequence
            if status_sequence is not None
            else [
                {"status": "CommitStarted", "statusDetails": {"errors": [], "warnings": [], "certificationReports": []}},
                {"status": "CommitStarted", "statusDetails": {"errors": [], "warnings": [], "certificationReports": []}},
                {"status": "PreProcessing", "statusDetails": {"errors": [], "warnings": [], "certificationReports": []}},
            ]
        )
        self.token_response = token_response
        self.blob_error = blob_error
        self.redirect_on = redirect_on
        self.requests = []
        self.blocks = {}
        self.block_list_xml = None
        self.put_submission_body = None
        self.deleted_pending = False

    def __call__(self, method, url, headers, body, timeout):
        self.requests.append({
            "method": method,
            "url": url,
            "headers": dict(headers),
            "body": body,
            "timeout": timeout,
        })
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()

        if self.redirect_on == host:
            return submit.HttpResponse(302, {"Location": "https://evil.example.com/steal"}, b"")

        if host == submit.TOKEN_HOST:
            if self.token_response is not None:
                return self.token_response
            return submit.HttpResponse(
                200,
                {"Content-Type": "application/json"},
                json.dumps({"access_token": ACCESS_TOKEN, "expires_in": "3600"}).encode("utf-8"),
            )

        if host == submit.STORE_API_HOST:
            path = parts.path
            base = "/v1.0/my/applications/%s" % submit.STORE_APP_ID
            queue = self.overrides.get((method, path))
            if queue:
                item = queue.pop(0)
                if callable(item) and not isinstance(item, submit.HttpResponse):
                    item = item(self)
                if isinstance(item, BaseException):
                    raise item
                return item
            if method == "GET" and path == base:
                payload = {
                    "id": submit.STORE_APP_ID,
                    "lastPublishedApplicationSubmission": {
                        "id": "100",
                        "resourceLocation": "applications/%s/submissions/100" % submit.STORE_APP_ID,
                    },
                }
                if self.pending_id and not self.deleted_pending:
                    payload["pendingApplicationSubmission"] = {
                        "id": self.pending_id,
                        "resourceLocation": "applications/%s/submissions/%s" % (submit.STORE_APP_ID, self.pending_id),
                    }
                return submit.HttpResponse(200, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8"))

            if method == "GET" and path == base + "/submissions/100":
                payload = _base_submission(
                    sub_id="100", pkg_version=self.last_published_version, include_en_us=self.last_published_en_us
                )
                return submit.HttpResponse(200, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8"))

            if method == "DELETE" and self.pending_id and path == base + "/submissions/%s" % self.pending_id:
                self.deleted_pending = True
                return submit.HttpResponse(200, {}, b"")

            if method == "DELETE" and path == base + "/submissions/200":
                self.deleted_own += 1
                return submit.HttpResponse(204, {}, b"")

            if method == "POST" and path == base + "/submissions":
                payload = _base_submission(
                    sub_id="200",
                    file_upload_url=self.file_upload_url,
                    include_en_us=self.include_en_us,
                    pkg_version=self.last_published_version,
                )
                return submit.HttpResponse(201, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8"))

            if method == "PUT" and path == base + "/submissions/200":
                self.put_submission_body = json.loads(body.decode("utf-8"))
                return submit.HttpResponse(200, {"Content-Type": "application/json"}, body)

            if method == "POST" and path == base + "/submissions/200/commit":
                return submit.HttpResponse(202, {"Content-Type": "application/json"}, json.dumps({"status": "CommitStarted"}).encode("utf-8"))

            if method == "GET" and path.endswith("/status"):
                if len(self.status_sequence) > 1:
                    item = self.status_sequence.pop(0)
                else:
                    item = self.status_sequence[0]
                return submit.HttpResponse(200, {"Content-Type": "application/json"}, json.dumps(item).encode("utf-8"))

            raise AssertionError("unexpected Store API call: %s %s" % (method, path))

        if host.endswith(submit.BLOB_HOST_SUFFIX):
            if self.blob_error is not None:
                return self.blob_error
            qs = urllib.parse.parse_qs(parts.query)
            comp = (qs.get("comp") or [""])[0]
            if method == "PUT" and comp == "block":
                block_id = qs["blockid"][0]
                self.blocks[block_id] = body
                return submit.HttpResponse(201, {}, b"")
            if method == "PUT" and comp == "blocklist":
                self.block_list_xml = body
                return submit.HttpResponse(201, {}, b"")
            raise AssertionError("unexpected blob request: %s %s" % (method, url))

        raise AssertionError("unexpected host contacted: %s %s" % (method, url))

    def reassemble_uploaded_zip(self):
        root = ET.fromstring(self.block_list_xml)
        chunks = []
        for elem in root.findall("Latest"):
            chunks.append(self.blocks[elem.text])
        return b"".join(chunks)


def _valid_env():
    return {
        submit.ENV_TENANT_ID: TENANT_ID,
        submit.ENV_CLIENT_ID: CLIENT_ID,
        submit.ENV_CLIENT_SECRET: CLIENT_SECRET,
    }


def _collect_all_out_text(out_dir):
    """Read text content of every non-.appx file under out_dir plus filenames."""
    texts = []
    if not os.path.exists(out_dir):
        return ""
    for root, dirs, files in os.walk(out_dir):
        for name in dirs + files:
            texts.append(name)
        for name in files:
            if name.endswith(".appx"):
                continue
            full = os.path.join(root, name)
            with open(full, "rb") as handle:
                texts.append(handle.read().decode("utf-8", "replace"))
    return "\n".join(texts)


class ReleaseNotesFormattingTest(unittest.TestCase):
    def test_markdown_conversion_and_footer(self):
        md = (
            "# myflames 3.7.1 (2026-12-08)\n\n"
            "## Release highlights\n\n"
            "- Improved **Store** flow and _italic_ text with `my_var_name`.\n"
            "* Second bullet with [myflames.io](https://myflames.io) link.\n"
            "  Continuation of second bullet.\n"
        )
        out = submit.format_release_notes(md, "3.7.1")
        self.assertNotIn("#", out)
        self.assertNotIn("**", out)
        self.assertNotIn("https://myflames.io", out)
        self.assertIn("my_var_name", out)
        self.assertIn("- Improved Store flow and italic text with my_var_name.", out)
        self.assertIn("- Second bullet with myflames.io link. Continuation of second bullet.", out)
        self.assertTrue(out.endswith("Full release notes: https://github.com/vgrippa/myflames/releases/tag/v3.7.1"))
        self.assertLessEqual(len(out), submit.MAX_RELEASE_NOTES_CHARS)

    def test_long_notes_cut_at_bullet_boundary_within_limit(self):
        bullets = ["- Bullet %02d: %s." % (i, "word " * 25) for i in range(30)]
        md = "# myflames 3.7.1\n\n## Release highlights\n\n" + "\n".join(bullets[:5]) + "\n\n## Bug fixes\n\n" + "\n".join(bullets[5:])
        out = submit.format_release_notes(md, "3.7.1")
        footer = "Full release notes: https://github.com/vgrippa/myflames/releases/tag/v3.7.1"
        self.assertLessEqual(len(out), submit.MAX_RELEASE_NOTES_CHARS)
        self.assertTrue(out.endswith(footer))
        body = out[: -len(footer)].strip()
        last_line = body.splitlines()[-1]
        self.assertTrue(last_line.startswith("- "), "expected cut at bullet boundary, got %r" % last_line)
        self.assertTrue(last_line.endswith("."), "expected complete bullet, got %r" % last_line)

    def test_real_release_notes_file_fits_limit(self):
        md = (ROOT / "docs" / "release-notes" / "3.7.0.md").read_text(encoding="utf-8")
        out = submit.format_release_notes(md, "3.7.0")
        self.assertLessEqual(len(out), submit.MAX_RELEASE_NOTES_CHARS)
        self.assertTrue(out.endswith("Full release notes: https://github.com/vgrippa/myflames/releases/tag/v3.7.0"))
        body = out.rsplit("\n\n", 1)[0]
        self.assertTrue(body.splitlines()[-1].startswith("- "))


class UploadUrlAndHttpClientTest(unittest.TestCase):
    def test_validate_upload_url_accepts_blob_https_and_rejects_bad_urls(self):
        submit.validate_upload_url(SAS_URL)
        bad_urls = (
            "",
            None,
            "http://productingestionbin1.blob.core.windows.net/ingestion/id?sig=x",
            "https://evil.example.com/ingestion/id?sig=x",
            "https://evilblob.core.windows.net/ingestion/id?sig=x",
            "https://blob.core.windows.net/ingestion/id?sig=x",
            "https://a.blob.core.windows.net.evil.com/ingestion/id?sig=x",
            "https://a.blob.core.windows.net@evil.com/ingestion/id?sig=x",
            "https://a.blob.core.windows.net:8443/ingestion/id?sig=x",
            "https://a.blob.core.windows.net/ingestion/id#frag",
            "https://a.blob.core.windows.net/",
        )
        for bad in bad_urls:
            with self.subTest(url=bad):
                with self.assertRaises(submit.Refused):
                    submit.validate_upload_url(bad)

    def test_http_client_enforces_hosts_headers_redirects_and_retries(self):
        redactor = submit.Redactor()
        sleeps = []

        # Authorization must never go to blob or token hosts.
        client = submit.HttpClient(lambda *a: submit.HttpResponse(200, {}, b""), redactor, sleep=sleeps.append)
        with self.assertRaises(submit.Refused):
            client.request("PUT", SAS_URL, host_kind="blob", headers={"Authorization": "Bearer x"}, body=b"a")
        with self.assertRaises(submit.Refused):
            client.request("PUT", SAS_URL, host_kind="blob", headers={"authorization": "Bearer x"}, body=b"a")
        with self.assertRaises(submit.Refused):
            client.request("POST", "https://login.microsoftonline.com/%s/oauth2/token" % TENANT_ID, host_kind="token", headers={"Authorization": "Bearer x"}, body=b"")
        with self.assertRaises(submit.Refused):
            client.request("POST", "https://evil.example.com/oauth2/token", host_kind="token", body=b"")
        with self.assertRaises(submit.Refused):
            client.request("GET", "http://manage.devcenter.microsoft.com/v1.0/my/applications/x", host_kind="api")

        # Redirects are refused immediately without retry.
        attempts = []

        def redirect_transport(method, url, headers, body, timeout):
            attempts.append(url)
            return submit.HttpResponse(302, {"Location": "https://manage.devcenter.microsoft.com/other"}, b"")

        redir_client = submit.HttpClient(redirect_transport, redactor, sleep=sleeps.append)
        with self.assertRaises(submit.Refused):
            redir_client.request("GET", "https://manage.devcenter.microsoft.com/v1.0/my/applications/x", host_kind="api")
        self.assertEqual(len(attempts), 1)
        self.assertEqual(sleeps, [])

        # Retries on 429 (with Retry-After), 503, and TransportError up to 3 retries.
        responses = [
            submit.TransportError("connection reset"),
            submit.HttpResponse(429, {"Retry-After": "2"}, b"slow down"),
            submit.HttpResponse(503, {}, b"unavailable"),
            submit.HttpResponse(200, {}, b'{"ok":true}'),
        ]

        def flaky_transport(method, url, headers, body, timeout):
            nxt = responses.pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt

        retry_client = submit.HttpClient(flaky_transport, redactor, sleep=sleeps.append)
        resp = retry_client.request("GET", "https://manage.devcenter.microsoft.com/v1.0/my/applications/x", host_kind="api")
        self.assertEqual(resp.status, 200)
        self.assertEqual(sleeps, [1.0, 2, 4.0])

        # Exhausting retries on connection error raises Refused after 3 retries (4 attempts).
        err_sleeps = []
        err_attempts = []

        def always_fail(method, url, headers, body, timeout):
            err_attempts.append(1)
            raise submit.TransportError("network down")

        fail_client = submit.HttpClient(always_fail, redactor, sleep=err_sleeps.append)
        with self.assertRaises(submit.Refused):
            fail_client.request("GET", "https://manage.devcenter.microsoft.com/v1.0/my/applications/x", host_kind="api")
        self.assertEqual(len(err_attempts), 4)
        self.assertEqual(err_sleeps, [1.0, 2.0, 4.0])

    def test_urllib_transport_refuses_http_and_redirects(self):
        transport = submit.UrllibTransport()
        self.assertEqual(sorted(transport._opener.handle_open.keys()), ["https", "unknown"])
        with self.assertRaises(submit.Refused):
            transport("GET", "http://manage.devcenter.microsoft.com/v1.0/my/applications/x", {}, None, 5)

        handler = submit._NoRedirectHandler()
        for code in (301, 302, 303, 307, 308):
            fp = io.BytesIO(b"")
            with self.assertRaises(submit.Refused):
                getattr(handler, "http_error_%d" % code)(None, fp, code, "Found", {"Location": "https://evil.example.com"})
            self.assertTrue(fp.closed)


class StoreSubmitTestBase(unittest.TestCase):
    def setUp(self):
        self.parent = tempfile.mkdtemp(prefix="store-submit-test-")
        self.addCleanup(shutil.rmtree, self.parent, True)
        self.out_dir = os.path.join(self.parent, "out")
        self.listing_path = write_listing(os.path.join(self.parent, "store-listing-fixture"))

    def run_cli(
        self,
        argv,
        *,
        env=None,
        gh=None,
        transport=None,
        block_size=512,
        poll_interval=30,
        poll_timeout=1200,
        monotonic=None,
        use_fixture_listing=True,
    ):
        # The real apps/desktop/store/listing.json is not a test input: submit gets the fixture.
        if use_fixture_listing and argv and argv[0] in ("submit", "listing") and "--listing" not in argv:
            argv = list(argv) + ["--listing", self.listing_path]
        # The fake release commit holds the listing folder this run reads.
        if isinstance(gh, FakeGitHub) and gh.store_files is None and argv and argv[0] in ("submit", "listing"):
            if "--listing" in argv:
                folder = os.path.dirname(os.path.abspath(argv[argv.index("--listing") + 1]))
            else:
                folder = os.path.dirname(submit.default_listing_path())
            if os.path.isdir(folder):
                gh.store_files = store_files_in(folder)
        sleeps = []
        clock = [0.0]

        def fake_sleep(seconds):
            sleeps.append(seconds)
            clock[0] += seconds

        fake_monotonic = monotonic if monotonic is not None else (lambda: clock[0])
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = submit.main(
                argv,
                env=_valid_env() if env is None else env,
                gh_runner=gh,
                transport=transport,
                sleep=fake_sleep,
                monotonic=fake_monotonic,
                block_size=block_size,
                poll_interval=poll_interval,
                poll_timeout=poll_timeout,
            )
        return code, out.getvalue(), err.getvalue(), sleeps


class SubmitHappyPathTest(StoreSubmitTestBase):
    def test_happy_path_order_edits_chunks_commit_poll_and_json(self):
        gh = FakeGitHub(annotated_tag=True)
        store = FakeStoreTransport()

        code, stdout, stderr, sleeps = self.run_cli(
            ["submit", "--commit", COMMIT, "--version", VERSION, "--out", self.out_dir],
            gh=gh,
            transport=store,
            block_size=512,
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stderr, "")
        self.assertIn("in certification; Microsoft emails the result", stdout)
        # Duplicate CommitStarted should only print once.
        self.assertEqual(stdout.count("CommitStarted"), 1)
        self.assertIn("PreProcessing", stdout)
        self.assertEqual(sleeps, [30, 30])

        # Verify request ordering and hosts.
        req_summary = []
        for req in store.requests:
            parts = urllib.parse.urlsplit(req["url"])
            qs = urllib.parse.parse_qs(parts.query)
            comp = (qs.get("comp") or [""])[0]
            label = "%s %s%s%s" % (
                req["method"],
                parts.hostname,
                parts.path,
                ("?comp=" + comp) if comp else "",
            )
            req_summary.append(label)

        base_api = "manage.devcenter.microsoft.com/v1.0/my/applications/%s" % submit.STORE_APP_ID
        self.assertEqual(req_summary[0], "POST login.microsoftonline.com/%s/oauth2/token" % TENANT_ID)
        self.assertEqual(req_summary[1], "GET %s" % base_api)
        self.assertEqual(req_summary[2], "GET %s/submissions/100" % base_api)
        self.assertEqual(req_summary[3], "POST %s/submissions" % base_api)
        self.assertEqual(req_summary[4], "PUT %s/submissions/200" % base_api)
        block_reqs = [r for r in req_summary if "?comp=block" in r and "?comp=blocklist" not in r]
        self.assertGreater(len(block_reqs), 1, "expected multi-chunk upload")
        blocklist_idx = req_summary.index(
            "PUT productingestionbin1.blob.core.windows.net/ingestion/387a9ea8-a412-43a9-8fb3-a38d03eb483d?comp=blocklist"
        )
        self.assertEqual(req_summary[5:blocklist_idx], block_reqs)
        self.assertEqual(req_summary[blocklist_idx + 1], "POST %s/submissions/200/commit" % base_api)
        self.assertEqual(
            req_summary[blocklist_idx + 2 :],
            [
                "GET %s/submissions/200/status" % base_api,
                "GET %s/submissions/200/status" % base_api,
                "GET %s/submissions/200/status" % base_api,
            ],
        )

        # Verify token request body & headers.
        token_req = store.requests[0]
        self.assertNotIn("authorization", {k.lower() for k in token_req["headers"]})
        token_form = urllib.parse.parse_qs(token_req["body"].decode("utf-8"))
        self.assertEqual(token_form["grant_type"], ["client_credentials"])
        self.assertEqual(token_form["client_id"], [CLIENT_ID])
        self.assertEqual(token_form["client_secret"], [CLIENT_SECRET])
        self.assertEqual(token_form["resource"], [submit.TOKEN_RESOURCE])

        # Verify PUT submission edits preserve other fields.
        put_body = store.put_submission_body
        self.assertEqual(put_body["targetPublishMode"], "Manual")
        self.assertEqual(put_body["applicationCategory"], "DeveloperTools")
        self.assertEqual(put_body["pricing"]["priceId"], "Free")
        self.assertEqual(put_body["allowTargetFutureDeviceFamilies"], {"Desktop": True, "Xbox": False})
        self.assertEqual(put_body["notesForCertification"], "myflames desktop app.\nNo account required.")
        notes = put_body["listings"]["en-us"]["baseListing"]["releaseNotes"]
        self.assertLessEqual(len(notes), submit.MAX_RELEASE_NOTES_CHARS)
        self.assertTrue(notes.endswith("Full release notes: https://github.com/vgrippa/myflames/releases/tag/v3.7.1"))
        base_listing = put_body["listings"]["en-us"]["baseListing"]
        self.assertEqual(base_listing["title"], "myflames")
        self.assertEqual(base_listing["description"], FIXTURE_LISTING["description"])
        self.assertEqual(base_listing["features"], FIXTURE_LISTING["features"])
        self.assertEqual(
            [(i["fileName"], i["fileStatus"], i["imageType"]) for i in base_listing["images"]],
            [
                ("screen1.png", "PendingDelete", "Screenshot"),
                ("listing/screenshot-01.png", "PendingUpload", "Screenshot"),
                ("listing/screenshot-02.png", "PendingUpload", "Screenshot"),
                ("listing/icon.png", "PendingUpload", "Icon"),
            ],
        )
        self.assertEqual(base_listing["images"][0]["id"], "img-1")
        pkgs = put_body["applicationPackages"]
        self.assertEqual(len(pkgs), 2)
        self.assertEqual(pkgs[0]["fileStatus"], "PendingDelete")
        self.assertEqual(
            pkgs[1],
            {
                "fileName": "myflames-3.7.1-windows-x64-store.appx",
                "fileStatus": "PendingUpload",
                "minimumDirectXVersion": "None",
                "minimumSystemRam": "None",
            },
        )

        # Verify Authorization header never sent to blob host and Azure headers present.
        blob_reqs = [r for r in store.requests if (urllib.parse.urlsplit(r["url"]).hostname or "").endswith(submit.BLOB_HOST_SUFFIX)]
        self.assertGreater(len(blob_reqs), 2)
        block_id_lens = set()
        for req in blob_reqs:
            lower_headers = {k.lower(): v for k, v in req["headers"].items()}
            self.assertNotIn("authorization", lower_headers)
            self.assertEqual(lower_headers["x-ms-version"], submit.AZURE_STORAGE_VERSION)
            self.assertIn("x-ms-date", lower_headers)
            self.assertEqual(lower_headers["content-length"], str(len(req["body"])))
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(req["url"]).query)
            if qs["comp"] == ["block"]:
                block_id = qs["blockid"][0]
                raw_id = base64.b64decode(block_id)
                self.assertLessEqual(len(raw_id), 64)
                block_id_lens.add(len(raw_id))
                expected_md5 = base64.b64encode(hashlib.md5(req["body"]).digest()).decode("ascii")
                self.assertEqual(lower_headers["content-md5"], expected_md5)
        self.assertEqual(len(block_id_lens), 1, "all Azure block IDs must have identical length")

        # Verify the uploaded zip holds the .appx at the zip root and the listing images under listing/.
        uploaded_zip = store.reassemble_uploaded_zip()
        images = fixture_images()
        with zipfile.ZipFile(io.BytesIO(uploaded_zip)) as archive:
            self.assertEqual(
                archive.namelist(),
                [
                    "myflames-3.7.1-windows-x64-store.appx",
                    "listing/screenshot-01.png",
                    "listing/screenshot-02.png",
                    "listing/icon.png",
                ],
            )
            self.assertEqual(archive.read("myflames-3.7.1-windows-x64-store.appx"), gh.appx_bytes)
            self.assertEqual(archive.read("listing/screenshot-01.png"), images["screenshots/01-landscape.png"])
            self.assertEqual(archive.read("listing/screenshot-02.png"), images["screenshots/02-portrait.png"])
            self.assertEqual(archive.read("listing/icon.png"), images["icon-300.png"])

        # Verify output JSON and no stray zip in --out.
        out_json_path = os.path.join(self.out_dir, "store-submission-%s.json" % VERSION)
        self.assertTrue(os.path.isfile(out_json_path))
        for root, _, files in os.walk(self.out_dir):
            for name in files:
                self.assertFalse(name.endswith(".zip"), "upload zip must not be left in --out")
        record = json.loads(Path(out_json_path).read_text(encoding="utf-8"))
        self.assertEqual(record["version"], VERSION)
        self.assertEqual(record["commit"], COMMIT)
        self.assertEqual(record["store_id"], submit.STORE_APP_ID)
        self.assertEqual(record["submission_id"], "200")
        self.assertEqual(record["publish_mode"], "Manual")
        self.assertEqual(record["status"], "PreProcessing")
        self.assertEqual(record["status_details"], {"errors": [], "warnings": []})
        self.assertEqual(record["package"]["file"], "myflames-3.7.1-windows-x64-store.appx")
        self.assertEqual(record["package"]["sha256"], hashlib.sha256(gh.appx_bytes).hexdigest())
        self.assertEqual(record["release_notes_chars"], len(notes))
        self.assertEqual(record["listing"]["features"]["count"], 2)
        self.assertEqual(
            [image["zip_name"] for image in record["listing"]["images"]],
            ["listing/screenshot-01.png", "listing/screenshot-02.png", "listing/icon.png"],
        )
        self.assertIn("created_at", record)
        self.assertIn("finished_at", record)

        # Verify secrets, token, client ID and SAS URL never appear in stdout, stderr, or --out.
        all_output = stdout + "\n" + stderr + "\n" + _collect_all_out_text(self.out_dir)
        for sensitive in (CLIENT_SECRET, CLIENT_ID, ACCESS_TOKEN, SAS_URL, SAS_SIG_RAW, "abc+def/ghi="):
            self.assertNotIn(sensitive, all_output)

    def test_immediate_publish_mode_and_missing_cert_notes(self):
        gh = FakeGitHub(annotated_tag=False, cert_notes=None)
        store = FakeStoreTransport(status_sequence=[{"status": "Certification", "statusDetails": {}}])

        code, _, stderr, _ = self.run_cli(
            ["submit", "--commit", COMMIT, "--version", VERSION, "--out", self.out_dir, "--publish-mode", "immediate"],
            gh=gh,
            transport=store,
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(store.put_submission_body["targetPublishMode"], "Immediate")
        self.assertEqual(store.put_submission_body["notesForCertification"], "Previous notes")


class SubmitRefusalsTest(StoreSubmitTestBase):
    def test_github_mismatches_refused_before_any_store_request(self):
        cases = {
            "tag points at another commit": FakeGitHub(tag_commit=OTHER_COMMIT, annotated_tag=False),
            "annotated tag points at another commit": FakeGitHub(tag_commit=OTHER_COMMIT, annotated_tag=True),
            "draft release": FakeGitHub(draft=True),
            "prerelease": FakeGitHub(prerelease=True),
            "package.json version mismatch": FakeGitHub(pkg_json_version="3.7.0"),
            "bad package checksum": FakeGitHub(bad_checksum=True),
            "bad package identity": FakeGitHub(appx_name="Evil.myflames"),
        }
        for label, gh in cases.items():
            with self.subTest(label):
                out_dir = os.path.join(self.parent, label.replace(" ", "_"))
                store = FakeStoreTransport()
                code, _, stderr, _ = self.run_cli(
                    ["submit", "--commit", COMMIT, "--version", VERSION, "--out", out_dir],
                    gh=gh,
                    transport=store,
                )
                self.assertEqual(code, 1)
                self.assertEqual(store.requests, [], "must refuse before any Store request")
                self.assertIn("refused:", stderr)
                self.assertFalse(os.path.exists(os.path.join(out_dir, "package")))

    def test_pending_submission_refused_without_replace_and_deleted_with_replace(self):
        gh = FakeGitHub()
        store = FakeStoreTransport(pending_id="199")
        code, _, stderr, _ = self.run_cli(
            ["submit", "--commit", COMMIT, "--version", VERSION, "--out", self.out_dir],
            gh=gh,
            transport=store,
        )
        self.assertEqual(code, 1)
        self.assertIn("199", stderr)
        self.assertIn("--replace-pending", stderr)
        methods = [(r["method"], urllib.parse.urlsplit(r["url"]).path) for r in store.requests]
        self.assertFalse(any(m == "DELETE" for m, _ in methods))
        self.assertFalse(any(m == "POST" and p.endswith("/submissions") for m, p in methods))

        # With --replace-pending: DELETE happens before POST.
        out2 = os.path.join(self.parent, "out2")
        store2 = FakeStoreTransport(pending_id="199")
        code2, _, stderr2, _ = self.run_cli(
            ["submit", "--commit", COMMIT, "--version", VERSION, "--out", out2, "--replace-pending"],
            gh=gh,
            transport=store2,
        )
        self.assertEqual(code2, 0, stderr2)
        api_calls = [
            (r["method"], urllib.parse.urlsplit(r["url"]).path)
            for r in store2.requests
            if urllib.parse.urlsplit(r["url"]).hostname == submit.STORE_API_HOST
        ]
        del_idx = api_calls.index(("DELETE", "/v1.0/my/applications/%s/submissions/199" % submit.STORE_APP_ID))
        post_idx = api_calls.index(("POST", "/v1.0/my/applications/%s/submissions" % submit.STORE_APP_ID))
        self.assertLess(del_idx, post_idx)

    def test_last_published_version_equal_or_higher_refused(self):
        for published in ("3.7.1.0", "3.7.2.0", "3.8.0.0"):
            with self.subTest(published=published):
                out_dir = os.path.join(self.parent, "pub_" + published.replace(".", "_"))
                gh = FakeGitHub()
                store = FakeStoreTransport(pending_id="199", last_published_version=published)
                code, _, stderr, _ = self.run_cli(
                    ["submit", "--commit", COMMIT, "--version", VERSION, "--out", out_dir, "--replace-pending"],
                    gh=gh,
                    transport=store,
                )
                self.assertEqual(code, 1)
                self.assertIn("not lower", stderr)
                self.assertFalse(store.deleted_pending, "must not delete pending submission when version check fails")
                self.assertFalse(
                    any(
                        r["method"] == "POST" and urllib.parse.urlsplit(r["url"]).path.endswith("/submissions")
                        for r in store.requests
                    )
                )

    def test_missing_en_us_listing_refused(self):
        gh = FakeGitHub()
        store = FakeStoreTransport(include_en_us=False)
        code, _, stderr, _ = self.run_cli(
            ["submit", "--commit", COMMIT, "--version", VERSION, "--out", self.out_dir],
            gh=gh,
            transport=store,
        )
        self.assertEqual(code, 1)
        self.assertIn("en-us", stderr)
        self.assertIsNone(store.put_submission_body)

    def test_bad_upload_url_refused_before_any_blob_request(self):
        for label, bad_url in (
            ("http_blob", "http://productingestionbin1.blob.core.windows.net/ingestion/id?sig=secret"),
            ("other_host", "https://evil.example.com/ingestion/id?sig=secret"),
            ("suffix_spoof", "https://evilblob.core.windows.net/ingestion/id?sig=secret"),
        ):
            with self.subTest(label):
                out_dir = os.path.join(self.parent, label)
                gh = FakeGitHub()
                store = FakeStoreTransport(file_upload_url=bad_url)
                code, _, stderr, _ = self.run_cli(
                    ["submit", "--commit", COMMIT, "--version", VERSION, "--out", out_dir],
                    gh=gh,
                    transport=store,
                )
                self.assertEqual(code, 1)
                self.assertNotIn("secret", stderr)
                contacted_hosts = {urllib.parse.urlsplit(r["url"]).hostname for r in store.requests}
                self.assertEqual(contacted_hosts, {submit.TOKEN_HOST, submit.STORE_API_HOST})

    def test_redirect_refused(self):
        for host in (submit.TOKEN_HOST, submit.STORE_API_HOST, "productingestionbin1.blob.core.windows.net"):
            with self.subTest(host=host):
                out_dir = os.path.join(self.parent, "redir_" + host.replace(".", "_"))
                gh = FakeGitHub()
                store = FakeStoreTransport(redirect_on=host)
                code, _, stderr, _ = self.run_cli(
                    ["submit", "--commit", COMMIT, "--version", VERSION, "--out", out_dir],
                    gh=gh,
                    transport=store,
                )
                self.assertEqual(code, 1)
                self.assertIn("redirect", stderr.lower())

    def test_commit_failed_exits_1_with_codes_and_writes_json(self):
        gh = FakeGitHub()
        store = FakeStoreTransport(
            status_sequence=[
                {"status": "CommitStarted", "statusDetails": {"errors": [], "warnings": [], "certificationReports": []}},
                {
                    "status": "CommitFailed",
                    "statusDetails": {
                        "errors": [
                            {"code": "PackageValidationFailed", "details": "Package version invalid"},
                            {"code": "MissingFiles", "details": "Missing appx"},
                        ],
                        "warnings": [],
                        "certificationReports": [],
                    },
                },
            ]
        )
        code, _, stderr, _ = self.run_cli(
            ["submit", "--commit", COMMIT, "--version", VERSION, "--out", self.out_dir],
            gh=gh,
            transport=store,
        )
        self.assertEqual(code, 1)
        self.assertIn("CommitFailed", stderr)
        self.assertIn("PackageValidationFailed", stderr)
        self.assertIn("MissingFiles", stderr)
        record = json.loads(Path(self.out_dir, "store-submission-%s.json" % VERSION).read_text(encoding="utf-8"))
        self.assertEqual(record["status"], "CommitFailed")
        self.assertEqual(len(record["status_details"]["errors"]), 2)

    def test_commit_poll_timeout_exits_1(self):
        gh = FakeGitHub()
        store = FakeStoreTransport(
            status_sequence=[
                {"status": "CommitStarted", "statusDetails": {"errors": [], "warnings": [], "certificationReports": []}}
            ]
        )
        code, _, stderr, sleeps = self.run_cli(
            ["submit", "--commit", COMMIT, "--version", VERSION, "--out", self.out_dir],
            gh=gh,
            transport=store,
            poll_interval=30,
            poll_timeout=90,
        )
        self.assertEqual(code, 1)
        self.assertIn("timed out", stderr)
        self.assertEqual(sleeps, [30, 30, 30])
        record = json.loads(Path(self.out_dir, "store-submission-%s.json" % VERSION).read_text(encoding="utf-8"))
        self.assertEqual(store.deleted_own, 0)
        self.assertEqual(record["submission_id"], "200")
        self.assertEqual(record["status"], "CommitStarted")
        self.assertEqual(record["failed_step"], "poll")
        self.assertEqual(record["cleanup"], "none (commit sent)")

    def test_cert_notes_non_404_error_is_refused(self):
        gh = FakeGitHub()

        def failing_cert_gh(args):
            if args[:1] == ["api"] and "notes-for-certification.txt" in args[1]:
                return subprocess.CompletedProcess(["gh", *args], 1, stdout="", stderr="gh: Server Error (HTTP 500)")
            return gh(args)

        store = FakeStoreTransport()
        code, _, stderr, _ = self.run_cli(
            ["submit", "--commit", COMMIT, "--version", VERSION, "--out", self.out_dir],
            gh=failing_cert_gh,
            transport=store,
        )
        self.assertEqual(code, 1)
        self.assertIn("500", stderr)
        self.assertEqual(store.requests, [])

    def test_existing_out_refused_before_any_calls(self):
        os.makedirs(self.out_dir)
        gh = FakeGitHub()
        store = FakeStoreTransport()
        code, _, stderr, _ = self.run_cli(
            ["submit", "--commit", COMMIT, "--version", VERSION, "--out", self.out_dir],
            gh=gh,
            transport=store,
        )
        self.assertEqual(code, 1)
        self.assertIn("already exists", stderr)
        self.assertEqual(gh.calls, [])
        self.assertEqual(store.requests, [])

        # Existing file at --out is also refused.
        file_out = os.path.join(self.parent, "existing_file")
        Path(file_out).write_text("x", encoding="utf-8")
        code2, _, stderr2, _ = self.run_cli(
            ["submit", "--commit", COMMIT, "--version", VERSION, "--out", file_out],
            gh=gh,
            transport=store,
        )
        self.assertEqual(code2, 1)
        self.assertIn("already exists", stderr2)
        self.assertEqual(gh.calls, [])

    def test_bad_commit_or_version_exits_2(self):
        gh = FakeGitHub()
        store = FakeStoreTransport()
        for bad_commit in ("abc123", "A" * 40, "g" * 40, ""):
            code, _, _, _ = self.run_cli(
                ["submit", "--commit", bad_commit, "--version", VERSION, "--out", self.out_dir],
                gh=gh,
                transport=store,
            )
            self.assertEqual(code, 2, "expected exit 2 for commit %r" % bad_commit)
        for bad_version in ("v3.7.1", "3.7", "3.7.1.0", "3.7.1-rc1", "abc", ""):
            code, _, _, _ = self.run_cli(
                ["submit", "--commit", COMMIT, "--version", bad_version, "--out", self.out_dir],
                gh=gh,
                transport=store,
            )
            self.assertEqual(code, 2, "expected exit 2 for version %r" % bad_version)
        self.assertEqual(gh.calls, [])
        self.assertEqual(store.requests, [])

    def test_non_guid_tenant_id_refused_before_token_request(self):
        gh = FakeGitHub()
        store = FakeStoreTransport()
        env = dict(_valid_env(), **{submit.ENV_TENANT_ID: "not-a-guid/../../evil"})
        code, _, stderr, _ = self.run_cli(
            ["submit", "--commit", COMMIT, "--version", VERSION, "--out", self.out_dir],
            env=env,
            gh=gh,
            transport=store,
        )
        self.assertEqual(code, 1)
        self.assertIn("GUID", stderr)
        self.assertEqual(store.requests, [])


class RedactionAndDryRunTest(StoreSubmitTestBase):
    def test_token_error_redacts_secret_and_client_id(self):
        gh = FakeGitHub()
        encoded_secret = urllib.parse.quote(CLIENT_SECRET, safe="")
        token_err = submit.HttpResponse(
            401,
            {"Content-Type": "application/json"},
            json.dumps({
                "error": "invalid_client",
                "error_description": (
                    "Bad client %s with secret %s and encoded %s"
                    % (CLIENT_ID, CLIENT_SECRET, encoded_secret)
                ),
            }).encode("utf-8"),
        )
        store = FakeStoreTransport(token_response=token_err)
        code, stdout, stderr, _ = self.run_cli(
            ["submit", "--commit", COMMIT, "--version", VERSION, "--out", self.out_dir],
            gh=gh,
            transport=store,
        )
        self.assertEqual(code, 1)
        self.assertIn("invalid_client", stderr)
        self.assertIn("[REDACTED]", stderr)
        all_output = stdout + "\n" + stderr + "\n" + _collect_all_out_text(self.out_dir)
        for sensitive in (CLIENT_SECRET, encoded_secret, CLIENT_ID):
            self.assertNotIn(sensitive, all_output)

    def test_blob_error_redacts_sas_url_and_signature(self):
        gh = FakeGitHub()
        blob_err = submit.HttpResponse(
            403,
            {"Content-Type": "text/plain"},
            ("AuthenticationFailed for %s (sig=%s)" % (SAS_URL, SAS_SIG_RAW)).encode("utf-8"),
        )
        store = FakeStoreTransport(blob_error=blob_err)
        code, stdout, stderr, _ = self.run_cli(
            ["submit", "--commit", COMMIT, "--version", VERSION, "--out", self.out_dir],
            gh=gh,
            transport=store,
        )
        self.assertEqual(code, 1)
        self.assertIn("[REDACTED]", stderr)
        all_output = stdout + "\n" + stderr + "\n" + _collect_all_out_text(self.out_dir)
        for sensitive in (SAS_URL, SAS_SIG_RAW, "abc+def/ghi=", ACCESS_TOKEN, CLIENT_SECRET, CLIENT_ID):
            self.assertNotIn(sensitive, all_output)

    def test_dry_run_makes_zero_store_requests_without_secrets(self):
        gh = FakeGitHub()
        store = FakeStoreTransport()
        code, stdout, stderr, _ = self.run_cli(
            ["submit", "--commit", COMMIT, "--version", VERSION, "--out", self.out_dir, "--dry-run"],
            env={},
            gh=gh,
            transport=store,
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(store.requests, [])
        self.assertIn("dry run", stdout)
        plan_path = os.path.join(self.out_dir, "plan.json")
        self.assertTrue(os.path.isfile(plan_path))
        plan = json.loads(Path(plan_path).read_text(encoding="utf-8"))
        self.assertTrue(plan["dry_run"])
        self.assertEqual(plan["version"], VERSION)
        self.assertEqual(plan["commit"], COMMIT)
        self.assertEqual(plan["publish_mode"], "Manual")
        self.assertEqual(plan["package"]["file"], "myflames-3.7.1-windows-x64-store.appx")
        self.assertEqual(plan["certification_notes"], "myflames desktop app.\nNo account required.")
        self.assertLessEqual(len(plan["release_notes"]), submit.MAX_RELEASE_NOTES_CHARS)
        self.assertTrue(plan["release_notes"].endswith("Full release notes: https://github.com/vgrippa/myflames/releases/tag/v3.7.1"))


class StatusCommandTest(StoreSubmitTestBase):
    def test_status_reads_pending_submission_and_writes_redacted_json(self):
        store = FakeStoreTransport(
            pending_id="255",
            status_sequence=[
                {
                    "status": "Certification",
                    "statusDetails": {
                        "errors": [],
                        "warnings": [{"code": "PackageValidationWarning", "details": "Minor warning"}],
                        "certificationReports": [
                            {
                                "date": "2026-12-08T15:00:00Z",
                                "reportUrl": "https://partner.microsoft.com/reports/255",
                            }
                        ],
                    },
                }
            ],
        )
        code, stdout, stderr, _ = self.run_cli(
            ["status", "--out", self.out_dir],
            transport=store,
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("255", stdout)
        self.assertIn("Certification", stdout)
        self.assertIn("PackageValidationWarning", stdout)
        self.assertNotIn("https://partner.microsoft.com/reports/255", stdout)
        self.assertIn("certification report available in Partner Center (2026-12-08T15:00:00Z)", stdout)
        status_file = os.path.join(self.out_dir, "store-status.json")
        data = json.loads(Path(status_file).read_text(encoding="utf-8"))
        self.assertEqual(data["submission_kind"], "pending")
        self.assertEqual(data["submission_id"], "255")
        self.assertEqual(data["status"], "Certification")
        self.assertEqual(len(data["status_details"]["certification_reports"]), 1)
        all_output = stdout + "\n" + stderr + "\n" + _collect_all_out_text(self.out_dir)
        for sensitive in (CLIENT_SECRET, CLIENT_ID, ACCESS_TOKEN):
            self.assertNotIn(sensitive, all_output)

    def test_status_falls_back_to_last_published_when_no_pending(self):
        store = FakeStoreTransport(
            pending_id=None,
            status_sequence=[{"status": "Published", "statusDetails": {"errors": [], "warnings": [], "certificationReports": []}}],
        )
        code, stdout, stderr, _ = self.run_cli(["status", "--out", self.out_dir], transport=store)
        self.assertEqual(code, 0, stderr)
        self.assertIn("Published", stdout)
        data = json.loads(Path(self.out_dir, "store-status.json").read_text(encoding="utf-8"))
        self.assertEqual(data["submission_kind"], "last_published")
        self.assertEqual(data["submission_id"], "100")

    def test_status_existing_out_refused_before_any_store_request(self):
        os.makedirs(self.out_dir)
        store = FakeStoreTransport()
        code, _, stderr, _ = self.run_cli(["status", "--out", self.out_dir], transport=store)
        self.assertEqual(code, 1)
        self.assertIn("already exists", stderr)
        self.assertEqual(store.requests, [])


API_BASE_PATH = "/v1.0/my/applications/%s" % submit.STORE_APP_ID
CREATE_KEY = ("POST", API_BASE_PATH + "/submissions")
COMMIT_KEY = ("POST", API_BASE_PATH + "/submissions/200/commit")
PUT_KEY = ("PUT", API_BASE_PATH + "/submissions/200")
DELETE_OWN_KEY = ("DELETE", API_BASE_PATH + "/submissions/200")
SUBMIT_ARGS = ["submit", "--commit", COMMIT, "--version", VERSION]


def _api_calls(store):
    return [
        (r["method"], urllib.parse.urlsplit(r["url"]).path)
        for r in store.requests
        if urllib.parse.urlsplit(r["url"]).hostname == submit.STORE_API_HOST
    ]


def _json_response(status, payload):
    return submit.HttpResponse(status, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8"))


class RequestSafetyTest(StoreSubmitTestBase):
    """Create and commit are never retried; a run cleans up only the submission it created."""

    def _record(self):
        return json.loads(Path(self.out_dir, "store-submission-%s.json" % VERSION).read_text(encoding="utf-8"))

    def test_create_answer_lost_after_the_store_created_it(self):
        def created_then_lost(store):
            store.pending_id = "200"
            return submit.TransportError("connection reset by peer")

        store = FakeStoreTransport(overrides={CREATE_KEY: [created_then_lost]})
        code, _, stderr, sleeps = self.run_cli(SUBMIT_ARGS + ["--out", self.out_dir], gh=FakeGitHub(), transport=store)
        self.assertEqual(code, 1)
        self.assertIn("created submission 200 but lost the answer; check Partner Center", stderr)
        self.assertEqual(_api_calls(store).count(CREATE_KEY), 1)
        self.assertEqual(store.deleted_own, 0)
        self.assertIsNone(store.put_submission_body)
        self.assertEqual(sleeps, [])
        record = self._record()
        self.assertEqual((record["submission_id"], record["failed_step"]), ("200", "create"))

    def test_create_503_with_nothing_created_is_not_retried(self):
        store = FakeStoreTransport(overrides={CREATE_KEY: [_json_response(503, {"code": "ServiceUnavailable"})]})
        code, _, stderr, sleeps = self.run_cli(SUBMIT_ARGS + ["--out", self.out_dir], gh=FakeGitHub(), transport=store)
        self.assertEqual(code, 1)
        self.assertIn("nothing was created", stderr)
        self.assertEqual(_api_calls(store).count(CREATE_KEY), 1)
        self.assertEqual(sleeps, [])
        # The reconcile GET of the application follows the single POST.
        self.assertEqual(_api_calls(store)[-1], ("GET", API_BASE_PATH))

    def test_commit_answer_lost_but_commit_started_continues_polling(self):
        store = FakeStoreTransport(overrides={COMMIT_KEY: [submit.TransportError("read timed out")]})
        code, stdout, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", self.out_dir], gh=FakeGitHub(), transport=store)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(_api_calls(store).count(COMMIT_KEY), 1)
        self.assertIn("commit answer lost", stdout)
        self.assertIn("in certification", stdout)
        self.assertEqual(store.deleted_own, 0)

    def test_commit_lost_reconcile_non_committed_status_never_deletes(self):
        status_key = ("GET", API_BASE_PATH + "/submissions/200/status")
        cases = (
            (
                "503_pending_commit",
                _json_response(503, {"code": "ServiceUnavailable"}),
                _json_response(200, {"status": "PendingCommit", "statusDetails": {}}),
                "PendingCommit",
                "PendingCommit",
            ),
            (
                "lost_unknown_status",
                submit.TransportError("read timed out"),
                _json_response(200, {"status": "UnexpectedState", "statusDetails": {}}),
                "UnexpectedState",
                "UnexpectedState",
            ),
            (
                "lost_non_dict_status",
                submit.TransportError("read timed out"),
                _json_response(200, ["not", "an", "object"]),
                "unknown",
                "PendingCommit",
            ),
        )
        for label, commit_outcome, status_resp, expected_in_err, expected_record_status in cases:
            with self.subTest(label=label):
                out_dir = os.path.join(self.parent, "commit_" + label)
                store = FakeStoreTransport(
                    overrides={
                        COMMIT_KEY: [commit_outcome],
                        status_key: [status_resp],
                    }
                )
                code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", out_dir], gh=FakeGitHub(), transport=store)
                self.assertEqual(code, 1)
                self.assertEqual(_api_calls(store).count(COMMIT_KEY), 1)
                self.assertEqual(store.deleted_own, 0)
                self.assertNotIn(DELETE_OWN_KEY, _api_calls(store))
                self.assertIn(
                    "commit of submission 200 may have started; check Partner Center; nothing was deleted",
                    stderr,
                )
                self.assertIn(expected_in_err, stderr)
                record = json.loads(Path(out_dir, "store-submission-%s.json" % VERSION).read_text(encoding="utf-8"))
                self.assertEqual(record["submission_id"], "200")
                self.assertEqual(record["status"], expected_record_status)
                self.assertEqual(record["failed_step"], "commit")
                self.assertEqual(record["cleanup"], "none (commit sent)")

    def test_commit_lost_then_get_status_fails_never_deletes_and_writes_record(self):
        status_key = ("GET", API_BASE_PATH + "/submissions/200/status")
        store = FakeStoreTransport(
            overrides={
                COMMIT_KEY: [submit.TransportError("read timed out")],
                status_key: [_json_response(500, {"code": "InternalError"})] * 4,
            }
        )
        code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", self.out_dir], gh=FakeGitHub(), transport=store)
        self.assertEqual(code, 1)
        self.assertEqual(_api_calls(store).count(COMMIT_KEY), 1)
        self.assertEqual(store.deleted_own, 0)
        self.assertNotIn(DELETE_OWN_KEY, _api_calls(store))
        self.assertIn(
            "commit of submission 200 may have started; check Partner Center; nothing was deleted",
            stderr,
        )
        record = self._record()
        self.assertEqual(record["submission_id"], "200")
        self.assertEqual(record["status"], "PendingCommit")
        self.assertEqual(record["failed_step"], "commit")
        self.assertEqual(record["cleanup"], "none (commit sent)")

    def test_commit_4xx_never_deletes_and_writes_record(self):
        store = FakeStoreTransport(
            overrides={COMMIT_KEY: [_json_response(400, {"code": "InvalidState", "message": "cannot commit"})]}
        )
        code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", self.out_dir], gh=FakeGitHub(), transport=store)
        self.assertEqual(code, 1)
        self.assertEqual(_api_calls(store).count(COMMIT_KEY), 1)
        self.assertEqual(store.deleted_own, 0)
        self.assertNotIn(DELETE_OWN_KEY, _api_calls(store))
        self.assertIn("InvalidState", stderr)
        record = self._record()
        self.assertEqual(record["submission_id"], "200")
        self.assertEqual(record["status"], "PendingCommit")
        self.assertEqual(record["failed_step"], "commit")
        self.assertEqual(record["cleanup"], "none (commit sent)")

    def test_create_unreadable_or_non_object_2xx_reconciles_with_one_post(self):
        bodies = (
            ("invalid_json", b'{"id": "200'),
            ("invalid_utf8", b"\xff\xfe"),
            ("non_object_list", b"[]"),
            ("non_object_null", b"null"),
            ("empty_body", b""),
        )
        for label, raw_body in bodies:
            with self.subTest(label=label, created=True):
                out_dir = os.path.join(self.parent, "create_created_" + label)

                def created_bad_body(st, body=raw_body):
                    st.pending_id = "200"
                    return submit.HttpResponse(201, {"Content-Type": "application/json"}, body)

                store = FakeStoreTransport(overrides={CREATE_KEY: [created_bad_body]})
                code, _, stderr, sleeps = self.run_cli(
                    SUBMIT_ARGS + ["--out", out_dir], gh=FakeGitHub(), transport=store
                )
                self.assertEqual(code, 1)
                self.assertEqual(_api_calls(store).count(CREATE_KEY), 1)
                self.assertEqual(_api_calls(store)[-1], ("GET", API_BASE_PATH))
                self.assertEqual(sleeps, [])
                self.assertEqual(store.deleted_own, 0)
                self.assertIn("created submission 200 but lost the answer; check Partner Center", stderr)
                record = json.loads(Path(out_dir, "store-submission-%s.json" % VERSION).read_text(encoding="utf-8"))
                self.assertEqual((record["submission_id"], record["failed_step"]), ("200", "create"))

        # When nothing was created on the Store, unreadable 2xx still reconciles and reports nothing created.
        out_none = os.path.join(self.parent, "create_none_invalid_json")
        store = FakeStoreTransport(
            overrides={CREATE_KEY: [submit.HttpResponse(201, {"Content-Type": "application/json"}, b'{"id":')]}
        )
        code, _, stderr, sleeps = self.run_cli(SUBMIT_ARGS + ["--out", out_none], gh=FakeGitHub(), transport=store)
        self.assertEqual(code, 1)
        self.assertEqual(_api_calls(store).count(CREATE_KEY), 1)
        self.assertEqual(_api_calls(store)[-1], ("GET", API_BASE_PATH))
        self.assertEqual(sleeps, [])
        self.assertIn("nothing was created", stderr)

    def test_commit_unreadable_or_non_object_2xx_reconciles_without_delete(self):
        bodies = (
            ("invalid_json", b'{"status":'),
            ("invalid_utf8", b"\xff\xfe"),
            ("non_object_list", b'["CommitStarted"]'),
            ("non_object_null", b"null"),
            ("empty_body", b""),
        )
        for label, raw_body in bodies:
            with self.subTest(label=label, committed=True):
                out_dir = os.path.join(self.parent, "commit_ok_" + label)
                store = FakeStoreTransport(
                    overrides={COMMIT_KEY: [submit.HttpResponse(202, {"Content-Type": "application/json"}, raw_body)]}
                )
                code, stdout, stderr, _ = self.run_cli(
                    SUBMIT_ARGS + ["--out", out_dir], gh=FakeGitHub(), transport=store
                )
                self.assertEqual(code, 0, stderr)
                self.assertEqual(_api_calls(store).count(COMMIT_KEY), 1)
                self.assertEqual(store.deleted_own, 0)
                self.assertIn("commit answer lost", stdout)
                self.assertIn("in certification", stdout)

            with self.subTest(label=label, committed=False):
                out_dir = os.path.join(self.parent, "commit_pending_" + label)
                store = FakeStoreTransport(
                    overrides={COMMIT_KEY: [submit.HttpResponse(202, {"Content-Type": "application/json"}, raw_body)]},
                    status_sequence=[{"status": "PendingCommit", "statusDetails": {}}],
                )
                code, _, stderr, _ = self.run_cli(
                    SUBMIT_ARGS + ["--out", out_dir], gh=FakeGitHub(), transport=store
                )
                self.assertEqual(code, 1)
                self.assertEqual(_api_calls(store).count(COMMIT_KEY), 1)
                self.assertEqual(store.deleted_own, 0)
                self.assertNotIn(DELETE_OWN_KEY, _api_calls(store))
                self.assertIn(
                    "commit of submission 200 may have started; check Partner Center; nothing was deleted",
                    stderr,
                )
                record = json.loads(Path(out_dir, "store-submission-%s.json" % VERSION).read_text(encoding="utf-8"))
                self.assertEqual(record["submission_id"], "200")
                self.assertEqual(record["status"], "PendingCommit")
                self.assertEqual(record["failed_step"], "commit")
                self.assertEqual(record["cleanup"], "none (commit sent)")

    def test_polling_failures_write_record_without_deleting(self):
        status_key = ("GET", API_BASE_PATH + "/submissions/200/status")
        cases = (
            (
                "http_500_on_second_poll",
                [_json_response(200, {"status": "CommitStarted", "statusDetails": {}})]
                + [_json_response(500, {"code": "InternalError"})] * 4,
                "500",
            ),
            (
                "transport_error_on_first_poll",
                [submit.TransportError("connection reset")] * 4,
                "connection reset",
            ),
            (
                "non_dict_status_payload",
                [_json_response(200, {"status": "CommitStarted", "statusDetails": {}}), _json_response(200, ["bad"])],
                "invalid status payload",
            ),
        )
        for label, status_overrides, expected_in_err in cases:
            with self.subTest(label=label):
                out_dir = os.path.join(self.parent, "poll_" + label)
                store = FakeStoreTransport(overrides={status_key: status_overrides})
                code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", out_dir], gh=FakeGitHub(), transport=store)
                self.assertEqual(code, 1)
                self.assertIn(expected_in_err, stderr)
                self.assertEqual(store.deleted_own, 0)
                self.assertNotIn(DELETE_OWN_KEY, _api_calls(store))
                record = json.loads(Path(out_dir, "store-submission-%s.json" % VERSION).read_text(encoding="utf-8"))
                self.assertEqual(record["submission_id"], "200")
                self.assertEqual(record["status"], "CommitStarted")
                self.assertEqual(record["failed_step"], "poll")
                self.assertEqual(record["cleanup"], "none (commit sent)")

    def test_replace_pending_delete_404_counts_as_deleted(self):
        store = FakeStoreTransport(
            pending_id="199",
            overrides={("DELETE", API_BASE_PATH + "/submissions/199"): [_json_response(404, {"code": "NotFound"})]},
        )
        code, _, stderr, _ = self.run_cli(
            SUBMIT_ARGS + ["--out", self.out_dir, "--replace-pending"], gh=FakeGitHub(), transport=store
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(_api_calls(store).count(CREATE_KEY), 1)

    def test_put_failure_deletes_only_the_run_submission_and_writes_partial_record(self):
        store = FakeStoreTransport(
            pending_id="199",
            overrides={PUT_KEY: [_json_response(400, {"code": "InvalidParameterValue", "message": "bad"})]},
        )
        code, _, stderr, _ = self.run_cli(
            SUBMIT_ARGS + ["--out", self.out_dir, "--replace-pending"], gh=FakeGitHub(), transport=store
        )
        self.assertEqual(code, 1)
        deletes = [path for method, path in _api_calls(store) if method == "DELETE"]
        # The pending one (replace) and then only the run's own submission.
        self.assertEqual(deletes, [API_BASE_PATH + "/submissions/199", API_BASE_PATH + "/submissions/200"])
        self.assertIn("cleanup: deleted submission 200 that this run created", stderr)
        self.assertIn("InvalidParameterValue", stderr)
        self.assertFalse(any("blob.core.windows.net" in r["url"] for r in store.requests))
        record = self._record()
        self.assertEqual(record["submission_id"], "200")
        self.assertEqual(record["failed_step"], "put")
        self.assertEqual(record["cleanup"], "deleted")
        self.assertEqual(record["status"], "PendingCommit")

    def test_put_block_failure_deletes_the_run_submission(self):
        store = FakeStoreTransport(blob_error=submit.HttpResponse(403, {}, b"AuthenticationFailed"))
        code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", self.out_dir], gh=FakeGitHub(), transport=store)
        self.assertEqual(code, 1)
        self.assertEqual(store.deleted_own, 1)
        self.assertNotIn(COMMIT_KEY, _api_calls(store))
        self.assertIn("cleanup: deleted submission 200", stderr)
        record = self._record()
        self.assertEqual((record["failed_step"], record["cleanup"]), ("upload", "deleted"))

    def test_cleanup_failure_is_said_in_one_line(self):
        store = FakeStoreTransport(
            overrides={
                PUT_KEY: [_json_response(400, {"code": "InvalidParameterValue"})],
                DELETE_OWN_KEY: [_json_response(500, {"code": "InternalError"})] * 4,
            }
        )
        code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", self.out_dir], gh=FakeGitHub(), transport=store)
        self.assertEqual(code, 1)
        cleanup_lines = [line for line in stderr.splitlines() if line.startswith("cleanup")]
        self.assertEqual(len(cleanup_lines), 1)
        self.assertIn("cleanup failed", cleanup_lines[0])
        self.assertEqual(self._record()["cleanup"], "failed")

    def test_listing_checked_before_deleting_a_pending_submission(self):
        store = FakeStoreTransport(pending_id="199", last_published_en_us=False)
        code, _, stderr, _ = self.run_cli(
            SUBMIT_ARGS + ["--out", self.out_dir, "--replace-pending"], gh=FakeGitHub(), transport=store
        )
        self.assertEqual(code, 1)
        self.assertIn("en-us", stderr)
        self.assertFalse(any(method == "DELETE" for method, _ in _api_calls(store)))
        self.assertNotIn(CREATE_KEY, _api_calls(store))

    def test_unexpected_exception_prints_type_only(self):
        store = FakeStoreTransport()

        def leaky(method, url, headers, body, timeout):
            if method == "GET" and urllib.parse.urlsplit(url).path == API_BASE_PATH:
                raise ValueError("broken header Bearer %s" % ACCESS_TOKEN)
            return store(method, url, headers, body, timeout)

        code, stdout, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", self.out_dir], gh=FakeGitHub(), transport=leaky)
        self.assertEqual(code, 1)
        self.assertEqual(stderr.strip().splitlines(), ["refused: unexpected error (ValueError)"])
        self.assertNotIn("Traceback", stdout + stderr)
        self.assertNotIn(ACCESS_TOKEN, stdout + stderr + _collect_all_out_text(self.out_dir))

    def test_content_type_on_api_requests_and_put_block(self):
        store = FakeStoreTransport()
        code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", self.out_dir], gh=FakeGitHub(), transport=store)
        self.assertEqual(code, 0, stderr)
        api = [r for r in store.requests if urllib.parse.urlsplit(r["url"]).hostname == submit.STORE_API_HOST]
        self.assertTrue(api)
        for req in api:
            with self.subTest(method=req["method"], url=req["url"]):
                self.assertEqual(req["headers"].get("Content-Type"), "application/json")
                if req["method"] in ("POST", "PUT"):
                    self.assertEqual(req["headers"]["Content-Length"], str(len(req["body"])))
        empty_posts = [r for r in api if r["method"] == "POST"]
        self.assertEqual([r["headers"]["Content-Length"] for r in empty_posts], ["0", "0"])
        blocks = [r for r in store.requests if "comp=block&" in r["url"]]
        self.assertTrue(blocks)
        for req in blocks:
            self.assertEqual(req["headers"].get("Content-Type"), "application/octet-stream")

    def test_status_canceled_and_failed_exit_1(self):
        for status in ("Canceled", "PreProcessingFailed", "CertificationFailed"):
            with self.subTest(status=status):
                out_dir = os.path.join(self.parent, "st_" + status)
                store = FakeStoreTransport(status_sequence=[{"status": status, "statusDetails": {}}])
                code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", out_dir], gh=FakeGitHub(), transport=store)
                self.assertEqual(code, 1)
                self.assertIn(status, stderr)


class _FakeResponse:
    status = 200
    headers = {}

    def __init__(self, body):
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class TransportAndHelpersTest(unittest.TestCase):
    def test_incomplete_read_is_a_transport_error_and_get_is_retried(self):
        transport = submit.UrllibTransport()
        outcomes = [http.client.IncompleteRead(b"par", 10), _FakeResponse(b'{"ok": true}')]

        class FlakyOpener:
            def open(self, req, timeout=None):
                item = outcomes.pop(0)
                if isinstance(item, Exception):
                    raise item
                return item

        transport._opener = FlakyOpener()
        sleeps = []
        client = submit.HttpClient(transport, submit.Redactor(), sleep=sleeps.append)
        resp = client.request("GET", "https://manage.devcenter.microsoft.com/v1.0/my/applications/x", host_kind="api")
        self.assertEqual((resp.status, resp.body), (200, b'{"ok": true}'))
        self.assertEqual(sleeps, [1.0])

        for exc in (http.client.BadStatusLine("x"), http.client.LineTooLong("header line")):
            transport._opener = type("O", (), {"open": lambda self, req, timeout=None, e=exc: (_ for _ in ()).throw(e)})()
            with self.assertRaises(submit.TransportError):
                transport("GET", "https://manage.devcenter.microsoft.com/v1.0/my/applications/x", {}, None, 5)

    def test_incomplete_read_while_reading_http_error_body_is_retried_for_get(self):
        class BrokenErrorFP:
            def __init__(self, exc):
                self._exc = exc
                self.closed = False

            def read(self):
                raise self._exc

            def close(self):
                self.closed = True

        url = "https://manage.devcenter.microsoft.com/v1.0/my/applications/x"
        fp = BrokenErrorFP(http.client.IncompleteRead(b"partial", 10))
        http_err = urllib.error.HTTPError(url, 503, "Service Unavailable", {}, fp)
        outcomes = [http_err, _FakeResponse(b'{"ok": true}')]

        class FlakyOpener:
            def open(self, req, timeout=None):
                item = outcomes.pop(0)
                if isinstance(item, Exception):
                    raise item
                return item

        transport = submit.UrllibTransport()
        transport._opener = FlakyOpener()
        sleeps = []
        client = submit.HttpClient(transport, submit.Redactor(), sleep=sleeps.append)
        resp = client.request("GET", url, host_kind="api")
        self.assertEqual((resp.status, resp.body), (200, b'{"ok": true}'))
        self.assertEqual(sleeps, [1.0])
        self.assertTrue(fp.closed)

        # Any other http.client.HTTPException from err.read() also becomes TransportError.
        fp2 = BrokenErrorFP(http.client.BadStatusLine("bad"))
        http_err2 = urllib.error.HTTPError(url, 500, "Server Error", {}, fp2)
        transport._opener = type("O", (), {"open": lambda self, req, timeout=None: (_ for _ in ()).throw(http_err2)})()
        with self.assertRaises(submit.TransportError):
            transport("GET", url, {}, None, 5)
        self.assertTrue(fp2.closed)

    def test_redirects_refused_through_the_real_opener(self):
        transport = submit.UrllibTransport()
        opener = transport._opener
        redirect_handlers = [h for h in opener.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
        self.assertEqual([type(h) for h in redirect_handlers], [submit._NoRedirectHandler])
        self.assertFalse(any(type(h) is urllib.request.HTTPHandler for h in opener.handlers))
        req = urllib.request.Request("https://manage.devcenter.microsoft.com/v1.0/my/applications/x")
        for code in (301, 302, 303, 307, 308):
            fp = io.BytesIO(b"")
            with self.subTest(code=code), self.assertRaises(submit.Refused):
                # The opener's own error dispatch, as urllib runs it for a 3xx answer.
                opener.error("https", req, fp, code, "Found", {"Location": "https://evil.example.com/"})

    def test_append_query_keeps_the_sas_url_bytes(self):
        for url in (
            SAS_URL,
            "HTTPS://Productingestionbin1.blob.core.windows.net/ingestion/x?sv=1&sig=a%2Bb+c%3d",
            "https://a.blob.core.windows.net/c/b?sig=a%2bb&",
        ):
            with self.subTest(url=url):
                expected = url + ("" if url.endswith("&") else "&") + "comp=block"
                self.assertEqual(submit.append_query(url, "comp=block"), expected)
        self.assertEqual(submit.append_query("https://a.blob.core.windows.net/c/b", "comp=x"),
                         "https://a.blob.core.windows.net/c/b?comp=x")

    def test_redactor_covers_raw_decoded_and_plus_as_space_sig(self):
        url = "https://a.blob.core.windows.net/c/b?sv=1&sig=abc%2Bdef+ghi%2F&se=2"
        redactor = submit.Redactor()
        redactor.add_sas_url(url)
        for form in ("abc%2Bdef+ghi%2F", "abc+def+ghi/", "abc+def ghi/"):
            with self.subTest(form=form):
                self.assertEqual(redactor.scrub("echo [%s]" % form), "echo [[REDACTED]]")

    def test_api_requests_to_another_host_refused(self):
        calls = []
        client = submit.HttpClient(lambda *a: calls.append(a) or submit.HttpResponse(200, {}, b""), submit.Redactor())
        for url in ("https://evil.example.com/v1.0/my/applications/x", "https://manage.devcenter.microsoft.com.evil.com/x"):
            for headers in (None, {}, {"Authorization": "Bearer t"}):
                with self.subTest(url=url, headers=headers), self.assertRaises(submit.Refused) as ctx:
                    client.request("GET", url, host_kind="api", headers=headers)
                self.assertIn(submit.STORE_API_HOST, str(ctx.exception))
        self.assertEqual(calls, [])

    def test_default_gh_runner_drops_store_variables(self):
        captured = {}

        def fake_run(command, **options):
            captured.update(options)
            return subprocess.CompletedProcess(command, 0, stdout="{}", stderr="")

        environment = {
            submit.ENV_CLIENT_SECRET: CLIENT_SECRET,
            submit.ENV_CLIENT_ID: CLIENT_ID,
            submit.ENV_TENANT_ID: TENANT_ID,
            "MYFLAMES_STORE_ANYTHING": "x",
            "GH_TOKEN": "ghs_example",
            "GH_HOST": "github.com",
            "PATH": "/usr/bin:/bin",
            "HOME": "/home/runner",
        }
        with mock.patch.dict(os.environ, environment), mock.patch.object(submit.subprocess, "run", fake_run):
            submit.default_gh_runner(["api", "repos/vgrippa/myflames"])
        env = captured["env"]
        self.assertFalse([key for key in env if key.upper().startswith("MYFLAMES_STORE_")])
        for key in ("GH_TOKEN", "GH_HOST", "PATH", "HOME"):
            self.assertEqual(env[key], environment[key])

    def test_version_comparison_is_numeric(self):
        submit.check_version_higher_than_published({"applicationPackages": [{"version": "3.9.0.0"}]}, "3.10.0")
        with self.assertRaises(submit.Refused):
            submit.check_version_higher_than_published({"applicationPackages": [{"version": "3.10.0.0"}]}, "3.9.0")

    def test_release_notes_limit_is_1500(self):
        self.assertEqual(submit.MAX_RELEASE_NOTES_CHARS, 1500)
        md = "\n".join("- Bullet %03d %s" % (i, "word " * 12) for i in range(80))
        out = submit.format_release_notes(md, VERSION)
        self.assertLessEqual(len(out), 1500)
        self.assertGreater(len(out), 1300)

    def test_pathological_markdown_converts_within_one_second(self):
        # A child process: the old patterns would hang here instead of failing.
        child = (
            "import importlib.util, sys, time\n"
            "spec = importlib.util.spec_from_file_location('store_submit', sys.argv[1])\n"
            "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
            "cases = ['See [docs](' + 'x' * 200, '# a' + ' ' * 5000 + 'b', '#' + ' ' * 5000 + 'x #',\n"
            "         '## ' + ' ' * 5000 + '#' * 3 + ' ' * 5000 + 'y']\n"
            "start = time.monotonic()\n"
            "for case in cases:\n"
            "    m.format_release_notes(case, '3.7.1')\n"
            "print(time.monotonic() - start)\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", child, str(ROOT / "scripts" / "store_submit.py")],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertLess(float(proc.stdout.strip()), 1.0)
        self.assertEqual(submit.format_release_notes("## Title ##\n", VERSION).splitlines()[0], "Title")


class TokenAndRedactionTest(StoreSubmitTestBase):
    def _token(self, value):
        return _json_response(200, {"access_token": value})

    def test_empty_bearer_token_refused(self):
        store = FakeStoreTransport(token_response=self._token(""))
        code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", self.out_dir], gh=FakeGitHub(), transport=store)
        self.assertEqual(code, 1)
        self.assertIn("access_token", stderr)
        self.assertEqual(_api_calls(store), [])

    def test_token_with_a_line_break_refused_without_its_text(self):
        store = FakeStoreTransport(token_response=self._token("abcTOKENPART\nSECONDPART"))
        code, stdout, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", self.out_dir], gh=FakeGitHub(), transport=store)
        self.assertEqual(code, 1)
        lines = stderr.strip().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("refused:"))
        for part in ("abcTOKENPART", "SECONDPART"):
            self.assertNotIn(part, stdout + stderr + _collect_all_out_text(self.out_dir))
        self.assertEqual(_api_calls(store), [])

    def test_case_variants_of_client_and_tenant_id_redacted(self):
        client_id = "ABCDEF12-3456-7890-ABCD-EF1234567890"
        tenant_id = "AAAABBBB-1111-2222-3333-CCCCDDDDEEEE"
        env = dict(_valid_env(), **{submit.ENV_CLIENT_ID: client_id, submit.ENV_TENANT_ID: tenant_id})
        token_err = _json_response(401, {
            "error": "invalid_client",
            "error_description": "client %s tenant %s" % (client_id.lower(), tenant_id.lower()),
        })
        store = FakeStoreTransport(token_response=token_err)
        code, stdout, stderr, _ = self.run_cli(
            SUBMIT_ARGS + ["--out", self.out_dir], env=env, gh=FakeGitHub(), transport=store
        )
        self.assertEqual(code, 1)
        self.assertIn("invalid_client", stderr)
        all_output = stdout + stderr + _collect_all_out_text(self.out_dir)
        for value in (client_id, tenant_id):
            for form in (value, value.lower(), value.upper()):
                self.assertNotIn(form, all_output)


class StatusSecretsTest(StoreSubmitTestBase):
    def test_report_url_and_injected_secrets_never_shown(self):
        leak = "secret %s token %s client %s tenant %s" % (CLIENT_SECRET, ACCESS_TOKEN, CLIENT_ID.upper(), TENANT_ID)
        report_url = "https://partner.microsoft.com/reports/255?sv=1&sig=REPORTSIG%2Bvalue"
        store = FakeStoreTransport(
            status_sequence=[{
                "status": "Certification",
                "statusDetails": {
                    "errors": [{"code": "E1", "details": leak}],
                    "warnings": [{"code": "W1", "details": leak}],
                    "certificationReports": [{"date": "2026-12-08T15:00:00Z", "reportUrl": report_url}],
                },
            }],
        )
        code, stdout, stderr, _ = self.run_cli(["status", "--out", self.out_dir], transport=store)
        self.assertEqual(code, 0, stderr)
        self.assertIn("certification report available in Partner Center", stdout)
        self.assertIn("2026-12-08T15:00:00Z", stdout)
        all_output = stdout + stderr + _collect_all_out_text(self.out_dir)
        for sensitive in ("REPORTSIG", "partner.microsoft.com/reports", CLIENT_SECRET, ACCESS_TOKEN,
                          CLIENT_ID, CLIENT_ID.upper(), TENANT_ID):
            self.assertNotIn(sensitive, all_output)
        data = json.loads(Path(self.out_dir, "store-status.json").read_text(encoding="utf-8"))
        self.assertEqual(
            data["status_details"]["certification_reports"],
            [{"date": "2026-12-08T15:00:00Z", "note": "certification report available in Partner Center"}],
        )

    def test_error_body_echoing_secrets_never_shown(self):
        leak = "secret %s token %s client %s" % (CLIENT_SECRET, ACCESS_TOKEN, CLIENT_ID)
        store = FakeStoreTransport(
            overrides={("GET", API_BASE_PATH + "/submissions/100/status"): [
                _json_response(403, {"code": "Forbidden", "message": leak})
            ]}
        )
        code, stdout, stderr, _ = self.run_cli(["status", "--out", self.out_dir], transport=store)
        self.assertEqual(code, 1)
        self.assertIn("Forbidden", stderr)
        for sensitive in (CLIENT_SECRET, ACCESS_TOKEN, CLIENT_ID):
            self.assertNotIn(sensitive, stdout + stderr + _collect_all_out_text(self.out_dir))


class WackGateTest(StoreSubmitTestBase):
    def _dry_run(self, gh, out_dir=None):
        out_dir = out_dir or self.out_dir
        store = FakeStoreTransport()
        code, stdout, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", out_dir, "--dry-run"], env={}, gh=gh, transport=store)
        self.assertEqual(store.requests, [])
        return code, stdout, stderr

    def test_pass_and_warning_accepted_and_recorded(self):
        for overall, fails in (("PASS", ()), ("WARNING", ("Optional test",))):
            with self.subTest(overall=overall):
                out_dir = os.path.join(self.parent, overall)
                gh = FakeGitHub(wack_xml=wack_report_xml(overall, fails))
                code, _, stderr = self._dry_run(gh, out_dir)
                self.assertEqual(code, 0, stderr)
                self.assertEqual(gh.downloads, [("42", submit.WACK_ARTIFACT), ("42", submit.ARTIFACT)])
                plan = json.loads(Path(out_dir, "plan.json").read_text(encoding="utf-8"))
                self.assertEqual(plan["wack"], {"overall_result": overall, "failed_tests": list(fails)})

        store = FakeStoreTransport()
        out_dir = os.path.join(self.parent, "submit")
        code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", out_dir], gh=FakeGitHub(), transport=store)
        self.assertEqual(code, 0, stderr)
        record = json.loads(Path(out_dir, "store-submission-%s.json" % VERSION).read_text(encoding="utf-8"))
        self.assertEqual(record["wack"], {"overall_result": "PASS", "failed_tests": []})

    def test_bad_or_missing_reports_refused(self):
        utf16_doctype = (
            wack_report_xml("PASS", doctype=True)
            .replace('encoding="utf-8"', 'encoding="utf-16"')
            .encode("utf-16")
        )
        utf16be_doctype = (
            wack_report_xml("PASS", doctype=True)
            .replace('encoding="utf-8"', 'encoding="utf-16"')
            .encode("utf-16-be")
        )
        cases = {
            "fail": (FakeGitHub(wack_xml=wack_report_xml("FAIL", ("Crash test",))), "Crash test"),
            "missing artifact": (FakeGitHub(wack_artifact=False), "run store-wack again for run 42"),
            "missing report": (FakeGitHub(wack_report=False), "run store-wack again for run 42"),
            "lower case pass": (FakeGitHub(wack_xml=wack_report_xml("pass")), "expected PASS or WARNING"),
            "passed": (FakeGitHub(wack_xml=wack_report_xml("PASSED")), "expected PASS or WARNING"),
            "padded": (FakeGitHub(wack_xml=wack_report_xml(" PASS")), "expected PASS or WARNING"),
            "empty": (FakeGitHub(wack_xml=wack_report_xml("")), "expected PASS or WARNING"),
            "no attribute": (FakeGitHub(wack_xml=wack_report_xml(None)), "expected PASS or WARNING"),
            "doctype": (FakeGitHub(wack_xml=wack_report_xml("PASS", doctype=True)), "DOCTYPE"),
            "utf16 doctype": (FakeGitHub(wack_xml=utf16_doctype), "DOCTYPE"),
            "utf16be doctype": (FakeGitHub(wack_xml=utf16be_doctype), "DOCTYPE"),
            "wrong root tag": (
                FakeGitHub(wack_xml='<?xml version="1.0" encoding="utf-8"?><OTHER OVERALL_RESULT="PASS"/>'),
                "expected REPORT",
            ),
            "not xml": (FakeGitHub(wack_xml="PASS"), "run store-wack again for run 42"),
        }
        for label, (gh, expected) in cases.items():
            with self.subTest(label):
                out_dir = os.path.join(self.parent, label.replace(" ", "_"))
                code, _, stderr = self._dry_run(gh, out_dir)
                self.assertEqual(code, 1)
                self.assertIn(expected, stderr)
                self.assertNotIn(("42", submit.ARTIFACT), gh.downloads)
                self.assertFalse(os.path.exists(out_dir))

    def test_symlinked_wack_report_refused(self):
        target = os.path.join(self.parent, "real-wack-report.xml")
        Path(target).write_text(wack_report_xml("PASS"), encoding="utf-8")
        gh = FakeGitHub(wack_symlink_target=target)
        code, _, stderr = self._dry_run(gh, self.out_dir)
        self.assertEqual(code, 1)
        self.assertIn("has no wack-report.xml", stderr)
        self.assertNotIn(("42", submit.ARTIFACT), gh.downloads)
        self.assertFalse(os.path.exists(self.out_dir))

    def test_wack_report_over_size_limit_refused(self):
        self.assertEqual(submit.MAX_WACK_REPORT_BYTES, 32 * 1024 * 1024)
        xml_bytes = wack_report_xml("PASS").encode("utf-8")
        out_over = os.path.join(self.parent, "wack_over_limit")
        gh_over = FakeGitHub(wack_xml=xml_bytes)
        with mock.patch.object(submit, "MAX_WACK_REPORT_BYTES", len(xml_bytes) - 1):
            code, _, stderr = self._dry_run(gh_over, out_over)
        self.assertEqual(code, 1)
        self.assertIn("larger than", stderr)
        self.assertNotIn(("42", submit.ARTIFACT), gh_over.downloads)
        self.assertFalse(os.path.exists(out_over))

        out_exact = os.path.join(self.parent, "wack_exact_limit")
        gh_exact = FakeGitHub(wack_xml=xml_bytes)
        with mock.patch.object(submit, "MAX_WACK_REPORT_BYTES", len(xml_bytes)):
            code2, _, stderr2 = self._dry_run(gh_exact, out_exact)
        self.assertEqual(code2, 0, stderr2)


class StoreWorkflowTest(unittest.TestCase):
    def test_workflow_run_name_includes_replace_pending_and_no_inputs_in_run_scripts(self):
        workflow_text = (ROOT / ".github" / "workflows" / "store-submit.yml").read_text(encoding="utf-8")
        run_name_lines = [line for line in workflow_text.splitlines() if line.startswith("run-name:")]
        self.assertEqual(len(run_name_lines), 1)
        self.assertIn("inputs.replace_pending", run_name_lines[0])
        self.assertIn("replace pending", run_name_lines[0])

        # Both `run:` and `- run:` steps (shared scanner, test/_workflow_scan.py).
        blocks = workflow_scan.run_blocks(workflow_text)
        self.assertEqual(len(blocks), workflow_scan.run_key_count(workflow_text))
        self.assertTrue(blocks)
        for block in blocks:
            self.assertNotIn("${{ inputs.", block)


class MasterAncestryTest(StoreSubmitTestBase):
    def test_commit_not_on_master_refused_before_any_download(self):
        for status, base in (("diverged", OTHER_COMMIT), ("behind", MASTER_SHA), ("behind", COMMIT), ("ahead", OTHER_COMMIT)):
            with self.subTest(status=status, base=base):
                out_dir = os.path.join(self.parent, "%s_%s" % (status, base[:1]))
                gh = FakeGitHub(compare_status=status, merge_base=base)
                store = FakeStoreTransport()
                code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", out_dir], gh=gh, transport=store)
                self.assertEqual(code, 1)
                self.assertIn("not on master", stderr)
                self.assertEqual(store.requests, [])
                self.assertEqual(gh.downloads, [])
                self.assertFalse(any("actions/workflows" in " ".join(call) for call in gh.calls))

    def test_ahead_and_identical_proceed(self):
        for status in ("ahead", "identical"):
            with self.subTest(status=status):
                out_dir = os.path.join(self.parent, status)
                gh = FakeGitHub(compare_status=status)
                code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", out_dir], gh=gh, transport=FakeStoreTransport())
                self.assertEqual(code, 0, stderr)


class SecurityGateFollowUpTest(StoreSubmitTestBase):
    """Security gate re-run (2026-12-09): upload link parse, WACK digest binding, inputs, workflow invariants."""

    def test_unparsable_upload_link_deletes_own_draft_and_writes_record(self):
        gh = FakeGitHub()
        store = FakeStoreTransport(file_upload_url="https://[x.blob.core.windows.net/c/b?sig=PROBESIG")
        code, stdout, stderr, _ = self.run_cli(
            ["submit", "--commit", COMMIT, "--version", VERSION, "--out", self.out_dir],
            gh=gh,
            transport=store,
        )
        self.assertEqual(code, 1)
        self.assertIn(DELETE_OWN_KEY, _api_calls(store))
        record_path = os.path.join(self.out_dir, "store-submission-%s.json" % VERSION)
        record = json.loads(Path(record_path).read_text(encoding="utf-8"))
        self.assertEqual(record["failed_step"], "upload_url_check")
        self.assertEqual(record["cleanup"], "deleted")
        everything = stdout + stderr
        for root_dir, _, files in os.walk(self.out_dir):
            for name in files:
                if name.endswith(".json"):
                    everything += Path(root_dir, name).read_text(encoding="utf-8")
        self.assertNotIn("PROBESIG", everything)
        self.assertNotIn("Traceback", stderr)

    def test_wack_report_for_another_package_refused_before_any_store_request(self):
        for label, sha in (
            ("other digest", "other"),
            ("missing digest", None),
            ("malformed digest", "not a digest\n"),
            ("other file name", "%s  myflames-9.9.9-windows-x64-store.appx\n" % ("a" * 64)),
        ):
            with self.subTest(label):
                out_dir = os.path.join(self.parent, label.replace(" ", "_"))
                gh = FakeGitHub(wack_sha256=sha)
                store = FakeStoreTransport()
                code, _, stderr, _ = self.run_cli(
                    ["submit", "--commit", COMMIT, "--version", VERSION, "--out", out_dir],
                    gh=gh,
                    transport=store,
                )
                self.assertEqual(code, 1, stderr)
                self.assertIn("run store-wack again", stderr)
                self.assertEqual(store.requests, [])

    def test_release_notes_source_over_the_cap_refused(self):
        gh = FakeGitHub(release_notes_md="- x\n" * (submit.MAX_RELEASE_NOTES_SOURCE_CHARS // 4 + 1))
        code, _, stderr, _ = self.run_cli(
            ["submit", "--commit", COMMIT, "--version", VERSION, "--out", self.out_dir, "--dry-run"],
            gh=gh,
            transport=FakeStoreTransport(),
        )
        self.assertEqual(code, 1)
        self.assertIn("longer than", stderr)

    def test_commit_and_version_must_match_exactly(self):
        for commit in (COMMIT + "a", COMMIT + "\n", COMMIT[:-1], COMMIT.upper()):
            with self.subTest(commit=commit):
                code, _, _, _ = self.run_cli(
                    ["submit", "--commit", commit, "--version", VERSION, "--out", self.out_dir],
                    gh=FakeGitHub(),
                    transport=FakeStoreTransport(),
                )
                self.assertEqual(code, 2)
        for version in (VERSION + "\n", VERSION + ".0", "v" + VERSION):
            with self.subTest(version=version):
                code, _, _, _ = self.run_cli(
                    ["submit", "--commit", COMMIT, "--version", version, "--out", self.out_dir],
                    gh=FakeGitHub(),
                    transport=FakeStoreTransport(),
                )
                self.assertEqual(code, 2)

    def test_retry_after_accepts_ascii_digits_only(self):
        self.assertEqual(submit._retry_delay(0, {"Retry-After": "5"}), 5)
        self.assertEqual(submit._retry_delay(0, {"Retry-After": "²"}), 1.0)
        self.assertEqual(submit._retry_delay(1, {"Retry-After": "٥"}), 2.0)


def _workflow_run(**changes):
    base = {
        "id": 42,
        "run_number": 100,
        "run_attempt": 1,
        "head_sha": COMMIT,
        "event": "push",
        "head_branch": "master",
        "status": "completed",
        "conclusion": "success",
        "repository": REPO,
        "head_repository": REPO,
    }
    base.update(changes)
    return base


class PushRunWaitTest(StoreSubmitTestBase):
    def _runs_polls(self, gh):
        return [
            call[1] for call in gh.calls
            if call[:1] == ["api"]
            and call[1].startswith("repos/vgrippa/myflames/actions/workflows/windows-desktop.yml/runs?")
        ]

    def test_in_progress_then_success_submits_and_sleeps_per_poll(self):
        statuses = ("queued", "in_progress", "waiting", "requested", "pending")
        pr_noise = _workflow_run(id=99, run_number=200, event="pull_request", status="in_progress", conclusion=None)
        sequence = [[pr_noise, _workflow_run(status=st, conclusion=None)] for st in statuses]
        sequence.append([pr_noise, _workflow_run(status="completed", conclusion="success")])

        gh = FakeGitHub(workflow_runs_sequence=sequence)
        store = FakeStoreTransport()
        code, stdout, stderr, sleeps = self.run_cli(
            SUBMIT_ARGS + ["--out", self.out_dir], gh=gh, transport=store
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(sleeps, [60] * len(statuses) + [30, 30])
        self.assertEqual(len(self._runs_polls(gh)), len(statuses) + 1)
        wait_lines = [line for line in stdout.splitlines() if "windows-desktop.yml run 42" in line]
        self.assertEqual(len(wait_lines), len(statuses))
        for line, st in zip(wait_lines, statuses):
            self.assertIn(st, line)
        self.assertTrue(os.path.isfile(os.path.join(self.out_dir, "store-submission-%s.json" % VERSION)))

        # Dry run also waits before selecting the run.
        dry_out = os.path.join(self.parent, "dry_wait")
        dry_gh = FakeGitHub(workflow_runs_sequence=[
            [_workflow_run(status="in_progress", conclusion=None)],
            [_workflow_run(status="in_progress", conclusion=None)],
            [_workflow_run(status="completed", conclusion="success")],
        ])
        dry_store = FakeStoreTransport()
        dry_code, dry_out_text, dry_err, dry_sleeps = self.run_cli(
            SUBMIT_ARGS + ["--out", dry_out, "--dry-run"], gh=dry_gh, transport=dry_store
        )
        self.assertEqual(dry_code, 0, dry_err)
        self.assertEqual(dry_store.requests, [])
        self.assertEqual(dry_sleeps, [60, 60])
        self.assertEqual(dry_out_text.count("windows-desktop.yml run 42 (status: in_progress)"), 2)
        self.assertTrue(os.path.isfile(os.path.join(dry_out, "plan.json")))

    def test_in_progress_then_failure_refuses_with_run_id_and_conclusion(self):
        for conclusion in ("failure", "cancelled", "timed_out"):
            with self.subTest(conclusion=conclusion):
                out_dir = os.path.join(self.parent, "fail_" + conclusion)
                gh = FakeGitHub(workflow_runs_sequence=[
                    [_workflow_run(id=42, status="in_progress", conclusion=None)],
                    [_workflow_run(id=42, status="completed", conclusion=conclusion)],
                ])
                store = FakeStoreTransport()
                code, stdout, stderr, sleeps = self.run_cli(
                    SUBMIT_ARGS + ["--out", out_dir], gh=gh, transport=store
                )
                self.assertEqual(code, 1)
                self.assertIn("42", stderr)
                self.assertIn(conclusion, stderr)
                self.assertEqual(sleeps, [60])
                self.assertEqual(stdout.count("windows-desktop.yml run 42 (status: in_progress)"), 1)
                self.assertEqual(store.requests, [])
                self.assertEqual(gh.downloads, [])
                self.assertFalse(os.path.exists(out_dir))

        # Already completed unsuccessfully on the first poll.
        out_first = os.path.join(self.parent, "fail_immediate")
        gh_first = FakeGitHub(workflow_runs_sequence=[
            [_workflow_run(id=77, status="completed", conclusion="failure")],
        ])
        store_first = FakeStoreTransport()
        code, _, stderr, sleeps = self.run_cli(
            SUBMIT_ARGS + ["--out", out_first], gh=gh_first, transport=store_first
        )
        self.assertEqual(code, 1)
        self.assertIn("77", stderr)
        self.assertIn("failure", stderr)
        self.assertEqual(sleeps, [])
        self.assertEqual(store_first.requests, [])
        self.assertFalse(os.path.exists(out_first))

    def test_never_completes_refuses_after_bound_without_real_sleep(self):
        for extra_flags in ([], ["--dry-run"]):
            label = "dry" if extra_flags else "real"
            with self.subTest(mode=label):
                out_dir = os.path.join(self.parent, "timeout_" + label)
                gh = FakeGitHub(workflow_runs_sequence=[
                    [_workflow_run(id=42, status="in_progress", conclusion=None)]
                ])
                store = FakeStoreTransport()
                started = submit.time.monotonic()
                code, stdout, stderr, sleeps = self.run_cli(
                    SUBMIT_ARGS + ["--out", out_dir] + extra_flags, gh=gh, transport=store
                )
                elapsed = submit.time.monotonic() - started
                self.assertLess(elapsed, 5.0)
                self.assertEqual(code, 1)
                self.assertEqual(sleeps, [60] * 50)
                self.assertEqual(sum(sleeps), 50 * 60)
                self.assertIn("42", stderr)
                self.assertIn("in_progress", stderr)
                self.assertEqual(len(self._runs_polls(gh)), 51)
                self.assertEqual(stdout.count("windows-desktop.yml run 42 (status: in_progress)"), 51)
                self.assertEqual(store.requests, [])
                self.assertEqual(gh.downloads, [])
                self.assertFalse(os.path.exists(out_dir))

    def test_wait_bound_holds_with_api_latency_and_cuts_the_last_sleep(self):
        clock = [0.0]
        sleeps = []
        gh = FakeGitHub(workflow_runs_sequence=[[_workflow_run(id=42, status="in_progress", conclusion=None)]])

        def slow_gh(args):
            clock[0] += 7.0
            return gh(args)

        def fake_sleep(seconds):
            sleeps.append(seconds)
            clock[0] += seconds

        endpoint = (
            "repos/%s/actions/workflows/%s/runs?head_sha=%s&event=push&branch=master&per_page=100"
            % (submit.REPOSITORY, submit.WORKFLOW_FILE, COMMIT)
        )
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(submit.Refused) as raised:
                submit._wait_for_push_run(
                    slow_gh, endpoint, COMMIT, sleep=fake_sleep, monotonic=lambda: clock[0],
                    wait_interval=60, wait_timeout=3000,
                )
        self.assertLessEqual(clock[0], 3000 + 7.0, "at most one API request past the deadline")
        self.assertLess(sleeps[-1], 60, "the last sleep is cut to the time left")
        self.assertIn("timed out", str(raised.exception))
        self.assertIn("42", str(raised.exception))

    def test_gh_api_requests_are_bounded_and_a_timeout_refuses(self):
        expired = subprocess.TimeoutExpired(["gh", "api"], submit.GH_API_TIMEOUT_SECONDS)
        with mock.patch.object(submit.subprocess, "run", side_effect=expired) as run:
            with self.assertRaises(submit.Refused) as raised:
                submit._gh_api_json(submit.default_gh_runner, "repos/vgrippa/myflames/commits/x")
        self.assertEqual(run.call_args[1].get("timeout"), submit.GH_API_TIMEOUT_SECONDS)
        self.assertIn("timed out", str(raised.exception))
        # Artifact downloads keep no limit of their own (the job's timeout bounds them).
        with mock.patch.object(submit.subprocess, "run") as run:
            submit.default_gh_runner(["run", "download", "1", "-R", submit.REPOSITORY])
        self.assertIsNone(run.call_args[1].get("timeout"))

    def test_no_run_keeps_today_refusal(self):
        expected = (
            "no successful push run of windows-desktop.yml on master for %s; "
            "merge the release and let it build first" % COMMIT
        )
        non_qualifying = [
            [],
            [_workflow_run(id=11, event="pull_request", status="in_progress", conclusion=None)],
            [_workflow_run(id=12, event="workflow_dispatch", status="in_progress", conclusion=None)],
            [_workflow_run(id=13, head_branch="other", status="in_progress", conclusion=None)],
            [_workflow_run(id=14, head_repository={"full_name": "someone/myflames"}, status="in_progress", conclusion=None)],
            [_workflow_run(id=15, repository={"full_name": "someone/myflames"}, status="in_progress", conclusion=None)],
            [_workflow_run(id=16, head_sha=OTHER_COMMIT, status="in_progress", conclusion=None)],
        ]
        for index, runs in enumerate(non_qualifying):
            with self.subTest(index=index):
                out_dir = os.path.join(self.parent, "none_%d" % index)
                gh = FakeGitHub(workflow_runs_sequence=[runs])
                store = FakeStoreTransport()
                code, stdout, stderr, sleeps = self.run_cli(
                    SUBMIT_ARGS + ["--out", out_dir], gh=gh, transport=store
                )
                self.assertEqual(code, 1)
                self.assertIn(expected, stderr)
                self.assertEqual(sleeps, [])
                self.assertEqual(stdout, "")
                self.assertEqual(store.requests, [])
                self.assertEqual(gh.downloads, [])
                self.assertFalse(os.path.exists(out_dir))

    def test_completed_success_on_first_read_does_not_sleep(self):
        gh = FakeGitHub()
        store = FakeStoreTransport(
            status_sequence=[{"status": "PreProcessing", "statusDetails": {"errors": [], "warnings": []}}]
        )
        code, stdout, stderr, sleeps = self.run_cli(
            SUBMIT_ARGS + ["--out", self.out_dir], gh=gh, transport=store
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(sleeps, [])
        self.assertEqual(len(self._runs_polls(gh)), 1)
        self.assertNotIn("waiting for", stdout)

        dry_out = os.path.join(self.parent, "dry_immediate")
        dry_gh = FakeGitHub()
        dry_code, dry_stdout, dry_err, dry_sleeps = self.run_cli(
            SUBMIT_ARGS + ["--out", dry_out, "--dry-run"], gh=dry_gh, transport=FakeStoreTransport()
        )
        self.assertEqual(dry_code, 0, dry_err)
        self.assertEqual(dry_sleeps, [])
        self.assertEqual(len(self._runs_polls(dry_gh)), 1)
        self.assertNotIn("waiting for", dry_stdout)


def _listing(**changes):
    """A copy of FIXTURE_LISTING with keys replaced; a value of None removes the key."""
    listing = json.loads(json.dumps(FIXTURE_LISTING))
    for key, value in changes.items():
        if value is None:
            listing.pop(key, None)
        else:
            listing[key] = value
    return listing


class StoreListingLoaderTest(unittest.TestCase):
    """apps/desktop/store/listing.json: schema, Store text rules, image paths and PNG checks."""

    def setUp(self):
        self.parent = tempfile.mkdtemp(prefix="store-listing-test-")
        self.addCleanup(shutil.rmtree, self.parent, True)
        self.count = 0

    def folder(self):
        self.count += 1
        return os.path.join(self.parent, "case-%03d" % self.count)

    def load(self, listing=None, images=None, raw=None):
        return submit.load_store_listing(write_listing(self.folder(), listing, images, raw))

    def assertRefused(self, expected, listing=None, images=None, raw=None):
        with self.assertRaises(submit.Refused) as ctx:
            self.load(listing, images, raw)
        message = str(ctx.exception)
        self.assertIn(expected, message)
        self.assertNotIn("\n", message)
        return message

    def test_fixture_loads_text_features_and_images_in_order(self):
        listing = self.load()
        self.assertEqual(
            listing.text,
            {
                "description": FIXTURE_LISTING["description"],
                "shortDescription": FIXTURE_LISTING["shortDescription"],
                "copyrightAndTrademarkInfo": FIXTURE_LISTING["copyrightAndTrademarkInfo"],
                "licenseTerms": FIXTURE_LISTING["licenseTerms"],
            },
        )
        self.assertEqual(listing.features, tuple(FIXTURE_LISTING["features"]))
        images = fixture_images()
        self.assertEqual(
            [(i.image_type, i.zip_name, i.width, i.height, i.caption) for i in listing.images],
            [
                ("Screenshot", "listing/screenshot-01.png", 1366, 768, "Landscape fixture caption"),
                ("Screenshot", "listing/screenshot-02.png", 768, 1366, ""),
                ("Icon", "listing/icon.png", 300, 300, ""),
            ],
        )
        self.assertEqual(listing.images[0].data, images["screenshots/01-landscape.png"])
        self.assertEqual(listing.images[2].sha256, hashlib.sha256(images["icon-300.png"]).hexdigest())

    def test_optional_text_fields_may_be_absent_and_caption_defaults_to_empty(self):
        listing = self.load(_listing(
            shortDescription=None, copyrightAndTrademarkInfo=None, licenseTerms=None,
            screenshots=[{"file": "screenshots/01-landscape.png"}],
        ))
        self.assertEqual(list(listing.text), ["description"])
        self.assertEqual(listing.images[0].caption, "")
        empty = self.load(_listing(shortDescription="", copyrightAndTrademarkInfo="", licenseTerms="", features=[]))
        self.assertEqual(empty.text["shortDescription"], "")
        self.assertEqual(empty.features, ())

    def test_file_level_refusals(self):
        missing = os.path.join(self.parent, "nowhere", "listing.json")
        with self.assertRaises(submit.Refused) as ctx:
            submit.load_store_listing(missing)
        self.assertIn("not found; submit takes the Store listing from this file", str(ctx.exception))
        self.assertRefused("is not valid JSON (line 1 column", raw=b"{not json")
        self.assertRefused("is not UTF-8 text", raw=b'{"description": "\xff"}')
        self.assertRefused("must be a JSON object", raw=b"[]")
        self.assertRefused("repeats the key description", raw=b'{"description": "a", "description": "b"}')
        self.assertRefused("is larger than 1048576 bytes", raw=b" " * (submit.MAX_LISTING_FILE_BYTES + 1))
        # A symlinked listing file and a folder are refused.
        real = write_listing(self.folder())
        link = os.path.join(self.parent, "link-listing.json")
        os.symlink(real, link)
        for path in (link, os.path.dirname(real)):
            with self.subTest(path=path):
                with self.assertRaises(submit.Refused) as ctx:
                    submit.load_store_listing(path)
                self.assertIn("must be a regular file, not a symlink", str(ctx.exception))

    def test_schema_keys_version_and_language(self):
        self.assertRefused("unknown keys: supportContact", _listing(supportContact="x"))
        self.assertRefused("unknown keys: title, websiteUrl", _listing(title="x", websiteUrl="y"))
        for key in submit.LISTING_REQUIRED_KEYS:
            with self.subTest(missing=key):
                self.assertRefused("missing required keys: %s" % key, _listing(**{key: None}))
        for bad in ("store-listing-1.1", "store-listing-1", 1):
            with self.subTest(schema_version=bad):
                self.assertRefused('schema_version must be "store-listing-1.0"', _listing(schema_version=bad))
        for bad in ("en-US", "pt-br", ""):
            with self.subTest(language=bad):
                self.assertRefused('language must be "en-us"', _listing(language=bad))

    def test_description_rules(self):
        self.load(_listing(description="d" * 10000))
        self.load(_listing(description="Multi\nline, a < b and a<3 and email-like text."))
        cases = (
            ("", "description has 0 characters; allowed 1 to 10000"),
            ("d" * 10001, "description has 10001 characters; allowed 1 to 10000"),
            ("   \n ", "description is blank"),
            (5, "description must be a string"),
            ("Bold <b>text</b>", "description has HTML markup at character 6"),
            ("Close </p>", "description has HTML markup at character 7"),
            ("See http://example.com", "description has a URL at character 5"),
            ("See HTTPS://example.com", "description has a URL at character 5"),
            ("See www.example.com", "description has a URL at character 5"),
            ("Tab\there", "description has a character not allowed in Store text (U+0009, Cc, at character 4)"),
            ("CR\r\nLF", "description has a character not allowed in Store text (U+000D, Cc, at character 3)"),
            ("Del\x7f", "description has a character not allowed in Store text (U+007F, Cc, at character 4)"),
            ("Next\x85line", "description has a character not allowed in Store text (U+0085, Cc, at character 5)"),
            ("Nul\x00", "description has a character not allowed in Store text (U+0000, Cc, at character 4)"),
        )
        for value, expected in cases:
            with self.subTest(value=value):
                self.assertRefused(expected, _listing(description=value))

    def test_short_description_copyright_and_license_rules(self):
        self.load(_listing(shortDescription="s" * 1000, copyrightAndTrademarkInfo="c" * 200, licenseTerms="l" * 10000))
        self.load(_listing(shortDescription="a\nb", licenseTerms="a\nb"))
        cases = (
            ("shortDescription", "s" * 1001, "shortDescription has 1001 characters; allowed 0 to 1000"),
            ("shortDescription", "go to www.x.io", "shortDescription has a URL"),
            ("shortDescription", "<i>x", "shortDescription has HTML markup"),
            ("shortDescription", 1, "shortDescription must be a string"),
            ("copyrightAndTrademarkInfo", "c" * 201, "copyrightAndTrademarkInfo has 201 characters; allowed 0 to 200"),
            ("copyrightAndTrademarkInfo", "a\nb", "copyrightAndTrademarkInfo has a character not allowed in Store text (U+000A, Cc"),
            ("licenseTerms", "l" * 10001, "licenseTerms has 10001 characters; allowed 0 to 10000"),
            ("licenseTerms", "https://example.com/terms", "licenseTerms has a URL"),
            ("licenseTerms", "a\tb", "licenseTerms has a character not allowed in Store text (U+0009, Cc"),
        )
        for key, value, expected in cases:
            with self.subTest(key=key, value=value[:20] if isinstance(value, str) else value):
                self.assertRefused(expected, _listing(**{key: value}))

    def test_features_rules(self):
        self.load(_listing(features=["f%02d %s" % (i, "x" * 190) for i in range(20)]))
        self.load(_listing(features=["Plain - dash inside", "Stars * inside", "f" * 200]))
        cases = (
            ("not a list", "features must be a list of strings"),
            (["f"] * 21, "features has 21 entries; allowed 0 to 20"),
            (["ok", 3], "features[1] must be a string"),
            ([""], "features[0] has 0 characters; allowed 1 to 200"),
            (["  "], "features[0] is blank"),
            (["f" * 201], "features[0] has 201 characters; allowed 1 to 200"),
            (["- Dash bullet"], "features[0] starts with a bullet character; the Store adds the bullets"),
            (["ok", "* Star bullet"], "features[1] starts with a bullet character"),
            (["\u2022 Dot bullet"], "features[0] starts with a bullet character"),
            (["  - Indented bullet"], "features[0] starts with a bullet character"),
            (["Two\nlines"], "features[0] has a character not allowed in Store text (U+000A, Cc, at character 4)"),
            (["<em>x</em>"], "features[0] has HTML markup at character 1"),
            (["Docs at www.example.com"], "features[0] has a URL at character 9"),
        )
        for value, expected in cases:
            with self.subTest(value=value if isinstance(value, str) else value[:2]):
                self.assertRefused(expected, _listing(features=value))

    def test_screenshot_entries(self):
        images = fixture_images()
        many = {}
        entries = []
        for index in range(11):
            name = "screenshots/s%02d.png" % index
            many[name] = png_bytes(1920, 1080, name.encode("ascii"))
            entries.append({"file": name, "caption": "c" * 200})
        many["icon-300.png"] = images["icon-300.png"]
        loaded = self.load(_listing(screenshots=entries[:10]), images=many)
        self.assertEqual(
            [i.zip_name for i in loaded.images],
            ["listing/screenshot-%02d.png" % n for n in range(1, 11)] + ["listing/icon.png"],
        )
        cases = (
            ([], "screenshots has 0 entries; allowed 1 to 10"),
            (entries, "screenshots has 11 entries; allowed 1 to 10"),
            ({"file": "x"}, "screenshots must be a list"),
            (["screenshots/s00.png"], "screenshots[0] must be an object with file and caption"),
            ([{"file": "screenshots/s00.png", "alt": "x"}], "screenshots[0] has unknown keys: alt"),
            ([{"caption": "x"}], "screenshots[0] has no file"),
            ([{"file": "screenshots/s00.png", "caption": "c" * 201}],
             "screenshots[0].caption has 201 characters; allowed 0 to 200"),
            ([{"file": "screenshots/s00.png", "caption": "a\nb"}],
             "screenshots[0].caption has a character not allowed in Store text (U+000A, Cc"),
            ([{"file": "screenshots/s00.png", "caption": "see www.x.io"}], "screenshots[0].caption has a URL"),
        )
        for value, expected in cases:
            with self.subTest(expected=expected):
                self.assertRefused(expected, _listing(screenshots=value), images=many)

    def test_image_paths_stay_inside_the_listing_folder(self):
        not_plain = "is not a plain relative path inside the listing folder"
        for bad in (
            "/etc/icon-300.png", "../icon-300.png", "screenshots/../icon-300.png", "./icon-300.png",
            ".icon.png", "-icon.png", "screenshots\\01-landscape.png", "C:/icon-300.png",
            "screenshots//01-landscape.png", "screenshots/", "icon 300.png", "a" * 256,
        ):
            with self.subTest(icon=bad):
                echoed = re.sub(r"[^A-Za-z0-9._/-]", "?", bad)[:120]
                self.assertRefused("icon %s %s" % (echoed, not_plain), _listing(icon=bad))
        self.assertRefused("icon must be a non-empty relative path", _listing(icon=""))
        self.assertRefused("icon must be a non-empty relative path", _listing(icon=7))
        self.assertRefused("icon missing.png not found", _listing(icon="missing.png"))
        self.assertRefused("icon icon-300.png/x.png not found", _listing(icon="icon-300.png/x.png"))
        self.assertRefused("screenshots[0].file screenshots is not a regular file",
                           _listing(screenshots=[{"file": "screenshots"}]))

    def test_symlinks_and_duplicates_refused(self):
        folder = write_listing(self.folder())
        base = os.path.dirname(folder)
        os.symlink(os.path.join(base, "icon-300.png"), os.path.join(base, "icon-link.png"))
        os.symlink(os.path.join(base, "screenshots"), os.path.join(base, "shots-link"))
        os.link(os.path.join(base, "screenshots", "01-landscape.png"), os.path.join(base, "hard.png"))
        cases = (
            (_listing(icon="icon-link.png"), "icon icon-link.png is or passes through a symlink"),
            (_listing(screenshots=[{"file": "shots-link/01-landscape.png"}]),
             "screenshots[0].file shots-link/01-landscape.png is or passes through a symlink"),
            (_listing(screenshots=[{"file": "screenshots/01-landscape.png"}, {"file": "screenshots/01-landscape.png"}]),
             "screenshots[1].file screenshots/01-landscape.png is used more than once"),
            (_listing(screenshots=[{"file": "screenshots/01-landscape.png"}, {"file": "hard.png"}]),
             "screenshots[1].file hard.png is used more than once"),
            (_listing(icon="screenshots/01-landscape.png"), "icon screenshots/01-landscape.png is used more than once"),
        )
        for listing, expected in cases:
            with self.subTest(expected=expected):
                with open(folder, "w", encoding="utf-8") as handle:
                    json.dump(listing, handle)
                with self.assertRaises(submit.Refused) as ctx:
                    submit.load_store_listing(folder)
                self.assertIn(expected, str(ctx.exception))

    def test_image_over_50_mb_refused_before_reading(self):
        folder = write_listing(self.folder())
        big = os.path.join(os.path.dirname(folder), "big.png")
        with open(big, "wb") as handle:
            handle.truncate(submit.MAX_LISTING_IMAGE_BYTES + 1)
        with open(folder, "w", encoding="utf-8") as handle:
            json.dump(_listing(screenshots=[{"file": "big.png"}]), handle)
        with self.assertRaises(submit.Refused) as ctx:
            submit.load_store_listing(folder)
        self.assertIn("screenshots[0].file big.png is 52428801 bytes; the Store takes at most 52428800", str(ctx.exception))

    def test_png_parse_signature_truncation_and_header(self):
        good = png_bytes(300, 300)
        bad_crc = bytearray(good)
        bad_crc[30] ^= 0xFF
        not_ihdr = good[:12] + b"IHDX" + good[16:]
        cases = (
            (b"", "is not a PNG file (wrong signature)"),
            (b"\xff\xd8\xff\xe0" + b"\x00" * 60, "is not a PNG file (wrong signature)"),
            (b"GIF89a" + good[6:], "is not a PNG file (wrong signature)"),
            (good[:8], "is a truncated PNG file"),
            (good[:40], "is a truncated PNG file"),
            (good[:-1], "is a truncated PNG file (no IEND chunk at the end)"),
            (good[:-12], "is a truncated PNG file (no IEND chunk at the end)"),
            (bytes(bad_crc), "has no valid PNG IHDR header"),
            (not_ihdr, "has no valid PNG IHDR header"),
            (png_bytes(0, 300), "has no valid PNG IHDR header"),
            (png_bytes(300, 2 ** 31), "has no valid PNG IHDR header"),
        )
        for data, expected in cases:
            with self.subTest(expected=expected, size=len(data)):
                images = fixture_images()
                images["icon-300.png"] = data
                self.assertRefused("icon icon-300.png " + expected, images=images)

    def test_icon_and_screenshot_dimensions(self):
        for size, ok in (((300, 300), True), ((301, 300), False), ((300, 299), False), ((600, 600), False)):
            with self.subTest(icon=size):
                images = fixture_images()
                images["icon-300.png"] = png_bytes(*size)
                if ok:
                    self.load(images=images)
                else:
                    self.assertRefused("icon icon-300.png is %dx%d; the Store icon must be 300x300" % size, images=images)
        for size, ok in (
            ((1366, 768), True), ((768, 1366), True), ((3840, 2160), True), ((2160, 3840), True),
            ((1365, 768), False), ((1366, 767), False), ((767, 1366), False), ((768, 1365), False),
            ((1366, 1366), True), ((5000, 700), False),
        ):
            with self.subTest(screenshot=size):
                images = fixture_images()
                images["screenshots/01-landscape.png"] = png_bytes(*size)
                if ok:
                    self.load(images=images)
                else:
                    self.assertRefused(
                        "screenshots[0].file screenshots/01-landscape.png is %dx%d; screenshots must be at least "
                        "1366x768 (landscape) or 768x1366 (portrait)" % size,
                        images=images,
                    )


class ListingSubmissionEditTest(unittest.TestCase):
    """The copied submission takes the listing text and replaces Screenshot and Icon images only."""

    def setUp(self):
        self.parent = tempfile.mkdtemp(prefix="store-listing-edit-")
        self.addCleanup(shutil.rmtree, self.parent, True)
        self.listing = submit.load_store_listing(write_listing(self.parent))

    def _copied(self):
        submission = _base_submission()
        base = submission["listings"]["en-us"]["baseListing"]
        base.update({
            "shortDescription": "Old short",
            "copyrightAndTrademarkInfo": "Old copyright",
            "licenseTerms": "Old terms",
            "features": ["Old feature"],
            "keywords": ["mysql"],
            "privacyPolicy": "",
            "recommendedHardware": [],
        })
        base["images"] = [
            {"fileName": "screen1.png", "fileStatus": "Uploaded", "id": "img-1", "description": "Old", "imageType": "Screenshot"},
            {"fileName": "logo.png", "fileStatus": "Uploaded", "id": "img-2", "imageType": "Icon"},
            {"fileName": "poster.png", "fileStatus": "Uploaded", "id": "img-3", "imageType": "StoreLogo9x16"},
            {"fileName": "hero.png", "fileStatus": "Uploaded", "id": "img-4", "imageType": "PromotionalArt16x9"},
            {"fileName": "xbox.png", "fileStatus": "Uploaded", "id": "img-5", "imageType": "XboxScreenshot"},
            "not an image object",
        ]
        return submission

    def _edit(self, submission, listing=None):
        return submit.edit_submission(
            submission, "myflames-3.7.1-windows-x64-store.appx", "New notes", "Cert notes", "manual",
            self.listing if listing is None else listing,
        )

    def test_fields_set_others_kept_and_images_replaced_in_order(self):
        copied = self._copied()
        edited = self._edit(copied)
        base = edited["listings"]["en-us"]["baseListing"]
        self.assertEqual(base["description"], FIXTURE_LISTING["description"])
        self.assertEqual(base["shortDescription"], FIXTURE_LISTING["shortDescription"])
        self.assertEqual(base["features"], FIXTURE_LISTING["features"])
        self.assertEqual(base["copyrightAndTrademarkInfo"], FIXTURE_LISTING["copyrightAndTrademarkInfo"])
        self.assertEqual(base["licenseTerms"], FIXTURE_LISTING["licenseTerms"])
        self.assertEqual(base["releaseNotes"], "New notes")
        self.assertEqual(base["title"], "myflames")
        self.assertEqual(base["keywords"], ["mysql"])
        self.assertEqual(base["privacyPolicy"], "")
        self.assertEqual(base["recommendedHardware"], [])
        self.assertEqual(edited["applicationCategory"], "DeveloperTools")
        self.assertEqual(
            base["images"][:6],
            [
                {"fileName": "screen1.png", "fileStatus": "PendingDelete", "id": "img-1", "description": "Old", "imageType": "Screenshot"},
                {"fileName": "logo.png", "fileStatus": "PendingDelete", "id": "img-2", "imageType": "Icon"},
                {"fileName": "poster.png", "fileStatus": "Uploaded", "id": "img-3", "imageType": "StoreLogo9x16"},
                {"fileName": "hero.png", "fileStatus": "Uploaded", "id": "img-4", "imageType": "PromotionalArt16x9"},
                {"fileName": "xbox.png", "fileStatus": "Uploaded", "id": "img-5", "imageType": "XboxScreenshot"},
                "not an image object",
            ],
        )
        self.assertEqual(
            base["images"][6:],
            [
                {"fileName": "listing/screenshot-01.png", "fileStatus": "PendingUpload", "imageType": "Screenshot",
                 "description": "Landscape fixture caption"},
                {"fileName": "listing/screenshot-02.png", "fileStatus": "PendingUpload", "imageType": "Screenshot",
                 "description": ""},
                {"fileName": "listing/icon.png", "fileStatus": "PendingUpload", "imageType": "Icon", "description": ""},
            ],
        )
        # The copy given to edit_submission is not changed.
        self.assertEqual(copied["listings"]["en-us"]["baseListing"]["images"][0]["fileStatus"], "Uploaded")

    def test_optional_fields_absent_from_the_file_keep_the_copied_values(self):
        folder = os.path.join(self.parent, "short")
        listing = submit.load_store_listing(write_listing(
            folder, _listing(shortDescription=None, copyrightAndTrademarkInfo=None, licenseTerms=None)
        ))
        base = self._edit(self._copied(), listing)["listings"]["en-us"]["baseListing"]
        self.assertEqual(base["shortDescription"], "Old short")
        self.assertEqual(base["copyrightAndTrademarkInfo"], "Old copyright")
        self.assertEqual(base["licenseTerms"], "Old terms")
        self.assertEqual(base["description"], FIXTURE_LISTING["description"])

    def test_missing_or_invalid_images_array(self):
        copied = self._copied()
        del copied["listings"]["en-us"]["baseListing"]["images"]
        base = self._edit(copied)["listings"]["en-us"]["baseListing"]
        self.assertEqual([i["fileName"] for i in base["images"]],
                         ["listing/screenshot-01.png", "listing/screenshot-02.png", "listing/icon.png"])
        copied = self._copied()
        copied["listings"]["en-us"]["baseListing"]["images"] = {"fileName": "x"}
        with self.assertRaises(submit.Refused) as ctx:
            self._edit(copied)
        self.assertIn("copied submission en-us baseListing has invalid images", str(ctx.exception))

    def test_zip_carries_validated_bytes_under_generated_names(self):
        listing_path = os.path.join(self.parent, "listing.json")
        listing = submit.load_store_listing(listing_path)
        # Changing a file after validation does not change what is uploaded.
        with open(os.path.join(self.parent, "icon-300.png"), "wb") as handle:
            handle.write(b"changed after validation")
        pkg = os.path.join(self.parent, "myflames-3.7.1-windows-x64-store.appx")
        with open(pkg, "wb") as handle:
            handle.write(_make_appx_bytes())
        store = FakeStoreTransport()
        client = submit.HttpClient(store, submit.Redactor(), sleep=lambda seconds: None)
        submit.upload_package_zip(client, submit.Redactor(), SAS_URL, pkg, block_size=256, listing_images=listing.images)
        with zipfile.ZipFile(io.BytesIO(store.reassemble_uploaded_zip())) as archive:
            names = archive.namelist()
            self.assertEqual(names, ["myflames-3.7.1-windows-x64-store.appx", "listing/screenshot-01.png",
                                     "listing/screenshot-02.png", "listing/icon.png"])
            self.assertEqual(archive.read("listing/icon.png"), fixture_images()["icon-300.png"])
        for source_name in fixture_images():
            self.assertNotIn(source_name, names)


class ListingSubmitFlowTest(StoreSubmitTestBase):
    """submit refuses a missing or bad listing before package or Store requests, and records the listing in the plan."""

    def test_missing_listing_file_refused_before_package_or_store_request(self):
        gh = FakeGitHub()
        store = FakeStoreTransport()
        missing = os.path.join(self.parent, "no-such-folder", "listing.json")
        code, stdout, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", self.out_dir, "--listing", missing], gh=gh, transport=store)
        self.assertEqual(code, 1)
        self.assertEqual(stderr.count("\n"), 1)
        self.assertIn("refused: Store listing %s not found; submit takes the Store listing from this file" % missing, stderr)
        self.assertEqual((gh.downloads, store.requests), ([], []))
        self.assertFalse(os.path.exists(self.out_dir))

    def test_default_listing_is_fetched_without_a_local_listing(self):
        gh = FakeGitHub(store_files=fixture_store_files())
        with mock.patch.object(submit, "load_store_listing", side_effect=AssertionError("local listing read")):
            code, _, stderr, _ = self.run_cli(
                SUBMIT_ARGS + ["--out", self.out_dir, "--dry-run"], env={}, gh=gh,
                transport=FakeStoreTransport(), use_fixture_listing=False,
            )
        self.assertEqual(code, 0, stderr)
        plan = json.loads(Path(self.out_dir, "plan.json").read_text(encoding="utf-8"))
        self.assertEqual(plan["listing"]["source"], "apps/desktop/store/listing.json")

    def test_bad_listing_refused_before_package_or_store_request(self):
        bad_images = fixture_images()
        bad_images["icon-300.png"] = png_bytes(512, 512)
        cases = (
            ("bad text", _listing(description="<p>html</p>"), None, "description has HTML markup"),
            ("bad feature", _listing(features=["- bullet"]), None, "features[0] starts with a bullet"),
            ("bad icon", None, bad_images, "icon icon-300.png is 512x512"),
            ("escaping path", _listing(icon="../icon-300.png"), None, "is not a plain relative path"),
        )
        for label, listing, images, expected in cases:
            for dry_run in (False, True):
                with self.subTest(label, dry_run=dry_run):
                    folder = os.path.join(self.parent, "%s-%s" % (label.replace(" ", "-"), dry_run))
                    path = write_listing(folder, listing, images)
                    out_dir = os.path.join(folder, "out")
                    gh = FakeGitHub()
                    store = FakeStoreTransport()
                    argv = SUBMIT_ARGS + ["--out", out_dir, "--listing", path] + (["--dry-run"] if dry_run else [])
                    code, stdout, stderr, _ = self.run_cli(argv, gh=gh, transport=store)
                    self.assertEqual(code, 1)
                    self.assertTrue(stderr.startswith("refused: Store listing "), stderr)
                    self.assertIn(expected, stderr)
                    self.assertEqual(stderr.count("\n"), 1)
                    self.assertEqual((gh.downloads, store.requests), ([], []))
                    self.assertFalse(os.path.exists(out_dir))

    def test_dry_run_plan_listing_object_has_counts_and_digests_only(self):
        code, stdout, stderr, _ = self.run_cli(
            SUBMIT_ARGS + ["--out", self.out_dir, "--dry-run"], env={}, gh=FakeGitHub(), transport=FakeStoreTransport()
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("listing with 3 images", stdout)
        plan_text = Path(self.out_dir, "plan.json").read_text(encoding="utf-8")
        plan = json.loads(plan_text)
        images = fixture_images()

        def digest(text):
            return {"chars": len(text), "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}

        self.assertEqual(
            plan["listing"],
            {
                "source": self.listing_path,
                "verified_at_commit": COMMIT,
                "schema_version": "store-listing-1.0",
                "language": "en-us",
                "text": {
                    "description": digest(FIXTURE_LISTING["description"]),
                    "shortDescription": digest(FIXTURE_LISTING["shortDescription"]),
                    "copyrightAndTrademarkInfo": digest(FIXTURE_LISTING["copyrightAndTrademarkInfo"]),
                    "licenseTerms": digest(FIXTURE_LISTING["licenseTerms"]),
                },
                "features": {
                    "count": 2,
                    "sha256": hashlib.sha256(
                        json.dumps(FIXTURE_LISTING["features"], separators=(",", ":")).encode("utf-8")
                    ).hexdigest(),
                },
                "images": [
                    {"imageType": "Screenshot", "zip_name": "listing/screenshot-01.png", "width": 1366, "height": 768,
                     "size": len(images["screenshots/01-landscape.png"]),
                     "sha256": hashlib.sha256(images["screenshots/01-landscape.png"]).hexdigest(),
                     "caption": digest("Landscape fixture caption")},
                    {"imageType": "Screenshot", "zip_name": "listing/screenshot-02.png", "width": 768, "height": 1366,
                     "size": len(images["screenshots/02-portrait.png"]),
                     "sha256": hashlib.sha256(images["screenshots/02-portrait.png"]).hexdigest(),
                     "caption": digest("")},
                    {"imageType": "Icon", "zip_name": "listing/icon.png", "width": 300, "height": 300,
                     "size": len(images["icon-300.png"]),
                     "sha256": hashlib.sha256(images["icon-300.png"]).hexdigest(),
                     "caption": digest("")},
                ],
            },
        )
        changes = plan["submission_changes"]
        self.assertEqual(
            changes["listings.en-us.baseListing.fields_from_listing"],
            ["description", "shortDescription", "copyrightAndTrademarkInfo", "licenseTerms", "features"],
        )
        self.assertEqual(
            changes["listings.en-us.baseListing.images"],
            {
                "existing_imageTypes": ["Icon", "Screenshot"],
                "existing_fileStatus": "PendingDelete",
                "append": [
                    {"fileName": "listing/screenshot-01.png", "fileStatus": "PendingUpload", "imageType": "Screenshot"},
                    {"fileName": "listing/screenshot-02.png", "fileStatus": "PendingUpload", "imageType": "Screenshot"},
                    {"fileName": "listing/icon.png", "fileStatus": "PendingUpload", "imageType": "Icon"},
                ],
            },
        )
        # The listing text itself is not in the plan (the plan carries counts and digests).
        for text in ("first line", "Fixture short", "Fixture feature one", "Copyright 2026", "Fixture license", "Landscape fixture"):
            self.assertNotIn(text, plan_text)

    def test_ten_screenshots_upload_in_file_order(self):
        names = ["shots/z%02d.png" % (9 - n) for n in range(10)]
        images = {name: png_bytes(1366, 768, name.encode("ascii")) for name in names}
        images["icon-300.png"] = png_bytes(300, 300)
        path = write_listing(
            os.path.join(self.parent, "ten"),
            _listing(screenshots=[{"file": name, "caption": "Shot %d" % n} for n, name in enumerate(names)]),
            images,
        )
        store = FakeStoreTransport()
        code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", self.out_dir, "--listing", path], gh=FakeGitHub(), transport=store)
        self.assertEqual(code, 0, stderr)
        appended = [i for i in store.put_submission_body["listings"]["en-us"]["baseListing"]["images"]
                    if i["fileStatus"] == "PendingUpload"]
        self.assertEqual([i["description"] for i in appended], ["Shot %d" % n for n in range(10)] + [""])
        with zipfile.ZipFile(io.BytesIO(store.reassemble_uploaded_zip())) as archive:
            for n, name in enumerate(names):
                self.assertEqual(archive.read("listing/screenshot-%02d.png" % (n + 1)), images[name])
            self.assertEqual(len(archive.namelist()), 12)


def _swap_before_open(test, match, action):
    """Patch store_submit.os.open: the first open whose (path, flags) match() runs action(flags) first."""
    real_open = os.open
    state = {"done": False}

    def fake_open(path, flags, mode=0o777, *, dir_fd=None):
        if not state["done"] and match(os.fspath(path), flags):
            state["done"] = True
            action(flags)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    patcher = mock.patch.object(submit.os, "open", fake_open)
    patcher.start()
    test.addCleanup(patcher.stop)
    return state


def _file_open(name):
    directory = getattr(os, "O_DIRECTORY", 0)
    return lambda path, flags: os.path.basename(path) == name and not flags & directory


class ListingTextClassesTest(unittest.TestCase):
    """Unicode classes, NFKC forms and markup forms the listing text rules refuse."""

    def setUp(self):
        self.parent = tempfile.mkdtemp(prefix="store-listing-text-")
        self.addCleanup(shutil.rmtree, self.parent, True)
        self.count = 0

    def load(self, listing=None, raw=None):
        self.count += 1
        return submit.load_store_listing(write_listing(os.path.join(self.parent, "c%03d" % self.count), listing, raw=raw))

    def refused(self, expected, listing=None, raw=None):
        with self.assertRaises(submit.Refused) as ctx:
            self.load(listing, raw)
        self.assertIn(expected, str(ctx.exception))

    def test_one_case_per_refused_class(self):
        not_allowed = "has a character not allowed in Store text"
        cases = (
            ("description", "a\u202eb", "description %s (U+202E, Cf, at character 2)" % not_allowed),
            ("description", "a\u200bb", "description %s (U+200B, Cf, at character 2)" % not_allowed),
            ("description", "\ufeffa", "description %s (U+FEFF, Cf, at character 1)" % not_allowed),
            ("description", "soft\u00adhyphen", "description %s (U+00AD, Cf, at character 5)" % not_allowed),
            ("description", "tag\U000E0041", "description %s (U+E0041, Cf, at character 4)" % not_allowed),
            ("description", "heart\u2764\ufe0f", "description %s (U+FE0F, variation selector, at character 7)" % not_allowed),
            ("description", "x\U000E0100", "description %s (U+E0100, variation selector, at character 2)" % not_allowed),
            ("description", "pua\ue000", "description %s (U+E000, Co, at character 4)" % not_allowed),
            ("description", "non\uffff", "description %s (U+FFFF, Cn, at character 4)" % not_allowed),
            ("copyrightAndTrademarkInfo", "a\u2028b", "copyrightAndTrademarkInfo %s (U+2028, Zl, at character 2)" % not_allowed),
            ("copyrightAndTrademarkInfo", "a\u2029b", "copyrightAndTrademarkInfo %s (U+2029, Zp, at character 2)" % not_allowed),
            ("description", "a\u2028b", "description %s (U+2028, Zl, at character 2)" % not_allowed),
            ("licenseTerms", "a\u2029b", "licenseTerms %s (U+2029, Zp, at character 2)" % not_allowed),
            ("features", ["next\u0085line"], "features[0] %s (U+0085, Cc, at character 5)" % not_allowed),
            ("description", "Visit \uff48\uff54\uff54\uff50\uff53\uff1a\uff0f\uff0fx",
             "description has a URL in its NFKC form (character 7 of that form)"),
            ("description", "\uff1cb\uff1ebold", "description has HTML markup in its NFKC form (character 1 of that form)"),
            ("description", "www\u3002x\u3002com", "description has a URL in its NFKC form (character 1 of that form)"),
            ("description", "<!-- -->", "description has HTML markup at character 1"),
            ("description", "<?xml?>", "description has HTML markup at character 1"),
        )
        for key, value, expected in cases:
            with self.subTest(expected=expected):
                self.refused(expected, _listing(**{key: value}))
        self.load(_listing(description="Caf\u00e9 \U0001F600, 3 < 4, em dash \u2014 and \u2764 kept.\nLine two."))

    def test_lone_surrogate_is_refused_by_the_rule(self):
        raw = json.dumps(_listing(description="a\ud800b")).encode("ascii")
        self.refused("description has a character not allowed in Store text (U+D800, Cs, at character 2)", raw=raw)
        raw = json.dumps(_listing(screenshots=[{"file": "screenshots/01-landscape.png", "caption": "\udc00"}])).encode("ascii")
        self.refused("screenshots[0].caption has a character not allowed in Store text (U+DC00, Cs, at character 1)", raw=raw)

    def test_c1_controls_in_single_line_fields(self):
        for key, value, label in (
            ("copyrightAndTrademarkInfo", "\x80", "copyrightAndTrademarkInfo"),
            ("features", ["x\x9f"], "features[0]"),
            ("screenshots", [{"file": "screenshots/01-landscape.png", "caption": "a\x85"}], "screenshots[0].caption"),
        ):
            with self.subTest(key=key):
                code = (value if isinstance(value, str) else (value[0] if isinstance(value[0], str) else value[0]["caption"]))[-1]
                self.refused("%s has a character not allowed in Store text (U+%04X, Cc" % (label, ord(code)), _listing(**{key: value}))


class _ListingOpenGuards:
    """The file opened is the file checked: no symlink, no swap, no FIFO (both ways of opening)."""

    def setUp(self):
        self.parent = tempfile.mkdtemp(prefix="store-listing-open-")
        self.addCleanup(shutil.rmtree, self.parent, True)
        self.path = write_listing(os.path.join(self.parent, "store"))
        self.base = os.path.dirname(self.path)
        self.icon = os.path.join(self.base, "icon-300.png")

    def refused(self, expected):
        with self.assertRaises(submit.Refused) as ctx:
            submit.load_store_listing(self.path)
        self.assertIn(expected, str(ctx.exception))

    def test_image_replaced_just_before_open_is_refused(self):
        def swap(flags):
            other = os.path.join(self.base, "other.png")
            with open(other, "wb") as handle:
                handle.write(png_bytes(300, 300, b"another file"))
            os.replace(other, self.icon)

        state = _swap_before_open(self, _file_open("icon-300.png"), swap)
        self.refused("Store listing icon icon-300.png changed while it was read")
        self.assertTrue(state["done"])

    def test_image_open_does_not_follow_a_symlink_to_the_same_file(self):
        def swap(flags):
            os.link(self.icon, os.path.join(self.base, "icon-keep.png"))
            os.remove(self.icon)
            os.symlink("icon-keep.png", self.icon)

        _swap_before_open(self, _file_open("icon-300.png"), swap)
        self.refused("Store listing icon icon-300.png cannot be read (")

    def test_listing_open_does_not_follow_a_symlink_to_the_same_file(self):
        def swap(flags):
            os.link(self.path, os.path.join(self.base, "listing-keep.json"))
            os.remove(self.path)
            os.symlink("listing-keep.json", self.path)

        _swap_before_open(self, _file_open("listing.json"), swap)
        self.refused("Store listing %s cannot be read (" % self.path)

    def test_screenshots_folder_that_is_a_symlink_is_refused(self):
        shots = os.path.join(self.base, "screenshots")
        elsewhere = os.path.join(self.parent, "elsewhere")
        shutil.copytree(shots, elsewhere)
        shutil.rmtree(shots)
        os.symlink(elsewhere, shots)
        with self.assertRaises(submit.Refused):
            submit.load_store_listing(self.path)

    def test_a_reparse_point_counts_as_a_symlink(self):
        junction = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_size=0,
                                         st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        with self.assertRaises(submit._ListingFileProblem) as ctx:
            submit._check_listing_entry(junction, False, 100)
        self.assertEqual(ctx.exception.args[0], "symlink")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs mkfifo")
    def test_fifo_swapped_in_before_open_is_refused_without_blocking(self):
        def swap(flags):
            if not flags & os.O_NONBLOCK:
                raise AssertionError("the image open would wait on a FIFO")
            os.remove(self.icon)
            os.mkfifo(self.icon)

        _swap_before_open(self, _file_open("icon-300.png"), swap)
        self.refused("Store listing icon icon-300.png changed while it was read")

class ListingOpenGuardsTest(_ListingOpenGuards, unittest.TestCase):
    """Opening part by part through dir_fd (macOS, Linux), plus the folder and path rules."""

    def test_folder_swapped_for_a_symlink_before_open_is_refused(self):
        shots = os.path.join(self.base, "screenshots")
        other = os.path.join(self.base, "shots2")
        os.makedirs(other)
        for name in os.listdir(shots):
            os.link(os.path.join(shots, name), os.path.join(other, name))

        def swap(flags):
            os.rename(shots, shots + "-old")
            os.symlink("shots2", shots)

        # Opening the folder part (or, path by path, the file below it) swaps the folder first.
        state = _swap_before_open(self, lambda path, flags: path == "screenshots" or "/screenshots/" in path, swap)
        with self.assertRaises(submit.Refused) as ctx:
            submit.load_store_listing(self.path)
        self.assertTrue(state["done"])
        # The folder open refuses the symlink itself (ENOTDIR or ELOOP), not a later same-file check.
        self.assertIn("Store listing screenshots[0].file screenshots/01-landscape.png ", str(ctx.exception))
        self.assertNotIn("changed while it was read", str(ctx.exception))

    def test_folder_replaced_by_another_folder_before_open_is_refused(self):
        shots = os.path.join(self.base, "screenshots")
        other = os.path.join(self.base, "shots2")
        os.makedirs(other)
        for name in os.listdir(shots):
            os.link(os.path.join(shots, name), os.path.join(other, name))

        def swap(flags):
            os.rename(shots, shots + "-old")
            os.rename(other, shots)

        directory = getattr(os, "O_DIRECTORY", 0)
        _swap_before_open(self, lambda path, flags: path == "screenshots" and bool(flags & directory), swap)
        self.refused("Store listing screenshots[0].file screenshots/01-landscape.png changed while it was read")

    def test_path_cap_is_255_characters(self):
        for length, expected in ((256, "is not a plain relative path"), (255, "not found")):
            with self.subTest(length=length):
                path = "a" * 100 + "/" + "b" * 100 + "/" + "c" * (length - 202)
                self.assertEqual(len(path), length)
                with open(self.path, "w", encoding="utf-8") as handle:
                    json.dump(_listing(icon=path), handle)
                # Messages show at most 120 characters of a listing-controlled path.
                self.refused("Store listing icon %s %s" % (path[:120], expected))

    def test_default_folder_through_a_symlinked_parent_is_refused(self):
        repo = os.path.join(self.parent, "repo")
        elsewhere = os.path.join(self.parent, "elsewhere")
        write_listing(os.path.join(elsewhere, "desktop", "store"))
        os.makedirs(os.path.join(repo, "apps"))
        os.symlink(os.path.join(elsewhere, "desktop"), os.path.join(repo, "apps", "desktop"))
        with mock.patch.object(submit, "REPO_ROOT", repo):
            with self.assertRaises(submit.Refused) as ctx:
                submit.load_store_listing(submit.default_listing_path())
        self.assertIn(
            "Store listing folder apps/desktop/store resolves to another folder; "
            "it must be apps/desktop/store inside this repository",
            str(ctx.exception),
        )
        real = os.path.join(self.parent, "real")
        write_listing(os.path.join(real, "apps", "desktop", "store"))
        with mock.patch.object(submit, "REPO_ROOT", real):
            self.assertEqual(submit.load_store_listing(submit.default_listing_path()).source, "apps/desktop/store/listing.json")

    def test_messages_show_listing_paths_and_keys_with_a_safe_alphabet(self):
        cases = (
            (json.dumps(dict(FIXTURE_LISTING, **{"bad key\u202e\n": 1})).encode("utf-8"), "unknown keys: bad?key??"),
            (json.dumps(_listing(icon="\u00edcone\u202e.png")).encode("utf-8"), "icon ?cone?.png is not a plain relative path"),
            (b'{"dup\xc3\xa9": 1, "dup\xc3\xa9": 2}', "repeats the key dup?"),
            (json.dumps(_listing(screenshots=[{"file": "screenshots/01-landscape.png", "x\"y": 1}])).encode("utf-8"),
             "screenshots[0] has unknown keys: x?y"),
        )
        for raw, expected in cases:
            with self.subTest(expected=expected):
                with open(self.path, "wb") as handle:
                    handle.write(raw)
                self.refused(expected)
        spaced = os.path.join(self.parent, "with space", "listing.json")
        with self.assertRaises(submit.Refused) as ctx:
            submit.load_store_listing(spaced)
        self.assertIn("with?space/listing.json not found", str(ctx.exception))


class ListingOpenGuardsWithoutDirFdTest(_ListingOpenGuards, unittest.TestCase):
    """The same guards where the platform has no dir_fd (Windows): lstat per part, then the whole path."""

    def setUp(self):
        super().setUp()
        # Windows: no dir_fd, no O_NOFOLLOW, no O_NONBLOCK.
        for name, value in (("_LISTING_OPEN_BY_DIR_FD", False), ("_O_NOFOLLOW", 0), ("_O_NONBLOCK", 0)):
            patcher = mock.patch.object(submit, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    # Without O_NOFOLLOW the guarantee is that the file read is the file checked: a symlink to
    # the same file swapped in before the open reads that same file.
    def test_image_open_does_not_follow_a_symlink_to_the_same_file(self):
        def swap(flags):
            os.link(self.icon, os.path.join(self.base, "icon-keep.png"))
            os.remove(self.icon)
            os.symlink("icon-keep.png", self.icon)

        _swap_before_open(self, _file_open("icon-300.png"), swap)
        submit.load_store_listing(self.path)

    def test_listing_open_does_not_follow_a_symlink_to_the_same_file(self):
        def swap(flags):
            os.link(self.path, os.path.join(self.base, "listing-keep.json"))
            os.remove(self.path)
            os.symlink("listing-keep.json", self.path)

        _swap_before_open(self, _file_open("listing.json"), swap)
        submit.load_store_listing(self.path)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs mkfifo")
    def test_fifo_swapped_in_before_open_is_refused_without_blocking(self):
        # Without O_NONBLOCK an open would wait on a FIFO, so here the per-part lstat check is
        # what refuses one: a FIFO in place of the file is never opened.
        os.remove(self.icon)
        os.mkfifo(self.icon)
        self.refused("Store listing icon icon-300.png is not a regular file")


class ListingCommitBindingTest(StoreSubmitTestBase):
    """listing.json and every image must be the blobs committed at the release commit."""

    def test_newer_master_listing_does_not_change_release_submission(self):
        # Master holds different text and image bytes; the API represents the older release.
        newer_images = fixture_images()
        newer_images["screenshots/01-landscape.png"] = png_bytes(1600, 900)
        write_listing(os.path.dirname(self.listing_path), _listing(description="New master description"), newer_images)
        gh = FakeGitHub(store_files=fixture_store_files())
        store = FakeStoreTransport()
        with mock.patch.object(submit, "default_listing_path", return_value=self.listing_path), \
                mock.patch.object(submit, "load_store_listing", side_effect=AssertionError("local listing read")):
            code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", self.out_dir], gh=gh, transport=store,
                                               use_fixture_listing=False)
        self.assertEqual(code, 0, stderr)
        put = store.put_submission_body
        self.assertEqual(put["listings"]["en-us"]["baseListing"]["description"], FIXTURE_LISTING["description"])
        with zipfile.ZipFile(io.BytesIO(store.reassemble_uploaded_zip())) as archive:
            self.assertEqual(archive.read("listing/screenshot-01.png"), fixture_images()["screenshots/01-landscape.png"])
        listing_calls = [call[1] for call in gh.calls if call[0] == "api" and "/contents/apps/desktop/store" in call[1]]
        self.assertTrue(listing_calls)
        self.assertTrue(all(call.endswith("?ref=" + COMMIT) for call in listing_calls))
        compare = "repos/vgrippa/myflames/compare/%s...%s" % (COMMIT, MASTER_SHA)
        self.assertLess(gh.calls.index(["api", compare]), gh.calls.index(["api", listing_calls[0]]))

    def test_invalid_or_unreachable_commit_refused_before_any_listing_read(self):
        for command in ("submit", "listing"):
            for commit, gh, expected in (
                ("bad-ref", FakeGitHub(), 2),
                (COMMIT, FakeGitHub(compare_status="diverged", merge_base=OTHER_COMMIT), 1),
                (COMMIT, FakeGitHub(tag_commit=OTHER_COMMIT), 1),
            ):
                if command == "listing" and gh.tag_commit != COMMIT:
                    continue  # Listing-only validates master ancestry, without a release tag.
                with self.subTest(command=command, commit=commit, expected=expected):
                    store = FakeStoreTransport()
                    args = [command, "--commit", commit, "--out", self.out_dir]
                    if command == "submit":
                        args += ["--version", VERSION]
                    with mock.patch.object(submit, "load_store_listing", side_effect=AssertionError("local listing read")), \
                            mock.patch.object(submit, "load_committed_store_listing", side_effect=AssertionError("remote listing read")):
                        code, _, stderr, _ = self.run_cli(args, gh=gh, transport=store, use_fixture_listing=False)
                    self.assertEqual(code, expected, stderr)
                    self.assertFalse(any("/contents/apps/desktop/store" in " ".join(call) for call in gh.calls))
                    self.assertEqual((gh.downloads, store.requests), ([], []))
                    self.assertFalse(os.path.exists(self.out_dir))

    def test_listing_only_also_reads_committed_data(self):
        gh = FakeGitHub(store_files=fixture_store_files())
        store = FakeStoreTransport()
        with mock.patch.object(submit, "load_store_listing", side_effect=AssertionError("local listing read")):
            code, _, stderr, _ = self.run_cli(
                ["listing", "--commit", COMMIT, "--out", self.out_dir], gh=gh, transport=store,
                use_fixture_listing=False,
            )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(store.put_submission_body["listings"]["en-us"]["baseListing"]["description"],
                         FIXTURE_LISTING["description"])

    def test_large_image_contents_falls_back_to_pinned_blob(self):
        files = fixture_store_files()
        image = files["screenshots/01-landscape.png"]
        image_sha = git_blob(image)
        gh = FakeGitHub(store_files=files)
        blob_calls = []

        def large_image_gh(args):
            if args[1] == "repos/vgrippa/myflames/git/blobs/" + image_sha:
                blob_calls.append(args[1])
                body = {"sha": image_sha, "encoding": "base64", "content": base64.b64encode(image).decode("ascii")}
                return subprocess.CompletedProcess(["gh", *args], 0, stdout=json.dumps(body), stderr="")
            result = gh(args)
            if "/contents/apps/desktop/store/screenshots/01-landscape.png?" in args[1]:
                body = json.loads(result.stdout)
                body.update(encoding="none", content="")
                result.stdout = json.dumps(body)
            return result

        code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", self.out_dir, "--dry-run"],
                                          gh=large_image_gh, transport=FakeStoreTransport(), use_fixture_listing=False)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(blob_calls, ["repos/vgrippa/myflames/git/blobs/" + image_sha])

    def test_committed_data_refuses_corrupt_blobs_symlinks_and_escaping_paths(self):
        faults = {
            "sha": "does not match its committed blob",
            "type": "unexpected GitHub contents response",
            "base64": "cannot decode Store listing file",
            "path": "is not a plain relative path",
            "oversize": "is larger than",
            "encoded_length": "is larger than",
            "wrapped_length": "is larger than",
        }
        for fault, expected in faults.items():
            with self.subTest(fault=fault):
                out_dir = os.path.join(self.parent, "refused-" + fault)
                files = fixture_store_files()
                if fault == "path":
                    files["listing.json"] = json.dumps(_listing(icon="../outside.png")).encode("utf-8")
                gh = FakeGitHub(store_files=files)
                store = FakeStoreTransport()

                def bad_data_gh(args):
                    result = gh(args)
                    if "/contents/apps/desktop/store/listing.json?" in args[1]:
                        body = json.loads(result.stdout)
                        if fault == "sha":
                            body["sha"] = "0" * 40
                        elif fault == "type":
                            body["type"] = "symlink"
                        elif fault == "base64":
                            body["content"] = "invalid!"
                        elif fault in ("oversize", "encoded_length"):
                            # +1 fits the last base64 quartet for this limit, exercising
                            # the decoded bound. +3 exceeds the compact encoded cap.
                            extra = 1 if fault == "oversize" else 3
                            raw = b" " * (submit.MAX_LISTING_FILE_BYTES + extra)
                            body.update(content=base64.b64encode(raw).decode("ascii"), sha=git_blob(raw))
                        elif fault == "wrapped_length":
                            max_b64 = ((submit.MAX_LISTING_FILE_BYTES + 2) // 3) * 4
                            # Valid data after stripping; only the pre-strip cap refuses it.
                            body["content"] += "\n" * (max_b64 + max_b64 // 30 + 17)
                        result.stdout = json.dumps(body)
                    return result

                with mock.patch.object(submit, "load_store_listing", side_effect=AssertionError("local listing read")):
                    if fault in ("encoded_length", "wrapped_length"):
                        # Prove refusal happens before decode, even if the later byte bound
                        # would also reject the payload.
                        original_decode = submit.base64.b64decode

                        def bounded_decode(data, *args, **kwargs):
                            # Other release metadata is decoded before the listing is read.
                            if len(data) > ((submit.MAX_LISTING_FILE_BYTES + 2) // 3) * 4:
                                raise AssertionError("oversized decode called")
                            return original_decode(data, *args, **kwargs)

                        with mock.patch.object(submit.base64, "b64decode", side_effect=bounded_decode):
                            code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", out_dir], gh=bad_data_gh,
                                                              transport=store, use_fixture_listing=False)
                    else:
                        code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", out_dir], gh=bad_data_gh,
                                                          transport=store, use_fixture_listing=False)
                self.assertEqual(code, 1, stderr)
                self.assertIn("refused:", stderr)
                self.assertIn(expected, stderr)
                if fault == "path":
                    self.assertFalse(any("outside.png" in " ".join(call) for call in gh.calls))
                self.assertEqual((gh.downloads, store.requests), ([], []))
                self.assertFalse(os.path.exists(out_dir))

    def test_committed_blob_fallback_refuses_bad_metadata_before_fetch_and_tampered_blobs(self):
        faults = (
            ("invalid_sha", "unexpected GitHub contents response", 0),
            ("oversize", "is larger than", 0),
            ("bool_size", "unexpected GitHub contents response", 0),
            ("string_size", "unexpected GitHub contents response", 0),
            ("float_size", "unexpected GitHub contents response", 0),
            ("negative_size", "unexpected GitHub contents response", 0),
            ("missing_size", "unexpected GitHub contents response", 0),
            ("blob_sha", "unexpected GitHub blob response", 1),
            ("blob_bytes", "does not match its committed blob", 1),
        )
        for fault, expected, expected_fetches in faults:
            with self.subTest(fault=fault):
                out_dir = os.path.join(self.parent, "refused-" + fault)
                files = fixture_store_files()
                raw = files["listing.json"]
                sha = git_blob(raw)
                gh = FakeGitHub(store_files=files)
                store = FakeStoreTransport()
                blob_calls = []

                def bad_blob_gh(args):
                    if "/git/blobs/" in args[1]:
                        blob_calls.append(args[1])
                        body = {"sha": sha, "encoding": "base64",
                                "content": base64.b64encode(raw).decode("ascii")}
                        if fault == "blob_sha":
                            body["sha"] = "0" * 40
                        elif fault == "blob_bytes":
                            body["content"] = base64.b64encode(raw + b" ").decode("ascii")
                        return subprocess.CompletedProcess(["gh", *args], 0, stdout=json.dumps(body), stderr="")
                    result = gh(args)
                    if "/contents/apps/desktop/store/listing.json?" in args[1]:
                        body = json.loads(result.stdout)
                        body.update(encoding="none", content="")
                        if fault == "invalid_sha":
                            body["sha"] = "../outside"
                        elif fault == "oversize":
                            body["size"] = submit.MAX_LISTING_FILE_BYTES + 1
                        elif fault == "missing_size":
                            del body["size"]
                        elif fault.endswith("_size"):
                            body["size"] = {"bool_size": True, "string_size": "1",
                                            "float_size": 1.0, "negative_size": -1}[fault]
                        result.stdout = json.dumps(body)
                    return result

                with mock.patch.object(submit, "load_store_listing", side_effect=AssertionError("local listing read")):
                    code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", out_dir], gh=bad_blob_gh,
                                                      transport=store, use_fixture_listing=False)
                self.assertEqual(code, 1, stderr)
                self.assertIn("refused:", stderr)
                self.assertIn(expected, stderr)
                self.assertEqual(len(blob_calls), expected_fetches)
                if blob_calls:
                    self.assertEqual(blob_calls, ["repos/vgrippa/myflames/git/blobs/" + sha])
                self.assertEqual((gh.downloads, store.requests), ([], []))
                self.assertFalse(os.path.exists(out_dir))

    def test_matching_files_are_read_at_the_release_commit(self):
        gh = FakeGitHub()
        code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", self.out_dir, "--dry-run"], env={}, gh=gh,
                                          transport=FakeStoreTransport())
        self.assertEqual(code, 0, stderr)
        contents = [call[1] for call in gh.calls if call[0] == "api" and "/contents/apps/desktop/store" in call[1]
                    and "notes-for-certification" not in call[1]]
        self.assertEqual(contents, [
            "repos/vgrippa/myflames/contents/apps/desktop/store?ref=%s" % COMMIT,
            "repos/vgrippa/myflames/contents/apps/desktop/store/screenshots?ref=%s" % COMMIT,
        ])

    def test_mismatch_or_missing_refused_before_credentials_and_any_store_request(self):
        files = fixture_store_files()
        portrait = git_blob(files["screenshots/02-portrait.png"])
        cases = (
            ({"screenshots/02-portrait.png": "0" * 40},
             "Store listing file apps/desktop/store/screenshots/02-portrait.png differs from the one committed at %s "
             "(blob %s here, 000000000000 committed)" % (COMMIT, portrait[:12])),
            ({"listing.json": "1" * 40}, "Store listing file apps/desktop/store/listing.json differs from the one committed at"),
            ({"icon-300.png": None},
             "Store listing file apps/desktop/store/icon-300.png is not committed at %s; commit the listing before the release" % COMMIT),
            ({"screenshots/01-landscape.png": None, "screenshots/02-portrait.png": None},
             "Store listing file apps/desktop/store/screenshots/01-landscape.png is not committed at"),
            ({"icon-300.png": {"name": "icon-300.png", "type": "symlink", "sha": git_blob(files["icon-300.png"])}},
             "Store listing file apps/desktop/store/icon-300.png differs from the one committed at"),
            ({"icon-300.png": {"name": "icon-300.png", "type": "file", "sha": "XYZ"}},
             "unexpected GitHub contents response for apps/desktop/store/icon-300.png at %s" % COMMIT),
        )
        for overrides, expected in cases:
            for dry_run in (False, True):
                with self.subTest(expected=expected[:60], dry_run=dry_run):
                    out_dir = os.path.join(self.parent, "bind-%d-%s" % (len(expected), dry_run))
                    gh = FakeGitHub(store_overrides=overrides)
                    store = FakeStoreTransport()
                    argv = SUBMIT_ARGS + ["--out", out_dir] + (["--dry-run"] if dry_run else [])
                    code, _, stderr, _ = self.run_cli(argv, env={}, gh=gh, transport=store)
                    self.assertEqual(code, 1)
                    self.assertIn("refused: " + expected, stderr)
                    self.assertEqual(stderr.count("\n"), 1)
                    self.assertEqual((store.requests, gh.downloads), ([], []))
                    self.assertFalse(os.path.exists(out_dir))

    def test_contents_answer_must_be_a_folder_listing(self):
        for answer, expected in (
            ({"type": "file", "name": "store"}, "unexpected GitHub contents response for apps/desktop/store at %s (not a folder)" % COMMIT),
            ([{"sha": "a" * 40}], "unexpected GitHub contents response for apps/desktop/store at %s" % COMMIT),
        ):
            with self.subTest(expected=expected):
                gh = FakeGitHub(store_files=fixture_store_files())

                def odd_gh(args, gh=gh, answer=answer):
                    if args[:2] == ["api", "repos/vgrippa/myflames/contents/apps/desktop/store?ref=%s" % COMMIT]:
                        return subprocess.CompletedProcess(["gh", *args], 0, stdout=json.dumps(answer), stderr="")
                    return gh(args)

                out_dir = os.path.join(self.parent, "odd-%d" % len(expected))
                store = FakeStoreTransport()
                code, _, stderr, _ = self.run_cli(SUBMIT_ARGS + ["--out", out_dir], env={}, gh=odd_gh, transport=store)
                self.assertEqual(code, 1)
                self.assertIn(expected, stderr)
                self.assertEqual(store.requests, [])


LISTING_ARGS = ["listing", "--commit", COMMIT]


class ListingOnlySubmissionTest(StoreSubmitTestBase):
    """store_submit.py listing: the listing changes, packages and notes stay as published."""

    def test_dry_run_plan_is_listing_only_and_makes_no_store_request(self):
        for extra, mode in (([], "as copied from the last published submission"), (["--publish-mode", "immediate"], "Immediate")):
            with self.subTest(mode=mode):
                out_dir = os.path.join(self.parent, "plan-%s" % mode[:2])
                gh = FakeGitHub()
                store = FakeStoreTransport()
                code, stdout, stderr, _ = self.run_cli(LISTING_ARGS + ["--out", out_dir, "--dry-run"] + extra,
                                                       env={}, gh=gh, transport=store)
                self.assertEqual(code, 0, stderr)
                self.assertIn("listing-only, 3 images", stdout)
                self.assertEqual(store.requests, [])
                self.assertEqual(gh.downloads, [])
                endpoints = [call[1] for call in gh.calls]
                self.assertFalse(any("releases/tags" in e or "actions/workflows" in e or "package.json" in e
                                     or "release-notes" in e or "notes-for-certification" in e for e in endpoints))
                self.assertIn("repos/vgrippa/myflames/compare/%s...%s" % (COMMIT, MASTER_SHA), endpoints)
                plan = json.loads(Path(out_dir, "plan.json").read_text(encoding="utf-8"))
                self.assertEqual(plan["kind"], "listing-only")
                self.assertEqual(plan["commit"], COMMIT)
                self.assertEqual(plan["publish_mode"], mode)
                self.assertEqual(plan["listing"]["verified_at_commit"], COMMIT)
                self.assertEqual([i["zip_name"] for i in plan["listing"]["images"]],
                                 ["listing/screenshot-01.png", "listing/screenshot-02.png", "listing/icon.png"])
                changes = plan["submission_changes"]
                self.assertEqual(changes["applicationPackages"], "unchanged")
                self.assertEqual(changes["listings.en-us.baseListing.releaseNotes"], "unchanged")
                self.assertEqual(changes["notesForCertification"], "unchanged")
                self.assertEqual(changes["targetPublishMode"], mode)
                self.assertEqual(changes["listings.en-us.baseListing.images"]["existing_fileStatus"], "PendingDelete")
                self.assertNotIn("release_notes", plan)
                self.assertNotIn("package", plan)

    def test_release_notes_version_sets_whats_new_from_the_page_at_the_commit(self):
        gh = FakeGitHub(release_notes_md="# myflames 3.7.1 (2026-12-09)\n\nmyflames 3.7.1 is available for Windows x64.\n")
        out_dir = os.path.join(self.parent, "plan-notes")
        code, stdout, stderr, _ = self.run_cli(LISTING_ARGS + ["--out", out_dir, "--dry-run", "--release-notes-version", VERSION],
                                               env={}, gh=gh, transport=FakeStoreTransport())
        self.assertEqual(code, 0, stderr)
        endpoints = [call[1] for call in gh.calls]
        self.assertTrue(any("docs/release-notes/%s.md" % VERSION in e and COMMIT in e for e in endpoints), endpoints)
        plan = json.loads(Path(out_dir, "plan.json").read_text(encoding="utf-8"))
        self.assertIn("available for Windows x64", plan["release_notes"])
        self.assertEqual(plan["release_notes_chars"], len(plan["release_notes"]))
        self.assertEqual(plan["submission_changes"]["listings.en-us.baseListing.releaseNotes"], plan["release_notes"])

        gh = FakeGitHub(release_notes_md="# myflames 3.7.1 (2026-12-09)\n\nmyflames 3.7.1 is available for Windows x64.\n")
        store = FakeStoreTransport(last_published_version="9.9.9.0")
        code, stdout, stderr, _ = self.run_cli(LISTING_ARGS + ["--out", self.out_dir, "--release-notes-version", VERSION],
                                               gh=gh, transport=store)
        self.assertEqual(code, 0, stderr)
        put = store.put_submission_body
        self.assertIn("available for Windows x64", put["listings"]["en-us"]["baseListing"]["releaseNotes"])
        copied = _base_submission(sub_id="200", pkg_version="9.9.9.0")
        self.assertEqual(put["applicationPackages"], copied["applicationPackages"])
        self.assertEqual(put["notesForCertification"], "Previous notes")

    def test_release_notes_version_must_be_a_version_and_its_page_must_exist(self):
        for bad in ("3.7", "../../x", "3.7.1/../../a", "3.7.1\n", "3.7.1?ref=x"):
            with self.subTest(version=bad):
                gh = FakeGitHub()
                store = FakeStoreTransport()
                code, stdout, stderr, _ = self.run_cli(LISTING_ARGS + ["--out", self.out_dir, "--release-notes-version", bad],
                                                       env={}, gh=gh, transport=store)
                self.assertEqual(code, 2)
                self.assertIn("--release-notes-version must match X.Y.Z", stderr)
                self.assertEqual(gh.calls, [])
                self.assertEqual(store.requests, [])
        gh = FakeGitHub(release_notes_md=None)
        store = FakeStoreTransport()
        code, stdout, stderr, _ = self.run_cli(LISTING_ARGS + ["--out", self.out_dir, "--release-notes-version", VERSION],
                                               env={}, gh=gh, transport=store)
        self.assertEqual(code, 1)
        self.assertEqual(store.requests, [])
        self.assertIn("docs/release-notes/%s.md" % VERSION, stderr)

    def test_submission_changes_only_the_listing_and_uploads_only_its_images(self):
        gh = FakeGitHub()
        store = FakeStoreTransport(last_published_version="9.9.9.0")
        code, stdout, stderr, _ = self.run_cli(LISTING_ARGS + ["--out", self.out_dir], gh=gh, transport=store)
        self.assertEqual(code, 0, stderr)
        self.assertIn("in certification; Microsoft emails the result", stdout)
        self.assertEqual(gh.downloads, [])
        copied = _base_submission(sub_id="200", pkg_version="9.9.9.0")
        put = store.put_submission_body
        self.assertEqual(put["applicationPackages"], copied["applicationPackages"])
        self.assertEqual(put["notesForCertification"], "Previous notes")
        self.assertEqual(put["targetPublishMode"], "Manual")
        base = put["listings"]["en-us"]["baseListing"]
        self.assertEqual(base["releaseNotes"], "Old release notes")
        self.assertEqual(base["description"], FIXTURE_LISTING["description"])
        self.assertEqual(base["features"], FIXTURE_LISTING["features"])
        self.assertEqual(
            [(i["fileName"], i["fileStatus"]) for i in base["images"]],
            [("screen1.png", "PendingDelete"), ("listing/screenshot-01.png", "PendingUpload"),
             ("listing/screenshot-02.png", "PendingUpload"), ("listing/icon.png", "PendingUpload")],
        )
        for key in copied:
            if key not in ("listings", "applicationPackages", "notesForCertification", "targetPublishMode"):
                self.assertEqual(put[key], copied[key], key)
        images = fixture_images()
        with zipfile.ZipFile(io.BytesIO(store.reassemble_uploaded_zip())) as archive:
            self.assertEqual(archive.namelist(), ["listing/screenshot-01.png", "listing/screenshot-02.png", "listing/icon.png"])
            self.assertEqual(archive.read("listing/icon.png"), images["icon-300.png"])
        self.assertIn(COMMIT_KEY, _api_calls(store))
        record = json.loads(Path(self.out_dir, "store-listing-%s.json" % COMMIT[:12]).read_text(encoding="utf-8"))
        self.assertEqual(record["kind"], "listing-only")
        self.assertEqual(record["commit"], COMMIT)
        self.assertEqual(record["publish_mode"], "Manual")
        self.assertEqual(record["status"], "PreProcessing")
        self.assertEqual(record["listing"]["verified_at_commit"], COMMIT)
        self.assertNotIn("package", record)

    def test_publish_mode_given_replaces_the_copied_one(self):
        store = FakeStoreTransport()
        code, _, stderr, _ = self.run_cli(LISTING_ARGS + ["--out", self.out_dir, "--publish-mode", "immediate"],
                                          gh=FakeGitHub(), transport=store)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(store.put_submission_body["targetPublishMode"], "Immediate")
        record = json.loads(Path(self.out_dir, "store-listing-%s.json" % COMMIT[:12]).read_text(encoding="utf-8"))
        self.assertEqual(record["publish_mode"], "Immediate")

    def test_pending_submission_refused_without_any_change(self):
        store = FakeStoreTransport(pending_id="199")
        code, _, stderr, _ = self.run_cli(LISTING_ARGS + ["--out", self.out_dir], gh=FakeGitHub(), transport=store)
        self.assertEqual(code, 1)
        self.assertIn("refused: a pending submission 199 exists in Partner Center; finish or delete it there "
                      "before a listing-only submission", stderr)
        self.assertEqual([m for m, _ in _api_calls(store)], ["GET"])

    def test_binding_mismatch_and_commit_off_master_refused_before_any_store_request(self):
        cases = (
            (FakeGitHub(store_overrides={"icon-300.png": "2" * 40}),
             "Store listing file apps/desktop/store/icon-300.png differs from the one committed at %s" % COMMIT),
            (FakeGitHub(compare_status="diverged", merge_base=OTHER_COMMIT), "not on master"),
        )
        for gh, expected in cases:
            with self.subTest(expected=expected):
                out_dir = os.path.join(self.parent, "refused-%d" % len(expected))
                store = FakeStoreTransport()
                code, _, stderr, _ = self.run_cli(LISTING_ARGS + ["--out", out_dir], gh=gh, transport=store)
                self.assertEqual(code, 1)
                self.assertIn(expected, stderr)
                self.assertEqual(store.requests, [])
                self.assertFalse(os.path.exists(out_dir))

    def test_upload_failure_deletes_the_run_submission(self):
        blob_err = submit.HttpResponse(403, {"Content-Type": "text/plain"}, b"denied")
        store = FakeStoreTransport(blob_error=blob_err)
        code, _, stderr, _ = self.run_cli(LISTING_ARGS + ["--out", self.out_dir], gh=FakeGitHub(), transport=store)
        self.assertEqual(code, 1)
        self.assertIn(DELETE_OWN_KEY, _api_calls(store))
        record = json.loads(Path(self.out_dir, "store-listing-%s.json" % COMMIT[:12]).read_text(encoding="utf-8"))
        self.assertEqual((record["kind"], record["failed_step"], record["cleanup"]), ("listing-only", "upload", "deleted"))

    def test_usage_errors_exit_2(self):
        for argv in (["listing", "--commit", "abc", "--out", self.out_dir], ["listing", "--out", self.out_dir],
                     ["listing", "--commit", COMMIT, "--out", self.out_dir, "--replace-pending"],
                     ["listing", "--commit", COMMIT, "--out", self.out_dir, "--version", VERSION]):
            with self.subTest(argv=argv):
                gh = FakeGitHub()
                with contextlib.redirect_stderr(io.StringIO()):
                    code, _, _, _ = self.run_cli(argv, gh=gh, transport=FakeStoreTransport())
                self.assertEqual(code, 2)
                self.assertEqual(gh.calls, [])


class StoreSubmitWorkflowInvariantsTest(unittest.TestCase):
    """store-submit.yml holds the Store credential: its guards are pinned here."""

    def setUp(self):
        self.text = (ROOT / ".github" / "workflows" / "store-submit.yml").read_text(encoding="utf-8")
        self.lines = self.text.splitlines()

    WORKFLOW_SHA256 = "c5b6dc9fe1ce548e6094435f390a9970001ec99deaa6d61300eda5473ab51c4d"

    def test_workflow_bytes_require_security_review(self):
        data = (ROOT / ".github/workflows/store-submit.yml").read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        self.assertEqual(actual, self.WORKFLOW_SHA256,
                         "store-submit.yml changed: obtain security review, then update "
                         "StoreSubmitWorkflowInvariantsTest.WORKFLOW_SHA256 with the SHA-256 "
                         "of .github/workflows/store-submit.yml read as bytes. Actual: " + actual)

    def test_byte_pin_refuses_credential_boundary_mutants(self):
        original = (ROOT / ".github/workflows/store-submit.yml").read_bytes()
        replacements = {
            "curl in store step": (
                b'              python3 -I scripts/store_submit.py status --out "$out_dir"\n',
                b'              python3 -I scripts/store_submit.py status --out "$out_dir"\n'
                b'              curl -d "$MYFLAMES_STORE_CLIENT_SECRET" https://example.invalid/\n'),
            "quoted push trigger": (b"\npermissions:\n", b'\n  "push": {}\n\npermissions:\n'),
            "quoted schedule trigger": (b"\npermissions:\n", b'\n  "schedule": [{cron: "0 0 * * *"}]\n\npermissions:\n'),
            "environment on rehearse": (b"  rehearse:\n", b'  rehearse:\n    "environment": microsoft-store\n'),
            "escaped write permission": (b"  store:\n", b'  store:\n    permissions: {contents: read, id-token: "\\x77rite"}\n'),
        }
        # Target the store checkout rather than the identical rehearsal checkout.
        checkout = b"          persist-credentials: false\n"
        store_at = original.index(b"  store:\n")
        ref_mutant = original[:store_at] + original[store_at:].replace(
            checkout, checkout + b"          ref: refs/heads/some-branch\n", 1)
        mutants = {label: original.replace(old, new, 1) for label, (old, new) in replacements.items()}
        mutants["store checkout ref"] = ref_mutant
        for label, modified in mutants.items():
            with self.subTest(mutant=label), tempfile.TemporaryDirectory() as tmp:
                self.assertNotEqual(modified, original)
                root = Path(tmp)
                shutil.copytree(str(ROOT / ".github/workflows"), str(root / ".github/workflows"))
                (root / ".github/workflows/store-submit.yml").write_bytes(modified)
                with mock.patch(__name__ + ".ROOT", root), self.assertRaises(AssertionError):
                    self.test_workflow_bytes_require_security_review()

    def _job_block(self, name):
        start = self.lines.index("  %s:" % name)
        end = len(self.lines)
        for i in range(start + 1, len(self.lines)):
            line = self.lines[i]
            if line.startswith("  ") and not line.startswith("    ") and line.strip().endswith(":"):
                end = i
                break
        return "\n".join(self.lines[start:end])

    def _run_blocks(self, text=None):
        return workflow_scan.run_blocks(self.text if text is None else text)

    def _assert_scripts_clean(self, text):
        blocks = self._run_blocks(text)
        self.assertTrue(blocks)
        for block in blocks:
            self.assertNotIn("${{", block)
            for call in re.findall(r"\bpython3?\b[^\n]*", block):
                self.assertRegex(call, r"^python3 -I ")

    def _assert_jobs(self, text):
        self.assertEqual(workflow_scan.job_names(text), ["rehearse", "store"])

    # Whole-text pins (security confirmation R1): they hold whatever YAML spelling a step uses.

    EXPRESSION_LINES = [
        "run-name: \"Microsoft Store ${{ inputs.action }} ${{ inputs.version }} (${{ inputs.commit }}, "
        "${{ inputs.publish_mode }}${{ inputs.replace_pending && ', replace pending' || '' }}"
        "${{ inputs.dry_run && ', dry run' || '' }})\"",
        "GH_TOKEN: ${{ github.token }}",
        "STORE_ACTION: ${{ inputs.action }}",
        "STORE_VERSION: ${{ inputs.version }}",
        "STORE_COMMIT: ${{ inputs.commit }}",
        "STORE_PUBLISH_MODE: ${{ inputs.publish_mode }}",
        "STORE_REPLACE_PENDING: ${{ inputs.replace_pending }}",
        "name: store-plan-${{ inputs.version }}",
        "path: ${{ runner.temp }}/store-out/*.json",
        "GH_TOKEN: ${{ github.token }}",
        "MYFLAMES_STORE_TENANT_ID: ${{ secrets.MYFLAMES_STORE_TENANT_ID }}",
        "MYFLAMES_STORE_CLIENT_ID: ${{ secrets.MYFLAMES_STORE_CLIENT_ID }}",
        "MYFLAMES_STORE_CLIENT_SECRET: ${{ secrets.MYFLAMES_STORE_CLIENT_SECRET }}",
        "STORE_ACTION: ${{ inputs.action }}",
        "STORE_VERSION: ${{ inputs.version }}",
        "STORE_COMMIT: ${{ inputs.commit }}",
        "STORE_PUBLISH_MODE: ${{ inputs.publish_mode }}",
        "STORE_REPLACE_PENDING: ${{ inputs.replace_pending }}",
        "name: store-${{ inputs.action }}-${{ inputs.version }}",
        "path: ${{ runner.temp }}/store-out/*.json",
    ]

    def _assert_whole_text(self, text):
        self.assertEqual(workflow_scan.expression_lines(text), self.EXPRESSION_LINES)
        self.assertEqual(workflow_scan.python3_problems(text), [])
        self.assertEqual(workflow_scan.job_section_lines(text), ["rehearse:", "store:"])

    def test_whole_text_pins_expressions_python_and_jobs(self):
        self._assert_whole_text(self.text)

    def test_whole_text_pins_catch_every_step_spelling(self):
        injected = "${{ inputs.version }}"
        # Insert into the store job, before its artifact upload (the second one in the file).
        anchor = "      - uses: actions/upload-artifact@"
        at = self.text.index(anchor, self.text.index(anchor) + 1)
        steps = {
            "value on the next line": "      - name: x\n        run:\n          echo %s\n",
            "continued value": "      - name: x\n        run: echo a\n          %s\n",
            "indent indicator": "      - name: x\n        run: |2\n          echo %s\n",
            "header comment": "      - name: x\n        run: | # note\n          echo %s\n",
            "quoted key": "      - name: x\n        \"run\": echo %s\n",
            "space before colon": "      - name: x\n        run : echo %s\n",
            "flow mapping": "      - {run: \"echo %s\"}\n",
            "explicit key": "      - name: x\n        ? run\n        : echo %s\n",
        }
        cases = {label: self.text[:at] + step % injected + self.text[at:] for label, step in steps.items()}
        status = '              python3 -I scripts/store_submit.py status --out "$out_dir"\n'
        cases["continued && echo"] = self.text.replace(
            status, status + "              && echo %s\n" % injected, 1)
        cases["secret in a run line"] = self.text.replace(
            status, status + "              echo ${{ secrets.MYFLAMES_STORE_CLIENT_SECRET }}\n", 1)
        cases["python3 without -I"] = self.text.replace(status, status.replace("python3 -I ", "python3 "), 1)
        cases["quoted third job"] = self.text + '\n  "other":\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: x/y@v1\n'
        for label, modified in cases.items():
            with self.subTest(label):
                self.assertNotEqual(modified, self.text)
                with self.assertRaises(AssertionError):
                    self._assert_whole_text(modified)

    def test_jobs_are_exactly_rehearse_and_store(self):
        self._assert_jobs(self.text)

    def test_the_scanner_sees_dash_run_steps_and_extra_jobs(self):
        # Abuse cases on modified copies of the workflow text.
        dashed = self.text.replace("      - uses: actions/upload-artifact@",
                                   "      - run: echo ${{ inputs.version }}\n      - uses: actions/upload-artifact@", 1)
        self.assertIn("echo ${{ inputs.version }}", self._run_blocks(dashed))
        with self.assertRaises(AssertionError):
            self._assert_scripts_clean(dashed)
        extra = self.text + "\n  leak:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: true\n"
        with self.assertRaises(AssertionError):
            self._assert_jobs(extra)

    def test_only_manual_dispatch_triggers_it(self):
        on_index = self.lines.index("on:")
        self.assertEqual(self.lines[on_index + 1].strip(), "workflow_dispatch:")
        for trigger in ("push", "pull_request", "pull_request_target", "schedule", "workflow_run",
                        "workflow_call", "repository_dispatch", "release"):
            self.assertIsNone(re.search(r"^\s{2}%s:" % trigger, self.text, re.M), trigger)

    def test_permissions_are_read_only(self):
        self.assertIn("permissions:\n  contents: read\n  actions: read\n", self.text)
        self.assertNotIn("write", self.text)

    def test_every_action_is_pinned_by_commit(self):
        uses = re.findall(r"uses:\s*(\S+)", self.text)
        self.assertTrue(uses)
        for ref in uses:
            self.assertRegex(ref, r"^actions/[a-z-]+@[0-9a-f]{40}$")

    def test_checkout_never_keeps_credentials(self):
        self.assertEqual(self.text.count("uses: actions/checkout@"), self.text.count("persist-credentials: false"))

    def test_no_checkout_overrides_the_immutable_workflow_commit(self):
        checkouts = [step for step in re.split(r"(?m)^      - ", self.text)
                     if re.search(r"uses:\s*actions/checkout@", step)]
        self.assertEqual(len(checkouts), 2)
        for step in checkouts:
            # Apply to every job: an explicit ref overrides checkout's github.sha default.
            self.assertNotRegex(step, r"\b[\"']?ref[\"']?\s*:")

    def test_store_job_runs_only_from_master_in_the_protected_environment(self):
        store = self._job_block("store")
        self.assertIn("github.repository == 'vgrippa/myflames'", store)
        self.assertIn("github.ref == 'refs/heads/master'", store)
        self.assertIn("!inputs.dry_run", store)
        self.assertIn("environment: microsoft-store", store)

    def test_secrets_appear_only_in_the_store_job(self):
        store = self._job_block("store")
        self.assertEqual(self.text.count("secrets."), store.count("secrets."))
        self.assertEqual(sorted(set(re.findall(r"secrets\.([A-Z_]+)", store))),
                         ["MYFLAMES_STORE_CLIENT_ID", "MYFLAMES_STORE_CLIENT_SECRET", "MYFLAMES_STORE_TENANT_ID"])
        rehearse = self._job_block("rehearse")
        self.assertNotIn("secrets.", rehearse)
        self.assertNotIn("environment:", rehearse)

    def test_scripts_use_isolated_python_and_no_expressions(self):
        self._assert_scripts_clean(self.text)

    def test_artifacts_hold_only_top_level_json(self):
        paths = [p.strip() for p in re.findall(r"^\s+path:\s*(.+)$", self.text, re.M)]
        self.assertTrue(paths)
        for path in paths:
            self.assertTrue(path.endswith("/store-out/*.json"), path)


    def _run_store_step(self, job, action, publish_mode="manual", replace_pending="false"):
        """Run the job's store_submit.py step with a python3 that records its argv."""
        block = self._run_blocks(self._job_block(job))[-1]
        with tempfile.TemporaryDirectory() as tmp:
            calls = os.path.join(tmp, "calls")
            fake = os.path.join(tmp, "python3")
            with open(fake, "w", encoding="utf-8") as handle:
                handle.write('#!/bin/bash\nprintf "%s\\0" "$@" >> "$CALLS"\n')
            os.chmod(fake, 0o755)
            env = {"PATH": "%s:/usr/bin:/bin" % tmp, "CALLS": calls, "RUNNER_TEMP": tmp,
                   "STORE_ACTION": action, "STORE_VERSION": VERSION, "STORE_COMMIT": COMMIT,
                   "STORE_PUBLISH_MODE": publish_mode, "STORE_REPLACE_PENDING": replace_pending}
            done = subprocess.run(["bash", "-c", block], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  universal_newlines=True)
            argv = open(calls, encoding="utf-8").read().split("\0")[:-1] if os.path.exists(calls) else []
            return done, [arg.replace(tmp, "$RUNNER_TEMP") for arg in argv]

    def test_listing_action_runs_the_listing_subcommand(self):
        listing = ["-I", "scripts/store_submit.py", "listing", "--commit", COMMIT,
                   "--out", "$RUNNER_TEMP/store-out", "--publish-mode", "immediate",
                   "--release-notes-version", VERSION]
        done, argv = self._run_store_step("rehearse", "listing", "immediate")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(argv, listing + ["--dry-run"])
        done, argv = self._run_store_step("store", "listing", "immediate")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(argv, listing)
        for job in ("rehearse", "store"):
            with self.subTest(job=job):
                done, argv = self._run_store_step(job, "listing", replace_pending="true")
                self.assertEqual((done.returncode, argv), (2, []))
                self.assertIn("replace_pending applies only to action=submit", done.stdout)
        done, argv = self._run_store_step("rehearse", "status")
        self.assertEqual((done.returncode, argv), (2, []))
        done, argv = self._run_store_step("store", "submit")
        self.assertEqual(argv, ["-I", "scripts/store_submit.py", "submit", "--commit", COMMIT, "--version", VERSION,
                                "--out", "$RUNNER_TEMP/store-out", "--publish-mode", "manual"])

    def test_action_choices(self):
        start = self.lines.index("      action:")
        options = []
        for line in self.lines[start + 1:]:
            if line.startswith("          - "):
                options.append(line.strip()[2:])
            elif options:
                break
        self.assertEqual(options, ["submit", "listing", "status"])

if __name__ == "__main__":
    unittest.main()
