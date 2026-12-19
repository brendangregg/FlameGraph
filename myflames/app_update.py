"""Application update check and binary update management.

Queries official GitHub release metadata for myflames and handles downloading
update assets. Stdlib only; safe error handling. Both reads use one opener
shape (as tool_updates.py does): HTTPS only, no proxy from the environment,
and every redirect checked against the official GitHub addresses before it is
followed, its body closed unread. The check reads at most 1 MiB and answers
within CHECK_DEADLINE seconds: it runs in a worker thread the caller waits for
at most that long, and tls.Watchdog shuts the worker's sockets at the same
deadline. The download reads at most 200 MiB with a per-read timeout and a
DOWNLOAD_DEADLINE watchdog covering its TLS handshake, headers and body.
In-place staging uses STAGE_DEADLINE for its checksum and binary together,
then publishes a verified file and manifest in the desktop's private folder.
"""
import hashlib
import json
import os
import re
import socket
import ssl
import stat
import string
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from . import __version__
from .tls import Watchdog, WatchedHTTPSHandler, https_context

GITHUB_RELEASES_API = "https://api.github.com/repos/vgrippa/myflames/releases/latest"
GITHUB_RELEASES_URL = "https://github.com/vgrippa/myflames/releases"
ASSET_HOSTS = ("objects.githubusercontent.com", "release-assets.githubusercontent.com")
REQUEST_TIMEOUT = 5.0   # connect, and each read of the socket
CHECK_DEADLINE = 10.0   # the caller's wait for the whole check; its sockets are shut then
DOWNLOAD_DEADLINE = 300.0  # total network-read budget, including redirects
STAGE_DEADLINE = 900.0  # checksum and binary share one network-read budget
MAX_UPDATE_BYTES = 200 * 1024 * 1024  # the DMG with its bundled MySQL client is about 147 MiB
MAX_RELEASE_BYTES = 1024 * 1024
CACHE_TTL = 300.0  # 5 minutes in-memory cache

_CACHE = {}
_LOCK = threading.Lock()
_WORKER = None  # (thread, outcome, deadline) of the latest check's read
_STAGING = None  # app-update-stage-1.0, protected by _LOCK
_STAGE_WORKER = None
_VERSION_REGEX = r'^(?:v)?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-(.+))?$'
# The release files an install replaces itself with: the macOS zip, the
# Windows installer and the Linux AppImage (myflames-X.Y.Z-linux-x64.AppImage).
# A .deb or .rpm install never updates in place (desktop/updater.cjs).
_UPDATE_ASSET_REGEX = re.compile(
    r'myflames-([0-9]+\.[0-9]+\.[0-9]+)-(macos|windows|linux)-'
    r'(arm64|x64|universal)(-setup)?\.(zip|exe|AppImage)', re.IGNORECASE)


def parse_version_tuple(version_str):
    if not isinstance(version_str, str):
        return (0, 0, 0)
    match = re.match(_VERSION_REGEX, version_str.strip())
    if not match:
        return (0, 0, 0)
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def is_newer_version(latest_str, current_str):
    return parse_version_tuple(latest_str) > parse_version_tuple(current_str)


def detect_system_target():
    platform = sys.platform
    import platform as plt
    machine = plt.machine().lower()
    return platform, machine


def _in_release(asset, tag):
    """Whether *asset* is served from this checked release's download path."""
    if tag is None:
        return True
    url = asset.get("browser_download_url")
    if not isinstance(url, str):
        return False
    try:
        parsed = urllib.parse.urlsplit(url)
        expected = urllib.parse.urlsplit(GITHUB_RELEASES_URL)
        path = urllib.parse.unquote(parsed.path)
    except ValueError:
        return False
    return (parsed.scheme == expected.scheme and parsed.hostname == expected.hostname
            and parsed.port == expected.port and not parsed.username and not parsed.password
            and path == "%s/download/%s/%s" % (expected.path, tag, asset.get("name")))


def match_asset_for_platform(assets, platform, machine, tag=None):
    if not isinstance(assets, list):
        return None
    if platform == "darwin":
        systems = ("mac", "macos", "darwin", "apple")
        extensions = (".dmg", ".zip", ".tar.gz")
    elif platform.startswith("linux"):
        systems = ("linux",)
        extensions = (".appimage", ".tar.gz", ".zip")
    elif platform in ("win32", "cygwin"):
        systems = ("win", "windows")
        extensions = (".exe", ".zip")
    else:
        return None
    machine = machine.lower()
    if machine in ("arm64", "aarch64"):
        architectures = ("arm64", "aarch64")
    elif machine in ("x86_64", "amd64", "x64"):
        architectures = ("x86_64", "amd64", "x64")
    else:
        return None
    if platform == "darwin":
        architectures += ("universal",)

    def named(name, labels):
        # Match whole labels: "darwin" must never count as "win".
        return re.search(r"(?<![a-z0-9])(?:" + "|".join(labels) + r")(?![a-z0-9])", name)

    for extension in extensions:
        for asset in assets:
            if not isinstance(asset, dict) or not isinstance(asset.get("name"), str):
                continue
            if not _in_release(asset, tag):
                continue
            name = asset["name"].lower()
            if named(name, systems) and named(name, architectures) and name.endswith(extension):
                return asset
    return None


def _valid_update_name(name, version, platform):
    """A plain installer name, bound to the checked version and platform."""
    match = _UPDATE_ASSET_REGEX.fullmatch(name) if isinstance(name, str) else None
    if not match or match.group(1) != version:
        return False
    system, extension = match.group(2).lower(), match.group(5).lower()
    return ((platform == "darwin" and system == "macos" and extension == "zip")
            or (platform == "win32" and system == "windows" and extension == "exe"
                and match.group(4) is not None)
            # Linux: only the x64 AppImage replaces itself; .deb and .rpm never match.
            or (platform == "linux" and system == "linux" and extension == "appimage"
                and match.group(3).lower() == "x64" and match.group(4) is None))


def _update_asset(assets, platform, machine, version, tag=None):
    """The release file the desktop app installs: named for this version and
    platform, and (with *tag*) served from this release's own download path."""
    candidates = [asset for asset in assets if isinstance(asset, dict)
                  and _valid_update_name(asset.get("name"), version, platform)
                  and _in_release(asset, tag)] if isinstance(assets, list) else []
    return match_asset_for_platform(candidates, platform, machine, tag=tag)


def _checksum_url(assets, asset, tag=None):
    if asset and isinstance(assets, list):
        name = asset["name"] + ".sha256"
        for candidate in assets:
            if isinstance(candidate, dict) and candidate.get("name") == name and _in_release(candidate, tag):
                url = candidate.get("browser_download_url")
                return url if isinstance(url, str) else None
    return None


def _utc_now():
    """The current time as an ISO 8601 UTC string with a Z suffix."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class _CheckDeadline(socket.timeout):
    """The whole check outlasted CHECK_DEADLINE."""


def _failure_reason(exc):
    """A short, plain reason for a failed check (never a raw traceback)."""
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code in (403, 429):
            return "GitHub limited requests, try again later"
        if exc.code == 404:
            return "no published release was found"
        return "GitHub answered with status %d" % exc.code
    reason = getattr(exc, "reason", exc)
    # Before ValueError: a certificate failure is also a ValueError.
    if isinstance(exc, ssl.SSLCertVerificationError) or isinstance(reason, ssl.SSLCertVerificationError):
        return "a secure connection to GitHub could not be verified"
    if isinstance(exc, _CheckDeadline):
        return "GitHub took longer than %d seconds to answer" % int(CHECK_DEADLINE)
    if isinstance(exc, socket.timeout) or isinstance(reason, socket.timeout):
        return "GitHub did not answer in %d seconds" % int(REQUEST_TIMEOUT)
    if isinstance(exc, _InvalidUpdateURL):
        return "GitHub sent the check to an unexpected address"
    if isinstance(exc, ValueError):
        return "the release information was unreadable"
    return "GitHub could not be reached"


def _failed_result(reason):
    return {
        "schema_version": "app-update-1.0",
        "current_version": __version__,
        "latest_version": __version__,
        "update_available": False,
        "release_title": "myflames v%s" % __version__,
        "release_notes": "",
        "published_at": "",
        "html_url": GITHUB_RELEASES_URL,
        "asset_name": None,
        "asset_url": None,
        "asset_size": None,
        "asset_checksum_url": None,
        "update_asset_name": None,
        "update_asset_url": None,
        "update_asset_size": None,
        "update_checksum_url": None,
        "checked_at": _utc_now(),
        "reason": reason,
        "error": "Could not check for updates: %s." % reason,
    }


def check_for_updates(force=False):
    """Ask GitHub for the latest release (app-update-1.0).

    Runs only when the workspace asks (a click, or the automatic check when
    that setting is on): one bounded HTTPS read of the official releases API. ``checked_at`` is
    when the release metadata was read, so a cached result keeps its time.
    A failed check is never cached and carries ``error`` and ``reason``."""
    now = time.time()
    with _LOCK:
        if not force and "result" in _CACHE and (now - _CACHE["timestamp"]) < CACHE_TTL:
            return dict(_CACHE["result"])

    # Development and tests only: a frozen (packaged) backend never honors
    # the hook, as in stage_update (security audit SA2, hardening).
    test_override = os.environ.get("MYFLAMES_TEST_UPDATE") if not getattr(sys, "frozen", False) else None
    if test_override:
        plat, _ = detect_system_target()
        update_name = ("myflames-%s-macos-arm64.zip" % test_override if plat == "darwin" else
                       "myflames-%s-windows-x64-setup.exe" % test_override if plat == "win32" else
                       "myflames-%s-linux-x64.AppImage" % test_override if plat == "linux" else None)
        update_url = (GITHUB_RELEASES_URL + "/download/v%s/%s" % (test_override, update_name)
                      if update_name else None)
        simulated = {
            "schema_version": "app-update-1.0",
            "current_version": __version__,
            "latest_version": test_override,
            "update_available": is_newer_version(test_override, __version__),
            "release_title": "v%s: Simulated Test Release" % test_override,
            "release_notes": "Simulated release notes for testing binary update.",
            "published_at": "2026-10-19T12:00:00Z",
            "html_url": "https://github.com/vgrippa/myflames/releases/tag/v" + test_override,
            "asset_name": "myflames-mac-arm64.zip",
            "asset_url": "https://github.com/vgrippa/myflames/releases/download/v%s/myflames-mac-arm64.zip" % test_override,
            "asset_size": 24000000,
            "asset_checksum_url": None,
            "update_asset_name": update_name,
            "update_asset_url": update_url,
            "update_asset_size": None,
            "update_checksum_url": update_url + ".sha256" if update_url else None,
            "checked_at": _utc_now(),
        }
        with _LOCK:
            _CACHE["result"] = simulated
            _CACHE["timestamp"] = now
        return dict(simulated)

    try:
        body = _read_release()
        data = json.loads(body.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("release metadata is not an object")
        tag = data.get("tag_name")
        if not isinstance(tag, str) or not re.match(_VERSION_REGEX, tag.strip()):
            raise ValueError("release has no version tag")
    except Exception as exc:
        # Offline, rate limited or unreadable: report it, never as up to date.
        if isinstance(exc, urllib.error.HTTPError):
            exc.close()
        return _failed_result(_failure_reason(exc))

    checked_tag = tag.strip()
    tag_name = checked_tag.lstrip("v")
    is_newer = is_newer_version(tag_name, __version__)
    plat, mach = detect_system_target()
    matched = match_asset_for_platform(data.get("assets", []), plat, mach, tag=checked_tag)
    update = _update_asset(data.get("assets"), plat, mach, tag_name, checked_tag)

    def text(key):
        value = data.get(key)
        return value if isinstance(value, str) else ""

    html_url = text("html_url") or GITHUB_RELEASES_URL
    try:
        _validate_update_url(html_url, asset=False)
    except _InvalidUpdateURL:
        html_url = GITHUB_RELEASES_URL

    result = {
        "schema_version": "app-update-1.0",
        "current_version": __version__,
        "latest_version": tag_name,
        "update_available": is_newer,
        "release_title": text("name") or text("tag_name") or ("v" + tag_name),
        "release_notes": text("body"),
        "published_at": text("published_at"),
        "html_url": html_url,
        "asset_name": matched.get("name") if matched else None,
        "asset_url": matched.get("browser_download_url") if matched else None,
        "asset_size": matched.get("size") if matched else None,
        "asset_checksum_url": _checksum_url(data.get("assets"), matched, checked_tag),
        "update_asset_name": update.get("name") if update else None,
        "update_asset_url": update.get("browser_download_url") if update else None,
        "update_asset_size": update.get("size") if update else None,
        "update_checksum_url": _checksum_url(data.get("assets"), update, checked_tag),
        "checked_at": _utc_now(),
    }

    with _LOCK:
        _CACHE["result"] = result
        _CACHE["timestamp"] = now

    return dict(result)


def _opener(validate, watchdog=None):
    """HTTPS only, no proxy from the environment, and every redirect checked
    with *validate* before it is followed (tool_updates.py builds the same).
    With *watchdog*, every connection is shut at its deadline."""
    https = (WatchedHTTPSHandler(watchdog, https_context()) if watchdog is not None
             else urllib.request.HTTPSHandler(context=https_context()))
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), https, _ReleaseRedirectHandler(validate))


def _read_release():
    """The latest release's metadata: at most MAX_RELEASE_BYTES, within CHECK_DEADLINE.

    The read runs in a worker thread and the caller waits for it at most
    until the deadline, so nothing in it keeps the caller longer: building the
    TLS context (which may read the macOS roots with /usr/bin/security), the
    DNS lookup or a TCP connect. A read still running then ends in the
    background (the watchdog shuts its sockets; the other steps have their
    own timeouts). No second read starts while it runs: a check meanwhile
    waits for it until its deadline, or reports the deadline at once."""
    global _WORKER
    with _LOCK:
        if _WORKER is None or not _WORKER[0].is_alive():
            deadline = time.monotonic() + CHECK_DEADLINE
            outcome = {}
            worker = threading.Thread(target=_read_into, args=(outcome, deadline),
                                      name="myflames-update-check", daemon=True)
            _WORKER = (worker, outcome, deadline)
            worker.start()
        worker, outcome, deadline = _WORKER
    worker.join(max(0.0, deadline - time.monotonic()))
    if "body" in outcome:
        return outcome["body"]
    if "error" in outcome:
        raise outcome["error"]
    raise _CheckDeadline("The update check took too long.")


def _read_into(outcome, deadline):
    """The worker: the release metadata in ``outcome["body"]``, or the failure in ``outcome["error"]``."""
    try:
        outcome["body"] = _fetch_release(deadline)
    except Exception as exc:
        outcome["error"] = exc


def _fetch_release(deadline):
    """Read the release metadata: at most MAX_RELEASE_BYTES, the sockets shut at *deadline*."""
    watchdog = Watchdog(deadline)
    request = urllib.request.Request(
        GITHUB_RELEASES_API,
        headers={"User-Agent": "myflames/%s" % __version__, "Accept": "application/vnd.github.v3+json"})
    try:
        with _opener(_validate_api_url, watchdog).open(request, timeout=REQUEST_TIMEOUT) as response:
            _validate_api_url(response.geturl())
            status = getattr(response, "status", None)
            status = status if isinstance(status, int) else response.getcode()
            if status != 200:
                raise ValueError("GitHub answered with status %s" % status)
            chunks, size = [], 0
            while True:
                if time.monotonic() > deadline:
                    raise _CheckDeadline("The update check took too long.")
                chunk = response.read(64 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_RELEASE_BYTES:
                    raise ValueError("The release information exceeded 1 MiB.")
                chunks.append(chunk)
    except Exception as exc:
        if watchdog.expired:
            if isinstance(exc, urllib.error.HTTPError):
                exc.close()
            raise _CheckDeadline("The update check took too long.")
        raise
    finally:
        watchdog.stop()
    if watchdog.expired:  # an answer cut by the shutdown is not the release
        raise _CheckDeadline("The update check took too long.")
    return b"".join(chunks)


def _valid_checked_at(value):
    """An ISO 8601 UTC time as check_for_updates writes it (a real date)."""
    if not isinstance(value, str) or not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", value):
        return False
    try:
        time.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


def last_check_record(result):
    """The part of a check result kept on this computer (app-update-1.0
    ``last_check``): when, what was found, and why it failed. Never the
    release notes or download URLs; those come only from a fresh check."""
    if not isinstance(result, dict):
        raise ValueError("Expected an update check result.")
    checked_at = result.get("checked_at")
    if not _valid_checked_at(checked_at):
        raise ValueError("An update check result needs checked_at.")
    error = result.get("error")
    if error:
        reason = result.get("reason") if isinstance(result.get("reason"), str) else str(error)
        return {"checked_at": checked_at, "outcome": "failed", "current_version": __version__,
                "latest_version": None, "reason": reason[:200]}
    latest = result.get("latest_version")
    if not isinstance(latest, str) or not re.match(_VERSION_REGEX, latest):
        raise ValueError("An update check result needs latest_version.")
    newer = is_newer_version(latest, __version__)
    return {"checked_at": checked_at, "outcome": "available" if newer else "up_to_date",
            "current_version": __version__, "latest_version": latest, "reason": None}


def stored_last_check(record):
    """A stored ``last_check`` record when it is well formed and was made by
    this version of myflames; None otherwise (an upgrade makes it moot)."""
    if not isinstance(record, dict) or record.get("current_version") != __version__:
        return None
    if record.get("outcome") not in ("up_to_date", "available", "failed"):
        return None
    if not _valid_checked_at(record.get("checked_at")):
        return None
    keys = ("checked_at", "outcome", "current_version", "latest_version", "reason")
    return {key: record.get(key) for key in keys}


class _InvalidUpdateURL(ValueError):
    """A refused URL must not fall back to opening it in a browser."""


def _https_url(url, message):
    """(parsed, unquoted path) of a plain HTTPS URL on port 443, without
    credentials, a fragment, control characters or dot segments."""
    if not isinstance(url, str) or any(ord(c) <= 32 or ord(c) == 127 for c in url):
        raise _InvalidUpdateURL(message)
    try:
        parsed = urllib.parse.urlsplit(url)
        valid = (parsed.scheme == "https" and parsed.hostname and parsed.port in (None, 443)
                 and parsed.username is None and parsed.password is None and not parsed.fragment)
    except ValueError:
        raise _InvalidUpdateURL(message)
    path = urllib.parse.unquote(parsed.path)
    if (not valid or "\\" in path or any(ord(c) < 32 or ord(c) == 127 for c in path)
            or any(part in (".", "..") for part in path.split("/"))):
        raise _InvalidUpdateURL(message)
    return parsed, path


def _validate_api_url(url):
    """The release API and the redirects GitHub sends for it when a repository
    is renamed or transferred: HTTPS on api.github.com, at
    ``/repos/<owner>/<name>/releases/latest`` or
    ``/repositories/<id>/releases/latest``."""
    message = "GitHub sent the update check outside its release API."
    parsed, path = _https_url(url, message)
    if (parsed.hostname == urllib.parse.urlsplit(GITHUB_RELEASES_API).hostname
            and re.fullmatch(r"/(?:repos/[^/]+/[^/]+|repositories/[0-9]+)/releases/latest", path)):
        return parsed
    raise _InvalidUpdateURL(message)


def _validate_update_url(url, asset=True, initial=False):
    """Restrict downloads and every redirect to the official release sources.

    *initial* is the first URL of a download: only the project's own
    ``github.com/<repo>/releases/download/<tag>/<name>`` path qualifies. The
    asset hosts serve every repository's release files, so they are accepted
    only as a redirect target or as the final response URL."""
    message = "Use an official HTTPS myflames release URL."
    parsed, path = _https_url(url, message)
    if asset and not initial and parsed.hostname in ASSET_HOSTS and path not in ("", "/"):
        return parsed
    releases_path = urllib.parse.urlsplit(GITHUB_RELEASES_URL).path
    if parsed.hostname == "github.com":
        if asset:
            prefix = releases_path + "/download/"
            parts = path[len(prefix):].split("/") if path.startswith(prefix) else []
            if len(parts) == 2 and all(parts):
                return parsed
        elif (path in (releases_path, releases_path + "/", releases_path + "/latest")
              or path.startswith(releases_path + "/tag/") and path[len(releases_path + "/tag/"):]):
            return parsed
    raise _InvalidUpdateURL(message)


class _ReleaseRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to an address *validate* accepts, and closes
    the redirect response without reading its body: urllib's own handler
    reads that body whole, with no size limit, before it follows
    (news._Redirects closes it the same way). urllib's limits on repeated
    addresses and on the number of redirects still apply."""

    def __init__(self, validate=None):
        self._validate = validate or _validate_update_url

    def http_error_302(self, req, fp, code, msg, headers):
        location = headers.get("location") or headers.get("uri")
        if location is None:
            return None  # nowhere to go: urllib raises HTTPError for the answer
        try:
            # urllib rejects schemes such as file: before redirect_request.
            # Check here too so every unsafe Location raises the same plain ValueError.
            self._validate(urllib.parse.urljoin(req.full_url, location))
            # As urllib does: http.client decoded the header as ISO-8859-1, so
            # percent-encode those bytes (and any space) before resolving.
            newurl = urllib.parse.urljoin(req.full_url, urllib.parse.quote(
                location, encoding="iso-8859-1", safe=string.punctuation))
            new = self.redirect_request(req, fp, code, msg, headers, newurl)
            if new is None:
                return None
            visited = getattr(req, "redirect_dict", None)
            if visited is None:
                visited = req.redirect_dict = {}
            elif visited.get(newurl, 0) >= self.max_repeats or len(visited) >= self.max_redirections:
                raise urllib.error.HTTPError(req.full_url, code, self.inf_msg + msg, headers, fp)
            new.redirect_dict = visited
            visited[newurl] = visited.get(newurl, 0) + 1
        finally:
            fp.close()  # never read: a redirect's body can be any size
        return self.parent.open(new, timeout=req.timeout)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._validate(newurl)
        return super(_ReleaseRedirectHandler, self).redirect_request(req, fp, code, msg, headers, newurl)


def _checked_asset(asset_url, result=None):
    """The size of *asset_url* from the last update check, or None.

    When a check found a release asset, only that asset may be downloaded:
    a different client URL is refused, never substituted."""
    if result is None:
        with _LOCK:
            result = _CACHE.get("result")
    expected = result.get("asset_url") if isinstance(result, dict) else None
    if not expected:
        return None
    if asset_url != expected:
        raise _InvalidUpdateURL("This is not the release asset the last update check found. "
                                "Check for updates again.")
    size = result.get("asset_size")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        return None
    return size


def _content_length(resp):
    """The response's declared Content-Length as an int, or None."""
    headers = getattr(resp, "headers", None)
    value = headers.get("Content-Length") if headers is not None and hasattr(headers, "get") else None
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+", value.strip()):
        return None
    return int(value.strip())


class _DownloadError(ValueError):
    """A download failure whose fixed message is safe to show in progress."""


def _download_deadline(watchdog, deadline):
    if watchdog.expired or time.monotonic() >= deadline:
        raise socket.timeout("The update download took too long.")


def _check_download_size(resp, downloaded, expected_size):
    # An empty read can be an early EOF, including a suppressed TLS ragged EOF.
    remaining = getattr(resp, "length", None)
    declared = _content_length(resp)
    if ((isinstance(remaining, int) and not isinstance(remaining, bool) and remaining > 0)
            or (declared is not None and downloaded < declared)
            or (declared is None and expected_size is not None and downloaded < expected_size)):
        raise _DownloadError("The download ended early.")
    if any(size is not None and downloaded != size for size in (declared, expected_size)):
        raise _DownloadError("The download size does not match the release asset.")


def _parse_checksum(body, filename):
    """One shasum/sha256sum line, naming exactly the selected release asset."""
    if len(body) > 1024:
        raise _DownloadError("The checksum file is too large.")
    try:
        text = body.decode("ascii")
    except UnicodeDecodeError:
        raise _DownloadError("The published checksum is unreadable.")
    match = re.fullmatch(r"([0-9a-fA-F]{64}) [ *]([^\r\n]+)(?:\r?\n)?", text)
    if not match or match.group(2) != filename:
        raise _DownloadError("The published checksum does not name this update.")
    return match.group(1).lower()


def _read_checksum(url, filename, watchdog, deadline):
    _validate_update_url(url, initial=True)
    request = urllib.request.Request(url, headers={"User-Agent": "myflames/%s" % __version__})
    with _opener(_validate_update_url, watchdog).open(request, timeout=15.0) as response:
        _validate_update_url(response.geturl())
        chunks, size = [], 0
        while True:
            _download_deadline(watchdog, deadline)
            chunk = response.read(1025 - size)
            if not chunk:
                break
            size += len(chunk)
            if size > 1024:
                raise _DownloadError("The checksum file is too large.")
            chunks.append(chunk)
        _download_deadline(watchdog, deadline)
        _check_download_size(response, size, None)
    return _parse_checksum(b"".join(chunks), filename)


def _updates_directory():
    """MYFLAMES_UPDATES_DIR, which the desktop app creates for this user. Its
    files are installed without asking who put them there, so it must be a
    plain folder (not a link) and, on macOS and Linux, owned by this user with
    no access for anyone else (as desktop/updater.cjs checkFolder requires)."""
    named = os.environ.get("MYFLAMES_UPDATES_DIR", "")
    if not named or not os.path.isabs(named):
        raise ValueError("Updating in place is available only in the desktop app.")
    try:
        info = os.lstat(named)
    except OSError:
        raise ValueError("Updating in place is available only in the desktop app.")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("The updates folder is not a plain folder.")
    if hasattr(os, "getuid") and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise ValueError("The updates folder is not private to this user.")
    return Path(named)


def _owned_update_file(name):
    """A name the updater writes in its folder: the record, a staged release
    file or a partial download. Nothing else there is ever removed."""
    return (name == "staged-update.json" or _UPDATE_ASSET_REGEX.fullmatch(name) is not None
            or (name.startswith(".myflames-stage-") and name.endswith(".part")))


def _open_regular(path, owned=True):
    """Open a regular file without following a symlink or blocking on a FIFO.

    On macOS and Linux a file this app staged must belong to this user and have
    no group or world write (the app writes it with mkstemp, mode 0600, under
    any umask); `owned=False` skips that check for the test-only source file,
    which the app did not write."""
    if not stat.S_ISREG(os.lstat(str(path)).st_mode):
        raise ValueError("Expected a regular update file.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(path), flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Expected a regular update file.")
        if owned and hasattr(os, "geteuid") and (info.st_uid != os.geteuid() or info.st_mode & 0o022):
            raise ValueError("The staged update file is not private to this user.")
        return os.fdopen(fd, "rb")
    except Exception:
        os.close(fd)
        raise


def staged_update():
    """Validated local staged-update metadata, or None. Never reads the network.

    Status checks validate the manifest and regular file's size, not the full
    binary digest again; the staging worker verified that digest before publication.
    """
    try:
        directory = _updates_directory()
        with _open_regular(directory / "staged-update.json") as source:
            body = source.read(4097)
        if len(body) > 4096:
            return None
        record = json.loads(body.decode("utf-8"))
        if not isinstance(record, dict) or record.get("schema_version") != "staged-update-1.0":
            return None
        version, name, size = record.get("version"), record.get("file"), record.get("size")
        digest = record.get("sha256")
        if (record.get("platform") != sys.platform or not _valid_update_name(name, version, sys.platform)
                or not is_newer_version(version, __version__)
                or isinstance(size, bool) or not isinstance(size, int) or not 0 < size <= MAX_UPDATE_BYTES
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", digest)):
            return None
        with _open_regular(directory / name) as source:
            if os.fstat(source.fileno()).st_size != size:
                return None
        return {"version": version, "file": name, "size": size, "sha256": digest.lower()}
    except (OSError, ValueError):
        return None


def staging_state():
    """The current app-update-stage-1.0 snapshot, or None before a run."""
    with _LOCK:
        return dict(_STAGING) if _STAGING is not None else None


def _stage_progress(**changes):
    with _LOCK:
        _STAGING.update(changes)


def stage_update():
    """Start one background staging run from the cached check, returning progress.

    Test-only release-gate hook: when MYFLAMES_TEST_UPDATE and
    MYFLAMES_TEST_UPDATE_FILE are both set, copy the latter absolute regular
    file and take its digest as expected, without reading the network.
    """
    global _STAGING, _STAGE_WORKER
    with _LOCK:
        if _STAGING is not None and _STAGING["state"] == "running":
            return dict(_STAGING)
        directory = _updates_directory()
        result = _CACHE.get("result")
        if (not isinstance(result, dict) or not result.get("update_available")
                or not result.get("update_asset_url") or not result.get("update_checksum_url")
                or not _valid_update_name(result.get("update_asset_name"),
                                          result.get("latest_version"), sys.platform)):
            raise ValueError("Check for updates again.")
        result = dict(result)  # a later check cannot change this run's inputs
        staged = staged_update() if _STAGING and _STAGING["state"] == "done" else None
        if (staged and staged["version"] == result["latest_version"] == _STAGING["version"]
                and staged["file"] == result["update_asset_name"]):
            return dict(_STAGING)
        size = result.get("update_asset_size")
        size = size if isinstance(size, int) and not isinstance(size, bool) and size > 0 else None
        _STAGING = {"schema_version": "app-update-stage-1.0", "state": "running",
                    "version": result["latest_version"], "received": 0, "total": size, "reason": None}
        # Development and tests only: the packaged backend never honors it.
        test_file = (os.environ.get("MYFLAMES_TEST_UPDATE_FILE")
                     if os.environ.get("MYFLAMES_TEST_UPDATE") and not getattr(sys, "frozen", False) else None)
        _STAGE_WORKER = threading.Thread(target=_stage_into, args=(result, directory, size, test_file),
                                         name="myflames-update-stage", daemon=True)
        try:
            _STAGE_WORKER.start()
        except Exception:
            _STAGING.update(state="failed", reason="Could not start the update download.")
        return dict(_STAGING)


def _stage_into(result, directory, expected_size, test_file):
    temporary, manifest_temp, published = None, None, False
    filename = result["update_asset_name"]
    destination = directory / filename
    deadline = time.monotonic() + STAGE_DEADLINE
    watchdog = None
    try:
        watchdog = Watchdog(deadline)
        if test_file:
            if not os.path.isabs(test_file):
                raise _DownloadError("The test update must be an absolute regular file.")
            source = _open_regular(test_file, owned=False)
            expected_size = os.fstat(source.fileno()).st_size
            expected_digest = None
        else:
            expected_digest = _read_checksum(result["update_checksum_url"], filename, watchdog, deadline)
            _validate_update_url(result["update_asset_url"], initial=True)
            request = urllib.request.Request(result["update_asset_url"],
                                             headers={"User-Agent": "myflames/%s" % __version__})
            source = _opener(_validate_update_url, watchdog).open(request, timeout=15.0)
        with source as response:
            if not test_file:
                _validate_update_url(response.geturl())
            declared = _content_length(response)
            _stage_progress(total=expected_size if expected_size is not None else declared)
            if any(size is not None and size > MAX_UPDATE_BYTES for size in (declared, expected_size)):
                raise _DownloadError("Update binary exceeded 200 MiB limit.")
            fd, temporary = tempfile.mkstemp(prefix=".myflames-stage-", suffix=".part", dir=str(directory))
            digest, received = hashlib.sha256(), 0
            with os.fdopen(fd, "wb") as output:
                while True:
                    _download_deadline(watchdog, deadline)
                    chunk = response.read(64 * 1024)
                    if not chunk:
                        break
                    received += len(chunk)
                    if received > MAX_UPDATE_BYTES:
                        raise _DownloadError("Update binary exceeded 200 MiB limit.")
                    output.write(chunk)
                    digest.update(chunk)
                    _stage_progress(received=received)
                _download_deadline(watchdog, deadline)
                _check_download_size(response, received, expected_size)
                if not received:
                    raise _DownloadError("The update download is empty.")
                if expected_digest is not None and digest.hexdigest() != expected_digest:
                    raise _DownloadError("The download does not match its published checksum.")
                output.flush()
                os.fsync(output.fileno())
        watchdog.stop()
        _download_deadline(watchdog, deadline)
        os.replace(temporary, str(destination))
        temporary, published = None, True
        # The desktop owns this private folder. Do not traverse directories or
        # symlinks while removing files from older stages.
        with os.scandir(str(directory)) as entries:
            for entry in entries:
                if (entry.name not in (filename, "staged-update.json") and _owned_update_file(entry.name)
                        and entry.is_file(follow_symlinks=False)):
                    os.unlink(entry.path)
        manifest = {"schema_version": "staged-update-1.0", "version": result["latest_version"],
                    "platform": sys.platform, "file": filename, "size": received,
                    "sha256": digest.hexdigest(), "staged_at": _utc_now()}
        fd, manifest_temp = tempfile.mkstemp(prefix=".myflames-stage-", suffix=".part", dir=str(directory))
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            json.dump(manifest, output)
            output.flush()
            os.fsync(output.fileno())
        os.replace(manifest_temp, str(directory / "staged-update.json"))
        manifest_temp = None
    except Exception as exc:
        if isinstance(exc, urllib.error.HTTPError):
            exc.close()
        if (watchdog is not None and watchdog.expired) or isinstance(exc, socket.timeout):
            reason = "The update download took too long."
        elif isinstance(exc, _DownloadError):
            reason = str(exc)
        elif isinstance(exc, OSError) and not isinstance(exc, urllib.error.URLError) and exc.errno is not None:
            reason = "Could not save the update. Check the updates folder."
        else:
            reason = _failure_reason(exc)
        for path in (temporary, manifest_temp, str(destination) if published else None):
            if path is not None:
                try:
                    os.unlink(path)
                except OSError:
                    pass
        _stage_progress(state="failed", reason=reason)
    else:
        _stage_progress(state="done", received=received, total=received)
    finally:
        if watchdog is not None:
            watchdog.stop()


def _downloads_directory():
    """Where a downloaded update is saved. The desktop app runs the backend
    with an isolated HOME, so it names the user's real Downloads folder in
    MYFLAMES_DOWNLOADS_DIR (an absolute, existing directory); otherwise
    ~/Downloads, else the temporary directory."""
    named = os.environ.get("MYFLAMES_DOWNLOADS_DIR", "")
    if named and os.path.isabs(named) and os.path.isdir(named):
        return Path(named)
    downloads_dir = Path.home() / "Downloads"
    if downloads_dir.is_dir():
        return downloads_dir
    return Path(os.environ.get("TMPDIR", "/tmp"))


def _zone_identifier(source_url):
    """The Mark of the Web stream content for a file saved from *source_url*:
    ZoneId=3 (the internet zone) and the address it came from."""
    return "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=%s\r\n" % source_url


def _quarantine_value():
    """A com.apple.quarantine attribute value as browsers write it:
    flags;epoch-seconds-in-hex;agent;UUID (0083 marks a download from the
    internet the operating system should check before it is opened)."""
    return "%04x;%x;myflames;%s" % (0x0083, int(time.time()), str(uuid.uuid4()).upper())


def _mark_downloaded_from_internet(path, source_url, platform=None, runner=None):
    """Mark a saved download so the operating system's own reputation check
    still applies to it: the Mark of the Web (a Zone.Identifier stream) on
    Windows, the com.apple.quarantine attribute on macOS. Best effort: a
    failure is logged and never fails the download (security audit SA2-2)."""
    platform = sys.platform if platform is None else platform
    try:
        if platform == "win32":
            with open(str(path) + ":Zone.Identifier", "w", encoding="ascii") as stream:
                stream.write(_zone_identifier(source_url))
        elif platform == "darwin":
            # CPython exposes no setxattr on macOS; the xattr tool by its
            # fixed path writes the attribute.
            run = subprocess.run if runner is None else runner
            run(["/usr/bin/xattr", "-w", "com.apple.quarantine", _quarantine_value(), str(path)],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as exc:
        sys.stderr.write("myflames: the downloaded update could not be marked for the "
                         "operating system's checks (%s).\n" % exc)


def _desktop_shell_opens_links():
    """True on Windows and Linux under the desktop app: the packaged (frozen)
    backend, which ships only inside it, or a development backend the desktop
    started (MYFLAMES_DESKTOP_PARENT, set by main.cjs for every launch).
    webbrowser.open would start the browser from this process, so it would
    inherit the backend's isolated USERPROFILE or HOME; on Linux the backend
    also has no DISPLAY or WAYLAND_DISPLAY (backend.cjs), so nothing would
    open. The update dialog shows html_url as a link instead, which the
    desktop shell opens with the real environment. This holds whatever the
    real profile is, a network share included."""
    if sys.platform != "win32" and not sys.platform.startswith("linux"):
        return False
    # The marker alone is not enough: the packaged entry
    # (apps/desktop/scripts/backend-entry.py) pops it before main() runs.
    return bool(getattr(sys, "frozen", False) or os.environ.get("MYFLAMES_DESKTOP_PARENT"))


def _open_release_page(url):
    """Open *url* in the default browser and answer True, or answer False
    when the user opens it from the update dialog's link instead."""
    if _desktop_shell_opens_links():
        return False
    import webbrowser
    try:
        webbrowser.open(url)
    except Exception:
        pass
    return True


def download_binary_update(asset_url=None, release_url=None):
    """Download update asset or return release page url for user."""
    if release_url:
        _validate_update_url(release_url, asset=False)
    parsed = _validate_update_url(asset_url, initial=True) if asset_url else None
    with _LOCK:
        checked = dict(_CACHE.get("result") or {})
    expected_size = _checked_asset(asset_url, checked) if asset_url else None
    target_url = release_url or GITHUB_RELEASES_URL + "/latest"
    if not asset_url:
        if _open_release_page(target_url):
            message = "Opened release page: %s" % target_url
        else:
            version = checked.get("latest_version") if checked.get("html_url") == target_url else None
            message = ("Open the release page to download myflames %s." % version if version
                       else "Open the release page to download the update.")
        return {
            "status": "release_page",
            "message": message,
            "html_url": target_url,
        }

    # Bounded download of asset into user's Downloads or temp directory
    downloads_dir = _downloads_directory()

    filename = urllib.parse.unquote(parsed.path).rsplit("/", 1)[-1]
    if not filename or len(filename) > 100 or any(c in filename for c in '\\/:*?"<>|'):
        filename = "myflames-update.zip"

    temporary, held = None, None
    deadline = time.monotonic() + DOWNLOAD_DEADLINE
    watchdog = Watchdog(deadline)
    try:
        checksum_url = checked.get("asset_checksum_url") if checked.get("asset_url") == asset_url else None
        expected_digest = (_read_checksum(checksum_url, checked.get("asset_name"), watchdog, deadline)
                           if checksum_url else None)
        digest = hashlib.sha256()
        req = urllib.request.Request(asset_url, headers={"User-Agent": "myflames/%s" % __version__})
        max_bytes = MAX_UPDATE_BYTES
        downloaded = 0
        with _opener(_validate_update_url, watchdog).open(req, timeout=15.0) as resp:
            _validate_update_url(resp.geturl())
            fd, temporary = tempfile.mkstemp(prefix=".myflames-update-", suffix=".part", dir=str(downloads_dir))
            with os.fdopen(fd, "wb") as out:
                while True:
                    if watchdog.expired or time.monotonic() >= deadline:
                        raise socket.timeout("The update download took too long.")
                    chunk = resp.read(64 * 1024)
                    if not chunk:
                        break
                    downloaded += len(chunk)
                    if downloaded > max_bytes:
                        raise ValueError("Update binary exceeded 200 MiB limit.")
                    out.write(chunk)
                    digest.update(chunk)
                out.flush()
                # An AppImage runs only when executable: a copy that matched its
                # published checksum is saved for this user to start (owner
                # only). The mode is set on the descriptor written, never
                # through the path, which another user of a shared folder
                # could replace with a link. A copy rejected below is removed.
                if (os.name == "posix" and filename.endswith(".AppImage") and expected_digest is not None
                        and digest.hexdigest() == expected_digest):
                    os.fchmod(out.fileno(), 0o700)
                written = os.fstat(out.fileno())
                if os.name == "posix":
                    # Held open until the published name is checked, so the
                    # verified file's inode cannot be freed and reused by a
                    # file another user puts in its place.
                    held = os.dup(out.fileno())
            # A watchdog shutdown may look like a clean EOF without a
            # Content-Length. Never publish a response cut at the deadline.
            if watchdog.expired or time.monotonic() >= deadline:
                raise socket.timeout("The update download took too long.")
            # http.client returns b"" at an early EOF even when Content-Length
            # promised more (and TLS ragged EOFs are suppressed), so an empty
            # read alone does not mean the file is complete.
            remaining = getattr(resp, "length", None)
            declared = _content_length(resp)
            if ((isinstance(remaining, int) and not isinstance(remaining, bool) and remaining > 0)
                    or (declared is not None and downloaded < declared)
                    or (declared is None and expected_size is not None and downloaded < expected_size)):
                raise ValueError("The download ended early.")
            if any(size is not None and downloaded != size for size in (declared, expected_size)):
                raise ValueError("The download size does not match the release asset.")
            if expected_digest is not None and digest.hexdigest() != expected_digest:
                raise _DownloadError("The download does not match its published checksum.")
        stem, extension = os.path.splitext(filename)
        watchdog.stop()
        if watchdog.expired or time.monotonic() >= deadline:
            raise socket.timeout("The update download took too long.")
        if filename.endswith(".tar.gz"):
            stem, extension = filename[:-7], ".tar.gz"
        if os.name == "posix":
            # Publish only the file written above: the temporary name must
            # still be that plain file, not a link or another file put there.
            current = os.lstat(temporary)
            if (not stat.S_ISREG(current.st_mode) or current.st_ino != written.st_ino
                    or current.st_dev != written.st_dev):
                raise ValueError("The download changed while it was saved.")
        dest_file = downloads_dir / filename
        index = 0
        while True:
            try:
                # A hard link publishes the completed file atomically and
                # refuses existing files, including symlinks and racing writers.
                # Never follow a link put in its place after the check above.
                if os.link in os.supports_follow_symlinks:
                    os.link(temporary, str(dest_file), follow_symlinks=False)
                else:
                    os.link(temporary, str(dest_file))
                break
            except FileExistsError:
                index += 1
                dest_file = downloads_dir / ("%s (%d)%s" % (stem, index, extension))
        if os.name == "posix":
            # The published name must be the verified file itself: a swap
            # between the check and the link is taken back, never shown.
            published = os.lstat(str(dest_file))
            if (not stat.S_ISREG(published.st_mode) or published.st_ino != written.st_ino
                    or published.st_dev != written.st_dev):
                os.unlink(str(dest_file))
                raise ValueError("The download changed while it was saved.")
        _mark_downloaded_from_internet(str(dest_file), asset_url)
        return {
            "status": "downloaded",
            "download_path": str(dest_file),
            "message": "Update downloaded to %s" % dest_file,
            "html_url": target_url,
        }
    except _InvalidUpdateURL:
        raise
    except Exception as exc:
        if isinstance(exc, urllib.error.HTTPError):
            exc.close()
        if watchdog.expired:
            exc = socket.timeout("The update download took too long.")
        watchdog.stop()
        opened = _open_release_page(target_url)
        return {
            "status": "fallback_browser",
            "message": "Could not download directly (%s). %s" % (
                exc, "Opened release page." if opened else "Open the release page to download it."),
            "html_url": target_url,
        }
    finally:
        watchdog.stop()
        if held is not None:
            os.close(held)
        if temporary is not None:
            os.unlink(temporary)
