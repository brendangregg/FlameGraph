# Copyright 2026 Vinicius Grippa / myflames contributors
# SPDX-License-Identifier: Apache-2.0
"""MySQL Shell (``mysqlsh``) as the send half of the InnoDB Cluster and
InnoDB ClusterSet changes the Cluster place offers (cluster.py, "reviewed
actions"; reviewed_writes.execute does the rest).

Some changes are AdminAPI operations, not one statement: MySQL Shell's
``Cluster.switch_to_multi_primary_mode`` runs the Group Replication UDF and then
sets auto_increment on every member and the metadata's primary mode
(Sh/modules/adminapi/cluster/switch_to_multi_primary_mode.cc:50-91);
``Cluster.rejoin_instance`` recreates the recovery account and may clone
(Sh/modules/adminapi/cluster/rejoin_instance.cc); the ClusterSet operations
move the ``clusterset_replication`` channels between clusters
(Sh/modules/adminapi/cluster_set/cluster_set_impl.cc). myflames does not
re-implement them: it runs MySQL Shell.

:class:`ShellWriter` takes the place of a connection's ``run_write`` for one
send. myflames runs the MySQL Shell scripts it builds in Python mode: the
reviewed statements are AdminAPI calls in Python, one per line, sent on
standard input to ``mysqlsh --py`` (batch mode stops at the first exception).
The first Python line checks the reviewed server UUID through
``session.run_sql``, then the identity of the returned AdminAPI object through
its extended status, and ends by printing the fixed prefix
``MYFLAMES_GUARD_OK:`` followed by a per-run value from the child environment
(``MYFLAMES_SHELL_GUARD_OK``, generated with ``secrets.token_hex(16)`` and
never placed in the script or argv) to stdout and flushing. The action reuses
that checked object. ``ShellWriter`` refuses before spawn any script that does
not start with the acknowledging guard (``guard_sent`` unset) and enforces
``--py`` through ``lifecycle._require_shell_python_mode``. "Nothing was sent"
is proven only when the Shell process exited by itself with a nonzero code and
neither the per-run value nor the ``MYFLAMES_GUARD_OK:`` prefix appeared in
complete stdout: a mismatch or guard failure then raises ``Refusal`` with
``guard_sent = True``, and an initial connection error reports
``not_connected``. An exit 0 without the per-run value, or the
``MYFLAMES_GUARD_OK:`` prefix without the right value, is ``unknown`` with
verification reads. Once the per-run value appears in stdout, every Cluster
and ClusterSet action failure is ``unknown``, or ``partial`` when the
verification read shows a visible change, regardless of stderr wording or a
coded MySQL Shell exception. An unchanged visible snapshot cannot prove that
none of the AdminAPI operation's steps ran.
Signals, timeouts, stream overflow, workspace shutdown and truncation never
count as proof that nothing was sent. The account comes from a 0600 option file on argv, as for every other
tool myflames runs (lifecycle._credentials): never a URI, an environment
variable or the command line. The Shell runs with an empty temporary HOME and
MYSQLSH_USER_CONFIG_HOME, so no user startup script or saved credential takes
part.

Errors are reported in the shape reviewed_writes reads (``ERROR <n> at line
<l>: <message>``):

* the Shell could not connect or log in before the guard value appeared: the
  MySQL error number without a line, so the send is "failed: nothing was sent";
* an exception from a statement: MySQL Shell's own prefix number
  (``mysqlsh.Error: Shell Error (n):``) or the server's prefix number
  (``mysqlsh.DBError: MySQL Error (n):``), else 0 (an uncoded exception), at
  the top-level traceback's line. The Cluster place then reads the cluster
  again (verify_on_error) and reports "partial" when anything it can see
  changed, otherwise "unknown", because an AdminAPI operation can fail after
  some of its steps ran;
* a time limit, signal, overflow or a Shell that ended without an exception: no
  number, so the outcome is unknown.
"""
import contextlib
import json
import os
import re
import secrets
import subprocess
import tempfile

from .connector import ConnectorError
# The target session guard lives in shell_guard (platform layer). These names
# come back for this module's own code and its importers; they are the
# shell_guard objects, so a test patches shell_guard (test_shell_guard_bindings).
from .shell_guard import (
    IDENTITY_MISMATCH_MARKER,
    _CLUSTERSET_MARKER,
    _GUARD_ACK_EXPR,
    _instance_target,
    _py_escape_string,
    py_literal,
    target_session_guard,
)

#: Errors MySQL Shell prints when it cannot open its first session: nothing ran.
#: (2006 and 2013, a lost connection, are left out: a session may have run.)
CONNECT_ERRORS = (1044, 1045, 1130, 2002, 2003, 2005, 2026, 2059, 2061)
_PY_TRACEBACK = re.compile(r"Traceback \(most recent call last\):\r?")
_PY_STDIN_FRAME = re.compile(r'  File "<string>", line ([0-9]{1,10}), in <module>\r?')
_PY_SYNTAX_FRAME = re.compile(r'  File "<string>", line ([0-9]{1,10})\r?')
_PY_ANY_FRAME = re.compile(r'  File "[^\r\n]+", line [0-9]{1,10}, in [^\r\n]+\r?')
_PY_FRAME_DETAIL = re.compile(r'(?:    [^\r\n]*|  \[Previous line repeated [0-9]{1,10} more times\])\r?')
_PY_SYNTAX_EXC = re.compile(r"(?:SyntaxError|IndentationError|TabError)(?::|\r?\Z)")
_PY_EXC_LINE = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception)|SystemExit|KeyboardInterrupt)(?::|\Z)")
_PY_SHELL_TYPED = re.compile(r"^mysqlsh\.Error: Shell Error \((\d{1,10})\):")
_PY_MYSQL_TYPED = re.compile(r"^mysqlsh\.DBError: MySQL Error \((\d{1,10})\):")
_BARE_MYSQL_PREFIX = re.compile(r"^(?:ERROR:\s*)?MySQL Error (\d{1,10})(?:\s+\([A-Za-z0-9]{1,10}\))?:")
_ANSI = re.compile(r"(?:\x1b|\\u001[bB]|\\x1[bB])\[[0-9;?]*[ -/]*[@-~]")
# Consume an unterminated run once, including a dangling backslash. Requiring
# a closing quote retries the same escaped suffix from each quote, quadratically.
_JSON_STRING = re.compile(r'"(?:[^"\\\r\n]|\\[^\r\n])*(?:"|\\?(?=[\r\n]|\Z))')
GUARD_OK_ENV = "MYFLAMES_SHELL_GUARD_OK"
_GUARD_OK_PREFIX = "MYFLAMES_GUARD_OK:"

# Application limits, not Shell deadlines. recoveryProgress=1 prints completed
# stages, not a heartbeat (mysql-shell common/clone_progress.cc:109-169).
# Its 500 ms status polling (member_recovery_monitoring.h:40) does not bound
# silence during FILE COPY/FILE SYNC. Allow an hour without any output and a
# full day overall, and disclose that even a healthy silent stage can expire.
CLONE_IDLE_TIMEOUT = 60 * 60
CLONE_TIMEOUT = 24 * 60 * 60


class _ShellText(str):
    """Redacted text with private transport evidence for the result adapter.

    cluster._Sender retains stdout/stderr as strings. A string subclass lets
    that adapter carry validated evidence without serializing raw output or
    asking a downstream consumer to parse already redacted JSON/error text.
    No attribute contains unredacted server text. Configuration evidence is
    only a boolean, consumed before the display string can lose JSON keys.
    """
    def __new__(cls, value, diagnostic=None, error_info=None, configuration_ok=False):
        obj = super().__new__(cls, value)
        obj.diagnostic = diagnostic
        obj.error_info = error_info
        obj.configuration_ok = configuration_ok
        return obj


def _shell_password_variants(password):
    """All raw, JSON-escaped and Python-escaped forms of *password*."""
    if not password:
        return ()
    normalized = password.replace("\r\n", "\n")
    variants = set()
    for form in (password, normalized, normalized.replace("\n", "\r\n")):
        if not form:
            continue
        variants.add(form)
        variants.add(_py_escape_string(form, reject_surrogates=False))
        for ensure_ascii in (True, False):
            encoded = json.dumps(form, ensure_ascii=ensure_ascii)[1:-1]
            variants.add(encoded)
            variants.add(encoded.replace("/", "\\/"))
        for rendered in (repr(form)[1:-1], ascii(form)[1:-1]):
            variants.add(rendered)
            variants.add(rendered.replace("'", "\\'"))
            variants.add(rendered.replace('"', '\\"'))
    return tuple(sorted((item for item in variants if item), key=len, reverse=True))


def _redact_shell_text(text, password):
    """Redact raw, JSON-escaped and Python-escaped secrets before normalization.

    Work on complete JSON string tokens so quotes, backslashes, Unicode and
    escaped slashes have the same meaning as the password, then replace raw,
    JSON-escaped and Python-literal-escaped variants in one longest-first pass
    before delegating SQL/URL patterns to dbops.redact.
    """
    from . import dbops

    def redact_string(match):
        try:
            value = json.loads(match.group(0))
        except ValueError:
            return match.group(0)
        redacted = dbops.redact(value, password)
        return json.dumps(redacted, ensure_ascii=True) if redacted != value else match.group(0)

    text = _JSON_STRING.sub(redact_string, _ANSI.sub("", text))
    variants = _shell_password_variants(password)
    if variants:
        pattern = re.compile("|".join(re.escape(item) for item in variants))
        text = pattern.sub(lambda _: dbops.REDACTED, text)
    return dbops.redact(text, password)


def _multiline_progress_pattern(password):
    """Longest-first regex covering *password* and each non-empty line fragment."""
    if not password or ("\n" not in password and "\r" not in password):
        return None
    fragments = [part for part in password.replace("\r\n", "\n").replace("\r", "\n").split("\n") if part]
    variants = set()
    for secret in [password] + fragments:
        variants.update(_shell_password_variants(secret))
        normalized = secret.replace("\r\n", "\n")
        for form in (secret, normalized, normalized.replace("\n", "\r\n")):
            if not form:
                continue
            variants.update((
                form.replace("'", "''"),
                form.replace("\\", "\\\\").replace("'", "\\'"),
                form.replace('"', '""'),
            ))
    ordered = sorted((item for item in variants if item), key=len, reverse=True)
    return re.compile("|".join(re.escape(item) for item in ordered)) if ordered else None


def _redact_shell_progress_line(text, password, multiline_pattern=None):
    """Redact one live progress line, including line fragments for multiline passwords."""
    if multiline_pattern is None:
        return _redact_shell_text(text, password)
    from . import dbops

    cleaned = _ANSI.sub("", text)
    protected = []
    for match in _JSON_STRING.finditer(cleaned):
        raw_token = match.group(0)
        try:
            value = json.loads(raw_token)
        except ValueError:
            continue
        redacted = dbops.redact(multiline_pattern.sub(lambda _: dbops.REDACTED, value), None)
        if redacted != value:
            protected.append((match.start(), match.end(), json.dumps(redacted, ensure_ascii=True)))
    parts = []
    pos = 0
    for start, end, replacement in protected:
        if start > pos:
            parts.append(multiline_pattern.sub(lambda _: dbops.REDACTED, cleaned[pos:start]))
        parts.append(replacement)
        pos = end
    if pos < len(cleaned):
        parts.append(multiline_pattern.sub(lambda _: dbops.REDACTED, cleaned[pos:]))
    return dbops.redact("".join(parts), None)


def _clusterset_identity(script, full=False):
    """Read the identity embedded in an exact, derived first-line guard."""
    from .reviewed_writes import Refusal
    first, _, _ = (script or "").partition("\n")
    if not first.startswith(_CLUSTERSET_MARKER):
        return None
    try:
        encoded, separator, _ = first[len(_CLUSTERSET_MARKER):].partition("'; ")
        if not separator or "'" in encoded:
            raise ValueError("Not the derived guard")
        identity = json.loads(encoded)
        if target_session_guard(identity) != [first]:
            raise ValueError("Not the derived guard")
    except (TypeError, ValueError, RecursionError):
        raise Refusal("The reviewed ClusterSet identity guard is invalid. Nothing was sent. Review again.",
                      "identity_unavailable") from None
    return identity if full else identity["adminapi"]


def _check_clusterset_script(script, shell):
    """Validate the derived guard for both reviewed changes and diagnostics.

    reviewed_writes binds the action lines; this check binds the complete
    first-line guard before credentials or process creation. The object's
    status and the global session's view narrow the identity check, but
    cannot pin AdminAPI's internal sessions through a load-balanced address.
    """
    from .shell_guard import _shell_check_clusterset
    from .reviewed_writes import Refusal
    identity = _clusterset_identity(script, full=True)
    if identity is None:
        return None
    try:
        _shell_check_clusterset(shell.get("version_tuple"))
    except (TypeError, ValueError):
        raise Refusal("The MySQL Shell version for this ClusterSet action is missing or unsupported. "
                      "Nothing was sent. Refresh and review again.", "identity_unavailable") from None
    return identity


def _strict_json(text):
    """Parse private machine output without duplicate keys or non-JSON constants."""
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate output key")
            result[key] = value
        return result

    def invalid_constant(value):
        raise ValueError("Not a JSON constant")

    return json.loads(text, object_pairs_hook=unique_object, parse_constant=invalid_constant)


def _status_output(stdout, password, identity=None):
    """Validate the complete raw status privately, then retain redacted facts.

    A secret can be a domain name, a JSON key or even JSON punctuation. No
    identity/shape check may use the display string after secret redaction.
    Strict JSON also prevents duplicate keys or a truncated suffix becoming
    evidence. Validation does not require a healthy topology.
    """
    from . import dbops
    diagnostic = None
    if identity is not None:
        try:
            report = _strict_json(stdout)
        except (TypeError, ValueError, RecursionError):
            report = None
        valid = (isinstance(report, dict) and report.get("domainName") == identity.get("name") and
                 report.get("status") in ("HEALTHY", "AVAILABLE", "UNAVAILABLE") and
                 isinstance(report.get("clusters"), dict) and bool(report["clusters"]) and
                 set(report["clusters"]) == set(identity.get("groups") or {}) and
                 all(isinstance(item, dict) and isinstance(item.get("globalStatus"), str) and
                     bool(item["globalStatus"]) for item in report["clusters"].values()))
        facts = []
        if valid:
            # Only bounded-shape scalar observations are retained as evidence;
            # the redacted stdout carries the full diagnostic detail.
            def observed(server, fact, value):
                facts.append({"server": dbops.redact(server, password), "fact": fact,
                              "expected": "reported (health is not an action effect)",
                              "actual": dbops.redact(value, password), "status": "verified"})
            observed(report["domainName"], "MySQL Shell ClusterSet status", report["status"])
            for name, item in report["clusters"].items():
                for key in ("globalStatus", "status", "clusterRole", "clusterSetReplicationStatus",
                            "transactionSetConsistencyStatus"):
                    if isinstance(item.get(key), str):
                        observed(name, "MySQL Shell " + key, item[key])
        diagnostic = {"valid": valid, "facts": facts}
    # Never parse the redacted display copy: passwords can equal "status",
    # "ok", the marker, or JSON punctuation. Retain no raw configuration.
    config_lines = [line[len("MYFLAMES_CONFIG="):] for line in stdout.split("\n")
                    if line.startswith("MYFLAMES_CONFIG=")]
    config = None
    if len(config_lines) == 1:
        try:
            config = _strict_json(config_lines[0])
        except (TypeError, ValueError, RecursionError):
            pass
    return _ShellText(_redact_shell_text(stdout, password), diagnostic=diagnostic,
                      configuration_ok=isinstance(config, dict) and config.get("status") == "ok")


def _probe_instance_target(conn, script):
    """Check the bound target address before Shell opens its own connection.

    The prefix is part of the derived guard, review token and audit script.
    This is an endpoint preflight, not a same-session guard: AdminAPI opens a
    new connection to the exact same address after this probe finishes.
    """
    from .connection_groups import ProfileReadError
    from .connector import MySQLConnection
    from .cluster import CLUSTER_TAG
    from .shell_guard import _split_address
    from .perf_common import Reader
    from .reviewed_writes import Refusal
    if not script.startswith("r'myflames:instance"):
        return
    match = re.match(r"\Ar'myflames:instance ([^\r\n']*?)'; ", script)
    try:
        if match is None or len(match.group(1)) > 2048:
            raise ValueError("The reviewed rejoin identity marker is invalid. Nothing was sent.")
        target = _instance_target(json.loads(match.group(1)))
    except (TypeError, ValueError):
        raise Refusal("The reviewed rejoin identity marker is invalid. Nothing was sent. Review again.",
                      "identity_unavailable") from None
    guard = getattr(conn, "_login_guard", None)
    if guard is not None:
        guard()
    options = _connection(conn)
    options.pop("socket", None)
    options["host"], options["port"] = _split_address(target["address"])
    binary = getattr(conn, "_binary_override", None)
    if binary:
        options["binary"] = binary
    try:
        with MySQLConnection(**options) as probe:
            probe._login_guard = guard
            probe._group_login_started = False
            rows = Reader(probe, CLUSTER_TAG).rows("SELECT @@global.server_uuid", timeout=30)
    except (Refusal, ProfileReadError):
        raise
    except (ConnectorError, OSError, ValueError):
        raise Refusal("Could not verify the server UUID at the reviewed rejoin address. Nothing was sent. "
                      "Check that address and review again.", "identity_unavailable") from None
    if rows != [[target["server_uuid"]]]:
        raise Refusal("The rejoin address no longer reaches the server UUID you reviewed. Nothing was sent. "
                      "Refresh and review again.", "identity_mismatch")
    if guard is not None:
        guard()


def _has_guard_ack(script):
    """True when line 1 ends with the derived guard acknowledgement expression."""
    first, _, _ = (script or "").partition("\n")
    return first == _GUARD_ACK_EXPR or first.endswith("; " + _GUARD_ACK_EXPR)


def _strip_guard_token(stdout, guard_token):
    """Remove the private per-run guard acknowledgement from stdout before display or JSON parsing."""
    if not guard_token or guard_token not in stdout:
        return stdout
    kept = []
    removed = False
    for line in stdout.splitlines(True):
        if not removed and line.rstrip("\r\n") == guard_token:
            removed = True
            continue
        kept.append(line)
    if removed:
        return "".join(kept)
    return stdout.replace(guard_token, "", 1)


def _scrub_location_framing(text):
    """Prevent embedded text from supplying mysql-client ERROR/at-line framing."""
    text = re.sub(r"\bERROR(?=\s+\d)", "error", text, flags=re.I)
    text = re.sub(r"\bat line(?=\s+\d)", "at input line", text, flags=re.I)
    return text


def find_shell(refresh=False):
    """The newest installed ``mysqlsh`` found on this machine as a dict (path,
    realpath, version, version_tuple), or None. Uses the client inventory
    (client_tools.discover): the same ownership checks and cached version
    probes as every other client myflames runs. Keep older versions for the
    catalog's version-specific refusal; actions require at least 8.0.32."""
    from . import client_tools
    try:
        shells = client_tools.discover(refresh=refresh, cache_shell_trust=not refresh).get("shells") or []
    except Exception:  # noqa: BLE001 - no Shell found is the answer, never a failed read
        return None
    for shell in shells:
        if shell.get("path") and tuple(shell.get("version_tuple") or ()) >= (8, 0, 0):
            return {"path": shell["path"], "realpath": shell.get("realpath"), "version": shell.get("version"),
                    "version_tuple": list(shell.get("version_tuple") or ())}
    return None


def _connection(conn):
    """The connection options of *conn* for an option file (lifecycle._options)."""
    out = {"host": getattr(conn, "host", None) or "127.0.0.1", "port": getattr(conn, "port", None) or 3306}
    for key in ("user", "password", "socket", "ssl_mode", "ssl_ca", "ssl_cert", "ssl_key", "ssl_cipher", "ssh_host",
                "ssh_user", "ssh_port"):
        value = getattr(conn, key, None)
        if value is not None and value != "":
            out[key] = value
    return out


def _scan_python_tracebacks(physical_lines):
    """Find CPython traceback and syntax-error blocks referencing <string>, plus total block count.

    mysqlsh --py runs stdin via PyRun_StringFlags(..., Py_file_input) and calls
    PyErr_Print() on failure (mysqlshdk/scripting/python_context.cc:752-758),
    emitting ``Traceback (most recent call last):`` followed by
    ``  File "<string>", line <n>, in <module>`` frames and the adjacent
    exception line, or ``  File "<string>", line <n>`` for a SyntaxError.
    Only physical lines matched in full supply a location; blank or progress
    lines break adjacency between frames and the exception line. Returns
    ``(blocks, total_blocks)`` where ``blocks`` holds tuples of
    ``(stdin_line, raw_exc_line, exc_line_index)`` and ``total_blocks`` counts
    every traceback-shaped block.
    """
    blocks = []
    total_blocks = 0
    index = 0
    total = len(physical_lines)
    while index < total:
        line = physical_lines[index]
        if _PY_TRACEBACK.fullmatch(line):
            j = index + 1
            stdin_line = None
            has_frame = False
            while j < total:
                current = physical_lines[j]
                frame = _PY_STDIN_FRAME.fullmatch(current)
                if frame:
                    if stdin_line is None:
                        stdin_line = int(frame.group(1))
                    has_frame = True
                    j += 1
                    continue
                if _PY_ANY_FRAME.fullmatch(current):
                    has_frame = True
                    j += 1
                    continue
                if has_frame and _PY_FRAME_DETAIL.fullmatch(current):
                    j += 1
                    continue
                break
            if has_frame:
                total_blocks += 1
                exc_line = ""
                exc_index = None
                if j < total:
                    stripped = physical_lines[j].rstrip("\r")
                    if (stripped and not stripped[0].isspace() and
                            not re.match(r"(?:NOTE|WARNING|INFO):", stripped, re.I) and
                            _PY_EXC_LINE.match(stripped)):
                        exc_line = stripped
                        exc_index = j
                if stdin_line is not None:
                    blocks.append((stdin_line, exc_line, exc_index))
                index = j + (1 if exc_index is not None else 0)
                continue
            index += 1
            continue
        syntax = _PY_SYNTAX_FRAME.fullmatch(line)
        if syntax:
            j = index + 1
            while j < total and _PY_FRAME_DETAIL.fullmatch(physical_lines[j]):
                j += 1
            if j < total:
                raw = physical_lines[j].rstrip("\r")
                if raw and not raw[0].isspace() and _PY_SYNTAX_EXC.match(raw):
                    total_blocks += 1
                    blocks.append((int(syntax.group(1)), raw, j))
                    index = j + 1
                    continue
        index += 1
    return blocks, total_blocks


def _parse_python_tracebacks(physical_lines):
    """Find CPython traceback and syntax-error blocks referencing <string>."""
    return _scan_python_tracebacks(physical_lines)[0]


def _ends_with_identity_mismatch(stderr):
    """True only when the final non-empty stderr line is the guard's RuntimeError."""
    text = _ANSI.sub("", stderr or "")
    for raw in reversed(text.split("\n")):
        cleaned = raw.rstrip("\r").strip()
        if cleaned:
            return cleaned == "RuntimeError: " + IDENTITY_MISMATCH_MARKER
    return False


def _is_guard_mismatch(stderr):
    """True when stderr holds one line-1 guard traceback raising MYFLAMES_IDENTITY_MISMATCH."""
    text = _ANSI.sub("", stderr or "")
    blocks, total_blocks = _scan_python_tracebacks(text.split("\n"))
    if len(blocks) != 1 or total_blocks != 1:
        return False
    where, raw_message, _ = blocks[0]
    return (where == 1 and raw_message.strip() == "RuntimeError: " + IDENTITY_MISMATCH_MARKER and
            _ends_with_identity_mismatch(text))


def error_text(stderr, stdout="", password=None):
    """The error reviewed_writes reads, using stderr exception evidence only.

    stdout contains AdminAPI progress and may echo instance or cluster names.
    Neither a statement location nor an exception number can come from it.
    Machine provenance (source, code, line) comes only from a single top-level
    exception summary prefix in raw stderr; multiple traceback-shaped blocks
    leave the statement location and provenance unknown. Display text is
    redacted across the complete raw stderr before any line splitting or
    whitespace normalization.
    """
    text = _ANSI.sub("", stderr or "")
    redacted_text = _redact_shell_text(text, password) if password else text
    # Split physical output lines only. Unicode separators in an echoed
    # server label must not change which exception is adjacent to a traceback.
    physical_lines = text.split("\n")
    redacted_physical_lines = redacted_text.split("\n")

    def display_for(raw_line, line_index, want_traceback):
        if not raw_line:
            return ""
        if not password:
            return " ".join(raw_line.split())
        if line_index is not None and len(redacted_physical_lines) == len(physical_lines):
            return " ".join(redacted_physical_lines[line_index].split())
        # Password contained a newline and altered line counts when redacting
        # the whole text: locate the corresponding line in redacted_physical_lines.
        if want_traceback:
            rblocks = _parse_python_tracebacks(redacted_physical_lines)
            if rblocks:
                chosen = next((block for block in rblocks if block[1]), rblocks[0])
                return " ".join(chosen[1].split())
        for raw in redacted_physical_lines:
            cleaned = raw.rstrip("\r")
            norm = " ".join(cleaned.split())
            if norm and (_PY_EXC_LINE.match(cleaned) or _BARE_MYSQL_PREFIX.match(norm)):
                return norm
        if line_index is not None and redacted_physical_lines:
            bounded = min(line_index, len(redacted_physical_lines) - 1)
            return " ".join(redacted_physical_lines[bounded].split())
        return " ".join(_redact_shell_text(raw_line, password).split())

    indexed = []
    for idx, raw in enumerate(physical_lines):
        norm = " ".join(raw.split())
        if norm and not re.match(r"(?:NOTE|WARNING|INFO):", norm, re.I):
            indexed.append((idx, raw.rstrip("\r"), norm))
    if not indexed:
        return None

    blocks, total_blocks = _scan_python_tracebacks(physical_lines)
    ambiguous_blocks = total_blocks > 1
    if len(blocks) == 1 and not ambiguous_blocks:
        where, raw_message, msg_index = blocks[0]
        exception = bool(raw_message)
        bare_code = None
    elif blocks:
        # More than one traceback-shaped block leaves the statement location
        # and top-level exception provenance unknown.
        where = None
        chosen = next((block for block in blocks if block[1]), blocks[0])
        _, raw_message, msg_index = chosen
        exception = True
        bare_code = None
    else:
        where = None
        exc_entry = next((entry for entry in indexed if _PY_EXC_LINE.match(entry[1])), None)
        if exc_entry is not None:
            msg_index, raw_message, _ = exc_entry
            exception = True
            bare_code = None
        else:
            bare_entry = next(((entry, _BARE_MYSQL_PREFIX.match(entry[2])) for entry in indexed
                               if _BARE_MYSQL_PREFIX.match(entry[2])), None)
            if bare_entry is None:
                return None
            (msg_index, raw_message, _), bare_match = bare_entry
            exception = False
            bare_code = int(bare_match.group(1))

    # Provenance and numeric codes come only from a single top-level summary's
    # own prefix (mysqlsh.Error / mysqlsh.DBError, or bare initial
    # "MySQL Error N" from src/mysqlsh/main.cc:633-645). Embedded numbers in
    # exception bodies are data and never supply a code.
    summary_raw = " ".join(raw_message.split())
    if ambiguous_blocks:
        source, typed_code = "unknown", None
    else:
        shell_typed = _PY_SHELL_TYPED.match(summary_raw)
        mysql_typed = _PY_MYSQL_TYPED.match(summary_raw)
        if shell_typed:
            source, typed_code = "mysqlsh", int(shell_typed.group(1))
        elif mysql_typed:
            source, typed_code = "mysql", int(mysql_typed.group(1))
        elif bare_code is not None:
            source, typed_code = "mysql", bare_code
        else:
            source, typed_code = "unknown", None
    code = typed_code if typed_code is not None else 0
    info = {"source": source, "code": typed_code, "line": where, "stage": "unknown"}

    message = display_for(raw_message, msg_index, want_traceback=bool(blocks))
    message = re.sub(r"^ERROR:\s*", "", message.strip())
    if where is None and bare_code is not None and not exception and not ambiguous_blocks and bare_code in CONNECT_ERRORS:
        # src/mysqlsh/main.cc:633-645 prints this bare database error when
        # opening the first session fails. An AdminAPI-wrapped connect error
        # can occur after earlier steps ran and proves no such thing.
        return _ShellText("ERROR %d: %s" % (code, message),
                          error_info=dict(info, source="mysql", code=code, stage="connection"))
    if where is None:
        # A number alone does not prove that the first statement failed. Do
        # not synthesize the ERROR/line framing used for definite outcomes,
        # or let embedded server text supply that framing to the parsers.
        message = _scrub_location_framing(message)
        if not message:
            return _ShellText("The statement location and outcome are unknown.", error_info=info)
        return _ShellText("%s; the statement location and outcome are unknown." % message, error_info=info)
    return _ShellText("ERROR %d at line %d: %s" % (code, where, message), error_info=info)


class ShellWriter(object):
    """*conn* whose ``run_write`` runs MySQL Shell instead of the mysql client
    (every other attribute is the connection's)."""

    def __init__(self, conn, shell, progress=None):
        from .reviewed_writes import Refusal
        if getattr(conn, "ssh_host", None):
            raise Refusal("MySQL Shell changes are not run over an SSH connection: MySQL Shell would "
                          "connect to the other members directly, outside the tunnel, with this connection's "
                          "user and password; nothing was sent.", "shell_unavailable")
        mode = (getattr(conn, 'ssl_mode', None) or 'PREFERRED').upper()
        if mode == 'VERIFY_IDENTITY':
            raise Refusal('MySQL Shell changes are not offered when TLS mode is VERIFY_IDENTITY: '
                          'MySQL Shell checks the certificate authority on its sessions to other members, '
                          'not their host names. Use VERIFY_CA, or run the change in MySQL Shell. '
                          'Nothing was sent.', "shell_unavailable")
        if mode == 'REQUIRED':
            raise Refusal('MySQL Shell changes are not offered when TLS mode is REQUIRED without CA '
                          'verification: MySQL Shell falls back to PREFERRED on its sessions to other '
                          'members. Use VERIFY_CA, or run the change in MySQL Shell. Nothing was sent.',
                          "shell_unavailable")
        self._conn = conn
        self._progress = progress
        self.stdout = ""
        self.stderr = ""
        self._shell = dict(shell or {})
        if not self._shell.get("path"):
            raise Refusal("MySQL Shell (mysqlsh) is not installed here, so nothing was sent.", "shell_unavailable")

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def argv(self, defaults):
        """The MySQL Shell command line after the option file: Python mode, no
        prompts (--no-wizard), nothing printed at start."""
        from .lifecycle import _shell_plugin_flags
        return defaults + _shell_plugin_flags(self._shell) + ["--py", "--no-wizard", "--quiet-start=2"]

    def run_write(self, script, extra_flags=None, timeout=None, idle_timeout=None):
        from . import dbops, lifecycle
        from .connection_groups import ProfileReadError
        from .connector import _run_bounded, checked_shell_program
        from .reviewed_writes import Refusal
        # Consent precedes all credential access and is checked again at spawn
        # after option-file creation and executable validation may have waited.
        guard = getattr(self._conn, "_login_guard", None)
        if guard is not None:
            guard()
        script = script or ""
        guarded_identity = _check_clusterset_script(script, self._shell)
        clusterset_identity = guarded_identity["adminapi"] if guarded_identity is not None else None
        if not _has_guard_ack(script):
            raise Refusal(
                "MySQL Shell scripts must start with the derived identity guard acknowledgement. "
                "Nothing was sent. Review again.",
                "identity_unavailable",
            )
        _probe_instance_target(self._conn, script)
        password = getattr(self._conn, "password", None)
        progress_pattern = _multiline_progress_pattern(password)
        guard_token = _GUARD_OK_PREFIX + secrets.token_hex(16)
        guard_bytes = guard_token.encode("ascii")
        prefix_bytes = _GUARD_OK_PREFIX.encode("ascii")
        guard_seen = False
        guard_prefix_seen = False
        guard_tail = bytearray()
        prefix_tail = bytearray()
        pending = {"stdout": bytearray(), "stderr": bytearray()}
        dropping = {"stdout": False, "stderr": False}
        started = False
        groups = getattr(self._conn, "_tool_groups", None)

        def spawned():
            nonlocal started
            started = True

        def shutdown_error(stdout=b"", stderr=b""):
            from .clusterset_execution import SHELL_SHUTDOWN_MESSAGE
            clean_stdout = _strip_guard_token(stdout.decode("utf-8", "replace"), guard_token)
            self.stdout = _redact_shell_text(clean_stdout, password)
            self.stderr = _ShellText(_redact_shell_text(stderr.decode("utf-8", "replace"), password),
                                     error_info={"source": "workspace", "code": None,
                                                 "line": None, "stage": "shutdown"})
            record = getattr(self._conn, "_shell_shutdown_audit", None)
            if record is not None:
                record()
            error = ConnectorError(SHELL_SHUTDOWN_MESSAGE)
            error.guarded_unknown = True
            return error

        def output(stream, chunk):
            nonlocal guard_seen, guard_prefix_seen
            if stream == "stdout":
                # Scan the complete live stdout byte stream before any display
                # line cap or tail retention can drop the guard line.
                if not guard_seen:
                    window = bytes(guard_tail) + chunk
                    if guard_bytes in window:
                        guard_seen = True
                        guard_prefix_seen = True
                        guard_tail.clear()
                        prefix_tail.clear()
                    else:
                        keep = len(guard_bytes) - 1
                        guard_tail[:] = window[-keep:] if keep > 0 else b""
                if not guard_prefix_seen:
                    pwindow = bytes(prefix_tail) + chunk
                    if prefix_bytes in pwindow:
                        guard_prefix_seen = True
                        prefix_tail.clear()
                    else:
                        pkeep = len(prefix_bytes) - 1
                        prefix_tail[:] = pwindow[-pkeep:] if pkeep > 0 else b""
            if self._progress is None or not hasattr(self._progress, "emit"):
                return
            pending[stream].extend(chunk)
            while b"\n" in pending[stream]:
                line, _, rest = pending[stream].partition(b"\n")
                pending[stream][:] = rest
                if stream == "stdout" and line.rstrip(b"\r") == guard_bytes:
                    continue
                if dropping[stream] or len(line) > 8192:
                    dropping[stream] = False
                    self._progress.emit("[Long MySQL Shell progress line omitted]", stream)
                    continue
                decoded = line.decode("utf-8", "replace")
                if stream == "stdout":
                    decoded = decoded.replace(guard_token, "")
                clean = _redact_shell_progress_line(decoded, password, progress_pattern)
                self._progress.emit(clean, stream)
            if len(pending[stream]) > 8192:
                # Do not publish fragments: a password can cross a chunk.
                pending[stream].clear()
                dropping[stream] = True
        tool = {"name": "mysqlsh", "path": self._shell["path"], "engine": "mysql"}
        try:
            with contextlib.ExitStack() as stack:
                argv, env = stack.enter_context(lifecycle._credentials(_connection(self._conn), tool))
                # Pass the per-run guard value only in the child environment,
                # never in the reviewed script or command-line arguments.
                env = dict(env, **{GUARD_OK_ENV: guard_token})
                if guarded_identity is not None and guarded_identity.get("target_instance") is not None:
                    # No secret enters the reviewed script, argv, output or
                    # environment. Only this private file's path is exported.
                    credential_dir = stack.enter_context(tempfile.TemporaryDirectory(prefix="myflames-shell-target-"))
                    os.chmod(credential_dir, 0o700)
                    path = os.path.join(credential_dir, "password.json")
                    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        json.dump(password or "", handle, ensure_ascii=True)
                    env = dict(env, MYFLAMES_SHELL_PASSWORD_FILE=path)
                argv[0] = checked_shell_program(self._shell["path"], self._shell.get("realpath"))
                command = self.argv(argv)
                lifecycle._require_shell_python_mode(command)
                if guard is not None:
                    guard()
                    self._conn._group_login_started = True
                stream_args = {"on_output": output}
                if idle_timeout is not None:
                    stream_args["idle_timeout"] = idle_timeout
                if groups is not None:
                    stream_args["tool_groups"] = groups
                proc = _run_bounded(command, timeout or 120, input=script.encode("utf-8"),
                                    env=env, kill_tree=True, on_spawn=spawned, **stream_args)
        except subprocess.TimeoutExpired as exc:
            if started and groups is not None and groups.closed:
                raise shutdown_error(exc.output or b"", exc.stderr or b"") from None
            # Only idle-enabled calls retain bounded timeout output. Redact
            # before exposing it; incomplete output is never status evidence.
            clean_stdout = _strip_guard_token((exc.output or b"").decode("utf-8", "replace"), guard_token)
            self.stdout = _redact_shell_text(clean_stdout, password)
            self.stderr = _redact_shell_text((exc.stderr or b"").decode("utf-8", "replace"), password)
            if getattr(exc, "idle_timeout", None) is not None:
                error = ConnectorError("MySQL Shell produced no output for %ss; the client was stopped and "
                                       "the outcome is unknown." % exc.idle_timeout)
            else:
                error = ConnectorError("MySQL Shell timed out after %ss; the outcome is unknown." % (timeout or 120))
            error.guarded_unknown = True
            raise error from None
        except (Refusal, ProfileReadError):
            raise
        except (ConnectorError, ValueError, OSError) as exc:
            if started and groups is not None and groups.closed:
                raise shutdown_error(getattr(exc, "output", None) or b"",
                                     getattr(exc, "stderr", None) or b"") from None
            message = _redact_shell_text(str(exc), password)
            if not started:
                # Includes option-file writes, executable validation, Python
                # mode enforcement and a failed Popen. Message wording is not
                # proof of a no-send.
                raise Refusal("MySQL Shell could not be started (%s). Nothing was sent." % message,
                              "shell_unavailable") from None
            # In particular, credential cleanup can fail after Shell ran.
            # Never let local exception text (including a file path) supply
            # the server ERROR/line framing used to prove an unsent refusal.
            message = re.sub(r"\bERROR(?=\s+\d)", "error code", message, flags=re.I)
            message = re.sub(r"\bat line(?=\s+\d)", "at input line", message, flags=re.I)
            error = ConnectorError("MySQL Shell failed after starting (%s); the outcome is unknown." % message)
            error.guarded_unknown = True
            raise error from None
        if started and groups is not None and groups.closed:
            # Shutdown can kill the group just as the last pipe closes. A
            # signal or even a zero exit is not a fully observed completion.
            raise shutdown_error(proc.stdout or b"", proc.stderr or b"")
        raw_stdout = (proc.stdout or b"").decode("utf-8", errors="replace")
        raw_stderr = (proc.stderr or b"").decode("utf-8", errors="replace")
        if guard_token in raw_stdout:
            guard_seen = True
            guard_prefix_seen = True
        elif _GUARD_OK_PREFIX in raw_stdout:
            guard_prefix_seen = True
        stdout = _strip_guard_token(raw_stdout, guard_token)
        line = error_text(raw_stderr, "", password=password) if proc.returncode > 0 else None
        raw_error_info = getattr(line, "error_info", None)
        error_info = dict(raw_error_info) if raw_error_info is not None else None
        for stream in pending:
            if pending[stream]:
                output(stream, b"\n")
        if proc.returncode < 0:
            self.stdout = _redact_shell_text(stdout, password)
            self.stderr = _ShellText(_redact_shell_text(raw_stderr, password), error_info=error_info)
            error = ConnectorError("MySQL Shell was stopped (signal %d); the outcome is unknown." % -proc.returncode)
            error.guarded_unknown = True
            raise error
        if guard_prefix_seen and not guard_seen:
            # The fixed guard prefix appeared without this run's per-run value:
            # neither success nor "nothing was sent" is established.
            self.stdout = _redact_shell_text(stdout, password)
            info = {"source": "unknown", "code": None, "line": None, "stage": "unknown"}
            self.stderr = _ShellText(_redact_shell_text(raw_stderr, password), error_info=info)
            error = ConnectorError(
                "MySQL Shell exited %d with an unmatched guard acknowledgement; the outcome is unknown."
                % proc.returncode
            )
            error.guarded_unknown = True
            raise error
        if proc.returncode > 0:
            if not guard_seen:
                # Complete stdout from a self-exited nonzero process lacked both
                # the per-run guard value and its prefix: line 2 never ran.
                self.stdout = _redact_shell_text(stdout, password)
                if error_info is not None and error_info["stage"] == "connection":
                    self.stderr = _ShellText(_redact_shell_text(raw_stderr, password), error_info=error_info)
                    error = ConnectorError(_redact_shell_text("mysqlsh exited %d: %s" % (proc.returncode, line),
                                                              password))
                    error.shell_not_connected = True
                    raise error
                info = (dict(error_info) if error_info is not None else
                        {"source": "unknown", "code": None, "line": 1, "stage": "identity_guard"})
                info["stage"] = "identity_guard"
                self.stderr = _ShellText(_redact_shell_text(raw_stderr, password), error_info=info)
                if _is_guard_mismatch(raw_stderr):
                    refusal = Refusal(dbops.TARGET_IDENTITY_MISMATCH, "identity_mismatch")
                    refusal.guard_sent = True
                    raise refusal
                detail = re.sub(r"\AERROR\s+\d{1,10}(?:\s+at line\s+\d{1,10})?:\s*", "", str(line)).strip() \
                    if line else ""
                detail = re.sub(r";\s*the statement location and outcome are unknown\.\Z", "", detail).strip()
                if not detail:
                    detail = "MySQL Shell exited %d before the identity check completed" % proc.returncode
                refusal = Refusal(
                    "The identity check could not run: %s. Nothing was sent. Refresh and review again."
                    % detail.rstrip("."),
                    "identity_unavailable",
                )
                refusal.guard_sent = True
                raise refusal
            # The per-run guard value appeared on stdout: the guard passed
            # and the reviewed action may have started. Even a located, coded
            # exception cannot prove that none of its internal steps ran.
            self.stdout = _redact_shell_text(stdout, password)
            if line is None:
                self.stderr = _ShellText(_redact_shell_text(raw_stderr, password), error_info=None)
                error = ConnectorError("MySQL Shell exited %d without an error message; the outcome is unknown."
                                       % proc.returncode)
                error.guarded_unknown = True
                raise error
            if error_info is None or error_info["stage"] == "connection" or error_info["line"] in (None, 1):
                info = (dict(error_info) if error_info is not None else
                        {"source": "unknown", "code": None, "line": None, "stage": "unknown"})
                info["stage"] = "unknown"
                info["line"] = None
                self.stderr = _ShellText(_redact_shell_text(raw_stderr, password), error_info=info)
                detail = re.sub(r"\AERROR\s+\d{1,10}(?:\s+at line\s+\d{1,10})?:\s*", "", str(line)).strip()
                detail = re.sub(r";\s*the statement location and outcome are unknown\.\Z", "", detail).strip()
                detail = _scrub_location_framing(detail)
                error = ConnectorError(_redact_shell_text(
                    "mysqlsh exited %d: %s; the statement location and outcome are unknown."
                    % (proc.returncode, detail), password))
                error.guarded_unknown = True
                raise error
            error_info["stage"] = "adminapi"
            self.stderr = _ShellText(_redact_shell_text(raw_stderr, password), error_info=error_info)
            error = ConnectorError(_redact_shell_text("mysqlsh exited %d: %s" % (proc.returncode, line), password))
            error.guarded_unknown = True
            raise error
        if not guard_seen:
            # Exit 0 without the per-run guard value is never success.
            self.stdout = _redact_shell_text(stdout, password)
            info = {"source": "unknown", "code": None, "line": None, "stage": "unknown"}
            self.stderr = _ShellText(_redact_shell_text(raw_stderr, password), error_info=info)
            error = ConnectorError("MySQL Shell exited 0 without the guard acknowledgement; the outcome is unknown.")
            error.guarded_unknown = True
            raise error
        self.stdout = _status_output(stdout, password, clusterset_identity)
        self.stderr = _ShellText(_redact_shell_text(raw_stderr, password), error_info=error_info)
        return self.stdout
