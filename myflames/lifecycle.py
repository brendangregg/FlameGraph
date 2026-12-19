"""Server lifecycle backend (stdlib, Python 3.7+).

Public workflow: detect_tools -> prepare_dump/prepare_restore/prepare_clone ->
*_job(..., confirmed=True, typed_target=plan['target'], audit=AuditTrail(...)).
Plans are JSON values, never authority: execution rebuilds the preflight and
compares its binding before sending anything. Callers must use the trusted
profile safety from dbops.connection_safety, not a policy supplied by a client.
No CLI, HTTP endpoint, global registry, or process starts on import.

Wire contracts:
  lifecycle-tools-2.0: tools[name] {available, path, version, engine, deprecated},
    default_dump_parent (the real user's Documents/myflames dumps, or home fallback).
  upgrade-check-1.0: server, target_version, method, partial, checks[], counts,
    manual_checks[], limitations[], status (findings are NOT a process failure).
  lifecycle-plan-1.0: operation, request, server, connection_key, tool, target,
    commands[], warnings[], checks[], ready, binding.
  lifecycle-job-1.0: id, operation, state, progress, events[], result, error,
    phase (the current step in words), elapsed_s, output (SQL dumps:
    written_bytes and the server's estimated_bytes, else null);
    result: status, verification[] and (for dumps) manifest.
    Failures include failure_category (input, connection, operation).
  Restore plans carry manifest, manifest_hash, create_database, sql_scan,
    remap_allowed, remap_reason, required_acknowledgement and a
    staging_space check. Start requires typed_acknowledgement for mysql table
    replacement, in addition to typed_target and existing_objects=drop.
  lifecycle-manifest-1.0: source, scope, schema_defaults (per-schema character_set
    and collation; optional for older dumps), tool, options, started_at, finished_at,
    files[{path,size_bytes,sha256}], samples[], verification[], complete.
  tool-groups-1.0 (ToolGroups file for a supervising desktop app): groups[]
    (process group ids of running external tools).
Verification statuses: passed, failed, not_checked. A successful child process
alone is never evidence that a restored dataset matches its source.

Database contracts and source locations: .claude/skills/server-lifecycle/SKILL.md.
Native checks deliberately cover a small documented set, not Shell's checker.
No MySQL Shell implementation is vendored or translated here.
"""
import codecs
import collections
import contextlib
import copy
import hashlib
import json
import ntpath
import os
import re
import shlex
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from . import dbops, privileges, dump_options, secret_store
from .client_tools import _clean_env
from .connector import ConnectorError, MySQLConnection, bundled_client_dir, terminal_text
from .perf_common import Reader, ident, literal, now, system_schemas
# Public compatibility export, including MariaDB tool banner precedence.
from .server_info import product_identity, tool_version_tuple as version_tuple, unsupported_version_note

TAG = '/*myflames:lifecycle*/ '
TOOLS = ('mysqlsh', 'mysqldump', 'mysqlpump', 'mariadb-dump', 'mariadb-backup',
         'mysql', 'mariadb', 'mariadb-upgrade')
MANIFEST = 'myflames-manifest.json'
_VILLAGESQL_SHELL_DUMP_REASON = ('MySQL Shell cannot dump VillageSQL custom data types '
                                '(for example vsql_vector.SVECTOR); use mysqldump.')
# Bound unauthenticated-by-confirmation restore preflights, including empty
# directory trees and files that grow while being read. Confirmed dumps do
# not use these limits when writing their manifests.
MAX_RESTORE_FILES = 10000
MAX_RESTORE_BYTES = 10 * 1024 * 1024 * 1024
MAX_RESTORE_DIRECTORIES = 10000
# Folder picks are advisory (the UI reads after each pause in typing): scan
# at most this much; the restore review decides for larger dumps.
DUMP_INFO_SCAN_BYTES = 16 * 1024 * 1024
#: Seconds between checks, while a tool runs through an SSH tunnel, that the
#: tool's tunnel lease is still alive (ssh_tunnel.Lease.alive: its ssh runs
#: and, on Windows, is still the only listener on the tunnel's port).
TUNNEL_CHECK_SECONDS = 2.0
#: Seconds a job whose tunnel could no longer be used waits, once its tool
#: has stopped, for the KILL QUERY on its session before it fails; a KILL
#: QUERY without an answer by then counts as not confirmed.
TUNNEL_KILL_WAIT_SECONDS = 30.0
#: The event line when KILL QUERY on the job's session is answered with the
#: server's own "unknown thread id" after the guard on the identity the
#: tool's own session printed passed (_session_already_ended).
SESSION_ALREADY_ENDED = "The job's session on the server had already ended, so its statement is not running."
#: The same for MySQL Shell, whose marker names only its main session: its
#: worker sessions are not covered by that answer.
SHELL_SESSION_ALREADY_ENDED = ("MySQL Shell's main session on the server had already ended; its other sessions may "
                               'still be finishing their statements.')
#: The identity guard of the job's KILL QUERY refused: the new connection
#: reached another server, so no KILL QUERY ran (_kill_query).
KILL_OTHER_SERVER = "The new connection reached a different server than the job's, so no KILL QUERY was sent."
#: The event line when the identity the tool's own session printed with its
#: session marker is not the one the job checked before it started
#: (LifecycleJob._note_session_server). The job goes on; a cancel is sent
#: only to the tool session's server (the guard sends nothing elsewhere).
SESSION_OTHER_SERVER = ("The tool's own session is on a different server than the one myflames checked before the "
                        'job started (a router or load balancer can send each login to another server). A cancel '
                        "is sent only to the tool session's server.")
#: Longest identity text accepted after a session marker's id: a MariaDB
#: identity is at most 3 + 10 + 1 + 510 + 1 + 5 + 1 + 128 characters
#: (_parse_session_identity); anything longer is not read.
SESSION_IDENTITY_MAX = 700
_SESSION_HEX = r'((?:[0-9A-F]{2})+)'
_SESSION_MYSQL = re.compile(r':u:' + _SESSION_HEX)
_SESSION_MARIADB = re.compile(r':m:([0-9]{1,10}):' + _SESSION_HEX + r':([0-9]{1,5}):' + _SESSION_HEX)
DOC = 'https://dev.mysql.com/doc/refman/8.4/en/'
SHELL_DOC = 'https://dev.mysql.com/doc/mysql-shell/9.6/en/mysql-shell-utilities-upgrade.html'
# Intentionally limited metadata checks; dates verified in the versioned manual.
# https://dev.mysql.com/doc/refman/8.4/en/added-deprecated-removed.html
# A variable counts when source < removal version <= target.
REMOVED_VARIABLES = {'query_cache_size': (8, 0, 0), 'query_cache_type': (8, 0, 0),
                     'expire_logs_days': (8, 2, 0),
                     'default_authentication_plugin': (8, 4, 0)}
#: Words that became reserved in a release. 8.0.14 and later: the
#: <lexer.keyword> declarations in sql/sql_yacc.yy per release tag (what
#: gen_keyword_list.cc turns into information_schema.KEYWORDS), checked against
#: KEYWORDS read live on MySQL 8.0.46, 8.4.11 and 9.7.2 (QUALIFY came in
#: 8.3.0, mysql-8.3.0 sql/lex.h:548; TABLESAMPLE in 8.4; LIBRARY and EXTERNAL
#: in 9.x; see test/fixtures/lifecycle/PROVENANCE.txt). MANUAL and PARALLEL
#: are keywords but stay usable as names (accepted unquoted on 8.4.11 live). 8.0.11: the 8.0 keyword manual's new reserved words, each
#: reserved on 8.0.46 live. A word counts when source < version <= target; on
#: an 8.0+ source the source's own KEYWORDS list drops words it already reserves.
RESERVED_SINCE = (
    ((8, 0, 11), ('CUBE', 'CUME_DIST', 'DENSE_RANK', 'EMPTY', 'EXCEPT', 'FIRST_VALUE', 'FUNCTION',
                  'GROUPING', 'GROUPS', 'JSON_TABLE', 'LAG', 'LAST_VALUE', 'LEAD', 'NTH_VALUE', 'NTILE',
                  'OF', 'OVER', 'PERCENT_RANK', 'RANK', 'RECURSIVE', 'ROW', 'ROWS', 'ROW_NUMBER',
                  'SYSTEM', 'WINDOW')),
    ((8, 0, 14), ('LATERAL',)),
    ((8, 0, 31), ('INTERSECT',)),
    ((8, 3, 0), ('QUALIFY',)),
    ((8, 4, 0), ('TABLESAMPLE',)),
    ((9, 2, 0), ('LIBRARY',)),
    ((9, 4, 0), ('EXTERNAL',)),
)
SYSTEM_SCHEMAS = ('mysql', 'sys', 'performance_schema', 'information_schema')
_SERVER_VARS = ('version', 'version_comment', 'hostname', 'port', 'server_uuid',
                'server_id', 'datadir', 'socket', 'local_infile', 'sql_mode',
                'version_compile_os', 'version_compile_machine', 'character_set_server',
                'character_set_filesystem', 'collation_server', 'innodb_page_size',
                'max_allowed_packet', 'clone_valid_donor_list', 'gtid_executed', 'villagesql_server_version')


_ANSI = re.compile(r'\x1b\[[0-9;?]*[A-Za-z]')


class LifecycleError(ConnectorError):
    """A lifecycle operation failed before a verified result was obtained."""


class Refused(LifecycleError):
    """A preflight, identity, policy or confirmation refused the operation."""


class RestoreTargetMismatch(Refused):
    """The typed restore target differs from the reviewed target; nothing ran."""


class ToolLimit(LifecycleError):
    """ToolGroups.MAX_GROUPS process groups are listed; nothing was started."""
    limit = True


_ANSI = re.compile(r'(?:\x1b|\\u001[bB]|\\x1[bB])\[[0-9;?]*[ -/]*[@-~]')
_ERROR_WORDS = re.compile(r'error|unsupported|not found|not exist|denied|cannot|can\'t|unknown|failed|refused',
                          re.I)
# MariaDB client print_query() (client/mysql.cc:4762-4769) frames an echoed
# failing statement on stderr with exact 14-dash separator lines followed by
# put_error()/put_info() (client/mysql.cc:3399,5455-5467): ERROR <n>...:
_ECHO_BORDER = '-' * 14
_ECHO_MAX_LINES = 200
_ECHO_MAX_BYTES = 64 * 1024
_ECHO_TRUNCATED_LINE = '[failing statement echo truncated]'
_SQL_ECHO_CLIENTS = frozenset(('mysql', 'mysql.exe', 'mariadb', 'mariadb.exe'))
_ECHO_ERROR_LINE = re.compile(
    r'^ERROR[ \t]+[0-9]{3,5}'
    r'(?:[ \t]+\([0-9A-Za-z]{5}\)(?:[ \t]+at[ \t]+line[ \t]+[0-9]+'
    r'(?:[ \t]+in[ \t]+file:[ \t]*\'[^\'\r\n]*\')?)?(?:[ \t]*:|$|[ \t])'
    r'|(?:[ \t]+at[ \t]+line[ \t]+[0-9]+(?:[ \t]+in[ \t]+file:[ \t]*\'[^\'\r\n]*\')?)?[ \t]*:)'
)


_TRACEBACK_HEADER = re.compile(r'^Traceback \(most recent call last\):')
_TRACEBACK_HEADER_SUFFIX = '(most recent call last):'
_TRACEBACK_HEADER_MAX_LEN = 8192


def _is_redacted_traceback_header(line):
    """Non-backtracking match for a possibly redacted Python traceback header."""
    if len(line) > _TRACEBACK_HEADER_MAX_LEN:
        return False
    stripped = line.rstrip()
    if not stripped.endswith(_TRACEBACK_HEADER_SUFFIX):
        return False
    prefix = stripped[:-len(_TRACEBACK_HEADER_SUFFIX)]
    if not prefix or not prefix[-1].isspace():
        return False
    return prefix.rstrip() == 'Traceback' or '[redacted]' in prefix
_CHAIN_BANNER = re.compile(
    r'^(?:During handling of the above exception, another exception occurred:'
    r'|The above exception was the direct cause of the following exception:)\s*$'
)
_PY_FRAME = re.compile(r'^  File ".*", line \d+')
_REDACTED_MARK = '[redacted]'
_FRAME_LINE_NUMBER = re.compile(r'", line \d')
_FRAME_SPACE_DIGIT = re.compile(r' \d')


def _is_redacted_frame(line):
    """Whether *line* starts like a Python frame whose words redaction may have
    replaced: the same answers as re.match of
    ``^  (?:File|.*\\[redacted\\].*) ".*", (?:line|.*\\[redacted\\].*) \\d+``
    (``.`` stops at a line break), found with str.find in linear time. That
    pattern backtracked polynomially on one long line holding ``[redacted]``
    and ``", `` (3.7.1, R5-2). Each step keeps the earliest position that can
    still lead to a match, which never loses one: every later part may start
    anywhere after it."""
    line = line.partition('\n')[0]
    if not line.startswith('  '):
        return False
    quote = 6 if line.startswith('File "', 2) else -1
    mark = line.find(_REDACTED_MARK, 2)
    if mark >= 0:
        after = line.find(' "', mark + len(_REDACTED_MARK))
        if after >= 0 and (quote < 0 or after < quote):
            quote = after
    if quote < 0:
        return False
    close = line.find('", ', quote + 2)
    if close < 0:
        return False
    if _FRAME_LINE_NUMBER.search(line, quote + 2):
        return True
    mark = line.find(_REDACTED_MARK, close + 3)
    return mark >= 0 and _FRAME_SPACE_DIGIT.search(line, mark + len(_REDACTED_MARK)) is not None
_PY_EXCEPTION = re.compile(r'^[A-Za-z_][\w.]*(?::|\s*$)')
_PY_EXCEPTION_REDACTED = re.compile(r'^(?:[A-Za-z_]|\[redacted\])(?:[\w.]|\[redacted\])*(?::|\s*$)')
_NOTE_PREFIX = re.compile(r'(?:NOTE|WARNING|INFO):', re.I)
# MySQL Shell on Windows looks for global startup scripts under
# %SystemDrive%\ProgramData (the ProfileList ProgramData value). Tools run
# without SystemDrive (_clean_env), so Shell prints this one stderr line and
# skips every startup script (mysql-shell utils_file.cc
# get_global_config_path, base_shell.cc Base_shell::init_scripts). That is
# wanted: with SystemDrive, MySQL Shell before 8.0.31 (Bug #34353095) would
# run a global C:\ProgramData\MySQL\mysqlsh\mysqlshrc.py, a folder any local
# user can create. The rest of the line is Windows' own, possibly translated,
# error text. DEVELOPER_REFERENCE holds the prefix as the one source the
# workspace's Shell output panel also reads (a test keeps them equal).
# The tail has no character a browser draws as a line break (CR, LF, VT, FF,
# NEL, U+2028, U+2029), the set the workspace's Shell output panel rejects too.
_SHELL_PROGRAMDATA_LINE = re.compile('Error when gathering the PROGRAMDATA folder path: '
                                     '[^\r\n\x0b\x0c\x85\u2028\u2029]{1,512}\\Z')


def _expected_shell_stderr(line, index):
    """True only for that exact line, matched from its first character, as the
    first stderr line (*index* 0) of a tool run on Windows. Shell prints it
    while it starts (Command_line_shell -> finish_init -> init_scripts),
    before it connects, so no server text can come before it: a later line
    with the same words (a server message with a line break) is shown."""
    return index == 0 and _on_windows() and bool(_SHELL_PROGRAMDATA_LINE.match(line))


def _on_windows():
    return os.name == 'nt'


_SHELL_ERROR_CODE = re.compile(
    r'^(?:'
    r'(?:(?:ERROR|mysqlsh\.(?:DBError|Error)):\s*)*'
    r'(?:MySQL(?:\s+Shell)?|Shell)\s+Error\s+(?:\((\d{1,10})\)|(\d{1,10})(?:\s*\([A-Za-z0-9]{5}\))?):'
    r'|ERROR:\s*(?:Error\s+)?(\d{3,5})(?:\s*\([A-Za-z0-9]{5}\))?:'
    r'|ERROR:\s*MYSQLSH\s+(\d{1,10}):'
    r')'
)


def _has_surrogate(value):
    return isinstance(value, str) and any('\ud800' <= char <= '\udfff' for char in value)


def strip_ansi(text):
    """Drop terminal colour codes that MySQL Shell writes even to a pipe."""
    return _ANSI.sub('', text or '')


def _has_python_traceback(text):
    return any(_TRACEBACK_HEADER.match(line) or _PY_FRAME.match(line) for line in text.splitlines())


def _strip_stdin_location(line):
    """Drop Shell's trailing ' at STDIN:N' position in linear time."""
    trimmed = line.rstrip()
    end = len(trimmed)
    pos = end
    while pos > 0 and '0' <= trimmed[pos - 1] <= '9':
        pos -= 1
    if pos < end and trimmed.endswith('at STDIN:', 0, pos):
        prefix_end = pos - len('at STDIN:')
        if prefix_end > 0 and trimmed[prefix_end - 1].isspace():
            return trimmed[:prefix_end].rstrip()
    return line


def _pick_error_line(lines, redacted=False):
    exc_pat = _PY_EXCEPTION_REDACTED if redacted else _PY_EXCEPTION
    if redacted:
        tracebacks = [index for index, line in enumerate(lines) if _is_redacted_traceback_header(line)]
        # The length limit keeps which line is picked as before; the check
        # itself is linear at any length.
        frames = [index for index, line in enumerate(lines)
                  if len(line) <= _TRACEBACK_HEADER_MAX_LEN and _is_redacted_frame(line)]
    else:
        tracebacks = [index for index, line in enumerate(lines) if _TRACEBACK_HEADER.match(line)]
        frames = [index for index, line in enumerate(lines) if _PY_FRAME.match(line)]
    start = None
    if tracebacks:
        start = tracebacks[-1] + 1
        # A chained exception ending in a headerless SyntaxError places a File
        # frame after the chaining banner without a new Traceback header.
        chains = [index for index, line in enumerate(lines) if index > tracebacks[-1] and _CHAIN_BANNER.match(line)]
        if chains:
            later_frames = [index for index in frames if index > chains[-1]]
            if later_frames:
                start = later_frames[-1] + 1
    elif frames:
        # SyntaxError / IndentationError at parse time omit the Traceback
        # header and begin with indented File/source/caret lines.
        start = frames[-1] + 1
    if start is not None:
        # Chained exceptions end in the last traceback. Its first unindented
        # exception summary wins (name alone when it has no message); later
        # lines such as "Details:" belong to the same exception body.
        for index in range(start, len(lines)):
            raw = lines[index]
            if exc_pat.match(raw) and not _NOTE_PREFIX.match(raw):
                return index, True
    candidates = []
    for index, raw in enumerate(lines):
        line = _strip_stdin_location(raw).strip()
        if line and not _NOTE_PREFIX.match(line) and not _expected_shell_stderr(raw, index):
            candidates.append((index, line))
    for index, line in candidates:
        if _ERROR_WORDS.search(' '.join(line.split())):
            return index, False
    return (candidates[0][0], False) if candidates else (None, False)


def tool_error_line(stderr, passwords=()):
    """The one meaningful line of a failed tool's stderr.

    Colour codes are removed and CRLF is normalized, then the whole stderr
    text is redacted before splitting lines or collapsing whitespace so
    passwords with boundary spaces, tabs or line breaks never survive.
    NOTE and WARNING lines and Shell's trailing "at STDIN:2" position are
    dropped. Python tracebacks (including colon-less exceptions such as
    KeyboardInterrupt and headerless SyntaxError) use the final exception
    summary, never a source frame or earlier chained exception. Otherwise the
    first error line wins (else the first remaining line).
    """
    normalized = (stderr or '').replace('\r\n', '\n')
    raw_text = strip_ansi(normalized)
    # Redact before and after removing ANSI codes: a password may contain them.
    redacted_text = _safe(strip_ansi(_safe(normalized, passwords)), passwords)
    raw_lines = raw_text.splitlines()
    redacted_lines = redacted_text.splitlines()
    if len(raw_lines) == len(redacted_lines):
        index, is_python = _pick_error_line(raw_lines, redacted=False)
    else:
        index, is_python = _pick_error_line(redacted_lines, redacted=True)
    if index is None:
        return ''
    line = redacted_lines[index]
    if not is_python:
        line = _strip_stdin_location(line)
    return ' '.join(line.split())


def _extract_error_code(line):
    match = _SHELL_ERROR_CODE.match(line)
    if match:
        return int(next(group for group in match.groups() if group is not None))
    return dbops.error_code(line)


def _tool_error_code(stderr, marker_seen=False):
    """Read MySQL/Shell error codes before redacting the displayed message."""
    # Covers Shell Python exception summaries (parenthesized codes), Shell
    # connection-setup and CLI forms (ERROR: MySQL Error N (STATE): / MySQL
    # Error N (STATE): / ERROR: ...), and classic clients (ERROR N (STATE)).
    text = strip_ansi(stderr).replace('\r\n', '\n')
    code = _extract_error_code(tool_error_line(text))
    if code is not None:
        return code
    if _has_python_traceback(text) or marker_seen:
        return None
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped and not _NOTE_PREFIX.match(stripped):
            code = _extract_error_code(stripped)
            if code is not None:
                return code
    return None


def shell_version_gap(tool, server_version):
    """How MySQL Shell's version compares with the server's: 'major' when the
    server's major version is higher (the Shell refuses the dump), 'minor'
    when only the minor is higher (the Shell warns and may fail), else None.

    MySQL Shell modules/util/dump/dumper.cc:5311-5317 throws "Unsupported
    MySQL Server ... please upgrade the MySQL Shell first" for a higher
    major; :5319-5334 warns for a server at or above the next minor.
    """
    shell = tuple((tool or {}).get('version_tuple') or ())[:2]
    server = version_tuple(server_version)[:2]
    if len(shell) < 2 or server == (0, 0):
        return None
    if server[0] > shell[0]:
        return 'major'
    return 'minor' if server[0] == shell[0] and server[1] > shell[1] else None


def shell_version_message(tool, server_version, gap):
    shell = '.'.join(str(n) for n in (tool.get('version_tuple') or ())[:2])
    return ('MySQL Shell %s is older than the server (%s) and %s; update MySQL Shell, or rerun with --no-shell '
            'to use mysqldump.' % (shell, str(server_version).split('-')[0],
                                   'refuses it' if gap == 'major' else 'may fail on it'))


def _option_file_escape(value):
    """Escape a value as _credential_file writes it in a MySQL option file."""
    text = str(value).replace('\\', '\\\\').replace('"', '\\"')
    for char, escaped in (('\n', '\\n'), ('\r', '\\r'), ('\t', '\\t'), ('\b', '\\b')):
        text = text.replace(char, escaped)
    return text


def _password_variants(password):
    """All literal and escaped forms of *password* that tools or Python may echo."""
    # Never call _shell_literal here: redaction must not raise on unusual input.
    json_utf8 = json.dumps(password, ensure_ascii=False)[1:-1]
    shell_py = json_utf8.encode('ascii', 'backslashreplace').decode('ascii')
    opt = _option_file_escape(password)
    opt_sq = opt.replace("'", "\\'")
    opt_ctrl = opt.replace('\f', '\\f').replace('\x07', '\\x07')
    opt_ctrl_sq = opt_sq.replace('\f', '\\f').replace('\x07', '\\x07')
    opt_bell = opt.replace('\f', '\\f').replace('\x07', '\\a')
    opt_bell_sq = opt_sq.replace('\f', '\\f').replace('\x07', '\\a')
    py_repr = repr(password)[1:-1]
    py_ascii = ascii(password)[1:-1]
    py_repr_alt = (py_repr.replace("'", "\\'") if "'" in password and '"' not in password else
                   py_repr.replace('"', '\\"') if '"' in password and "'" not in password else py_repr)
    py_ascii_alt = (py_ascii.replace("'", "\\'") if "'" in password and '"' not in password else
                    py_ascii.replace('"', '\\"') if '"' in password and "'" not in password else py_ascii)
    return {
        password,
        json.dumps(password)[1:-1],
        json_utf8,
        shell_py,
        py_repr,
        py_repr_alt,
        py_ascii,
        py_ascii_alt,
        opt,
        opt_sq,
        opt_ctrl,
        opt_ctrl_sq,
        opt_bell,
        opt_bell_sq,
    }


def _safe(value, passwords=(), *, prose=False):
    # Replace the known passwords first, in every form a tool may echo (raw,
    # with ANSI codes removed, JSON, Python repr()/ascii() or option-file
    # escaped, SQL-quoted), longest first; generic patterns run afterwards so
    # they cannot cut a known password into fragments that no longer match.
    variants = set()
    for password in passwords:
        if not (isinstance(password, str) and password):
            continue
        forms = {password}
        if '\r\n' in password:
            forms.add(password.replace('\r\n', '\n'))
        for form in list(forms):
            stripped = strip_ansi(form)
            if stripped:
                forms.add(stripped)
        for form in forms:
            for variant in _password_variants(form):
                variants.update((variant, variant.replace("'", "''"),
                                 variant.replace('\\', '\\\\').replace("'", "\\'"),
                                 variant.replace('"', '""')))
    ordered = [variant for variant in sorted(variants, key=len, reverse=True) if variant]
    if isinstance(value, str):
        for variant in ordered:
            value = value.replace(variant, dbops.REDACTED)
        return dbops.redact_value(value, prose=prose)
    for variant in ordered:
        value = dbops.redact_value(value, variant, prose=prose)
    return dbops.redact_value(value, prose=prose)


def _report_safe(value, passwords=(), field='', *, prose=False):
    """Redact free text, preserving schema IDs, filenames and checksum bytes.

    Blind substring replacement over a manifest corrupts hashes when, for
    example, a password is a single hex character. Structured records never
    contain credentials in the first place; only free text needs scrubbing.
    Set *prose* to True only for upgrade-check reports so check and problem
    descriptions keep bare-USING prose (such as variable recommendations)
    readable without relaxing SQL statement or job-output redaction.
    """
    if isinstance(value, dict):
        return {key: _report_safe(item, passwords, key, prose=prose) for key, item in value.items()
                if str(key).lower() not in ('password', 'source_password', 'master_password')}
    if isinstance(value, (list, tuple)):
        # These are raw server rows, including clone_status.ERROR_MESSAGE,
        # rather than typed report fields. Scrub every cell at every depth;
        # scalar status codes and manifest identifiers stay unchanged below.
        if field in ('status', 'progress'):
            return _safe(value, passwords)
        return [_report_safe(item, passwords, field, prose=prose) for item in value]
    if isinstance(value, str) and field in ('text', 'error', 'message', 'reason', 'description',
                                           'warnings', 'limitations', 'partial_state', 'cancel_error',
                                           'commands', 'tool_options', 'statement', 'notes', 'manual_checks'):
        return _safe(
            value, passwords,
            prose=prose and field in ('description', 'text', 'manual_checks', 'limitations', 'notes'))
    return value


def detect_tools(path=None, common_dirs=None, job=None, check_updates=False, refresh=False, server=None):
    """Describe every copy; select per server using the Settings client policy.

    Without server facts, preserve the first copy in search order. Selection
    never substitutes another installation for a missing explicit choice.
    """
    from . import client_tools, connector
    from .tool_updates import enrich_tools
    choices = connector.client_choices()
    discovered = client_tools.discover_lifecycle(path, common_dirs, choices, refresh, job)
    keys, errors = client_tools.choice_keys(discovered, choices)
    used = client_tools.select(discovered, server, keys) if server is not None else None
    if used and errors.get(server['engine']):
        # A stale choice is not Automatic. Keep the inventory visible but make
        # every engine-bound role unavailable rather than silently falling back.
        text = errors[server['engine']]
        for role in ('client', 'dump', 'load', 'backup'):
            selected = used.get(role)
            program = selected['program'] if selected else {
                'client': 'mysql' if server['engine'] == 'mysql' else 'mariadb',
                'dump': 'mysqldump' if server['engine'] == 'mysql' else 'mariadb-dump',
                'load': 'mysql' if server['engine'] == 'mysql' else 'mariadb',
                'backup': 'mariadb-backup'}[role]
            used[role] = None
            used['missing'] = [m for m in used['missing'] if m['role'] != role]
            used['missing'].append(dict(role=role, program=program, text=text))
    copies = copy.deepcopy(discovered['copies'])
    found = {}
    roles = {'mysql': 'load', 'mariadb': 'load', 'mysqldump': 'dump',
             'mariadb-dump': 'dump', 'mariadb-backup': 'backup', 'mysqlsh': 'shell'}
    for name in TOOLS:
        entry = dict(available=False, deprecated=name == 'mysqlpump', realpath=None,
                     installation=None, origin=None, origin_label=None, reason=None, warning=None)
        first = next((c for c in copies if c['name'] == name), None)
        if server is None or name == 'mysqlpump':
            if first:
                entry.update({k: v for k, v in first.items() if k != 'name'})
        else:
            role = roles.get(name)
            selected = used.get(role) if role else client_tools.select_program(discovered, server, name, keys)
            if not role and errors.get(server['engine']):
                selected = None
            if selected and selected['program'] == name:
                chosen = next(c for c in copies if c['realpath'] == selected['realpath'])
                entry.update({k: v for k, v in chosen.items() if k != 'name'})
                entry.update(reason=selected['reason'], warning=selected['warning'])
            else:
                missing = next((m for m in used['missing'] if m['role'] == role), None)
                entry['error'] = (missing['text'] if missing else errors.get(server['engine']) or
                                  ('The installation chosen in Settings > Client tools has no %s.' % name
                                   if keys.get(server['engine']) else
                                   'No usable %s was selected for this server.' % name))
        if name == 'mysqlpump':
            entry['used'] = False
        found[name] = entry
    selected_paths = {item['path']: item for item in
                      (used.get(role) for role in ('shell', 'backup', 'load', 'dump', 'client'))
                      if item} if used is not None else {}
    for entry in copies:
        selected = (selected_paths.get(entry['path'], {}) if used is not None else
                    found.get(entry['name'], {}))
        entry['used'] = bool(entry['name'] != 'mysqlpump' and entry.get('available') and
                             selected.get('path') == entry['path'])
        if entry['used']:
            entry.update(reason=selected['reason'], warning=selected['warning'])
    report = dict(schema_version='lifecycle-tools-2.0', tools=found, copies=copies,
                  default_dump_parent=default_dump_parent())
    if used is not None:
        # Match the public client-tools Use shape, not selector-only facts.
        used.pop('server', None)
        for role in ('client', 'dump', 'load', 'backup', 'shell'):
            if used[role] is not None:
                used[role] = {k: v for k, v in used[role].items()
                              if k not in ('realpath', 'version_tuple', 'order')}
                if role == 'shell':
                    used[role]['installation'] = None
        report['used'] = used
    return enrich_tools(report, check_updates=check_updates)


def _tool(tools, name):
    return (tools.get('tools', tools).get(name) or {})


def _pick(tools, names, engine=None):
    for name in names:
        entry = _tool(tools, name)
        if entry.get('available') and not entry.get('deprecated') and (not engine or entry.get('engine') == engine):
            fields = ('path', 'realpath', 'version', 'version_tuple', 'engine', 'installation',
                      'origin', 'origin_label', 'reason', 'warning', 'available', 'deprecated')
            return dict({key: copy.deepcopy(entry[key]) for key in fields if key in entry}, name=name)
    missing = next((_tool(tools, name).get('error') for name in names
                    if 'Settings > Client tools' in (_tool(tools, name).get('error') or '')), None)
    if missing:
        raise Refused(missing)
    other = [name for name in names if _tool(tools, name).get('available')]
    note = (' (%s here is from %s, which this %s server does not use)' % (
        ' and '.join(other), 'MariaDB' if engine == 'mysql' else 'MySQL', 'MySQL' if engine == 'mysql' else 'MariaDB')
        if other and engine else '')
    raise Refused('No usable %s on this machine%s. Install %s client tools and run it again.' % (
        ' or '.join(names), note, 'MariaDB' if engine == 'mariadb' else 'MySQL'))


def _load_tool(tools, engine):
    """Use the selector's load role, tied to the selected dump installation."""
    used = tools.get('used')
    if used is not None:
        load = used.get('load')
        if load and load['engine'] == engine:
            name = load['program']
            entry = dict(_tool(tools, name), reason=load['reason'], warning=load['warning'])
            return _pick({'tools': {name: entry}}, (name,), engine)
    return _pick(tools, ('mariadb', 'mysql') if engine == 'mariadb' else ('mysql',), engine)


def offered_tools(server, tools):
    """Return capabilities, never offer mysqlpump or untested cross-engine loads."""
    engine, version = server['engine'], version_tuple(server['version'])
    shell = _tool(tools, 'mysqlsh').get('available', False)
    logical = []
    if engine == 'mysql' and shell and version >= (5, 7, 0) and server.get('flavor') != 'villagesql':
        logical.append('mysqlsh')
    for name in (('mariadb-dump', 'mysqldump') if engine == 'mariadb' else ('mysqldump',)):
        entry = _tool(tools, name)
        if entry.get('available') and entry.get('engine') == engine:
            logical.append(name)
    return {'dump': logical, 'upgrade': 'mysqlsh' if engine == 'mysql' and shell else
            ('native_subset' if engine == 'mysql' else 'mariadb_upgrade_guidance'),
            'clone': engine == 'mysql' and version >= (8, 0, 17),
            'physical_backup': engine == 'mariadb' and _tool(tools, 'mariadb-backup').get('available', False),
            'physical_backup_requires_local_files': True}


def read_server(conn, connection=None):
    """Read identity freshly; missing UUID falls back to a composite identity."""
    rows = Reader(conn, TAG).rows('SHOW GLOBAL VARIABLES WHERE Variable_name IN (%s)' %
                                  ','.join(literal(v) for v in _SERVER_VARS))
    variables = {str(row[0]).lower(): row[1] for row in rows if len(row) == 2}
    if not variables.get('version') or not variables.get('hostname') or not variables.get('server_id'):
        raise LifecycleError('Could not establish server identity (version, hostname, server_id).')
    identity = product_identity(variables['version'], variables.get('version_comment'),
                                variables.get('villagesql_server_version'))
    server = {'engine': identity['engine'], 'flavor': identity['flavor'], 'product': identity['product'],
              'version': variables['version'], 'variables': variables,
              'identity': {key: variables.get(key, '') for key in
                           ('server_uuid', 'server_id', 'hostname', 'port', 'version', 'datadir', 'socket')}}
    if 'base' in identity:
        server['server_base'] = identity['base']
    return server


def _options(connection):
    """Validate all option-file fields, including those not accepted by live.py."""
    from .live import clean_host, trim
    allowed = ('host', 'user', 'password', 'database', 'ssl_mode', 'ssl_ca',
               'ssl_cert', 'ssl_key', 'ssl_cipher', 'socket')
    out = {}
    for key in allowed:
        value = connection.get(key)
        if value is not None:
            if not isinstance(value, str) or len(value) > 4096 or '\x00' in value or (key != 'password' and any(c in value for c in '\r\n')):
                raise ValueError('Invalid connection field: ' + key)
            # The same trimming as live.connection_options: pasted spaces
            # around a host or a path, never inside a user name or password.
            if key == 'host':
                value = clean_host(value)
            elif key in ('ssl_ca', 'ssl_cert', 'ssl_key', 'socket'):
                value = trim(value)
                if value:
                    if _has_surrogate(value):
                        raise ValueError('Invalid connection field: ' + key)
                    secret_store.check_public_path(os.path.realpath(os.path.expanduser(value)))
            elif key == 'database':
                value = trim(value, start=False)
            out[key] = value
    port = connection.get('port', 3306)
    if isinstance(port, bool) or not str(port).isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError('Port must be 1..65535.')
    out['port'] = int(port)
    out.setdefault('host', '127.0.0.1')
    # Through SSH (ssh_tunnel.py): validated like live.connection_options;
    # clients and tools then connect to the tunnel's local end over TCP.
    from .ssh_tunnel import check_connection, ssh_fields
    out.update(ssh_fields(connection))
    check_connection(out)
    return out


def _connect(factory, connection):
    options = _options(connection)
    # The new transport supports explicit sockets; custom factories keep
    # the original connector's constructor contract.
    if factory is not LifecycleConnection:
        options.pop('socket', None)
    conn = factory(**options)
    guard = connection.get('_login_guard')
    if guard is not None:
        conn._login_guard = guard
        conn._group_login_started = False
    return conn


@contextlib.contextmanager
def _credentials(connection, tool, leases=None):
    """0600 option file first on argv, removed even after cancellation/spawn errors.

    Reuses the connector's option-file escaping pattern, quoting every value
    rather than only the password. Never put a credential in a URI or env.
    Through SSH, the tunnel's lease is held until the block ends and, when
    *leases* is a list, appended to it (process_tool watches it).
    """
    guard = connection.get('_login_guard')
    if guard is not None:
        guard()  # Before acquiring SSH transport or releasing credentials.
    options = _options(connection)
    if options.get('socket'):
        options['host'] = 'localhost'
        # mysqlsh selects transport from the last socket/port option. Do not
        # let the default port override an explicitly reviewed socket.
        options.pop('port', None)
    shell = (tool.get('name') == 'mysqlsh' or
             os.path.basename(tool.get('path') or '').lower() in ('mysqlsh', 'mysqlsh.exe'))
    with contextlib.ExitStack() as stack:
        if options.get('ssh_host'):
            # The tool connects to the SSH tunnel's local end, held while it runs.
            from .ssh_tunnel import TUNNELS, spec_of
            lease = stack.enter_context(TUNNELS.lease(spec_of(options)))
            options['host'], options['port'] = '127.0.0.1', lease.port
            if leases is not None:
                leases.append(lease)
        for key in ('ssh_host', 'ssh_user', 'ssh_port'):
            options.pop(key, None)  # Never a client option.
        with _credential_file(options, tool, shell) as result:
            yield result


@contextlib.contextmanager
def _credential_file(options, tool, shell):
    from .connector import check_option_lines, client_tls_options
    with tempfile.TemporaryDirectory(prefix='myflames-lifecycle-') as home:
        os.chmod(home, 0o700)
        path = os.path.join(home, 'connection.cnf')
        lines = ['[client]']
        # Shell has no --protocol option: its explicit port selects
        # TCP, including localhost. Classic clients need this option
        # because a port read from my.cnf does not force TCP.
        if not shell:
            lines.append('protocol=%s' % ('SOCKET' if options.get('socket') else 'TCP'))
        wrote_password = False
        for key, value in options.items():
            if value is None or key == 'database':
                continue  # database is a client argument, not a shared tool option
            if key in MySQLConnection._SSL_KEYS or (shell and key in ('ssl_capath', 'ssl_crl', 'ssl_crlpath')):
                continue
            if key == 'password':
                wrote_password = True
            text = _option_file_escape(value)
            lines.append('%s="%s"' % (key.replace('_', '-'), text))
        if shell and not wrote_password:
            # Without an explicit password line, mysqlsh invokes the
            # system credential helper and prompts on stdin, consuming
            # script lines for passwordless accounts.
            lines.append('password=""')
        tls_options = (_shell_tls_options(options, home) if shell else
                       client_tls_options(options, tool.get('engine')))
        lines.extend(tls_options)
        # A client with a fixed option-line buffer must refuse an overlong
        # password line before the option file exists (PW6).
        check_option_lines('\n'.join(lines), tool.get('engine'), tool.get('version_tuple'))
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                handle.write('\n'.join(lines) + '\n')
            yield [tool['path'], '--defaults-file=' + path], _clean_env(home, shell=shell)
        finally:
            if os.path.exists(path):
                os.unlink(path)


def _windows_shell_roots():
    """Only Windows ROOT certificates trusted for TLS server authentication."""
    try:
        roots = ssl.enum_certificates('ROOT')
        return ''.join(ssl.DER_cert_to_PEM_cert(cert) for cert, encoding, trust in roots
                       if encoding == 'x509_asn' and (trust is True or '1.3.6.1.5.5.7.3.1' in trust))
    except (AttributeError, OSError, ValueError, TypeError, ssl.SSLError):
        return ''


def _shell_tls_options(options, home):
    """Shell's TLS validation differs from the classic client's option rules.

    An explicit CA also survives AdminAPI's member-session option copy, where
    ssl-mode is lost. Materialize system roots for VERIFY_CA for that reason.
    Single-session lifecycle tools keep REQUIRED and VERIFY_IDENTITY intact.
    """
    from .connector import client_tls_options
    mode = (options.get('ssl_mode') or 'PREFERRED').upper()
    if mode not in ('DISABLED', 'PREFERRED', 'REQUIRED', 'VERIFY_CA', 'VERIFY_IDENTITY'):
        raise ValueError('Invalid TLS mode.')
    selected = {'ssl_mode': mode}
    if mode == 'DISABLED':
        return client_tls_options(selected, 'mysql')
    for key in ('ssl_cert', 'ssl_key', 'ssl_cipher'):
        if options.get(key):
            selected[key] = options[key]
    # Shell rejects ssl-ca with DISABLED, PREFERRED and REQUIRED, even when
    # a profile merely retained an old CA path after its TLS mode changed.
    if mode in ('VERIFY_CA', 'VERIFY_IDENTITY') and options.get('ssl_ca'):
        selected['ssl_ca'] = options['ssl_ca']
    elif mode == 'VERIFY_CA':
        message = ('MySQL Shell cannot verify certificate authorities because no system root CA bundle '
                   'could be assembled. Set a CA file for this connection; nothing was sent.')
        pem = _windows_shell_roots() if sys.platform == 'win32' else ''
        if sys.platform != 'win32':
            cafile = ssl.get_default_verify_paths().cafile
            try:
                if cafile and stat.S_ISREG(os.stat(cafile).st_mode):
                    with open(cafile, 'r', encoding='ascii') as handle:
                        pem = handle.read()
            except (OSError, UnicodeError):
                pass
        if not pem and sys.platform == 'darwin':
            from . import tls
            pem = tls._system_roots()
        try:
            if not pem.strip():
                raise ValueError('No root certificates.')
            # A nonempty file is not necessarily a PEM CA bundle. Validate it
            # before giving Shell a path that could weaken member sessions.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(cadata=pem)
            if not context.get_ca_certs(binary_form=True):
                raise ValueError('No root certificates.')
        except (ValueError, ssl.SSLError):
            raise ConnectorError(message) from None
        ca_path = os.path.join(home, 'ca-bundle.pem')
        try:
            fd = os.open(ca_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, 'w', encoding='ascii') as handle:
                handle.write(pem)
        except (OSError, UnicodeError):
            raise ConnectorError(message) from None
        selected['ssl_ca'] = ca_path
    return client_tls_options(selected, 'mysql')


def _shell_plugin_flags(tool):
    """Only pass lockdown options supported by the discovered Shell version."""
    version = tool.get('version_tuple')
    if not version:
        version = version_tuple(tool.get('version') or '')
    if (not isinstance(version, (tuple, list)) or len(version) < 3 or
            any(not isinstance(n, int) or isinstance(n, bool) or n < 0 for n in version)):
        return []
    flags = []
    if tuple(version) >= (9, 0, 0):
        flags.append('--disable-plugins')
    if tuple(version) >= (9, 6, 0):
        flags.append('--disable-builtin-plugins')
    return flags


class LifecycleConnection(MySQLConnection):
    """Connector transport with an allowlisted environment and SQL on stdin."""
    def __init__(self, socket=None, **options):
        self.socket = socket
        super(LifecycleConnection, self).__init__(**options)

    def run(self, sql, extra_flags=None, timeout=None, retain_partial_stdout=False, charset_guard=True):
        with self._invocation_defaults() as defaults_path:
            return self._run_with_defaults(sql, extra_flags, timeout, defaults_path, retain_partial_stdout,
                                           charset_guard=charset_guard)

    def _run_with_defaults(self, sql, extra_flags, timeout, defaults_path, retain_partial_stdout=False,
                           charset_guard=True):
        from .connector import _charset_guard_run_failed, _wrap_non_ascii_run
        flags = list(extra_flags or [])
        wire_sql, guard_meta = _wrap_non_ascii_run(sql, extra_flags=flags) if charset_guard else (sql, None)
        # Acknowledgements of an identity guard in the caller's own packet
        # (dbops.target_guarded_script): kept on a failure as guard_markers.
        packet_markers = set(dbops.target_script_markers(wire_sql))
        if guard_meta and '--skip-reconnect' not in flags:
            flags.append('--skip-reconnect')
        argv = self._build_argv('', flags, defaults_path=defaults_path)[:-2]
        if self.socket:
            argv += ['--protocol=SOCKET', '--socket=' + self.socket]
        with tempfile.TemporaryDirectory(prefix='myflames-control-') as home:
            try:
                proc = self._run_client(argv, input=wire_sql.encode('utf-8'),
                                    timeout=timeout or self.query_timeout, env=_clean_env(home))
            except subprocess.TimeoutExpired:
                raise ConnectorError('Lifecycle control query timed out.')
        if proc.returncode:
            raw = proc.stderr.decode('utf-8', 'replace')
            from .connector import _client_auth_error
            auth = _client_auth_error(raw, argv[0], getattr(self, '_client_use', None))
            if auth is not None:
                raise auth
            from .connector import (EXPIRED_PASSWORD_MESSAGE, PartialReadError, _client_text,
                                    _EXPIRED_PASSWORD_HINT, _server_read_error)
            if not raw.strip() and _EXPIRED_PASSWORD_HINT in _client_text(proc.stdout):
                # Expired password: the batch client reports it only on stdout.
                error = ConnectorError(EXPIRED_PASSWORD_MESSAGE)
                error.server_error_code = 1862
                raise error
            if guard_meta and _charset_guard_run_failed(raw, proc.stdout, guard_meta):
                error = ConnectorError(dbops.CHARSET_GUARD_REFUSAL)
                error.server_error_code = 1242
                raise error
            message = dbops.redact(raw, self.password)
            code = dbops.error_code(raw)
            out_text = _client_text(proc.stdout)
            if guard_meta and guard_meta['markers']:
                out_text = dbops.strip_target_guard_markers(out_text, guard_meta['markers'])
            error = (PartialReadError(message, out_text)
                     if retain_partial_stdout and _server_read_error(raw)
                     else ConnectorError(message))
            error.server_error_code = code
            if packet_markers:
                error.guard_markers = tuple(m for m in dbops.target_guard_markers(_client_text(proc.stdout))
                                            if m in packet_markers)
            raise error
        from .connector import _client_text
        out_text = _client_text(proc.stdout)
        if guard_meta and guard_meta['markers']:
            out_text = dbops.strip_target_guard_markers(out_text, guard_meta['markers'])
        if packet_markers:
            out_text = dbops.strip_target_guard_markers(out_text, packet_markers)
        return out_text


def _verification(check, status, reason, **extra):
    return dict(extra, check=check, status=status, reason=reason)


class _BoundedConnection(object):
    """Metadata calls have a deadline and observe the owning job's cancel.

    The connector's subprocess timeout reaps the client. Reads therefore
    delay cancellation by at most five seconds, rather than a full scan or
    the connection's usual query timeout.
    """
    def __init__(self, connection, job=None, deadline=None):
        self.connection, self.job, self.deadline = connection, job, deadline

    def run(self, sql, extra_flags=None, timeout=None, **kwargs):
        if self.job:
            self.job.check_cancel()
        seconds = min(timeout or 5, 5)
        if self.deadline is not None:
            seconds = min(seconds, self.deadline - time.monotonic())
            if seconds <= 0:
                raise LifecycleError('Metadata sampling deadline reached.')
        try:
            return self.connection.run(sql, extra_flags=extra_flags, timeout=seconds, **kwargs)
        finally:
            if self.job:
                self.job.check_cancel()


def _lease_alive(lease):
    """ssh_tunnel.Lease.alive(), False when the question itself fails: a tool
    never keeps running on a tunnel that could not be checked."""
    try:
        return bool(lease.alive())
    except Exception:
        return False


def _group_alive(pgid):
    """True while process group *pgid* has a process that can still run.

    macOS answers EPERM when the group holds only an unreaped zombie; that
    group runs nothing, and a group of another user is not ours to stop.
    Linux answers success for a zombie, so there /proc decides, threads
    included.
    """
    try:
        os.killpg(pgid, 0)
    except (ProcessLookupError, PermissionError):
        return False
    if sys.platform.startswith('linux'):
        return _linux_group_runs(pgid)
    return True


def _linux_group_runs(pgid, proc='/proc'):
    """True when a process of group *pgid* can still run (/proc/PID/stat: the
    state, the process group and, 17 fields after the state, num_threads
    follow the parenthesised command).

    The state is the main thread's: it shows Z as soon as that thread ends,
    while the process's other threads may still run and the process cannot
    be reaped yet. num_threads counts every thread until it is released, so
    a zombie with more than one is still running (listing /proc/PID/task
    instead races with the exiting threads)."""
    try:
        pids = [name for name in os.listdir(proc) if name.isdigit()]
    except OSError:
        return True
    for pid in pids:
        try:
            with open(os.path.join(proc, pid, 'stat')) as handle:
                fields = handle.read().rsplit(')', 1)[1].split()
        except (OSError, IndexError):
            continue
        if len(fields) <= 2 or fields[2] != str(pgid):
            continue
        if fields[0] not in ('Z', 'X'):
            return True
        if len(fields) > 17 and fields[17].isdigit() and int(fields[17]) > 1:
            return True
    return False


def _signal_group(pgid, sig):
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError):
        pass


class ToolGroups(object):
    """The process groups of the external tools this process started (POSIX).

    Lifecycle tools run in their own session, outside the workspace's process
    group, so a supervisor that stops the workspace by signalling that group
    never reaches them. LifecycleJobs.shutdown terminates these groups first
    when the workspace closes. With *path* (the desktop app passes one in a
    private directory it owns), the current list is also kept in that 0600
    file, {"schema_version": "tool-groups-1.0", "groups": [...]}, so the
    supervisor can stop the tools if it must kill the workspace itself.

    Tools start through start(), which lists the new group before another
    tool can start or shutdown can take its snapshot, and refuses once
    shutdown began. A group stays listed until it is confirmed gone. SSH
    tunnels (ssh_tunnel.py) are listed as *service* groups: the supervisor
    stops them like tools, but terminate() leaves them to their owner, which
    closes them after the jobs' own KILL QUERY went through them. The file
    is replaced atomically and kept after a clean close (listing nothing).
    When it cannot be rewritten it is removed: it never lists a group that
    may have ended (that id could name another program's group), and the
    supervisor treats a missing file as unconfirmed. A tool whose group
    cannot be recorded is stopped at once (LifecycleJob.process_tool).
    At most MAX_GROUPS groups are listed: start() refuses another tool or
    tunnel (ToolLimit) rather than list more than the supervisor reads.
    """
    SCHEMA = 'tool-groups-1.0'
    #: The most groups listed at once. apps/desktop/backend.cjs
    #: (MAX_TOOL_GROUPS) reads a list of at most this many; a longer one is
    #: unreadable there and a forced quit would kill nothing. Keep both equal.
    MAX_GROUPS = 16

    def __init__(self, path=None):
        self.lock = threading.Lock()
        self._spawn_lock = threading.Lock()
        self.closed = False
        self.groups = set()
        #: Listed groups whose owner stops them (SSH tunnels), not terminate().
        self.services = set()
        self.path = None
        if path and os.name == 'posix':
            refusal = 'The tool process group file must be in a private directory owned by this user.'
            if not os.path.isabs(path):
                raise ValueError('The tool process group file must be an absolute path.')
            try:
                info = os.lstat(os.path.dirname(path))
            except OSError:
                raise ValueError(refusal) from None
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError(refusal)
            self.path = path
            try:
                self._write()
            except OSError:
                raise ValueError('Could not write the tool process group file.') from None

    def _write(self):
        directory = os.path.dirname(self.path)
        fd, temporary = tempfile.mkstemp(prefix='.tool-groups-', dir=directory)
        try:
            with os.fdopen(fd, 'w') as handle:
                json.dump({'schema_version': self.SCHEMA, 'groups': sorted(self.groups)}, handle)
            os.replace(temporary, self.path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
            raise

    def _publish(self):
        """Write the current list; False when the file could not be written."""
        # Callers hold self.lock.
        if not self.path:
            return True
        try:
            self._write()
            return True
        except OSError:
            self._invalidate()
            return False

    def _invalidate(self):
        # Never leave a readable list that may be stale: remove it, or when the
        # directory refuses that, empty it in place (the supervisor rejects an
        # empty file as unreadable).
        try:
            os.unlink(self.path)
            return
        except FileNotFoundError:
            return
        except OSError:
            pass
        with contextlib.suppress(OSError):
            os.close(os.open(self.path, os.O_WRONLY | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0)))

    def add(self, pgid, service=False):
        with self.lock:
            self.groups.add(pgid)
            if service:
                self.services.add(pgid)
            return self._publish()

    def start(self, spawn, service=False):
        """Run *spawn* (returns a Popen in a new session) and list its group.

        Returns (process, recorded). Serialized with close_spawning(), so a
        tool started before shutdown is listed before shutdown's snapshot.
        *service*: an SSH tunnel, which its owner stops (see terminate()).
        """
        with self._spawn_lock:
            if self.closed:
                raise LifecycleError('The workspace is closing; the tool was not started.')
            with self.lock:
                full = len(self.groups) >= self.MAX_GROUPS
            if full:
                raise ToolLimit('%d dump, restore, clone or SSH tunnel processes are running, as many as myflames '
                                'can stop safely if it has to quit. Wait for one to finish, then try again; an '
                                'SSH tunnel closes a few minutes after its last use.' % self.MAX_GROUPS)
            process = spawn()
            return process, self.add(process.pid, service)

    def close_spawning(self, timeout=2.0):
        """Refuse new tools. Waits up to *timeout* for a start in progress."""
        acquired = self._spawn_lock.acquire(timeout=timeout)
        self.closed = True
        if acquired:
            self._spawn_lock.release()

    def discard(self, pgid):
        with self.lock:
            self.services.discard(pgid)
            if pgid in self.groups:
                self.groups.discard(pgid)
                self._publish()

    def snapshot(self, timeout=-1):
        """The listed groups. With *timeout*, waits at most that long for the
        lock, then copies the list without it (a last-resort kill must not
        hang behind a stuck shutdown)."""
        locked = self.lock.acquire(timeout=timeout)
        try:
            for _ in range(3):
                try:
                    return sorted(self.groups)
                except RuntimeError:  # Changed while copied without the lock.
                    continue
            return []
        finally:
            if locked:
                self.lock.release()

    def _wait(self, groups, seconds):
        """Drop the groups that are gone; return those still alive after *seconds*."""
        deadline = time.monotonic() + seconds
        while True:
            alive = [pgid for pgid in groups if _group_alive(pgid)]
            for pgid in set(groups) - set(alive):
                self.discard(pgid)
            if not alive or time.monotonic() >= deadline:
                return alive
            groups = alive
            time.sleep(0.02)

    def settle(self, pgid, wait=1.0):
        """After a tool's leader exits: stop what is left of its group, then unlist it."""
        if pgid not in self.snapshot():
            return
        if _group_alive(pgid):
            _signal_group(pgid, 9)  # POSIX SIGKILL
        self._wait([pgid], wait)

    def terminate(self, term_wait=1.0, kill_wait=1.0, services=False):
        """SIGTERM every listed group, SIGKILL the ones alive after *term_wait*.

        Service groups (SSH tunnels) only with *services*. Returns the groups
        still alive after a further *kill_wait* seconds.
        """
        with self.lock:
            groups = sorted(g for g in self.groups if services or g not in self.services)
        for pgid in groups:
            _signal_group(pgid, signal.SIGTERM)
        alive = self._wait(groups, term_wait)
        for pgid in alive:
            _signal_group(pgid, 9)
        return self._wait(alive, kill_wait)

    def close(self):
        """Write the final list (empty after a clean shutdown); the supervisor removes the file."""
        with self.lock:
            self._publish()


def _require_shell_python_mode(argv):
    """Refuse a MySQL Shell lifecycle argv that lacks --py before any separator."""
    rest = list(argv[1:])
    mode_args = rest[:rest.index('--')] if '--' in rest else rest
    if '--py' not in mode_args or any(flag in mode_args for flag in ('--js', '--javascript', '--sql', '--sqlc', '--sqlx')):
        raise LifecycleError('MySQL Shell lifecycle invocations must pass --py; refusing to start.')


_MYSQL_FAMILY = ('mysql', 'percona', 'percona_server', 'pxc')


def _session_identity_form(server):
    """How the tool's own session prints its server's identity with its
    marker, for a job bound to *server* ({'engine', 'identity'}): 'u' (the
    MySQL family: @@global.server_uuid), 'm' (MariaDB: @@global.server_id,
    @@global.hostname, @@global.port, @@global.version), the fields
    dbops.target_session_guard compares; None (only CONNECTION_ID()) when the
    job is not bound or its server reported no valid UUID (such as Readyset),
    so the marker query never names a variable that server may lack."""
    if not server:
        return None
    engine = server.get('engine')
    if engine == 'mariadb':
        return 'm'
    uuid_value = (server.get('identity') or {}).get('server_uuid')
    if engine in _MYSQL_FAMILY and isinstance(uuid_value, str) and dbops._TARGET_UUID.fullmatch(uuid_value):
        return 'u'
    return None


def _session_marker_select(server):
    """The CONCAT arguments after a session marker: the session's id, then
    its server's identity in the exact form _parse_session_identity reads
    (numbers as digits, text as HEX so host names and versions can carry no
    separator, line break or second marker)."""
    form = _session_identity_form(server)
    if form == 'u':
        return "CONNECTION_ID(),':u:',HEX(@@global.server_uuid)"
    if form == 'm':
        return ("CONNECTION_ID(),':m:',@@global.server_id,':',HEX(@@global.hostname),':',@@global.port,':',"
                "HEX(@@global.version)")
    return 'CONNECTION_ID()'


def _session_marker_statement(job):
    """The mysql or mariadb client's first statement: one line that prints
    the job's marker, its session id and (bound jobs) its server's identity."""
    return TAG + "SELECT CONCAT('%s',%s);\n" % (job.marker, _session_marker_select(job.target_server))


def _session_marker_query(job):
    """The query MySQL Shell's script runs for the same line (_shell_script).
    With an identity form, one CONCAT, never the exact text
    ``SELECT CONNECTION_ID()``: ProxySQL answers that text itself with its own
    frontend session id (lib/MySQL_Session.cpp, SELECT_CONNECTION_ID), while
    the CONCAT goes to the server, so the id and the identity come from the
    same server session, as the guarded KILL QUERY packet (forwarded to a
    server) needs. Without one, exactly ``SELECT CONNECTION_ID()``: the KILL
    QUERY is then the bare statement, which ProxySQL also handles itself, so
    both name its own frontend session."""
    if _session_identity_form(job.target_server) is None:
        return 'SELECT CONNECTION_ID()'
    return 'SELECT CONCAT(%s)' % _session_marker_select(job.target_server)


def _unhex(text):
    try:
        return bytes.fromhex(text).decode('utf-8')
    except (ValueError, UnicodeDecodeError):
        return None


def _parse_session_identity(text, engine):
    """The identity in *text* (what follows a session marker's id) for a job
    bound to *engine*, or None. Server text is untrusted: only the exact form
    _session_marker_select asks for, at most SESSION_IDENTITY_MAX characters,
    and values dbops.target_session_guard accepts."""
    if not isinstance(text, str) or len(text) > SESSION_IDENTITY_MAX:
        return None
    if engine in _MYSQL_FAMILY:
        match = _SESSION_MYSQL.fullmatch(text)
        identity = match and {'server_uuid': _unhex(match.group(1))}
    elif engine == 'mariadb':
        match = _SESSION_MARIADB.fullmatch(text)
        identity = match and {'server_id': match.group(1), 'hostname': _unhex(match.group(2)),
                              'port': match.group(3), 'version': _unhex(match.group(4))}
    else:
        return None
    if not identity or any(value is None for value in identity.values()):
        return None
    try:
        dbops.target_session_guard(engine, identity)
    except Exception:
        return None
    return identity


def _parse_session_marker(rest, engine):
    """(connection_id, identity or None) from *rest*, the text after a job's
    session marker, or None when it is not a session marker line. The id is
    read as before (old marker form, an identity that does not parse); only
    a parsed identity binds the KILL QUERY guard to the tool's own session
    (LifecycleJob._kill_packet)."""
    match = re.match(r'([0-9]{1,20})(?=:|\Z)', rest)
    if not match:
        return None
    tail = rest[match.end():]
    return int(match.group(1)), (_parse_session_identity(tail, engine) if tail else None)


def _session_server_differs(server, identity):
    """True when *identity* (the tool session's) names another server than
    the job's bound *server* on the fields the identity guard compares."""
    bound = server.get('identity') or {}
    try:
        if server.get('engine') == 'mariadb':
            return (int(bound.get('server_id')) != int(identity['server_id'])
                    or str(bound.get('hostname')) != identity['hostname']
                    or int(bound.get('port')) != int(identity['port'])
                    or str(bound.get('version')) != identity['version'])
        return str(bound.get('server_uuid') or '').lower() != identity['server_uuid'].lower()
    except (KeyError, TypeError, ValueError):
        return True


def _session_already_ended(exc, connection_id, packet_lines):
    """True when *exc* is the server's own answer that no session has
    *connection_id*, given after the identity guard of the job's KILL QUERY
    packet passed: ERROR 1094 (ER_NO_SUCH_THREAD, "Unknown thread id: N"), which
    the session's end explains (the tool stopped and its connection closed
    first, or the statement finished). The caller (_kill_query) takes it as
    the session's end only when the guard compared the identity the tool's
    own session printed (_kill_packet); the preflight's identity proves
    nothing about a session that a router may have put on another server.

    KILL QUERY <id> answers 1094 only when no thread has that id (MySQL
    sql/sql_parse.cc kill_one_thread, MariaDB sql/sql_parse.cc kill_one_thread);
    a session the account may not end is 1095 (ER_KILL_DENIED_ERROR), a
    different case that stays "could not be confirmed", as does any client
    error (2000-2999), a tunnel or time-limit failure and any other text.
    The same reading of the 1094 answer as the Query editor's Stop
    (editor_session._send_kill), which also checks that the session is still
    its own (ownership); the job does not: every acknowledgement of the packet's guard is among exc.guard_markers (the
    server compared the identity, so the new connection reached that server
    and the 1094 is that server's), the client's own `ERROR 1094 (...) at line
    n:` line (dbops._TARGET_ERROR, without echoed SQL) and, in the server's
    message after that prefix, this id as the last number (the message
    carries %lu as its only number in every language of both engines'
    errmsg files). Without a guarded packet (*packet_lines* is None: no
    usable identity) nothing is acknowledged, so a 1094 is never taken as the
    session's end.
    """
    if packet_lines is None or not isinstance(exc, ConnectorError):
        return False
    markers = getattr(packet_lines, 'markers', ())
    if not markers or not all(marker in getattr(exc, 'guard_markers', ()) for marker in markers):
        return False
    diagnostic = dbops.target_error_text(exc)
    match = dbops._TARGET_ERROR.match(diagnostic)
    if match is None or int(match.group(1)) != 1094:
        return False
    numbers = re.findall(r'[0-9]+', diagnostic[match.end():].split('\n', 1)[0])
    return bool(numbers) and int(numbers[-1]) == connection_id


class LifecycleJob(object):
    """LiveJob-style owner of one operation, child process group and bounded log.

    start() is optional: run() executes synchronously in tests/CLI. wait() joins
    the worker; close() cancels and joins. Callers must close jobs on shutdown.
    Every external stream is drained concurrently; logs are capped at 200 events.
    A percent is absent until the tool reports one; an SQL dump instead reports
    the bytes it wrote beside the server's size estimate, and the reader draws
    an estimated percent from those. No invented time estimate.
    """
    def __init__(self, operation, work, connection=None, factory=LifecycleConnection, passwords=()):
        self.id = uuid.uuid4().hex
        self.created = time.monotonic()
        self.operation, self.work = operation, work
        self.connection, self.factory = copy.deepcopy(connection or {}), factory
        # Keep the starting endpoint for display even after the saved profile
        # changes. Only these public fields belong in a snapshot.
        self.started_on = {'host': str(self.connection.get('host') or '127.0.0.1'),
                           'port': int(self.connection.get('port') or 3306)}
        if self.connection.get('ssh_host'):
            self.started_on.update(ssh_host=str(self.connection['ssh_host']),
                                   ssh_port=int(self.connection.get('ssh_port') or 22))
        self.passwords = tuple(passwords) + (self.connection.get('password'),)
        self.state, self.error, self.result = 'queued', '', None
        self.progress = None
        #: The current step in words (step()); never holds a percent sign.
        self.phase = None
        #: SQL dumps: {'written_bytes', 'estimated_bytes'} while dump.sql grows.
        self.output = None
        self.began = self.ended = None
        self.cancelled = threading.Event()
        self.events = collections.deque(maxlen=200)
        self.lock = threading.RLock()
        self.process = None
        # Sticky across tools and later verification logins. Once a tool may
        # have run, lost Group consent cannot prove the reviewed work unsent.
        self.tool_started = False
        self.connection_id = None
        #: {'engine', 'identity'} of the server this job's connection reached
        #: (bind_server): the guard of its KILL QUERY when the tool's own
        #: session printed no identity (session_server).
        self.target_server = None
        #: {'engine', 'identity'} the tool's own session printed with its
        #: marker (_parse_session_marker), for the session connection_id
        #: names: the server its KILL QUERY is bound to. None without one.
        self.session_server = None
        #: True when that marker came from MySQL Shell, whose marker names only
        #: its main session (its worker sessions have their own).
        self.session_shell = False
        self._tool_shell = False
        #: The last tool session identity SESSION_OTHER_SERVER was said for
        #: (one value: the same server is not said again run after run).
        self._noted_server = None
        self.thread = None
        self.marker = 'myflames_job_' + self.id + ':'
        self._guard_marker = None
        self._run_marker_seen = False
        #: stderr lines this tool run has emitted (_expected_shell_stderr).
        self._run_stderr_lines = 0
        #: The SSH tunnel watch found this tool run's tunnel lost, and the
        #: KILL QUERY it started for the run ((thread, outcome) of
        #: _start_kill_query, or None while no session id was known): the
        #: marker handler starts it when the marker line comes later.
        self._run_tunnel_lost = False
        self._run_kill = None
        #: KILL QUERY calls still running (_kill_query), and the condition a
        #: cancelled job waits on before it builds its result, so a cancel's
        #: failure is in cancel_error when the job ends (_wait_for_kills).
        self._kills_running = 0
        self._kills_idle = threading.Condition(self.lock)
        #: Set by LifecycleJobs.shutdown: the workspace is closing, so the
        #: job does not wait for KILL QUERY answers (shutdown is bounded).
        self._shutting_down = False
        self._started = False
        self.cancel_error = ''
        #: What a failure or cancel may leave behind; the operation sets it.
        self.partial_state = ('Nothing was loaded: the client stopped before running any statement.' if operation == 'restore'
                              else 'Partial dump, restore or clone data may remain; inspect the target.')
        # Restore changes this guidance only when its load client reports that
        # the first statement/script ran. connection_id is cleared on exit.
        self.restore_started_state = None
        #: Latest structured progress (clone: performance_schema.clone_progress).
        self.detail = None
        #: Events emitted so far (the log keeps the last 200).
        self.emitted = 0
        self.audit = None
        self.audit_statements = []
        #: ToolGroups that records this job's tool process groups (LifecycleJobs sets it).
        self.groups = None
        self._echo_buf = None
        self._echo_stderr = None

    def _clean(self, text):
        # Tools such as mysqlsh color their output even without a terminal.
        return terminal_text(_safe(_ANSI.sub('', str(text)), self.passwords))[:8192]

    def _record_event(self, text, stream):
        match = re.search(r'(?<![\d.])(\d{1,3}(?:\.\d+)?)\s*%', text)
        if match and 0 <= float(match.group(1)) <= 100:
            self.progress = float(match.group(1))
        self.events.append({'at': now(), 'stream': stream, 'text': text})
        self.emitted += 1

    def _emit_echo_block(self, lines, stream):
        redacted = _safe('\n'.join(lines), self.passwords)
        for line in redacted.split('\n'):
            self._record_event(terminal_text(line)[:8192], stream)

    def _flush_echo(self, stream=None):
        if stream is not None and stream != 'stderr':
            return
        with self.lock:
            buf = self._echo_buf
            self._echo_buf = None
            if buf and buf['lines']:
                self._emit_echo_block(buf['lines'], 'stderr')

    def emit(self, text, stream='status'):
        # Control data must be consumed before any password replacement. Even
        # a one-character password may overlap the marker or session number.
        raw = str(text)
        if stream in ('stdout', 'status') and raw.startswith(self.marker):
            # The job's own marker line (random per job): never logged. Only
            # the first one of a tool run counts: a later one (a second row,
            # or text a server split into lines) is consumed and changes
            # nothing. Its identity text comes from the server and is read
            # only in the exact form the job asked for (_parse_session_marker).
            with self.lock:
                if self._run_marker_seen:
                    return
                self._run_marker_seen = True
                if self.restore_started_state is not None:
                    self.partial_state = self.restore_started_state
                bound = self.target_server
                # No identity form asked (not bound, no valid UUID): no
                # identity is read, whatever the line carries.
                engine = bound['engine'] if _session_identity_form(bound) else None
                parsed = _parse_session_marker(raw[len(self.marker):], engine)
                if parsed is None:
                    return
                connection_id, identity = parsed
                session = {'engine': engine, 'identity': identity} if identity is not None else None
                self.connection_id = connection_id
                self.session_server = session
                self.session_shell = self._tool_shell
                # The tunnel watch found the tunnel lost before this line was
                # read, so it had no session to cancel: cancel it now, on the
                # watch's own terms (process_tool waits for this KILL QUERY
                # and words its failure by its outcome). After a Cancel the
                # job reports "Cancelled" without that wait, so the KILL
                # QUERY runs below as for any Cancel, and the cancelled job
                # waits for it (_wait_for_kills) before it builds its result.
                tunnel_kill = (self._run_tunnel_lost and self._run_kill is None
                               and not self.cancelled.is_set())
                if tunnel_kill:
                    self._run_kill = self._start_kill_query()
            if session is not None:
                self._note_session_server(bound, identity)
            if self.cancelled.is_set() and not tunnel_kill:
                self._kill_query()
            return
        if stream == 'stdout' and self._guard_marker and raw == self._guard_marker:
            return
        if stream == 'stderr':
            with self.lock:
                index, self._run_stderr_lines = self._run_stderr_lines, self._run_stderr_lines + 1
                shell = self._tool_shell
            if shell and _expected_shell_stderr(raw, index):
                return  # Expected on Windows, never worth showing (_SHELL_PROGRAMDATA_LINE).
        use_echo = stream == 'stderr' and (self._echo_stderr is None or self._echo_stderr)
        if use_echo:
            cleaned = _ANSI.sub('', raw)
            line_bytes = len(cleaned.encode('utf-8', 'replace'))
            with self.lock:
                buf = self._echo_buf
                if buf is not None:
                    if buf['saw_border'] and _ECHO_ERROR_LINE.match(cleaned):
                        self._echo_buf = None
                        if buf['lines']:
                            self._emit_echo_block(buf['lines'], 'stderr')
                        self._record_event(self._clean(raw), 'stderr')
                        return
                    if buf['truncated']:
                        buf['saw_border'] = (cleaned == _ECHO_BORDER)
                        return
                    if (len(buf['lines']) >= _ECHO_MAX_LINES
                            or buf['bytes'] + 1 + line_bytes > _ECHO_MAX_BYTES):
                        self._emit_echo_block(buf['lines'], 'stderr')
                        self._record_event(_ECHO_TRUNCATED_LINE, 'stderr')
                        buf['lines'] = []
                        buf['bytes'] = 0
                        buf['truncated'] = True
                        buf['saw_border'] = (cleaned == _ECHO_BORDER)
                        return
                    buf['lines'].append(cleaned)
                    buf['bytes'] += 1 + line_bytes
                    buf['saw_border'] = (cleaned == _ECHO_BORDER)
                    return
                if cleaned == _ECHO_BORDER:
                    self._echo_buf = {
                        'lines': [cleaned],
                        'bytes': line_bytes,
                        'truncated': False,
                        'saw_border': False,
                    }
                    return
        text = self._clean(raw)
        with self.lock:
            self._record_event(text, stream)

    def step(self, text):
        """Name the step the job is on: its phase, and a line in the log."""
        with self.lock:
            self.phase = self._clean(text)
        self.emit(text)

    def snapshot(self):
        with self.lock:
            elapsed = None
            if self.began is not None:
                elapsed = round((self.ended if self.ended is not None else time.monotonic()) - self.began, 1)
            return _report_safe({'schema_version': 'lifecycle-job-1.0', 'id': self.id,
                          'operation': self.operation, 'state': self.state,
                          'started_on': dict(self.started_on),
                          'progress': self.progress, 'detail': copy.deepcopy(self.detail),
                          'events': list(self.events), 'phase': self.phase, 'elapsed_s': elapsed,
                          'output': copy.deepcopy(self.output),
                          'result': copy.deepcopy(self.result), 'error': self.error}, self.passwords)

    def start(self):
        with self.lock:
            if self._started:
                raise RuntimeError('Job was already started.')
            self._started = True
            self.thread = threading.Thread(target=self._run, name='lifecycle-' + self.id, daemon=True)
            self.thread.start()
        return self

    def run(self):
        with self.lock:
            if self._started:
                raise RuntimeError('Job was already started.')
            self._started = True
        self._run()
        return self.snapshot()

    def _failure_message(self, exc):
        """A refused later login says nothing about tools that already ran."""
        from .connection_groups import ProfileReadError
        if self.tool_started and isinstance(exc, (Refused, ProfileReadError)):
            reason = str(exc).replace('; nothing was sent', '')
            message = ("A later login was refused after the job's tool had started: %s "
                       'The outcome is unknown. Check the server before trying again.' % reason)
            if self.partial_state:
                message += ' ' + self.partial_state
            return message
        return str(exc)

    def _run(self):
        self.began = time.monotonic()
        self.state = 'running'
        try:
            self.check_cancel()
            self.result = _report_safe(self.work(self), self.passwords)
            self.state = 'cancelled' if self.cancelled.is_set() else 'done'
        except (Exception, KeyboardInterrupt) as exc:
            if self.cancelled.is_set() and not getattr(exc, 'kills_waited', False):
                self._wait_for_kills()
            code = exc.server_error_code if hasattr(exc, 'server_error_code') else dbops.error_code(str(exc))
            self.error = _safe(self._failure_message(exc), self.passwords)
            from .connection_groups import ProfileReadError
            refused = isinstance(exc, (Refused, ProfileReadError))
            unknown = dbops.may_have_run(exc) or (refused and self.tool_started)
            self.state = 'cancelled' if self.cancelled.is_set() else (
                'refused' if refused and not unknown else 'failed')
            status = ('unknown' if unknown else
                      'denied' if code in (1227, 1095, 3630, 1290, 1792) else
                      'interrupted' if code in (1317, 1205, 1213) else
                      self.state)
            self.result = {'status': status, 'verification': [
                _verification('operation', 'not_checked', self.error)],
                           'partial_state': self.partial_state, 'cancel_error': self.cancel_error}
            if hasattr(exc, 'restarted'):
                self.result.update(restarted=exc.restarted, needs_restart=exc.needs_restart)
            self.result['failure_category'] = (
                'operation' if self.cancelled.is_set() or refused or getattr(exc, 'marker_seen', False) else
                'connection' if code in (1045, 2002, 2003, 2005, 2006, 2013, 2026) else
                'input' if isinstance(exc, (ValueError, TypeError, OSError)) else 'operation')
        finally:
            self._flush_echo()
            if self.audit is not None:
                if not self.audit.finished:
                    self.audit.outcome(_safe(self.audit_statements, self.passwords), 'declined',
                                       outcome='cancelled', message='Cancelled before work began; nothing was sent.')
                if isinstance(self.result, dict):
                    self.result['audit_id'] = self.audit.id
            self.process, self.connection_id = None, None
            self.session_server, self.session_shell = None, False
            self.ended = time.monotonic()

    def check_cancel(self):
        if self.cancelled.is_set():
            raise LifecycleError('Cancelled; partial files or server changes may remain. Check the target before retrying.')

    def bind_server(self, server):
        """Remember the identity of the server this job's connection reached
        (a read_server result). Its engine says which identity the tool's own
        session prints with its marker (_session_marker_select), and it
        guards the job's KILL QUERY when that session printed none
        (_kill_packet). A job never bound still cancels, with the bare
        statement."""
        try:
            self.target_server = {'engine': server['engine'], 'identity': dict(server['identity'])}
        except (KeyError, TypeError, ValueError):
            pass

    def _note_session_server(self, bound, identity):
        """One event line when the tool's own session is on a server other
        than the one the job checked (bound), at most once per tool run (only
        a run's first marker line is read) and not again for the same server
        as the last one said. The job goes on: whether to refuse it is a
        separate decision."""
        if not _session_server_differs(bound, identity):
            return
        with self.lock:
            if self._noted_server == identity:
                return
            self._noted_server = dict(identity)
        self.emit(SESSION_OTHER_SERVER)

    def _session(self):
        """(connection_id, (session_server, session_shell)) read together."""
        with self.lock:
            return self.connection_id, (self.session_server, self.session_shell)

    def _kill_packet(self, connection_id, session_server=None):
        """(script, packet_lines, confirms) for KILL QUERY *connection_id*: one
        packet whose first statement compares the server's identity
        (dbops.target_session_guard, the guard reviewed writes use), so a new
        connection that a router or a failover sends to another server kills
        nothing there. The identity is the one the tool's own session printed
        (*session_server*); only then can a 1094 answer mean that session
        ended (*confirms*). Without it, the identity the job checked before it
        started (bind_server), and without that, or when it cannot be used (a
        missing UUID, a host name the guard cannot compare), the bare statement
        (packet_lines None): the cancel is never skipped for that."""
        statement = TAG + 'KILL QUERY %d' % connection_id
        for server, confirms in ((session_server, True), (self.target_server, False)):
            if server:
                try:
                    guard = dbops.target_session_guard(server['engine'], server['identity'])
                    script, packet_lines = dbops.target_guarded_script(guard, [statement], engine=server['engine'])
                    return script, packet_lines, confirms
                except Exception:
                    # Any failure to build a guard falls back (a session
                    # identity always builds one: _parse_session_identity
                    # checked it); the cancel itself is never skipped.
                    pass
        return statement, None, False

    def _kill_query(self, connection_id=None, session=None):
        with self.lock:
            self._kills_running += 1
        try:
            return self._kill_query_now(connection_id, session)
        finally:
            self._kill_done()

    def _kill_done(self):
        with self.lock:
            self._kills_running -= 1
            if not self._kills_running:
                self._kills_idle.notify_all()

    def _wait_for_kills(self):
        """Wait, at most TUNNEL_KILL_WAIT_SECONDS, for KILL QUERY calls still
        running (a Cancel's, or the one the marker handler sends after a
        Cancel), so their failure is in cancel_error when the job ends. Not
        while the workspace closes: shutdown is bounded."""
        deadline = time.monotonic() + TUNNEL_KILL_WAIT_SECONDS
        with self.lock:
            while self._kills_running and not self._shutting_down:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                self._kills_idle.wait(left)

    def _kill_query_now(self, connection_id=None, session=None):
        # Only the job-owned session identified on its own stdout. Never use
        # a saved processlist id supplied by a caller. This is cancellation of
        # an already authorized operation, not an arbitrary kill endpoint.
        # Shutdown passes the id and session it read before stopping the tool.
        # Returns True once KILL QUERY ran or the tool session's own server
        # said the session had already ended (_session_already_ended), False
        # when it could not be confirmed or the guard found another server,
        # None without a session to cancel.
        if session is None:
            current, session = self._session()
            if connection_id is None:
                connection_id = current
            elif connection_id != current:
                session = (None, False)
        if not connection_id:
            return None
        session_server, shell = session
        script, packet_lines, confirms = self._kill_packet(connection_id, session_server)
        for attempt in (1, 2):
            try:
                with _connect(self.factory, self.connection) as conn:
                    conn.run(script, extra_flags=list(dbops.WRITE_CLIENT_FLAGS), timeout=5)
                self.cancel_error = ''
                return True
            except Exception as exc:
                if attempt == 1 and getattr(exc, 'retired', False):
                    # This use found the job's SSH tunnel failing its
                    # listener check and retired it (ssh_tunnel, check (c)):
                    # the next use opens a new, checked tunnel on a new port.
                    continue
                if confirms and _session_already_ended(exc, connection_id, packet_lines):
                    # The server the tool's session printed answered that no
                    # session has this id, so its statement is not running.
                    # MySQL Shell's marker names only its main session.
                    self.cancel_error = ''
                    self.emit(SHELL_SESSION_ALREADY_ENDED if shell else SESSION_ALREADY_ENDED)
                    return True
                refusal = dbops.target_guard_failed(exc, packet_lines) if packet_lines is not None else None
                if refusal and refusal['outcome'] == 'identity_mismatch':
                    # The guard refused before its acknowledgement: the server
                    # that answered is not the session's, and the packet's
                    # KILL QUERY did not run there.
                    self.cancel_error = KILL_OTHER_SERVER
                    self.emit(KILL_OTHER_SERVER)
                    return False
                text = dbops.target_error_text(exc) if packet_lines is not None else str(exc)
                self.cancel_error = _safe(text.strip(), self.passwords)
                self.emit('Server-side cancellation could not be confirmed: ' + self.cancel_error)
                return False

    def _start_kill_query(self):
        """_kill_query for the job's session on a thread of its own, so a slow
        KILL QUERY (a new SSH tunnel to open first) never delays stopping the
        tool. Returns (thread, outcome) with outcome['sent'] set to its result
        when it ends, or None without a session."""
        with self.lock:
            connection_id, session = self._session()
            if not connection_id:
                return None
            # Counted before the thread starts, so a job that waits for KILL
            # QUERY answers (_wait_for_kills) never misses this one.
            self._kills_running += 1
        outcome = {}

        def kill():
            try:
                outcome['sent'] = self._kill_query_now(connection_id, session)
            finally:
                self._kill_done()
        thread = threading.Thread(target=kill, name='lifecycle-kill-query', daemon=True)
        try:
            thread.start()
        except BaseException:
            self._kill_done()
            raise
        return thread, outcome

    def _signal(self, sig):
        process = self.process
        if process is not None:
            try:
                if os.name == 'posix':
                    os.killpg(process.pid, sig)
                else:
                    self._terminate_tree(force=sig != signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                # Group already gone or exiting: macOS answers EPERM when
                # the group holds only a zombie that is not reaped yet.
                pass

    def _terminate_tree(self, force=False):
        process = self.process
        if process is None:
            return
        if os.name == 'posix':
            # POSIX signal 9; never resolve a Windows-missing signal constant.
            self._signal(9 if force else signal.SIGTERM)
            return
        # taskkill /T also reaches descendants that inherited our pipes. Use
        # the system binary, not a user-controlled PATH executable.
        command = [os.path.join(os.environ.get('SYSTEMROOT', r'C:\Windows'), 'System32', 'taskkill.exe'),
                   '/PID', str(process.pid), '/T']
        if force:
            command.append('/F')
        try:
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
            if result.returncode and process.poll() is None:
                process.kill() if force else process.terminate()
        except (OSError, subprocess.TimeoutExpired):
            if process.poll() is None:
                process.kill() if force else process.terminate()

    def cancel(self):
        # One hold of the lock for three things: this KILL QUERY is counted, so
        # a job that sees the flag also waits for its answer (_wait_for_kills);
        # the flag is set, so a marker read later is cancelled by its handler;
        # and the session the tool already named is read before process_tool,
        # seeing the flag, can stop the tool and clear it.
        with self.lock:
            self._kills_running += 1
            self.cancelled.set()
            connection_id, session = self._session()
        try:
            if connection_id:
                self._kill_query(connection_id, session)
        finally:
            self._kill_done()
        self._signal(signal.SIGTERM)

    def _measure(self, handle):
        """Record how much the tool has written into *handle* (an SQL dump's
        dump.sql), when the operation asked for it by setting output."""
        if self.output is None:
            return
        try:
            size = os.fstat(handle.fileno()).st_size
        except (OSError, ValueError, AttributeError):
            return
        with self.lock:
            self.output = dict(self.output, written_bytes=size)

    def wait(self, timeout=None):
        if self.thread:
            self.thread.join(timeout)
        return self.snapshot()

    def close(self):
        if not self._started:
            self.cancel()
            return self.run()
        if self.thread and self.thread.is_alive():
            self.cancel()
            self.thread.join(8)
            if self.thread.is_alive():
                self._terminate_tree(force=True)
                # All owned subprocesses and bounded metadata work must finish
                # before the backend exits or the workspace closes.
                self.thread.join()
        return self.snapshot()

    def _tunnel_closed(self, argv, tunnel, unconfirmed=False, marker_seen=False):
        """The failure of a tool stopped because its SSH tunnel lease is no
        longer alive (see process_tool). *unconfirmed*: the KILL QUERY on the
        job's session failed or did not answer in time."""
        name = os.path.basename(argv[0])
        if name.lower().endswith('.exe'):
            name = name[:-4]
        if name.lower() == 'mysqlsh':
            name = 'MySQL Shell'
        host = getattr(getattr(tunnel, 'spec', None), 'ssh_host', None) or 'the SSH host'
        # Its ssh ended, or (Windows) it failed its listener check or was
        # retired: the tunnel may still run, so not "closed".
        message = ('The SSH tunnel through %s could no longer be used while the job ran, so myflames stopped %s. '
                   'Nothing more was sent through the tunnel.' % (host, name))
        # MySQL Shell runs its work on sessions of its own besides the main
        # session its marker names, the only one KILL QUERY reaches. A Shell
        # run that printed no marker (the upgrade check) sent no KILL QUERY
        # and keeps the plain wording.
        shell = name == 'MySQL Shell' and marker_seen
        if unconfirmed and shell:
            message += (" Cancelling the statement of MySQL Shell's main session on the server could not be "
                        'confirmed, so it may still be running, and its other sessions may still be finishing '
                        'their statements.')
        elif unconfirmed:
            message += (" Cancelling the job's statement on the server could not be confirmed, so it may still be "
                        'running.')
        elif shell:
            message += " MySQL Shell's other sessions on the server may still be finishing their statements."
        # A restore writes once its load began (restore_started_state is set
        # then); its preflight's MySQL Shell dryRun before that changes nothing.
        writes = self.operation == 'clone' or (self.operation == 'restore' and self.restore_started_state is not None)
        if writes:
            message += (' The server may hold a partial %s: check it before trying again.'
                        % ('restore' if self.operation == 'restore' else 'clone'))
        elif unconfirmed or shell:
            message += ' Check the server before trying again.'
        else:
            message += ' Try again.'
        error = LifecycleError(message)
        # The tool was stopped mid-run: whether a restore or clone statement
        # ran is unknown (the job and audit say so, as for a lost connection).
        error.guarded_unknown = writes
        return error

    def process_tool(self, argv, env, input_data=None, input_file=None, output_file=None, timeout=None,
                     login_guard=None, echo_stderr=None, tunnel=None):
        """Stream both pipes without deadlock; bound captured text to 16 MiB.

        SQL dump stdout goes directly to its binary file, never a log. SQL and
        Shell scripts containing secrets go only to stdin, on a writer thread.
        *tunnel*: the SSH tunnel lease the tool connects through (_invoke).
        Every TUNNEL_CHECK_SECONDS while the tool runs, a lease that is no
        longer alive (its ssh ended, or on Windows the tunnel failed its
        listener check) stops the tool like Cancel and fails the job.
        """
        self.check_cancel()
        with self.lock:
            self._run_marker_seen = False
            self._run_stderr_lines = 0
            self._run_tunnel_lost, self._run_kill = False, None
        marker_seen = False
        resolved_echo = [False]
        def spawn():
            from .connector import checked_program, checked_shell_program, bundled_client_dir, _same_dir
            bundle = bundled_client_dir()
            is_shell = os.path.basename(argv[0]).lower() in ('mysqlsh', 'mysqlsh.exe')
            if is_shell:
                binary = checked_shell_program(argv[0])
                child_env = dict(env, OPENSSL_CONF=os.devnull, PYTHONDONTWRITEBYTECODE='1', PYTHONNOUSERSITE='1')
            else:
                binary = checked_program(argv[0], bundled=bool(bundle and _same_dir(
                    os.path.dirname(os.path.realpath(argv[0])), bundle)))
                child_env = env
                if os.path.basename(binary).lower() in ('mysqlsh', 'mysqlsh.exe'):
                    is_shell = True
                    binary = checked_shell_program(argv[0])
                    child_env = dict(env, OPENSSL_CONF=os.devnull, PYTHONDONTWRITEBYTECODE='1', PYTHONNOUSERSITE='1')
            resolved_echo[0] = (
                bool(echo_stderr) if echo_stderr is not None else (
                    os.path.basename(argv[0]).lower() in _SQL_ECHO_CLIENTS
                    or os.path.basename(binary).lower() in _SQL_ECHO_CLIENTS
                )
            )
            command = [binary] + list(argv[1:])
            _check_profile_policy(self)
            guard = login_guard or self.connection.get('_login_guard')
            if guard is not None:
                guard()  # Last check before a tool may open its own sessions.
            if is_shell:
                _require_shell_python_mode(command)
            with self.lock:
                self._tool_shell = is_shell
            # Leave false when the login guard refuses the first tool. Set
            # before spawning: process registration can fail after it starts.
            self.tool_started = True
            return subprocess.Popen(command, stdin=input_file if input_file else subprocess.PIPE,
                                    stdout=output_file if output_file else subprocess.PIPE,
                                    stderr=subprocess.PIPE, env=child_env, start_new_session=os.name == 'posix')
        # The tool has its own process group: record it for shutdown.
        groups = self.groups if os.name == 'posix' else None
        proc, recorded = groups.start(spawn) if groups is not None else (spawn(), True)
        with self.lock:
            self.process = proc
        if not recorded:
            # A supervisor that has to kill the workspace could not find this
            # tool. Stop it now, as a cancel: it may already have begun.
            self.cancelled.set()
            _signal_group(proc.pid, 9)
            proc.wait()
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                if pipe:
                    pipe.close()
            groups.settle(proc.pid)
            with self.lock:
                self.process = None
            raise LifecycleError('Could not record the tool process for a safe shutdown, so it was stopped right '
                                 'after it started. Partial files or server changes may remain; check the target '
                                 'before retrying.')
        with self.lock:
            self._echo_stderr = resolved_echo[0]
        captured = {'stdout': bytearray(), 'stderr': bytearray()}
        overflow = threading.Event()
        def drain(pipe, stream):
            pending, omitted = bytearray(), False
            echo_block = (stream == 'stderr' and resolved_echo[0])
            try:
                while True:
                    data = pipe.read1(4096)
                    if not data:
                        break
                    if len(captured[stream]) + len(data) <= 16 * 1024 * 1024:
                        captured[stream].extend(data)
                    else:
                        overflow.set()
                    # Process CR-only progress immediately, without waiting for
                    # a newline. Do not emit fragments of oversized lines: a
                    # secret could straddle a fragment boundary.
                    for byte in data:
                        if byte in (10, 13):
                            if omitted:
                                self.emit('[tool line longer than 8192 bytes omitted]', stream)
                            elif pending:
                                self.emit(strip_ansi(pending.decode('utf-8', 'replace')), stream)
                            pending, omitted = bytearray(), False
                        elif not omitted:
                            pending.append(byte)
                            if len(pending) > 8192:
                                pending, omitted = bytearray(), True
                if omitted:
                    self.emit('[tool line longer than 8192 bytes omitted]', stream)
                elif pending:
                    self.emit(strip_ansi(pending.decode('utf-8', 'replace')), stream)
            finally:
                try:
                    if echo_block:
                        self._flush_echo(stream)
                finally:
                    pipe.close()
        readers = []
        for stream in ('stdout', 'stderr'):
            pipe = getattr(proc, stream)
            if pipe:
                thread = threading.Thread(target=drain, args=(pipe, stream), daemon=True)
                thread.start()
                readers.append(thread)
        def feed():
            try:
                if input_data:
                    proc.stdin.write(input_data.encode('utf-8'))
            except (BrokenPipeError, OSError):
                pass
            finally:
                proc.stdin.close()
        writer = None
        if not input_file:
            writer = threading.Thread(target=feed, daemon=True)
            writer.start()
        started = time.monotonic()
        terminating = None
        measured = checked = started
        tunnel_lost = False
        try:
            while proc.poll() is None:
                if timeout and time.monotonic() - started > timeout and not self.cancelled.is_set():
                    self.cancel()  # Once: the loop below stops the tool.
                if output_file is not None and time.monotonic() - measured >= 0.5:
                    measured = time.monotonic()
                    self._measure(output_file)
                if (tunnel is not None and not tunnel_lost and not self.cancelled.is_set()
                        and time.monotonic() - checked >= TUNNEL_CHECK_SECONDS):
                    checked = time.monotonic()
                    if not _lease_alive(tunnel):
                        # Stop the tool first, so it opens no new connection
                        # to the tunnel's port, then cancel the job's own
                        # server statement as Cancel does (KILL QUERY over a
                        # new, checked tunnel) on its own thread: SIGKILL
                        # follows 2 s after SIGTERM however long that takes.
                        tunnel_lost = True
                        terminating = time.monotonic()
                        self._signal(signal.SIGTERM)
                        with self.lock:
                            # Under the lock with the marker handler: a
                            # session id read later is cancelled there.
                            self._run_tunnel_lost = True
                            self._run_kill = self._start_kill_query()
                if self.cancelled.is_set() or tunnel_lost:
                    if terminating is None:
                        terminating = time.monotonic()
                        self._signal(signal.SIGTERM)
                    elif time.monotonic() - terminating > 2:
                        self._terminate_tree(force=True)
                stopping = self.cancelled.is_set() or tunnel_lost
                self.cancelled.wait(0.05) if not stopping else time.sleep(0.01)
            proc.wait()
        except BaseException:
            self.cancel()
            self._terminate_tree(force=True)
            proc.wait()
            raise
        finally:
            # Kill surviving grandchildren before joining their inherited pipes.
            self._signal(signal.SIGTERM)
            if groups is not None and not _group_alive(proc.pid):
                groups.discard(proc.pid)  # Reaped and empty: the id may be reused.
            for thread in readers:
                thread.join(3)
            if any(thread.is_alive() for thread in readers):
                self._terminate_tree(force=True)
                for thread in readers:
                    thread.join(3)
            if writer:
                writer.join(3)
            with self.lock:
                marker_seen = self._run_marker_seen
                kill = self._run_kill
                self.process, self.connection_id = None, None
                self.session_server, self.session_shell = None, False
                self._echo_stderr = None
            if groups is not None:
                groups.settle(proc.pid)
            if output_file is not None:
                self._measure(output_file)
        self.check_cancel()
        if tunnel_lost:
            unconfirmed = False
            if kill is not None:
                thread, outcome = kill
                thread.join(TUNNEL_KILL_WAIT_SECONDS)
                # Fail closed: a KILL QUERY thread that ended without a
                # result is not a confirmed cancel.
                unconfirmed = thread.is_alive() or outcome.get('sent') is not True
            error = self._tunnel_closed(argv, tunnel, unconfirmed, marker_seen)
            error.marker_seen = marker_seen
            # Already waited for (TUNNEL_KILL_WAIT_SECONDS above): a Cancel
            # that came during that wait does not make _run wait again.
            error.kills_waited = True
            raise error
        from .connector import _client_text
        stdout = _client_text(captured['stdout'])
        stderr = _client_text(captured['stderr']).replace('\r\n', '\n')
        if overflow.is_set():
            raise LifecycleError('Tool output exceeded the 16 MiB capture limit.')
        if proc.returncode:
            detail = tool_error_line(stderr, self.passwords) or _safe(strip_ansi(_safe(stderr, self.passwords)), self.passwords)[-4000:]
            error = LifecycleError('Tool exited %d: %s' % (proc.returncode, detail))
            error.marker_seen = marker_seen
            error.server_error_code = _tool_error_code(stderr, marker_seen=marker_seen)
            error.guard_markers = tuple(dbops.target_guard_markers(stdout))
            guard_match = dbops._target_error_match(stderr)
            error.error_line = (int(guard_match.group(1)), int(guard_match.group(2))) if guard_match else None
            raise error
        return stdout, stderr


def _is_sql_client_tool(tool):
    """True only for the classic mysql or mariadb SQL client binaries (never
    mysqldump, mariadb-dump, mysqlsh or other lifecycle utilities)."""
    name = (tool.get('name') or '').lower()
    base = os.path.basename(tool.get('path') or '').lower()
    return name in ('mysql', 'mariadb') or base in ('mysql', 'mysql.exe', 'mariadb', 'mariadb.exe')


_GUARD_ACK_DISPLAY = "SELECT '[identity acknowledgement]';"


def _charset_guarded_command(statement):
    """Review and audit text matching _invoke_charset_guarded_sql's packet."""
    return '%s %s %s' % (dbops.charset_session_guard()[0], _GUARD_ACK_DISPLAY, statement)


def _invoke_charset_guarded_sql(job, tool, connection, args, statement, prefix_sql=None):
    """Send a non-ASCII SQL statement through _invoke behind
    @@SESSION.character_set_client in one DELIMITER-framed COM_QUERY packet."""
    guard = dbops.charset_session_guard()[0]
    delim = dbops.choose_packet_delimiter((guard, statement))
    marker = 'myflames_guard_ok_%s_0' % uuid.uuid4().hex
    prefix = prefix_sql or ''
    guard_line = prefix.count('\n') + 2
    script = "%sDELIMITER %s\n%s SELECT '%s'; %s\n%s\nDELIMITER ;\n" % (
        prefix, delim, guard, marker, statement, delim)
    call_args = list(args)
    if '--skip-reconnect' not in call_args:
        call_args.append('--skip-reconnect')
    prev_marker = getattr(job, '_guard_marker', None)
    job._guard_marker = marker
    try:
        return _invoke(job, tool, connection, call_args, script)
    except LifecycleError as exc:
        if (getattr(exc, 'error_line', None) == (1242, guard_line) and
                marker not in getattr(exc, 'guard_markers', ())):
            err = LifecycleError(dbops.CHARSET_GUARD_REFUSAL)
            err.marker_seen = False
            err.server_error_code = 1242
            raise err from None
        raise
    finally:
        job._guard_marker = prev_marker


def _invoke(job, tool, connection, args, script=None, **kwargs):
    _check_profile_policy(job)
    leases = []
    with _credentials(connection, tool, leases) as (argv, env):
        if leases:
            kwargs['tunnel'] = leases[0]
        from .connector import (CLIENT_CHARSET_FLAGS, checked_program, checked_shell_program,
                                bundled_client_dir, _same_dir)
        bundle = bundled_client_dir()
        if (tool.get('name') == 'mysqlsh' or
                os.path.basename(tool['path']).lower() in ('mysqlsh', 'mysqlsh.exe')):
            argv[0] = checked_shell_program(tool['path'], tool.get('realpath'))
            argv += _shell_plugin_flags(tool)
            before_sep = args[:args.index('--')] if '--' in args else args
            if '--no-wizard' not in before_sep:
                argv.append('--no-wizard')
        else:
            argv[0] = checked_program(tool['path'], tool.get('realpath'), bundled=bool(
                bundle and _same_dir(os.path.dirname(os.path.realpath(tool['path'])), bundle)))
            if _is_sql_client_tool(tool):
                argv.extend(CLIENT_CHARSET_FLAGS)
        if connection.get('_login_guard') is not None:
            kwargs['login_guard'] = connection['_login_guard']
        if 'echo_stderr' not in kwargs:
            kwargs['echo_stderr'] = (
                tool.get('name') in ('mysql', 'mariadb')
                or os.path.basename(argv[0]).lower() in _SQL_ECHO_CLIENTS
            )
        return job.process_tool(argv + args, env, input_data=script, **kwargs)


def _shell_literal(value):
    """Encode script arguments as Python data, including Windows paths."""
    if isinstance(value, str):
        if _has_surrogate(value):
            raise ValueError('MySQL Shell script values must be valid UTF-8 text (contains an undecodable character).')
        # JSON quotes controls and backslashes. Escape Unicode as Python
        # source afterwards: JSON's ASCII surrogate pairs would split an
        # astral character into two code points in a Python string literal.
        return json.dumps(value, ensure_ascii=False).encode('ascii', 'backslashreplace').decode('ascii')
    if isinstance(value, dict):
        return '{' + ', '.join('%s: %s' % (_shell_literal(key), _shell_literal(item))
                               for key, item in value.items()) + '}'
    if isinstance(value, (list, tuple)):
        return '[' + ', '.join(_shell_literal(item) for item in value) + ']'
    if value is None or isinstance(value, (bool, int)):
        return repr(value)
    raise TypeError('Unsupported MySQL Shell script value: ' + type(value).__name__)


def _shell_script(job, expression):
    # Python print ends and flushes the marker line before the utility runs,
    # so cancellation can identify this session while the operation is busy.
    # ClassicSession gained get_connection_id() only in Shell 9.0.0; reading
    # CONNECTION_ID() over SQL works on Shell 8.0, 8.4 and 9.x. A job with an
    # identity form reads it in one CONCAT with the server's identity; one
    # without (not bound, or bound to a server without a valid UUID) sends
    # exactly SELECT CONNECTION_ID() (_session_marker_query). The value is
    # server text, so a line break in it can never start a second line.
    return ('print(%s + str(session.run_sql(%s).fetch_one()[0]).replace("\\r", " ").replace("\\n", " "), '
            'flush=True)\n%s\n' % (_shell_literal(job.marker), _shell_literal(_session_marker_query(job)),
                                    expression))


def parse_upgrade_json(text):
    """Parse Shell's JSON report, including exit-0 errors and manual checks.

    Schema evidence: mysql-shell/modules/util/upgrade_checker/
    upgrade_check_formatter.cc (JSON formatter, checksPerformed/detectedProblems).
    Non-JSON banners are not silently accepted as a successful checker result.
    """
    try:
        value = json.loads(text)
    except (ValueError, TypeError):
        raise LifecycleError('MySQL Shell did not return a JSON upgrade report.')
    if not isinstance(value, dict) or not isinstance(value.get('checksPerformed'), list):
        raise LifecycleError('MySQL Shell upgrade report is missing checksPerformed.')
    if not isinstance(value.get('manualChecks', []), list):
        raise LifecycleError('Invalid MySQL Shell manualChecks.')
    checks = []
    for item in value['checksPerformed']:
        if not isinstance(item, dict) or not item.get('id') or not isinstance(item.get('detectedProblems', []), list):
            raise LifecycleError('Invalid check in MySQL Shell upgrade report.')
        problems = item.get('detectedProblems', [])
        for problem in problems:
            if not isinstance(problem, dict) or problem.get('level', '').upper() not in ('ERROR', 'WARNING', 'NOTICE'):
                raise LifecycleError('Invalid problem in MySQL Shell upgrade report.')
        levels = [p['level'].upper() for p in problems]
        severity = 'error' if item.get('status') in ('ERROR', 'CONFIGURATION_ERROR') or 'ERROR' in levels else (
            'warning' if 'WARNING' in levels else 'notice')
        checks.append({'id': item['id'], 'title': item.get('title', item['id']),
                       'status': item.get('status', 'OK'), 'severity': severity,
                       'affected_objects': [p.get('dbObject', '') for p in problems],
                       'problems': problems, 'doc_link': item.get('documentationLink', SHELL_DOC),
                       'description': item.get('description', ''), 'details': item})
    counts = {}
    for name in ('error', 'warning', 'notice'):
        count = value.get(name + 'Count')
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise LifecycleError('MySQL Shell upgrade report has invalid ' + name + 'Count.')
        counts[name] = count
    failed = counts['error'] > 0 or any(c['severity'] == 'error' for c in checks)
    return {'checks': checks, 'counts': counts, 'manual_checks': value.get('manualChecks', []),
            'status': 'issues_found' if failed else ('warnings' if counts['warning'] else 'completed')}


def _account(row):
    return "'%s'@'%s'" % (row[0], row[1]) if len(row) > 1 else str(row[0])


def _dotted(row):
    return '.'.join(str(c) for c in row if c not in (None, ''))


def reserved_words(source, target, source_reserved=None):
    """Words reserved in *target* but not in *source* (RESERVED_SINCE).

    *source_reserved*: the source's own information_schema.KEYWORDS reserved
    words (8.0+), which removes words the source already reserves.
    """
    words = []
    for version, added in RESERVED_SINCE:
        if source < version <= target:
            words.extend(w for w in added if w not in words)
    if source_reserved:
        words = [w for w in words if w not in source_reserved]
    return words


def _native_upgrade(conn, server, target):
    """A small, labelled subset of upgrade checks over metadata only.

    Each check names what it read. Version gates: a removed variable or a
    newly reserved word counts only when source < change <= target. System
    schemas are skipped: the upgrade itself converts them.
    """
    reader = Reader(conn, TAG)
    source = version_tuple(server['version'])
    checks = []
    user = 'NOT IN (' + ','.join("'%s'" % name for name in _excluded_schemas(server.get('flavor'))) + ')'

    def check(check_id, title, sql, severity, doc, description, formatter=_dotted):
        try:
            rows = reader.rows(sql)
            checks.append({'id': check_id, 'title': title, 'severity': severity,
                           'status': 'findings' if rows else 'passed',
                           'affected_objects': [formatter(r) for r in rows],
                           'description': description, 'doc_link': doc})
        except ConnectorError as exc:
            if dbops.error_code(str(exc)) in (2002, 2003, 2006, 2013) or 'timed out' in str(exc):
                raise
            checks.append({'id': check_id, 'title': title, 'severity': 'notice',
                           'status': 'not_checked', 'affected_objects': [],
                           'description': _safe(str(exc)), 'doc_link': doc})
    removed = [name for name, gone in sorted(REMOVED_VARIABLES.items()) if source < gone <= target]
    if removed:
        values = ','.join(literal(name) for name in removed)
        doc = DOC + 'added-deprecated-removed.html'
        if source >= (8, 0, 0):
            # performance_schema.variables_info says where each value came
            # from; COMPILED is the default and DYNAMIC (SET GLOBAL) ends at
            # the restart into the new binaries.
            info = 'SELECT VARIABLE_NAME,VARIABLE_SOURCE,VARIABLE_PATH FROM performance_schema.variables_info WHERE VARIABLE_NAME IN (' + values + ') AND VARIABLE_SOURCE '
            check('removed_variables', 'Removed variables set in an option file or on the command line',
                  info + "NOT IN ('COMPILED','DYNAMIC','PERSISTED')", 'error', doc,
                  'The target does not have these variables. An unknown option in an option file or on the '
                  'command line stops mysqld from starting (unless written with the loose- prefix): remove them first.',
                  lambda r: '%s (%s%s)' % (r[0], r[1], (' ' + r[2]) if len(r) > 2 and r[2] else ''))
            check('removed_persisted_variables', 'Removed variables persisted with SET PERSIST',
                  'SELECT VARIABLE_NAME FROM performance_schema.persisted_variables WHERE VARIABLE_NAME IN (' + values + ')',
                  'warning', DOC + 'persisted-system-variables.html',
                  'The target logs a warning and ignores them at startup; RESET PERSIST removes them.',
                  lambda r: r[0])
        else:
            check('removed_variables', 'Removed variables (running values)',
                  'SHOW GLOBAL VARIABLES WHERE Variable_name IN (' + values + ')', 'warning', doc,
                  'MySQL 5.7 cannot say whether a value came from an option file: check the option files and '
                  'the command line for these names before upgrading.', lambda r: r[0])
    source_reserved = None
    if source >= (8, 0, 0):
        try:
            source_reserved = {row[0].upper() for row in reader.rows(
                'SELECT WORD FROM information_schema.KEYWORDS WHERE RESERVED = 1') if row and row[0]}
        except ConnectorError:
            source_reserved = None
    words = reserved_words(source, target, source_reserved)
    if words:
        listed = ','.join(literal(word) for word in words)
        check('reserved_identifiers', 'Names that are reserved words in the target',
              "SELECT 'schema',SCHEMA_NAME,'','' FROM information_schema.SCHEMATA WHERE SCHEMA_NAME " + user +
              ' AND UPPER(SCHEMA_NAME) IN (' + listed + ')'
              " UNION ALL SELECT LOWER(TABLE_TYPE),TABLE_SCHEMA,TABLE_NAME,'' FROM information_schema.TABLES WHERE TABLE_SCHEMA " + user +
              ' AND UPPER(TABLE_NAME) IN (' + listed + ')'
              " UNION ALL SELECT 'column',TABLE_SCHEMA,TABLE_NAME,COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA " + user +
              ' AND UPPER(COLUMN_NAME) IN (' + listed + ')'
              " UNION ALL SELECT LOWER(ROUTINE_TYPE),ROUTINE_SCHEMA,ROUTINE_NAME,'' FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA " + user +
              ' AND UPPER(ROUTINE_NAME) IN (' + listed + ')'
              " UNION ALL SELECT 'trigger',TRIGGER_SCHEMA,TRIGGER_NAME,'' FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA " + user +
              ' AND UPPER(TRIGGER_NAME) IN (' + listed + ')'
              " UNION ALL SELECT 'event',EVENT_SCHEMA,EVENT_NAME,'' FROM information_schema.EVENTS WHERE EVENT_SCHEMA " + user +
              ' AND UPPER(EVENT_NAME) IN (' + listed + ')',
              'warning', DOC + 'keywords.html',
              'Reserved in the target (checked: ' + ', '.join(words) + '). Statements must quote these names with '
              'backticks; names in routine, view and trigger bodies are not parsed here.',
              lambda r: '%s (%s)' % (_dotted(r[1:]), r[0]))
    if source < (8, 0, 0) <= target:
        check('partition_engines', 'Partitioned tables without native partitioning',
              'SELECT DISTINCT p.TABLE_SCHEMA,p.TABLE_NAME,t.ENGINE FROM information_schema.PARTITIONS p '
              'JOIN information_schema.TABLES t ON t.TABLE_SCHEMA = p.TABLE_SCHEMA AND t.TABLE_NAME = p.TABLE_NAME '
              "WHERE p.PARTITION_NAME IS NOT NULL AND t.ENGINE NOT IN ('InnoDB','NDB','NDBCLUSTER')",
              'error', 'https://dev.mysql.com/doc/refman/8.0/en/partitioning-limitations-storage-engines.html',
              'MySQL 8.0 partitions only InnoDB and NDB tables.')
    if target >= (8, 0, 0):
        old = source < (8, 0, 0)
        check('utf8mb3', 'utf8 / utf8mb3 columns',
              'SELECT TABLE_SCHEMA,TABLE_NAME,COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA ' + user +
              " AND CHARACTER_SET_NAME IN ('utf8','utf8mb3')",
              'warning' if old else 'notice', DOC + 'charset-unicode-utf8mb3.html',
              'utf8mb3 is deprecated and still supported in the target; plan a conversion to utf8mb4.')
        check('zero_date_defaults', 'Zero date defaults',
              'SELECT TABLE_SCHEMA,TABLE_NAME,COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA ' + user +
              " AND DATA_TYPE IN ('date','datetime','timestamp')"
              " AND (COLUMN_DEFAULT LIKE '0000-%' OR COLUMN_DEFAULT LIKE '%-00%')",
              'warning' if old else 'notice', DOC + 'sql-mode.html',
              'CREATE TABLE or ALTER TABLE with these defaults fails under the default sql_mode (strict, with '
              'NO_ZERO_DATE and NO_ZERO_IN_DATE). Stored row data is not scanned.')
    if target >= (8, 4, 0) and source < (9, 0, 0):
        check('native_password_users', 'mysql_native_password accounts',
              "SELECT User,Host FROM mysql.user WHERE plugin='mysql_native_password'",
              'error' if target >= (9, 0, 0) else 'warning', DOC + 'native-pluggable-authentication.html',
              'MySQL 8.4 disables mysql_native_password by default (mysql_native_password=ON enables it) and '
              '9.0 removes it. Needs SELECT on mysql.user.', _account)
    checks.append({'id': 'old_temporal', 'title': 'Old binary temporal formats', 'severity': 'notice',
                   'status': 'not_checked', 'affected_objects': [], 'doc_link': SHELL_DOC,
                   'description': 'Not reliably detectable from cheap column metadata. Use the full Shell checker; no CHECK TABLE or table scan was run.'})
    return checks


def upgrade_check(conn, target_version, connection=None, tools=None, config_path=None, timeout=300,
                  prefer_shell=True, job=None):
    """Read-only upgrade report. Shell exit status never substitutes for findings.

    MySQL Shell runs when it is installed and *prefer_shell*; otherwise the
    native subset (method ``native_subset``, ``partial: true``).
    """
    server = read_server(conn, connection)
    if job is not None:
        job.bind_server(server)
    target = version_tuple(target_version)
    if target == (0, 0, 0):
        raise ValueError('Target version must contain major.minor.patch.')
    report = {'schema_version': 'upgrade-check-1.0', 'server': server,
              'target_version': '.'.join(str(n) for n in target), 'checks': [],
              'counts': {'error': 0, 'warning': 0, 'notice': 0}, 'manual_checks': []}
    if server['engine'] == 'mariadb':
        # MariaDB releases are numbered 10.x and later; 5.x through 9.x are
        # MySQL's numbers, and no tool upgrades MariaDB into MySQL.
        installed = version_tuple(re.sub(r'^\s*5\.5\.5-', '', server['version']))
        if target[0] < 10:
            raise Refused('%s is a MySQL version number, and MariaDB to MySQL is not an upgrade path. '
                          'Give a MariaDB target at or above the version of this server (%s).'
                          % (report['target_version'], '.'.join(str(n) for n in installed)))
        if target < installed:
            raise Refused('MariaDB upgrade checks need a target at or above the server version: '
                          'the server is %s and %s is older.'
                          % ('.'.join(str(n) for n in installed), report['target_version']))
        report.update(method='mariadb_upgrade_guidance', partial=True, status='guidance', limitations=[
            'MySQL Shell does not support MariaDB. Remote metadata is not a substitute for mariadb-upgrade.',
            'After installing upgraded binaries on the server host, run mariadb-upgrade with a 0600 option file. '
            'It repairs system tables and views and checks other databases; it is a write and needs separate confirmation.',
            '--check-if-upgrade-is-needed exits 0 when upgrade IS needed, 1 otherwise.'])
        return report
    source = version_tuple(server['version'])
    if source < (5, 7, 0) or source >= target or target < (8, 0, 0):
        raise Refused('MySQL upgrade checks require source >=5.7, target >=8.0 and source older than target.')
    if prefer_shell:
        tools = detect_tools(server=server, job=job) if tools is None else tools
    shell = _tool(tools, 'mysqlsh') if prefer_shell else {}
    if shell.get('available'):
        shell_version = version_tuple(shell.get('version', ''))
        if source >= shell_version or target[:2] > shell_version[:2]:
            raise Refused('MySQL Shell %s cannot check this pair: the server must be older than the Shell and the '
                          'target at most %d.%d. Install a newer MySQL Shell.' % ('.'.join(str(n) for n in shell_version), shell_version[0],
                                                  shell_version[1]))
        if connection is None:
            raise ValueError('Connection options are required to invoke MySQL Shell.')
        args = ['--py', '--', 'util', 'check-for-server-upgrade',
                '--target-version=' + report['target_version'], '--output-format=JSON']
        if config_path:
            resolved_config = os.path.abspath(os.fspath(config_path))
            if _has_surrogate(resolved_config):
                raise ValueError('Config path must be valid UTF-8 text (contains an undecodable character).')
            secret_store.check_public_path(os.path.realpath(resolved_config))
            args.append('--config-path=' + resolved_config)
        runner = job or LifecycleJob('upgrade_check', lambda job: None, connection)
        runner.bind_server(server)
        stdout, unused = _invoke(runner, dict(shell, name='mysqlsh'), connection, args, timeout=timeout)
        report.update(parse_upgrade_json(stdout))
        report.update(method='mysqlsh', partial=False, tool=dict(shell, name='mysqlsh'),
                      limitations=['Manual checks require review; this report does not perform an upgrade.'])
    else:
        checks = _native_upgrade(conn, server, target)
        counts = {severity: sum(len(c['affected_objects']) for c in checks if c['severity'] == severity)
                  for severity in ('error', 'warning', 'notice')}
        report.update(method='native_subset', partial=True, checks=checks, counts=counts,
                      status='issues_found' if counts['error'] else 'partial', limitations=[
            'Subset; install MySQL Shell for the full check. This does not establish that an upgrade is safe.',
            'Not checked: option file contents (only where MySQL 8.0+ says a removed variable came from), '
            'routine, view and trigger bodies, row data, old temporal storage, foreign keys, removed functions, '
            'and variables or keywords outside the short lists in myflames/lifecycle.py.',
            'Global sql_mode: ' + server['variables'].get('sql_mode', '(not read)')])
    return _report_safe(report, ((connection or {}).get('password'),), prose=True)


#: What the workspace answers to a typed folder that is not a full path.
FULL_PATH_MESSAGE = 'Choose a full folder path, for example with Browse.'


def is_full_path(path, pathmod=None):
    """True when *path* names one place whatever the backend's working folder
    is. The packaged Windows app runs from its own ...\\app\\resources
    folder, so ``dumps`` or ``.\\dumps`` would land there, ``C:dumps`` in the
    current folder of drive C and ``\\dumps`` on the current drive.

    Windows needs a drive or share: Python before 3.13 calls ``\\dumps``
    absolute. *pathmod* (ntpath or posixpath) lets a test apply the other
    system's rules.
    """
    pathmod = pathmod or os.path
    if not isinstance(path, str) or not path or not pathmod.isabs(path):
        return False
    return pathmod is not ntpath or bool(ntpath.splitdrive(path)[0])


def full_folder_path(path, required=True, pathmod=None, home=None):
    """The full folder path a workspace request names, or ValueError
    (FULL_PATH_MESSAGE) before any plan, server or file access. Only the
    workspace calls this: the dump and restore folders are typed or filled by
    Browse, and the folder facts read one.

    A leading ``~`` (alone or before a separator) is the person's real home
    folder, MYFLAMES_SSH_HOME (the one ssh_home and the default dump folder
    use), never the desktop backend's isolated HOME (a private folder inside
    the app's data): without an absolute MYFLAMES_SSH_HOME, ssh_home would
    fall back to HOME, so ``~`` is refused then, as is ``~name``. An empty value is refused when *required*, else
    returned as '' for the caller's own message (a restore without a folder).
    """
    native = pathmod is None
    pathmod = pathmod or os.path
    if path is None or path == '':
        if required:
            raise ValueError(FULL_PATH_MESSAGE)
        return ''
    if not isinstance(path, str):
        raise ValueError(FULL_PATH_MESSAGE)
    if path[:1] == '~':
        separators = pathmod.sep + (pathmod.altsep or '')
        rest = path[1:]
        if rest and rest[0] not in separators:
            raise ValueError(FULL_PATH_MESSAGE)
        if home is None:
            home = os.environ.get('MYFLAMES_SSH_HOME') or ''
            if not is_full_path(home):
                raise ValueError(FULL_PATH_MESSAGE)
        rest = rest.lstrip(separators)
        path = pathmod.join(home, rest) if rest else home
    if not is_full_path(path, pathmod):
        raise ValueError(FULL_PATH_MESSAGE)
    if native:
        if any(c in path for c in '\x00\n\r'):
            raise ValueError('Invalid directory path.')
        if _has_surrogate(path):
            raise ValueError('Directory path must be valid UTF-8 text (contains an undecodable character).')
        resolved = os.path.realpath(path)
        if _has_surrogate(resolved):
            raise ValueError('Directory path must be valid UTF-8 text (contains an undecodable character).')
        secret_store.check_public_path(resolved)
    return path


def _absolute(path):
    path = os.path.abspath(os.path.expanduser(os.fspath(path)))
    if any(c in path for c in '\x00\n\r'):
        raise ValueError('Invalid directory path.')
    if _has_surrogate(path):
        raise ValueError('Directory path must be valid UTF-8 text (contains an undecodable character).')
    return path


def _output_path(path):
    """Absolute output directory with the links in its parent resolved.

    macOS /tmp and /var are links, so ancestors are resolved once here and the
    plan binds the real path the person confirms; the directory itself must
    not be a link (_empty_directory).
    """
    path = _absolute(path)
    resolved = os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))
    if _has_surrogate(resolved):
        raise ValueError('Directory path must be valid UTF-8 text (contains an undecodable character).')
    secret_store.check_public_path(resolved)
    return resolved


def default_dump_parent():
    """Suggest a real-user folder without creating it, even under an isolated HOME."""
    from .ssh_tunnel import ssh_home
    home = _absolute(ssh_home())
    documents = os.path.join(home, 'Documents')
    return os.path.join(documents if os.path.isdir(documents) else home, 'myflames dumps')


def _empty_directory(path, allow_default_parent=False, create_default_parent=False):
    """Validate the output; only a confirmed dump may create its default parent.

    Return the missing parent so preflight can name and bind that extra write.
    Never create intermediate directories or follow a linked Documents folder.
    """
    secret_store.check_public_path(path)
    parent = os.path.dirname(path)
    default = default_dump_parent() if allow_default_parent else None
    is_default = default is not None and os.path.normcase(parent) == os.path.normcase(os.path.realpath(_absolute(default)))
    if is_default:
        anchor = os.path.dirname(default)
        if os.path.islink(anchor) or not os.path.isdir(anchor):
            raise Refused('The default dump parent must be an existing folder, not a symbolic link: ' + anchor)
        # A link named like the default folder (even a dangling one) would
        # make myflames create its target elsewhere.
        if os.path.islink(default):
            raise Refused('The default dump folder is a symbolic link; choose another output folder: ' + default)
    # The final component must not be a link, and the parent must still be the
    # real path resolved at preflight: a folder swapped for a link afterwards
    # (into another backup tree, say) refuses instead of being followed.
    if os.path.islink(path):
        raise Refused('The output directory is a symbolic link; choose the real path instead: ' + path)
    if os.path.realpath(os.path.dirname(path)) != os.path.dirname(path):
        raise Refused('A folder in the output path is a symbolic link that was not resolved at preflight; '
                      'nothing was written: ' + path)
    if os.path.lexists(path) and (not os.path.isdir(path) or os.listdir(path)):
        raise Refused('Output directory must not exist or must be empty; refusing to overwrite: ' + path)
    if not os.path.isdir(parent):
        if not is_default or os.path.lexists(parent):
            raise Refused('Output parent directory must exist.')
        if create_default_parent:
            os.mkdir(parent, 0o700)
            # Recheck the usual link/empty-directory rules after the write.
            _empty_directory(path, allow_default_parent=True)
        return parent
    return None


def _names(values, label):
    result = []
    for value in values or ():
        if not isinstance(value, str) or not value or len(value) > 64 or any(c in value for c in '\x00\n\r'):
            raise ValueError('Invalid ' + label)
        if _has_surrogate(value):
            raise ValueError('Invalid %s: must be valid UTF-8 text (contains an undecodable character).' % label)
        if value.startswith('-'):
            raise ValueError(label + ' cannot begin with an option prefix for external tools.')
        if value not in result:
            result.append(value)
    return result


def _hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')).hexdigest()


def _plan_binding(plan, binding_extra=None):
    return _hash({'operation': plan['operation'], 'request': plan['request'],
                  'identity': plan['server']['identity'], 'connection_key': plan['connection_key'],
                  'tool': plan['tool'], 'extra': binding_extra})


def _plan(operation, server, connection, request, tool, target, commands, checks, warnings, binding_extra=None):
    fields = ('name', 'path', 'realpath', 'version', 'version_tuple', 'engine', 'installation',
              'origin', 'origin_label', 'reason', 'warning', 'available', 'deprecated')
    tool = {key: copy.deepcopy(tool[key]) for key in fields if key in tool}
    warnings = list(warnings)
    if tool.get('reason') == 'older' and tool.get('warning') and tool['warning'] not in warnings:
        warnings.append(tool['warning'])
    plan = {'schema_version': 'lifecycle-plan-1.0', 'operation': operation, 'request': request,
            'server': server, 'connection_key': dbops.connection_identity(connection), 'tool': tool,
            'target': target, 'commands': commands, 'checks': checks, 'warnings': warnings,
            'ready': not any(c['status'] == 'failed' for c in checks)}
    note = unsupported_version_note(server.get('version'), (server.get('variables') or {}).get('version_comment'))
    if note:
        plan['warnings'] = [note] + list(plan['warnings'])
    plan['binding'] = _plan_binding(plan, binding_extra)
    return plan


def _grants(conn):
    result = dbops.read_grants(conn, TAG)
    return result, dbops.global_privileges(result['grants'])


def _privileges_check(conn, groups):
    grants, have = _grants(conn)
    missing = [list(group) for group in groups if not any(name in have for name in group)]
    # SHOW GRANTS does not expand all active role/dynamic/object grants. A
    # missing grant is unknown, not a proven refusal. Tools preflight too.
    return _verification('privileges', 'passed' if not missing and grants['checked'] else 'not_checked',
                         'Privilege hint only; server/tool has the final decision.', missing_any_of=missing)


def _excluded_schemas(flavor=None, include_system=False):
    """Preserve lifecycle's SQL order, appending only flavor-specific schemas."""
    names = ('performance_schema', 'information_schema') if include_system else SYSTEM_SCHEMAS
    return names + tuple(name for name in system_schemas(flavor) if name not in SYSTEM_SCHEMAS)


def _connection_flavor(conn):
    """Use cached handshake identity only: catalog helpers never probe a server."""
    return product_identity(getattr(conn, '_version_cache', ''),
                            getattr(conn, '_version_comment_cache', ''))['flavor']


def _catalog_where(schemas=None, tables=None, include_system=False, flavor=None):
    where = 'TABLE_SCHEMA NOT IN (' + ','.join("'%s'" % s for s in _excluded_schemas(flavor, include_system)) + ')'
    if schemas:
        where = 'TABLE_SCHEMA IN (' + ','.join(literal(s) for s in schemas) + ')'
    if tables:
        where += ' AND TABLE_NAME IN (' + ','.join(literal(t) for t in tables) + ')'
    return where


def _catalog(conn, schemas=None, tables=None, include_system=False, flavor=None):
    return Reader(conn, TAG).rows('SELECT TABLE_SCHEMA,TABLE_NAME,TABLE_TYPE,ENGINE,COALESCE(DATA_LENGTH,0),'
                                  'COALESCE(INDEX_LENGTH,0) FROM information_schema.TABLES WHERE ' +
                                  _catalog_where(schemas, tables, include_system, flavor or _connection_flavor(conn)))


def _schema_defaults(conn, schemas, include_system=False, flavor=None):
    """Record database defaults, including selected databases with no tables."""
    names = _excluded_schemas(flavor or _connection_flavor(conn), include_system)
    where = 'SCHEMA_NAME NOT IN (' + ','.join("'%s'" % s for s in names) + ')'
    if schemas:
        where = 'SCHEMA_NAME IN (' + ','.join(literal(s) for s in schemas) + ')'
    rows = Reader(conn, TAG).rows('SELECT SCHEMA_NAME,DEFAULT_CHARACTER_SET_NAME,DEFAULT_COLLATION_NAME '
                                  'FROM information_schema.SCHEMATA WHERE ' + where)
    return {row[0]: {'character_set': row[1], 'collation': row[2]} for row in rows}


def _dump_size_estimate(conn, server, catalog, schemas, tables, include_system):
    """About how many bytes an SQL dump writes: the data size (DATA_LENGTH)
    of its tables, for a progress bar only, never a check. MySQL 8.0 and
    later cache information_schema table sizes for a day by default
    (information_schema_stats_expiry, a session variable that SET_VAR cannot
    set), so there the sizes are read from the storage engine instead of that
    cache, in one bounded call; when that fails, the catalog's sizes stand.
    MariaDB names a system-versioned table SYSTEM VERSIONED; it is dumped too.
    None when nothing is known."""
    def total(rows):
        size = 0
        for row in rows:
            if len(row) >= 5 and row[2] in ('BASE TABLE', 'SYSTEM VERSIONED') and str(row[4] or '').isdigit():
                size += int(row[4])
        return size or None
    if server.get('engine') == 'mysql' and version_tuple(server.get('version') or '') >= (8, 0, 3):
        try:
            return total(Reader(conn, TAG).rows(
                'SET SESSION information_schema_stats_expiry=0;\n' + TAG + 'SELECT TABLE_SCHEMA,TABLE_NAME,'
                'TABLE_TYPE,ENGINE,COALESCE(DATA_LENGTH,0) FROM information_schema.TABLES WHERE ' +
                _catalog_where(schemas, tables, include_system, server.get('flavor'))))
        except (ConnectorError, LifecycleError):
            pass  # A cancel is raised again before the tool starts.
    return total(catalog)


def _samples(conn, catalog, limit=3, max_bytes=1024 * 1024, seconds=5, job=None):
    """Bound exact COUNT(*) sampling by table size, never use TABLE_ROWS as proof.

    Metadata size is an estimate used ONLY to decide whether to attempt a
    count. Connector query timeouts still bound each actual scan.
    """
    samples, attempts = [], 0
    deadline = time.monotonic() + seconds
    reader = Reader(_BoundedConnection(conn, job, deadline), TAG)
    for row in catalog:
        if job:
            job.check_cancel()
        if attempts >= limit or time.monotonic() >= deadline:
            break
        if len(row) < 6 or row[2] != 'BASE TABLE':
            continue
        try:
            small = int(row[4]) + int(row[5]) <= max_bytes
        except (TypeError, ValueError):
            small = False
        if not small:
            continue
        attempts += 1
        try:
            counts = reader.rows('SELECT COUNT(*) FROM ' + ident(row[0]) + '.' + ident(row[1]))
            if not counts or not counts[0] or not str(counts[0][0]).isdigit():
                raise LifecycleError('COUNT(*) did not return an integer.')
            samples.append({'schema': row[0], 'table': row[1], 'count': int(counts[0][0])})
        except ConnectorError as exc:
            if job:
                job.check_cancel()
            samples.append({'schema': row[0], 'table': row[1], 'status': 'not_checked', 'reason': str(exc)})
    return samples


def _shell_dump_expression(request, dry_run=False):
    opts = {'threads': request['threads'], 'consistent': True, 'showProgress': True, 'dryRun': dry_run}
    opts.update(dump_options.shell_options(request.get('options', {})))
    directory = _shell_literal(request['directory'])
    schemas, tables = request['schemas'], request['tables']
    if tables:
        return 'util.dump_tables(%s,%s,%s,%s)' % (
            _shell_literal(schemas[0]), _shell_literal(tables), directory, _shell_literal(opts))
    if schemas:
        return 'util.dump_schemas(%s,%s,%s)' % (_shell_literal(schemas), directory, _shell_literal(opts))
    opts['users'] = False  # account dumps can include credential hashes; explicit scope in manifest
    return 'util.dump_instance(%s,%s)' % (directory, _shell_literal(opts))


def prepare_dump(conn, connection, directory, schemas=None, tables=None, threads=4, tools=None, prefer_shell=True,
                 job=None, options=None):
    """Build a reviewable logical dump plan; Shell dryRun runs before confirmation."""
    server = read_server(conn, connection)
    if job is not None:
        job.bind_server(server)
    directory = _output_path(directory)
    missing_parent = _empty_directory(directory, allow_default_parent=True)
    if isinstance(schemas, str) or isinstance(tables, str):
        raise ValueError('Schemas and tables must be lists, not strings.')
    schemas, tables = _names(schemas, 'schema'), _names(tables, 'table')
    if server['flavor'] == 'villagesql' and any(schema.lower() == 'villagesql' for schema in schemas):
        raise Refused('The villagesql schema is internal to VillageSQL and cannot be selected for a dump.')
    if tables and len(schemas) != 1:
        raise ValueError('Table dumps require exactly one schema.')
    if isinstance(threads, bool) or not isinstance(threads, int) or not 1 <= threads <= 64:
        raise ValueError('Threads must be 1..64.')
    tools = detect_tools(server=server, job=job) if tools is None else tools
    offers = offered_tools(server, tools)['dump']
    if not prefer_shell:
        offers = [name for name in offers if name != 'mysqlsh']
    if (server['flavor'] == 'villagesql' and prefer_shell and not offers
            and _tool(tools, 'mysqlsh').get('available')):
        # The existing table catalog cannot establish custom-column-type
        # compatibility. Refuse a Shell-only choice before its dryRun too.
        raise Refused(_VILLAGESQL_SHELL_DUMP_REASON)
    tool = _pick(tools, offers, None) if offers else _pick(tools, ('mariadb-dump',) if server['engine'] == 'mariadb' else ('mysqldump',), server['engine'])
    request = dict(directory=directory, schemas=schemas, tables=tables, threads=threads, prefer_shell=prefer_shell)
    selected_options = dump_options.normalize(options, tool, bool(tables))
    if selected_options:
        request['options'] = selected_options
    catalog = _catalog(conn, schemas, tables, include_system=tool['name'] != 'mysqlsh' and not schemas,
                       flavor=server['flavor'])
    estimate = sum(int(row[4] or 0) + int(row[5] or 0) for row in catalog)
    available = shutil.disk_usage(os.path.dirname(missing_parent) if missing_parent else os.path.dirname(directory)).free
    required = [('SELECT', 'ALL', 'ALL PRIVILEGES')]
    if selected_options.get('events', not (tool['name'] == 'mysqlsh' and tables)):
        required.append(('EVENT', 'ALL', 'ALL PRIVILEGES'))
    if selected_options.get('triggers', True):
        required.append(('TRIGGER', 'ALL', 'ALL PRIVILEGES'))
    checks = [_verification('free_space', 'passed' if available >= estimate else 'failed',
                            'Uncompressed table/index estimate; dump size can differ.',
                            estimated_bytes=estimate, available_bytes=available),
              _privileges_check(conn, required)]
    if missing_parent:
        checks.append(_verification('output_parent', 'passed', 'Creates the folder %s.' % missing_parent,
                                    path=missing_parent))
    if tables:
        checks.append(_tables_check(catalog, schemas[0], tables, _lower_case_table_names(conn)))
    nontransactional = ['%s.%s' % (r[0], r[1]) for r in catalog if r[2] == 'BASE TABLE' and r[3] != 'InnoDB']
    warnings = ['A consistent snapshot protects InnoDB data only. Concurrent DDL must be avoided.',
                'The reviewed tool options determine whether routines, events and triggers are included. '
                'User accounts are not included in scoped Shell dumps.']
    if selected_options.get('network_compression'):
        warnings.append('Connection compression affects network traffic only; the backup file is not compressed.')
    if selected_options.get('structure_only'):
        warnings.append('Structure only: the dump has table and object definitions and no rows.')
    if tool['name'] != 'mysqlsh' and not schemas:
        warnings.append('SQL instance dumps include mysql system tables and account hashes. Restore is scoped to the entire server.')
    if nontransactional:
        warnings.append('Non-InnoDB tables require a separate consistency strategy: ' + ', '.join(nontransactional))
    if tool['name'] == 'mysqlsh':
        gap = shell_version_gap(tool, server['version'])
        if gap == 'major':
            raise Refused(shell_version_message(tool, server['version'], gap))
        if gap:
            warnings.append(shell_version_message(tool, server['version'], gap))
        runner = job or LifecycleJob('dump_dry_run', lambda job: None, connection)
        runner.bind_server(server)
        # Some tool versions create their output directory even for dryRun.
        # Never give an unconfirmed tool the user's requested destination.
        with tempfile.TemporaryDirectory(prefix='myflames-dry-run-') as scratch:
            dry_request = dict(request, directory=os.path.join(scratch, 'dump'))
            _invoke(runner, tool, connection, ['--py'],
                    _shell_script(runner, _shell_dump_expression(dry_request, True)), timeout=120)
        checks.append(_verification('dry_run', 'passed', 'MySQL Shell dryRun completed.'))
        commands = [_shell_dump_expression(request)]
        warnings.append('Shell briefly takes a global read lock; writers wait behind long statements. '
                        'It may need RELOAD/FLUSH_TABLES, BACKUP_ADMIN, REPLICATION CLIENT or LOCK TABLES.')
    else:
        # shlex.quote emits POSIX shell syntax; cmd.exe has no single-quote
        # escaping and interprets '&' unless run in a POSIX shell (WSL/Git Bash).
        args = [tool['name'], '--defaults-file=<0600 file>'] + _dump_args(request, tool)
        commands = [' '.join(shlex.quote(arg) for arg in args) +
                    ' > ' + shlex.quote(os.path.join(directory, 'dump.sql'))]
        warnings.append(_posix_shell_command_note('dump'))
    try:
        running = Reader(conn, TAG).rows("SELECT ID,USER,HOST,TIME,STATE FROM information_schema.PROCESSLIST "
                                         "WHERE COMMAND <> 'Sleep' AND TIME >= 30 AND ID <> CONNECTION_ID() LIMIT 20")
        checks.append(_verification('long_statements', 'passed', 'Review long statements before locks.', sessions=running))
    except ConnectorError:
        checks.append(_verification('long_statements', 'not_checked', 'PROCESS access unavailable.'))
    return _plan('dump', server, connection, request, tool, directory, commands, checks, warnings,
                 binding_extra={'create_dump_parent': missing_parent} if missing_parent else None)


def _posix_shell_command_note(operation):
    """Label shlex-quoted SQL dump/restore commands as POSIX shell syntax."""
    if _on_windows() or sys.platform == 'win32':
        return ('The displayed SQL %s command uses POSIX shell syntax '
                '(for a POSIX shell such as WSL or Git Bash, not Command Prompt).' % operation)
    return 'The displayed SQL %s command uses POSIX shell syntax.' % operation


def _lower_case_table_names(conn):
    """@@lower_case_table_names as text, or None when it cannot be read."""
    try:
        rows = Reader(conn, TAG).rows('SELECT @@lower_case_table_names')
    except ConnectorError:
        return None
    return str(rows[0][0]) if rows and rows[0] and rows[0][0] is not None else None


def _tables_check(catalog, schema, tables, lower_case_table_names=None):
    """Every named table or view exists in *schema*. Names compare without
    case only when lower_case_table_names is 1 or 2 (the server then compares
    them that way too); with 0 or unknown they must match exactly, so a
    missing `orders` is never taken for an existing `Orders`."""
    fold = str(lower_case_table_names) in ('1', '2')
    same = (lambda a, b: a.lower() == b.lower()) if fold else (lambda a, b: a == b)
    found = [row[1] for row in catalog if len(row) > 1 and row[0] and row[1] and same(row[0], schema)]
    missing = [name for name in tables if not any(same(name, row) for row in found)]
    if missing:
        return _verification('tables', 'failed', 'Not found in %s: %s. Choose tables from its list.'
                             % (schema, ', '.join(missing)), missing=missing)
    return _verification('tables', 'passed', 'Every chosen table is in %s.' % schema)


def _dump_args(request, tool):
    args = ['--single-transaction', '--quick'] + dump_options.sql_flags(request.get('options', {}))
    if tool.get('engine') == 'mysql':
        args += ['--set-gtid-purged=OFF']
    if request['tables']:
        args += [request['schemas'][0]] + request['tables']
    elif request['schemas']:
        args += ['--databases'] + request['schemas']
    else:
        args += ['--all-databases']
    return args


def _manifest_path(path):
    """Portable relative manifest name; never interpret drives or traversal."""
    if (not isinstance(path, str) or not path or '\\' in path or ':' in path or
            any(c in path for c in '\x00\r\n') or _has_surrogate(path) or
            any(p in ('', '.', '..') for p in path.split('/'))):
        raise Refused('Backup contains an unsafe relative file path.')
    return path.split('/')


@contextlib.contextmanager
def _regular_input(path, expected_size=None, text=False):
    """Refuse special files without waiting for a FIFO writer or reading bytes.

    Validate the opened descriptor, not a preceding pathname stat: an input
    can be replaced between that stat and open. Keep ownership until fdopen
    succeeds so every refusal also closes the descriptor.
    """
    flags = (os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) |
             getattr(os, 'O_BINARY', 0))
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise Refused('%s is not a regular file.' % os.path.basename(path))
        if expected_size is not None and info.st_size != expected_size:
            raise Refused('Backup file size no longer matches the dump manifest: %s.' % os.path.basename(path))
        # Hand the descriptor over before fdopen: if fdopen fails it has
        # already closed it, and closing it again here could close a
        # descriptor another thread opened meanwhile.
        owned, fd = fd, None
        handle = os.fdopen(owned, 'r', encoding='utf-8') if text else os.fdopen(owned, 'rb')
        with handle:
            yield handle, info
    finally:
        if fd is not None:
            os.close(fd)


def _file_records(directory, job=None, max_files=None, max_bytes=None, max_directories=None,
                  expected_records=None):
    records = []
    expected_sizes = {r['path']: r['size_bytes'] for r in expected_records or []}
    total_bytes, directories = 0, 0
    for root, folders, files in os.walk(directory, followlinks=False):
        directories += 1
        if max_directories is not None and directories > max_directories:
            raise Refused('Restore preflight exceeds the directory limit (%d).' % max_directories)
        if job:
            job.check_cancel()
        if any(os.path.islink(os.path.join(root, name)) for name in folders):
            raise Refused('Backup contains a directory symlink.')
        counted_files = len(files) - int(root == directory and MANIFEST in files)
        if max_files is not None and len(records) + counted_files > max_files:
            raise Refused('Restore preflight exceeds the file limit (%d).' % max_files)
        for name in sorted(files):
            if job:
                job.check_cancel()
            path = os.path.join(root, name)
            if path == os.path.join(directory, MANIFEST):
                continue
            if max_files is not None and len(records) >= max_files:
                raise Refused('Restore preflight exceeds the file limit (%d).' % max_files)
            if os.path.islink(path):
                raise Refused('Backup contains a symlink or non-regular file.')
            relative = '/'.join(os.path.relpath(path, directory).split(os.sep))
            _manifest_path(relative)
            digest = hashlib.sha256()
            size = 0
            with _regular_input(path, expected_sizes.get(relative)) as (handle, info):
                if max_bytes is not None and total_bytes + info.st_size > max_bytes:
                    raise Refused('Restore preflight exceeds the byte limit (%d bytes).' % max_bytes)
                while True:
                    # Read at most one byte beyond the remaining budget, even
                    # when a file grows after the initial stat.
                    chunk = 1024 * 1024 if max_bytes is None else min(1024 * 1024, max_bytes - total_bytes + 1)
                    data = handle.read(chunk)
                    if not data:
                        break
                    total_bytes += len(data)
                    size += len(data)
                    if max_bytes is not None and total_bytes > max_bytes:
                        raise Refused('Restore preflight exceeds the byte limit (%d bytes).' % max_bytes)
                    if job:
                        job.check_cancel()
                    digest.update(data)
            records.append({'path': relative, 'size_bytes': size,
                            'sha256': digest.hexdigest()})
    return sorted(records, key=lambda r: r['path'])


def _save_manifest(directory, manifest):
    path = os.path.join(directory, MANIFEST)
    # Never replace an existing manifest, even after a failed operation.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        json.dump(manifest, handle, indent=2, ensure_ascii=False, allow_nan=False)
        handle.write('\n')


def _read_manifest_value(directory):
    """Read only the manifest; checksums are validated separately or on copy."""
    directory = os.path.realpath(_absolute(directory))
    if _has_surrogate(directory):
        raise ValueError('Directory path must be valid UTF-8 text (contains an undecodable character).')
    secret_store.check_public_path(directory)
    if os.path.islink(os.path.join(directory, MANIFEST)):
        raise Refused('Manifest cannot be a symlink.')
    with _regular_input(os.path.join(directory, MANIFEST), text=True) as (handle, unused):
        text = handle.read(16 * 1024 * 1024 + 1)
        if len(text) > 16 * 1024 * 1024:
            raise Refused('Backup manifest exceeds the 16 MiB metadata limit.')
        manifest = json.loads(text)
    if not isinstance(manifest, dict) or manifest.get('schema_version') != 'lifecycle-manifest-1.0' or manifest.get('complete') is not True:
        raise Refused('Backup manifest is unsupported or marks a partial dump.')
    if not isinstance(manifest.get('files'), list) or not manifest['files']:
        raise Refused('Backup contains no files.')
    seen = set()
    for record in manifest['files']:
        if not isinstance(record, dict):
            raise Refused('Invalid backup file record.')
        _manifest_path(record.get('path'))
        if (record['path'] == MANIFEST or record['path'] in seen or
                type(record.get('size_bytes')) is not int or record['size_bytes'] < 0 or
                not re.fullmatch('[0-9a-f]{64}', str(record.get('sha256', '')))):
            raise Refused('Invalid or duplicate backup file record.')
        seen.add(record['path'])
    return manifest


def read_manifest(directory, job=None):
    """Validate a completed backup and every file checksum before restore."""
    manifest = _read_manifest_value(directory)
    if manifest['files'] != _file_records(directory, job, MAX_RESTORE_FILES, MAX_RESTORE_BYTES,
                                         MAX_RESTORE_DIRECTORIES, expected_records=manifest['files']):
        raise Refused('Backup file list, sizes or checksums no longer match the manifest.')
    return manifest


def _server_resource(server):
    identity = server['identity']
    value = (['uuid', str(identity['server_uuid']).lower()] if identity.get('server_uuid') else
             ['server', identity.get('hostname'), identity.get('port'), identity.get('server_id'), identity.get('datadir')])
    return 'server:' + _hash(value)


def _resources(plan, server=None):
    # SQL is not confined to a default schema. All maintenance operations use
    # an exclusive whole-server reservation, independent of displayed target.
    result = {_server_resource(server or plan['server'])}
    directory = plan.get('request', {}).get('directory')
    if directory:
        result.add('directory:' + os.path.normcase(os.path.realpath(directory)))
    if plan.get('donor'):
        result.add(_server_resource(plan['donor']))
    return result


class _Reservations(object):
    """Process-wide reservations shared by CLI jobs and workspace registries."""
    def __init__(self):
        self.lock, self.owners = threading.Lock(), {}

    @contextlib.contextmanager
    def hold(self, owner, resources):
        with self.lock:
            if any(key in self.owners and self.owners[key] != owner for key in resources):
                raise Refused('Another lifecycle operation is using this server or backup directory.')
            for key in resources:
                self.owners[key] = owner
        try:
            yield
        finally:
            with self.lock:
                for key in resources:
                    if self.owners.get(key) == owner:
                        del self.owners[key]


_RESERVATIONS = _Reservations()


def _policy(connection, safety):
    # Adapters may supply a live policy lookup for work queued in a thread.
    if callable(safety):
        safety = safety()
        if not isinstance(safety, dict):
            raise Refused('The connection write policy is unavailable; nothing was sent.')
    safety = safety if safety is not None else dbops.connection_safety(connection=connection)
    return dbops.decide('risky', safety.get('type', 'production'), safety.get('read_only') is True,
                        safety.get('profile_name'))


def bind_profile_policy(job, connection, safety, get_profile, write=True):
    """Re-read trusted saved policy at job and tool boundaries.

    The adapter supplies its store lookup; the engine never imports a UI or
    CLI store. Donors are bound too, but their read-only flag allows reads.
    A rename is harmless; endpoint or policy edits require a fresh review.
    """
    connection, safety = copy.deepcopy(connection), copy.deepcopy(safety)
    profile_id = connection.get('profile_id')
    profile = get_profile(profile_id) if profile_id else None
    fields = ('host', 'port', 'user', 'ssl_mode', 'ssl_ca', 'ssh_host', 'ssh_user', 'ssh_port')
    endpoint = tuple((profile or {}).get(key) for key in fields)
    previous = getattr(job, 'policy_check', None)

    def check():
        if previous is not None:
            previous()
        if profile_id:
            current = get_profile(profile_id)
            if not current:
                raise Refused('The saved connection was removed. Review the operation again.')
            fresh = dbops.connection_safety(current, connection)
            if (tuple(current.get(key) for key in fields) != endpoint or
                    any(fresh.get(key) != safety.get(key) for key in
                        ('type', 'read_only', 'endpoint_matches'))):
                raise Refused('The saved connection or its write policy changed. Review the operation again.')
        else:
            fresh = safety
        if write and fresh.get('read_only'):
            raise Refused('The connection is read-only; the operation was refused.')

    job.policy_check = check


def _check_profile_policy(job):
    check = getattr(job, 'policy_check', None)
    if check is not None:
        check()


def restore_target_mismatch(target):
    """Shared unsent refusal text for the API, CLI and direct restore callers."""
    return 'Nothing was restored: the typed target does not match %s.' % target


def validate_restore_target(plan, typed_target):
    if not isinstance(plan.get('target'), str) or typed_target != plan['target']:
        raise RestoreTargetMismatch(restore_target_mismatch(plan.get('target')))


def _write_job(operation, connection, plan, rebuild, action, confirmed, typed_target, audit,
               safety=None, factory=LifecycleConnection, start=True, passwords=(), typed_acknowledgement=None):
    # Deep-copy the reviewed value so a caller cannot alter it during the job.
    plan = copy.deepcopy(plan)
    decision = _policy(connection, safety)
    # Reject a mistyped restore target synchronously, before creating a job or
    # opening its connection. Policy refusal still takes precedence.
    if operation == 'restore' and not dbops.gate(decision, confirmed=confirmed):
        try:
            validate_restore_target(plan, typed_target)
        except Refused as exc:
            if audit is not None:
                secrets = (connection.get('password'),) + tuple(passwords)
                audit.outcome(_safe(plan.get('commands', []), secrets),
                              'refused', outcome='target_mismatch',
                              message=_safe(str(exc), secrets),
                              target=_safe(plan.get('server', {}).get('identity'), secrets))
            raise
    def work(job):
        statements = plan.get('commands', [])
        if audit is None:
            raise Refused('An AuditTrail is required; nothing was sent.')
        def refuse(message, status='refused'):
            audit.outcome(_safe(statements, job.passwords), 'refused', outcome=status,
                          message=_safe(message, job.passwords),
                          target=_safe(plan.get('server', {}).get('identity'), job.passwords))
            raise Refused(message)
        try:
            # A queued job must not retain the decision made when it was built.
            gate = dbops.gate(_policy(connection, safety), confirmed=confirmed)
            if gate:
                refuse(gate[1], gate[0])
            if plan.get('operation') != operation or plan.get('schema_version') != 'lifecycle-plan-1.0':
                refuse('Wrong lifecycle plan; nothing was sent.')
            if typed_target != plan.get('target'):
                refuse('Type the exact target from the preflight; nothing was sent.')
            _check_profile_policy(job)
            job.step('Repeating the preflight before anything starts.')
            with contextlib.ExitStack() as stack:
                conn = _BoundedConnection(stack.enter_context(_connect(factory, connection)), job)
                identity = read_server(conn, connection)
                if identity['identity'] != plan.get('server', {}).get('identity'):
                    refuse('Server identity changed before preflight; nothing was sent.')
                job.bind_server(identity)
                stack.enter_context(_RESERVATIONS.hold(job.id, _resources(plan, identity)))
                fresh = rebuild(conn, job)
                # A completed re-plan's Shell dry run is not the reviewed
                # write tool. On an exception its child may still be alive.
                job.tool_started = False
                if fresh['tool'] != plan.get('tool'):
                    refuse('The tool for this server changed since the review (Settings > Client tools or an installed '
                           'program changed). Review it again; nothing was run.')
                if (fresh['binding'] != plan.get('binding') or fresh['target'] != plan.get('target')
                        or fresh['commands'] != plan.get('commands')):
                    refuse('Server identity, tool, backup or request changed; nothing was sent.')
                if not fresh['ready']:
                    refuse('Preflight has failed checks; nothing was sent.')
                if fresh.get('required_acknowledgement') and typed_acknowledgement != fresh['required_acknowledgement']:
                    refuse('Type the mysql system-table acknowledgement from the preflight; nothing was sent.')
                if read_server(conn, connection)['identity'] != fresh['server']['identity']:
                    refuse('Server identity changed after preflight; nothing was sent.')
                job.check_cancel()
                _check_profile_policy(job)
                gate = dbops.gate(_policy(connection, safety), confirmed=confirmed)
                if gate:
                    refuse(gate[1], gate[0])
                review_consumer = getattr(job, 'review_consumer', None)
                if review_consumer is not None:
                    review_consumer()
                audit.server(fresh['server']['engine'], fresh['server']['version'])
                job.tool_started = False
                audit.attempt(_safe(fresh['commands'], job.passwords),
                              target=_safe(fresh['server']['identity'], job.passwords),
                              verified=['connection_key', 'server_identity', 'request', 'tool', 'preflight'])
                try:
                    result = action(job, conn, fresh)
                    job.check_cancel()
                except BaseException as exc:
                    from .connection_groups import ProfileReadError
                    message = _safe(job._failure_message(exc), job.passwords)
                    if job.cancelled.is_set() or dbops.may_have_run(exc):
                        audit.complete('unknown', outcome='cancelled' if job.cancelled.is_set() else 'unknown',
                                       message=message)
                    elif isinstance(exc, (ProfileReadError, Refused)) and job.tool_started:
                        audit.complete('unknown', outcome='unknown', message=message)
                    elif isinstance(exc, ProfileReadError):
                        audit.complete_unsent('refused', _safe(fresh['commands'], job.passwords),
                                              outcome='changed', message=message)
                    elif isinstance(exc, Refused):
                        audit.complete('refused', outcome='policy_changed', message=message)
                    else:
                        audit.fail(LifecycleError(_safe(str(exc), job.passwords)))
                    raise
                failed = any(v['status'] == 'failed' for v in result.get('verification', []))
                audit.complete('error' if failed else 'ok', outcome='verification_failed' if failed else result['status'],
                               after=_safe(result.get('verification'), job.passwords))
                result['audit_id'] = audit.id
                return result
        except BaseException as exc:
            from .connection_groups import ProfileReadError
            if not audit.finished:
                if job.cancelled.is_set():
                    audit.outcome(_safe(statements, job.passwords), 'declined', outcome='cancelled',
                                  message='Cancelled during preflight; nothing was sent.')
                elif isinstance(exc, (Refused, ProfileReadError)):
                    audit.outcome(_safe(statements, job.passwords), 'refused',
                                  outcome='changed' if isinstance(exc, ProfileReadError) else 'preflight',
                                  message=_safe(str(exc), job.passwords))
                else:
                    audit.fail(LifecycleError(_safe(str(exc), job.passwords)), _safe(statements, job.passwords))
            raise
    job = LifecycleJob(operation, work, connection, factory, passwords)
    job.audit, job.audit_statements = audit, plan.get('commands', [])
    job.resources = _resources(plan) if plan.get('server', {}).get('identity') else set()
    return job.start() if start else job


def dump_job(connection, plan, confirmed=False, typed_target=None, audit=None, safety=None,
             factory=LifecycleConnection, start=True):
    connection = copy.deepcopy(connection)
    request = copy.deepcopy(plan.get('request', {}))
    def rebuild(conn, job):
        return prepare_dump(conn, connection, tools=None, job=job, **request)
    def action(job, conn, fresh):
        return _perform_dump(job, conn, fresh, connection)
    return _write_job('dump', connection, plan, rebuild, action, confirmed, typed_target, audit, safety, factory, start)


def _perform_dump(job, conn, plan, connection):
    request, tool = plan['request'], plan['tool']
    directory = request['directory']
    job.partial_state = ('An incomplete dump may remain in %s; its manifest marks it incomplete and restore '
                         'refuses it. Remove the directory before dumping there again.' % directory)
    missing_parent = _empty_directory(directory, allow_default_parent=True)
    if missing_parent:
        if not any(c['check'] == 'output_parent' and c.get('path') == missing_parent for c in plan['checks']):
            raise Refused('Output parent directory must exist.')
        _empty_directory(directory, allow_default_parent=True, create_default_parent=True)
    if not os.path.exists(directory):
        os.mkdir(directory, 0o700)
    os.chmod(directory, 0o700)
    started = now()
    catalog, samples = [], []
    schema_defaults = {}
    records = []
    complete = False
    verification = []
    def manifest_value(records):
        selected_options = request.get('options', {})
        return {'schema_version': 'lifecycle-manifest-1.0', 'source': plan['server'],
                'scope': {'schemas': request['schemas'], 'tables': request['tables']}, 'tool': tool,
                'schema_defaults': schema_defaults,
                'options': {'consistent': True, 'threads': request['threads'], 'users': tool['name'] != 'mysqlsh' and not request['schemas'],
                            'routines': selected_options.get('routines', not (tool['name'] == 'mysqlsh' and request['tables'])),
                            'events': selected_options.get('events', not (tool['name'] == 'mysqlsh' and request['tables'])),
                            'triggers': selected_options.get('triggers', True),
                            'structure_only': bool(selected_options.get('structure_only')),
                            'selected': selected_options,
                            'tool_options': _shell_dump_expression(request) if tool['name'] == 'mysqlsh' else _dump_args(request, tool)},
                'started_at': started, 'finished_at': now(), 'files': records, 'samples': samples,
                'object_catalog': catalog, 'verification': verification, 'complete': complete}
    try:
        job.step('Reading the list of tables.')
        include_system = tool['name'] != 'mysqlsh' and not request['schemas']
        catalog = _catalog(conn, request['schemas'], request['tables'], include_system=include_system,
                           flavor=plan['server'].get('flavor'))
        schema_defaults = _schema_defaults(conn, request['schemas'], include_system=include_system,
                                           flavor=plan['server'].get('flavor'))
        structure_only = bool(request.get('options', {}).get('structure_only'))
        # Source row counts feed restore's row comparison; a structure-only
        # dump carries no rows, so no counts are sampled or recorded.
        if not structure_only:
            job.step('Counting rows of small tables to verify the dump.')
            samples = _samples(conn, catalog, job=job)
        if tool['name'] == 'mysqlsh':
            job.step('Dumping with MySQL Shell.')
            _invoke(job, tool, connection, ['--py'], _shell_script(job, _shell_dump_expression(request)))
        else:
            estimate = None if structure_only else _dump_size_estimate(
                conn, plan['server'], catalog, request['schemas'], request['tables'], include_system)
            job.check_cancel()  # The estimate keeps a cancel for the tool; stop before dump.sql exists.
            with job.lock:
                job.output = {'written_bytes': 0, 'estimated_bytes': estimate}
            job.step('Dumping with %s into dump.sql.' % tool['name'])
            fd = os.open(os.path.join(directory, 'dump.sql'), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as handle:
                _invoke(job, tool, connection, _dump_args(request, tool), output_file=handle)
        job.step('Checksumming the dump files.')
        records = _file_records(directory, job)
        present = bool(records) and any(r['size_bytes'] > 0 for r in records)
        if tool['name'] == 'mysqlsh':
            present = present and os.path.isfile(os.path.join(directory, '@.done.json'))
        verification.append(_verification('files', 'passed' if present else 'failed',
                                           'Non-empty output and Shell completion marker when applicable.'))
        if structure_only:
            verification.append(_verification('source_sample_stability', 'not_checked',
                                               'Structure-only dump; no rows were sampled.'))
            verification.append(_verification('dump_rows', 'not_checked',
                                               'Structure-only dump (no rows): restore compares objects, not row counts.'))
        else:
            job.step('Counting rows again to compare.')
            after = _samples(conn, catalog, job=job)
            verification.append(_verification('source_sample_stability', 'passed' if samples and samples == after and
                                               all('count' in sample for sample in samples) else 'not_checked',
                                               'Exact counts before/after; concurrent changes may invalidate comparison.', samples=after))
            verification.append(_verification('dump_rows', 'not_checked',
                                               'Restore into an isolated target to compare row counts.'))
        complete = present
    finally:
        # An interrupted dump is unusable; do not spend hours hashing it on
        # cancellation just to write an incomplete manifest.
        complete = complete and bool(records) and not job.cancelled.is_set()
        if not complete:
            records = []
        job.step('Writing the manifest.')
        manifest = _report_safe(manifest_value(records), job.passwords)
        _save_manifest(directory, manifest)
        if not complete:
            job.emit('Partial dump retained at ' + directory)
    return {'status': 'completed' if complete else 'verification_failed', 'directory': directory,
            'verification': verification, 'manifest': manifest}


def _same_server(left, right):
    a, b = left['identity'], right['identity']
    if a.get('server_uuid') and b.get('server_uuid'):
        return a['server_uuid'] == b['server_uuid']
    fields = ('hostname', 'port', 'server_id', 'datadir')
    return all(a.get(k) == b.get(k) for k in fields)


def _load_progress_file(request, server):
    return request['directory'] + '.load-' + _hash(server['identity'])[:16] + '.json'


def _staging_check(manifest, directory):
    # SQL needs a session-id prefix; Shell needs every immutable input file.
    required = sum(r['size_bytes'] for r in manifest['files']) + 1024
    available = shutil.disk_usage(directory).free
    return _verification('staging_space', 'passed' if available >= required else 'failed',
                         'Private restore snapshot in %s requires %d bytes; %d bytes available.' %
                         (directory, required, available), directory=directory,
                         required_bytes=required, available_bytes=available)


def _check_reviewed_manifest(directory, manifest_hash, job):
    job.check_cancel()
    if _hash(_read_manifest_value(directory)) != manifest_hash:
        raise Refused('Backup manifest changed after review; no restore statement was sent.')


def _copy_reviewed_file(directory, record, output, job):
    path = os.path.join(directory, *_manifest_path(record['path']))
    # Refuse links at every level. Validate the open descriptor as well as
    # the pathname, then check bytes against the reviewed record, not a new
    # manifest supplied by a concurrent backup replacement.
    relative = directory
    for part in _manifest_path(record['path']):
        relative = os.path.join(relative, part)
        if os.path.islink(relative):
            raise Refused('Backup input became a symbolic link.')
    digest, size = hashlib.sha256(), 0
    with _regular_input(path, record['size_bytes']) as (source, unused):
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            job.check_cancel()
            size += len(chunk)
            if size > record['size_bytes']:
                raise Refused('Backup grew while staging; no restore statement was sent.')
            digest.update(chunk)
            output.write(chunk)
    if size != record['size_bytes'] or digest.hexdigest() != record['sha256']:
        raise Refused('Backup changed while staging; no restore statement was sent.')


def _sql_schema_scan(directory, record, source_schema, job=None, target_schema=None):
    """Scan the reviewed bytes with bounded tokens and chunk-independent state.

    This recognizes the schema references relevant to picked-table mysqldump
    output, not arbitrary SQL semantics. Skip data strings and ordinary
    comments; inspect executable version comments, including MariaDB's form.
    Never rewrite the dump. The checksum must still match after this read.
    """
    found = dict(create_database=False, create_schema=False, use=False,
                 qualified_source=False, qualified_other=False)
    source = (source_schema or '').casefold()
    target = target_schema or source_schema or ''
    words = re.compile(r'[\w$]+')
    spaces = re.compile(r'\s+')
    line_end = re.compile(r'[\r\n]')
    quote_end = {"'": re.compile(r"['\\]"), '"': re.compile(r'["\\]'), '`': re.compile('`')}

    class Scan(object):
        def __init__(self):
            self.decoder = codecs.getincrementaldecoder('utf-8')('replace')
            self.pending = self.word = self.quoted = ''
            self.quote = self.comment = None
            self.version = False
            self.previous = ''
            self.source_previous = False
            self.at_start = True
            self.line_start = True
            self.delimiter = ';'
            self.identifier_previous = self.qualifier = ''
            # Database names have at most 64 characters. Longer tokens must
            # not retain unbounded INSERT data, nor match a truncated name.
            self.limit = max(64, len(source), len(target)) + 1

        def token(self, kind, value):
            spelling = value
            value = value.casefold()
            if self.qualifier and kind in ('word', 'identifier'):
                found['qualified_other'] = True
            self.qualifier = (self.identifier_previous if kind == 'symbol' and value == '.' and
                              self.identifier_previous.casefold() != source and
                              self.identifier_previous != target else '')
            # A two-part reference can also be table.column. Be conservative:
            # this scan cannot prove that such a qualifier is a table alias.
            # Do not case-fold the target exception: database names can be
            # case-sensitive, and this scan has no lower_case_table_names fact.
            self.identifier_previous = (spelling if kind == 'identifier' or
                                        (kind == 'word' and not value.isdigit()) else '')
            if self.source_previous and kind == 'symbol' and value == '.':
                found['qualified_source'] = True
            self.source_previous = bool(source) and kind in ('word', 'identifier') and value == source
            if kind == 'word':
                if self.previous == 'create' and value in ('database', 'schema'):
                    found['create_' + value] = True
                if self.at_start and value == 'use':
                    found['use'] = True
            self.previous = value if kind == 'word' else ''
            self.at_start = kind == 'symbol' and value == ';'

        def end_word(self):
            if self.word:
                self.token('word', self.word)
                self.word = ''

        def write(self, chunk, final=False):
            text = self.pending + self.decoder.decode(chunk, final=final)
            i = 0
            while i < len(text):
                # Preserve enough lookahead even when a delimiter changes in
                # this chunk, including a delimiter split across input reads.
                end = len(text) if final else max(0, len(text) - max(3, len(self.delimiter)))
                if i >= end:
                    break
                char = text[i]
                if self.comment == 'line':
                    newline = line_end.search(text, i, end)
                    if newline:
                        self.comment = None
                        i = newline.end()
                        self.line_start = True
                    else:
                        i = end
                    continue
                if self.comment == 'block':
                    closing = text.find('*/', i, end + 1)
                    if closing >= 0:
                        self.comment = None
                        i = closing + 2
                    else:
                        i = end
                    continue
                if self.quote:
                    closing = quote_end[self.quote].search(text, i, end)
                    stop = closing.start() if closing else end
                    if self.quote != "'":
                        self.quoted = (self.quoted + text[i:min(stop, i + self.limit)])[:self.limit]
                    i = stop
                    if not closing:
                        continue
                    char = text[i]
                    if char == self.quote:
                        if text.startswith(self.quote * 2, i):
                            self.quoted = (self.quoted + char)[:self.limit]
                            i += 2
                            continue
                        self.token('literal' if self.quote == "'" else 'identifier', self.quoted)
                        self.quote, self.quoted = None, ''
                    elif char == '\\' and self.quote in ("'", '"'):
                        # SQL dump strings use backslash escapes; retain no
                        # string data. Double quotes may also be identifiers.
                        self.quoted = (self.quoted + text[i + 1:i + 2])[:self.limit]
                        i += 2
                        continue
                    elif self.quote != "'":
                        self.quoted = (self.quoted + char)[:self.limit]
                    i += 1
                    continue
                if self.version:
                    if char.isdigit():
                        i += 1
                        continue
                    self.version = False
                if (self.line_start or self.at_start) and not self.word:
                    remainder = text[i:]
                    if not final and len(remainder) < 10 and 'delimiter'.startswith(remainder.casefold()):
                        break
                    if remainder[:9].casefold() == 'delimiter' and remainder[9:10].isspace():
                        newline = line_end.search(text, i + 9)
                        if newline is None and not final:
                            if len(remainder) > 1024:
                                raise Refused('dump.sql has a DELIMITER command too long to scan safely.')
                            break
                        delimiter = text[i + 9:newline.start() if newline else len(text)].strip()
                        if delimiter[:1] in ("'", '"', '`') and len(delimiter) >= 2 and delimiter[-1] == delimiter[0]:
                            delimiter = delimiter[1:-1]
                        # Both clients store at most 15 bytes: mysql.cc's
                        # delimiter[16] and com_delimiter. Refuse unsupported
                        # arguments instead of tracking a different delimiter.
                        if (not delimiter or len(delimiter) > 15 or
                                any(c.isspace() or ord(c) > 127 or c in "\\'\"`" for c in delimiter)):
                            raise Refused('dump.sql has a DELIMITER command that cannot be scanned safely.')
                        self.delimiter = delimiter
                        self.token('symbol', ';')
                        i = newline.end() if newline else len(text)
                        continue
                if text.startswith(self.delimiter, i):
                    self.end_word()
                    self.token('symbol', ';')
                    self.line_start = False
                    i += len(self.delimiter)
                    continue
                if char.isalnum() or char in '_$':
                    match = words.match(text, i, end)
                    stop = match.end()
                    delimiter_at = text.find(self.delimiter, i, stop + len(self.delimiter) - 1)
                    if i <= delimiter_at < stop:
                        stop = delimiter_at
                    self.word = (self.word + text[i:min(stop, i + self.limit)])[:self.limit]
                    self.line_start = False
                    i = stop
                    continue
                self.end_word()
                if text.startswith('/*!', i) or text.startswith('/*M!', i):
                    self.version = True
                    i += 3 if text.startswith('/*!', i) else 4
                elif text.startswith('/*', i):
                    self.comment = 'block'
                    i += 2
                elif text.startswith('*/', i):
                    i += 2
                elif char == '#' or (text.startswith('--', i) and text[i + 2:i + 3].isspace()):
                    self.comment = 'line'
                    i += 1
                elif char in ("'", '"', '`'):
                    self.quote = char
                    self.line_start = False
                    i += 1
                elif char.isspace():
                    match = spaces.match(text, i, end)
                    if line_end.search(match.group()):
                        self.line_start = True
                    i = match.end()
                else:
                    # A semicolon inside a custom-delimited statement is not
                    # its end; only the active client delimiter resets USE.
                    self.token('symbol', '' if char == ';' else char)
                    self.line_start = False
                    i += 1
            self.pending = text[i:]
            if final:
                self.end_word()

    runner = job or LifecycleJob('restore_scan', lambda job: None)
    scan = Scan()
    _copy_reviewed_file(directory, record, scan, runner)
    scan.write(b'', final=True)
    return found


def _restore_remap(manifest, sql_scan):
    scope = manifest['scope']
    picked = len(scope['schemas']) == 1 and bool(scope['tables'])
    if manifest['tool']['name'] == 'mysqlsh':
        return (True, 'Single-schema Shell table dumps support a different default database.') if picked else (
            False, 'Shell schema remapping is offered only for single-schema table dumps.')
    if not picked:
        return False, ('This dump creates its own databases (CREATE DATABASE and USE), so it restores into them; '
                       'choose As in the dump.')
    reasons = [name for key, name in (('create_database', 'CREATE DATABASE'), ('create_schema', 'CREATE SCHEMA'),
                                     ('use', 'USE')) if sql_scan.get(key)]
    if reasons:
        return False, 'dump.sql contains %s, so it cannot load into another database.' % ', '.join(reasons)
    if sql_scan.get('qualified_source'):
        return False, ('dump.sql names %s in qualified references (such as view definitions), '
                       'so it cannot load into another database.' % scope['schemas'][0])
    if sql_scan.get('qualified_other'):
        return False, ('dump.sql contains a qualified reference outside the target database, '
                       'so it cannot load into another database.')
    return True, ('The dump.sql scan found no CREATE DATABASE, CREATE SCHEMA, USE or qualified reference '
                  'outside the target database.')


def _restore_input(directory, job=None, verify=True):
    """Shared folder normalization and bounded manifest validation for reads.

    *verify* checksums every file (restore's preflight). Folder facts read the
    manifest only: their SQL scan still checks dump.sql's own checksum.
    """
    if not isinstance(directory, (str, os.PathLike)) or not os.fspath(directory):
        raise Refused('Choose a dump folder containing myflames-manifest.json.')
    try:
        directory = os.path.realpath(_absolute(directory))
        if _has_surrogate(directory):
            raise ValueError('Directory path must be valid UTF-8 text (contains an undecodable character).')
        secret_store.check_public_path(directory)
        manifest = read_manifest(directory, job) if verify else _read_manifest_value(directory)
    except secret_store.PrivatePathError:
        raise
    except Refused as exc:
        raise Refused(str(exc) + ' Choose a completed dump folder.') from None
    except FileNotFoundError:
        raise Refused('The dump folder or myflames-manifest.json is missing; choose a completed dump folder.') from None
    except (OSError, UnicodeError, ValueError) as exc:
        raise Refused('Cannot read the dump folder or manifest; check folder permissions and choose a completed dump: ' +
                      str(exc)) from None
    # File records are validated by read_manifest before any named file is
    # opened. Validate the facts consumed by both callers, too.
    tool, source, scope = (manifest.get(key) for key in ('tool', 'source', 'scope'))
    options = manifest.get('options', {})
    if (not isinstance(tool, dict) or tool.get('name') not in
            ('mysqldump', 'mariadb-dump', 'mysqlsh', 'mariadb-backup') or
            not isinstance(tool.get('version'), str) or
            not isinstance(source, dict) or source.get('engine') not in ('mysql', 'mariadb') or
            not isinstance(scope, dict) or not isinstance(options, dict) or
            type(options.get('structure_only', False)) is not bool):
        raise Refused('The dump manifest has invalid tool, source, scope or options; choose a completed dump folder.')
    for key in ('schemas', 'tables'):
        names = scope.get(key)
        if not isinstance(names, list):
            raise Refused('The dump manifest has invalid scope names; choose a completed dump folder.')
        try:
            _names(names, key)
        except ValueError:
            raise Refused('The dump manifest has invalid scope names; choose a completed dump folder.') from None
    return directory, manifest


def _restore_sql_scan(directory, manifest, job=None, max_scan_bytes=None):
    """Share the scan; folder facts may defer it above their byte budget."""
    if manifest['tool']['name'] == 'mysqlsh':
        return {}
    record = next((r for r in manifest['files'] if r['path'] == 'dump.sql'), None)
    if record is None:
        raise Refused('SQL backup manifest has no dump.sql file; choose a completed SQL dump folder.')
    scope = manifest['scope']
    if scope['tables'] and len(scope['schemas']) == 1:
        # Check size before entering the scanner. A small manifest record
        # cannot disguise a huge input, and even a deferred file must be regular.
        path = os.path.join(directory, 'dump.sql')
        if os.path.islink(path):
            raise Refused('Backup input became a symbolic link.')
        with _regular_input(path, record['size_bytes']):
            pass
        if max_scan_bytes is not None and record['size_bytes'] > max_scan_bytes:
            return None
        # Eligibility describes the folder before a target name is chosen.
        # Do not exempt a hardcoded qualifier matching a proposed target: the
        # folder facts and preflight must make the same remapping decision.
        return _sql_schema_scan(directory, record, scope['schemas'][0], job)
    return {}


def dump_info(directory, job=None):
    """Read completed dump facts without a server connection or tool launch.

    Reads the manifest without checksumming every file (a folder pick must
    stay cheap); a bounded SQL scan checks dump.sql's checksum. These are advisory
    facts: restore's preflight still verifies every file and decides.
    """
    directory, manifest = _restore_input(directory, job, verify=False)
    if manifest['tool']['name'] == 'mariadb-backup':
        raise Refused('This is a physical backup; choose a logical dump folder for Restore.')
    try:
        sql_scan = _restore_sql_scan(directory, manifest, job, max_scan_bytes=DUMP_INFO_SCAN_BYTES)
    except Refused as exc:
        # The reviewed-bytes reader speaks of staging; no restore is staged here.
        if not str(exc).startswith('Backup '):
            raise
        raise Refused('dump.sql no longer matches the dump manifest (changed, replaced or a link); '
                      'choose a completed dump folder.') from None
    except OSError:
        raise Refused('Cannot read dump.sql; check that it exists and is a readable regular file, '
                      'then choose a completed dump folder.') from None
    if sql_scan is None:
        allowed, reason = None, ('This dump is large; whether it can load into another database is decided '
                                 'when you review the restore.')
    else:
        allowed, reason = _restore_remap(manifest, sql_scan)
    return dict(schema_version='lifecycle-dump-info-1.0',
                tool=dict(name=manifest['tool']['name'], version=manifest['tool']['version'][:64]),
                engine=manifest['source']['engine'],
                scope={key: list(manifest['scope'][key]) for key in ('schemas', 'tables')},
                structure_only=manifest.get('options', {}).get('structure_only', False),
                remap_allowed=allowed, remap_reason=reason)


def prepare_restore(conn, connection, directory, schema=None, tools=None, allow_source_restore=False,
                    existing_objects='refuse', threads=4, resume=False, staging_directory=None, job=None):
    """Preflight checksum, target identity, local_infile and duplicate objects.

    SQL dumps can contain qualified DDL/USE and are NOT confined by --database.
    Confirmation always names the whole server (and schema when supplied).
    Only this backend's completed, verified manifests are accepted.
    """
    server = read_server(conn, connection)
    if job is not None:
        job.bind_server(server)
    directory, manifest = _restore_input(directory, job)
    default_staging = os.path.realpath(_absolute(tempfile.gettempdir()))
    user_staging = staging_directory is not None
    staging_directory = os.path.realpath(_absolute(staging_directory or tempfile.gettempdir()))
    if _has_surrogate(staging_directory):
        raise ValueError('Restore staging directory path must be valid UTF-8 text (contains an undecodable character).')
    if user_staging and os.path.normcase(staging_directory) != os.path.normcase(default_staging):
        secret_store.check_public_path(staging_directory)
    if not os.path.isdir(staging_directory):
        raise ValueError('Restore staging directory must exist.')
    try:
        inside_backup = os.path.commonpath([directory, staging_directory]) == directory
    except ValueError:
        inside_backup = False  # Different Windows volumes.
    if inside_backup:
        raise ValueError('Restore staging directory must be outside the backup.')
    if manifest['tool']['name'] == 'mariadb-backup':
        raise Refused('Physical copy-back requires a stopped server and an empty datadir on the server host; run mariadb-backup --copy-back there.')
    if schema is None and manifest['scope']['tables'] and len(manifest['scope']['schemas']) == 1:
        schema = manifest['scope']['schemas'][0]
    if schema is not None:
        schema = _names([schema], 'schema')[0]
    if existing_objects not in ('refuse', 'ignore', 'drop'):
        raise ValueError('Choose refuse, ignore or drop existing objects explicitly.')
    if isinstance(threads, bool) or not isinstance(threads, int) or not 1 <= threads <= 64:
        raise ValueError('Threads must be 1..64.')
    tools = detect_tools(server=server, job=job) if tools is None else tools
    shell_dump = manifest['tool']['name'] == 'mysqlsh'
    checks = [_staging_check(manifest, staging_directory)]
    warnings = ['Restore executes DDL and DML and can overwrite data. It cannot be undone.',
                'SQL dumps can address other schemas; selecting a default schema is not a sandbox.']
    if manifest.get('options', {}).get('structure_only'):
        warnings.append('Structure only: the dump has table and object definitions and no rows; '
                        'restore creates the objects without their data, and no row counts are compared.')
    source, scope = manifest['source'], manifest['scope']
    same_source = _same_server(source, server)
    checks.append(_verification('source_identity', 'failed' if same_source and allow_source_restore is not True else 'passed',
                                'Target is the source; explicitly choose allow_source_restore.' if same_source else 'Target differs from source.'))
    if source['engine'] != server['engine']:
        checks.append(_verification('engine', 'failed', 'Cross-engine restores are not validated; refused.'))
    sql_scan = _restore_sql_scan(directory, manifest, job)
    remap_allowed, remap_reason = _restore_remap(manifest, sql_scan)
    if schema and ((not shell_dump and scope['schemas'] != [schema]) or shell_dump) and not remap_allowed:
        raise Refused(remap_reason)
    if shell_dump:
        tool = _pick(tools, ('mysqlsh',))
        if server['engine'] != 'mysql' or version_tuple(server['version']) < (5, 7, 0):
            checks.append(_verification('load_target', 'failed', 'Shell loads are offered only for MySQL >=5.7; MariaDB is untested.'))
        checks.append(_verification('local_infile', 'passed' if server['variables'].get('local_infile', '').upper() in ('ON', '1') else 'failed',
                                    'load_dump requires local_infile=ON. No SET GLOBAL is sent automatically.'))
    else:
        tool = _load_tool(tools, server['engine'])
        if existing_objects == 'ignore':
            raise Refused('Ignoring existing objects is supported only by Shell loads; SQL dumps include DROP TABLE.')
    instance_sql = not shell_dump and not scope['schemas']
    system_sql = not shell_dump and (instance_sql or 'mysql' in scope['schemas'])
    catalog = _catalog(conn, [schema] if schema else scope['schemas'], scope['tables'],
                       include_system=instance_sql, flavor=server['flavor'])
    duplicates = ['%s.%s' % (r[0], r[1]) for r in catalog]
    checks.append(_verification('existing_objects', 'failed' if duplicates and existing_objects == 'refuse' else 'passed',
                                'Existing objects require an explicit drop choice (Shell also supports ignore).', objects=duplicates))
    if system_sql:
        checks.append(_verification('mysql_system_tables', 'passed' if existing_objects == 'drop' else 'failed',
                                    'This SQL backup can replace mysql system tables and accounts. Choose drop and type the separate acknowledgement.'))
    checks.append(_privileges_check(conn, [('CREATE', 'ALL', 'ALL PRIVILEGES'), ('INSERT', 'ALL', 'ALL PRIVILEGES'),
                                         ('ALTER', 'ALL', 'ALL PRIVILEGES'), ('DROP', 'ALL', 'ALL PRIVILEGES')]))
    request = dict(directory=directory, schema=schema, allow_source_restore=allow_source_restore is True,
                   existing_objects=existing_objects, threads=threads, resume=resume is True,
                   staging_directory=staging_directory)
    target = '%s:%s' % (connection.get('host', '127.0.0.1'), connection.get('port', 3306))
    if schema:
        target += '/' + schema
    from .ssh_tunnel import target_text
    through = target_text(connection)
    if through:
        # The typed confirmation names the SSH host too: 127.0.0.1:3306 there
        # is another server than 127.0.0.1:3306 here.
        target += ' via ' + through
    if shell_dump:
        progress_file = _load_progress_file(request, server)
        secret_store.check_public_path(progress_file)
        request['progress_file'] = progress_file
        progress_unsafe = os.path.islink(progress_file) or (os.path.lexists(progress_file) and resume is not True)
        checks.append(_verification('load_progress', 'failed' if progress_unsafe else 'passed',
                                    'Existing progress requires resume=True; the file is retained for cancellation recovery.'))
    commands = ([_load_expression(request)] if shell_dump else
                [tool['name'] + ' --defaults-file=<0600 file> ' +
                 ' '.join(shlex.quote(arg) for arg in _sql_load_args(request)) +
                 ' < ' + shlex.quote(os.path.join(directory, 'dump.sql'))])
    if not shell_dump:
        warnings.append(_posix_shell_command_note('restore'))
    create_database = None
    if schema and not shell_dump:
        rows = Reader(conn, TAG).rows('SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = ' + literal(schema))
        if not rows and scope['tables'] and not (sql_scan.get('create_database') or sql_scan.get('create_schema')):
            create_database = 'CREATE DATABASE ' + ident(schema)
            defaults = manifest.get('schema_defaults', {}).get(scope['schemas'][0], {})
            for key, label in (('character_set', 'character set'), ('collation', 'collation')):
                if key in defaults and (not isinstance(defaults[key], str) or
                                        re.fullmatch(r'[A-Za-z0-9_]{1,64}', defaults[key]) is None):
                    raise Refused('The dump manifest has an invalid database %s name; '
                                  'use 1 to 64 ASCII letters, digits or underscores.' % label)
            if defaults.get('character_set') and defaults.get('collation'):
                create_database += (' DEFAULT CHARACTER SET ' + ident(defaults['character_set']) +
                                    ' COLLATE ' + ident(defaults['collation']))
            else:
                warnings.append('The dump manifest has no source database character set and collation; '
                                'database %s will use the server defaults.' % schema)
            commands.insert(0, create_database if create_database.isascii() else _charset_guarded_command(TAG + create_database))
            checks.append(_verification('target_schema', 'passed',
                                        'Creates database %s first; it does not exist on this server.' % schema))
        else:
            checks.append(_verification('target_schema', 'passed',
                                        'Database %s exists on this server.' % schema if rows else
                                        'The dump creates its own database.'))
    if shell_dump and all(c['status'] != 'failed' for c in checks):
        runner = job or LifecycleJob('restore_dry_run', lambda job: None, connection)
        runner.bind_server(server)
        with tempfile.TemporaryDirectory(prefix='myflames-dry-run-') as scratch:
            dry_request = dict(request, progress_file=os.path.join(scratch, 'progress.json'))
            _invoke(runner, tool, connection, ['--py'],
                    _shell_script(runner, _load_expression(dry_request, True)), timeout=120)
        checks.append(_verification('dry_run', 'passed', 'MySQL Shell load_dump dryRun completed.'))
    plan = _plan('restore', server, connection, request, tool, target, commands, checks, warnings,
                 binding_extra={'manifest': _hash(manifest), 'create_database': create_database, 'sql_scan': sql_scan})
    plan.update(manifest=manifest, manifest_hash=_hash(manifest),
                create_database=create_database, sql_scan=sql_scan,
                remap_allowed=remap_allowed, remap_reason=remap_reason,
                required_acknowledgement=('REPLACE mysql SYSTEM TABLES ON ' + target) if system_sql else None)
    return plan


def _load_expression(request, dry_run=False):
    options = {'threads': request['threads'], 'dryRun': dry_run, 'showProgress': True, 'loadUsers': False,
               # Keep resume state beside, rather than inside, the immutable backup.
               'progressFile': request.get('progress_file', '')}
    if request['existing_objects'] != 'refuse':
        options['ignoreExistingObjects' if request['existing_objects'] == 'ignore' else 'dropExistingObjects'] = True
    if request.get('schema'):
        options['schema'] = request['schema']
    return 'util.load_dump(%s,%s)' % (_shell_literal(request['directory']), _shell_literal(options))


def _sql_load_args(request):
    # Disable automatic reconnect (opt_reconnect defaults to true in mysql
    # client/mysql.cc:176,1945-1949 and retries at :3429-3435; --batch clears
    # it at :2299, and --skip-reconnect keeps it explicit on argv).
    args = ['--local-infile=0', '--batch', '--skip-column-names', '--unbuffered', '--skip-reconnect'] + list(dbops.WRITE_CLIENT_FLAGS)
    if request.get('schema'):
        args.append('--database=' + request['schema'])
    return args


def restore_job(connection, plan, confirmed=False, typed_target=None, audit=None, safety=None,
                factory=LifecycleConnection, start=True, typed_acknowledgement=None):
    connection = copy.deepcopy(connection)
    request = copy.deepcopy(plan.get('request', {}))
    prepare_request = {k: v for k, v in request.items() if k != 'progress_file'}
    def rebuild(conn, job):
        return prepare_restore(conn, connection, tools=None, job=job, **prepare_request)
    def action(job, conn, fresh):
        manifest = fresh['manifest']
        _check_reviewed_manifest(request['directory'], fresh['manifest_hash'], job)
        if _staging_check(manifest, request['staging_directory'])['status'] != 'passed':
            raise Refused('Insufficient free space for the reviewed restore snapshot.')
        tool = fresh['tool']
        job.partial_state = 'Nothing was loaded: the client stopped before running any statement.'
        if tool['name'] == 'mysqlsh':
            job.restore_started_state = ('Part of the dump may be loaded on %s. MySQL Shell recorded its progress in %s: '
                                         'prepare the restore again with resume to continue.' %
                                         (fresh['target'], request['progress_file']))
        else:
            job.restore_started_state = ('Part of the dump may be loaded on %s (statements run in order and each one '
                                         'commits). Check the schemas before running it again.' % fresh['target'])
        if tool['name'] == 'mysqlsh':
            # Shell reads chunks lazily. Loading the original directory would
            # leave a TOCTOU window even after its preflight checksums passed.
            job.step('Copying the reviewed dump files to staging.')
            with tempfile.TemporaryDirectory(prefix='myflames-restore-', dir=request['staging_directory']) as staged:
                for record in manifest['files']:
                    destination = os.path.join(staged, *_manifest_path(record['path']))
                    os.makedirs(os.path.dirname(destination), mode=0o700, exist_ok=True)
                    with open(destination, 'xb') as output:
                        _copy_reviewed_file(request['directory'], record, output, job)
                _check_reviewed_manifest(request['directory'], fresh['manifest_hash'], job)
                staged_request = dict(request, directory=staged)
                job.step('Loading with MySQL Shell.')
                _invoke(job, tool, connection, ['--py'], _shell_script(job, _load_expression(staged_request)))
        else:
            args = _sql_load_args(request)
            # An stdin prefix prints the actual executing session id before
            # streaming the dump. No password or SQL is put in -e/argv.
            with tempfile.TemporaryFile('w+b', dir=request['staging_directory']) as sql:
                sql.write(_session_marker_statement(job).encode('utf-8'))
                record = next(r for r in manifest['files'] if r['path'] == 'dump.sql')
                job.step('Copying the reviewed dump.sql to staging.')
                _copy_reviewed_file(request['directory'], record, sql, job)
                _check_reviewed_manifest(request['directory'], fresh['manifest_hash'], job)
                sql.seek(0)
                if fresh.get('create_database'):
                    # This is the exact reviewed first command, under the same
                    # consumed token, policy checks and audit as the load. Do
                    # not select the new database until creation has succeeded.
                    job.step('Creating the reviewed target database.')
                    create_sql = TAG + fresh['create_database']
                    create_args = ['--local-infile=0', '--batch', '--skip-column-names', '--skip-reconnect'] + list(dbops.WRITE_CLIENT_FLAGS)
                    if create_sql.isascii():
                        _invoke(job, tool, connection, create_args, create_sql + ';\n')
                    else:
                        _invoke_charset_guarded_sql(job, tool, connection, create_args, create_sql)
                    job.partial_state = ('Database %s was created, but nothing was loaded into it: '
                                         'the load client stopped before running any statement.' % request['schema'])
                job.step('Loading dump.sql with %s.' % tool['name'])
                _invoke(job, tool, connection, args, input_file=sql)
        job.step('Verifying the restored objects and row counts.')
        after_server = read_server(conn, connection)
        if after_server['identity'] != fresh['server']['identity']:
            raise LifecycleError('Target identity changed during restore; verification refused.')
        verification = []
        catalog = _catalog(conn, [request['schema']] if request.get('schema') else manifest['scope']['schemas'], manifest['scope']['tables'],
                           include_system=tool['name'] != 'mysqlsh' and not manifest['scope']['schemas'],
                           flavor=after_server['flavor'])
        expected = {(request.get('schema') or r[0], r[1], r[2]) for r in manifest.get('object_catalog', [])}
        actual = {(r[0], r[1], r[2]) for r in catalog}
        verification.append(_verification('object_presence', 'passed' if expected <= actual else 'failed',
                                           'Schema/table/view presence; routines/events/triggers/users not verified.'))
        structure_only = bool(manifest.get('options', {}).get('structure_only'))
        if structure_only:
            # A structure-only dump carries no rows and recorded no counts.
            verification.append(_verification('row_count', 'not_checked',
                                               'Structure-only dump (no rows): row counts were not compared.'))
        for sample in [] if structure_only else manifest.get('samples', []):
            job.check_cancel()
            if 'count' not in sample:
                verification.append(_verification('row_count', 'not_checked', sample.get('reason', 'Source count unavailable.'),
                                                   schema=sample['schema'], table=sample['table']))
                continue
            name = ident(request.get('schema') or sample['schema']) + '.' + ident(sample['table'])
            try:
                rows = Reader(conn, TAG).rows('SELECT COUNT(*) FROM ' + name)
                count = int(rows[0][0])
                verification.append(_verification('row_count', 'passed' if count == sample['count'] else 'failed',
                                                   'Exact count versus source sample; active source data may have changed.',
                                                   schema=sample['schema'], table=sample['table'], expected=sample['count'], actual=count))
            except (ConnectorError, ValueError, IndexError) as exc:
                from .connection_groups import ProfileReadError
                if isinstance(exc, ProfileReadError):
                    raise  # The job owner must classify lost consent after loading.
                verification.append(_verification('row_count', 'not_checked', str(exc), schema=sample['schema'], table=sample['table']))
        verification.append(_verification('checksums_and_other_objects', 'not_checked',
                                           'No CHECKSUM TABLE or account/routine/event/trigger comparison was run.'))
        return {'status': 'verification_failed' if any(v['status'] == 'failed' for v in verification) else 'completed',
                'verification': verification}
    return _write_job('restore', connection, plan, rebuild, action, confirmed, typed_target, audit, safety, factory, start,
                      typed_acknowledgement=typed_acknowledgement)


def _clone_facts(conn, connection):
    server = read_server(conn, connection)
    reader = Reader(conn, TAG)
    plugins = reader.rows("SELECT PLUGIN_NAME,PLUGIN_STATUS,PLUGIN_LIBRARY FROM information_schema.PLUGINS WHERE PLUGIN_STATUS='ACTIVE'")
    collations = reader.rows('SELECT COLLATION_NAME FROM information_schema.COLLATIONS')
    try:
        effective = privileges.read_privileges(conn)
        roles = effective.get('current_roles', [])
        if server['engine'] == 'mysql' and roles:
            try:
                # Explicit expansion also works on versions where plain SHOW
                # GRANTS lists role assignments without their privileges.
                rows = reader.rows('SHOW GRANTS FOR CURRENT_USER() USING ' + ', '.join(
                    privileges.quote_account(r['name'], r.get('host', '%')) for r in roles))
                expanded = privileges.parse_grants([r[0] for r in rows if r], server['engine'], server['version'])
                if not rows:
                    expanded['checked'] = False
                effective.update(expanded)
            except ConnectorError:
                effective['checked'] = False
    except ConnectorError:
        effective = {'checked': False}
    return {'server': server, 'plugins': plugins, 'collations': [r[0] for r in collations],
            'privileges': effective}


def _quoted_clone(value):
    # CLONE's grammar requires TEXT_STRING literals, so perf_common.literal's
    # CONVERT expression is invalid here. Reject backslashes so this quote is
    # safe under either sql_mode; normal passwords with quotes remain valid.
    if not isinstance(value, str) or any(c in value for c in '\\\x00\n\r'):
        raise ValueError('CLONE text cannot contain backslashes or control line breaks.')
    return "'" + value.replace("'", "''") + "'"


def donor_endpoint(donor_connection, donor_address=None):
    """``(host, port)`` the RECIPIENT uses to reach the donor.

    *donor_address* ("host:port") is needed when the recipient sees the donor
    under another name than myflames does (containers, NAT, a proxy or a
    tunnel); by default it is the donor connection's host and port.
    """
    if donor_address in (None, ''):
        options = _options(donor_connection)
        return options['host'], options['port']
    if not isinstance(donor_address, str) or ':' not in donor_address:
        raise ValueError('Give the donor address as host:port, as the recipient reaches it.')
    host, port = donor_address.rsplit(':', 1)
    host = host[1:-1] if host.startswith('[') and host.endswith(']') else host
    if not host or len(host) > 255 or any(c.isspace() or c in '\'"\\`@\x00' for c in host):
        raise ValueError('Invalid donor host: ' + host)
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError('Donor port must be 1..65535.')
    return host, int(port)


def clone_statement(donor_connection, data_directory=None, require_ssl=True, redact=True, donor_address=None):
    """Exact CLONE syntax. Public/default rendering always redacts its password.

    redact=False is exclusively for the stdin execution path. CLONE's grammar
    does not accept general SQL expressions such as CONVERT(hex USING utf8mb4).
    """
    if not isinstance(require_ssl, bool):
        raise ValueError('require_ssl must be a boolean.')
    options = _options(donor_connection)
    user = options.get('user')
    if not user or options.get('password') is None:
        raise ValueError('CLONE donor needs a user and password.')
    host, port = donor_endpoint(donor_connection, donor_address)
    password = '[redacted]' if redact else options['password']
    statement = 'CLONE INSTANCE FROM %s@%s:%d IDENTIFIED BY %s' % (
        _quoted_clone(user), _quoted_clone(host), port, _quoted_clone(password))
    if data_directory:
        statement += ' DATA DIRECTORY = ' + _quoted_clone(data_directory)
    return TAG + statement + (' REQUIRE SSL' if require_ssl else ' REQUIRE NO SSL')


def clone_preflight(donor, recipient, donor_connection, recipient_connection, data_directory=None,
                    directory_probe=None, donor_address=None):
    """Pure facts-based CLONE matrix, also usable with recorded server facts.

    DATA DIRECTORY: the recipient server itself refuses a relative path
    (ER_WRONG_VALUE), an existing one (ER_DB_CREATE_EXISTS) and one inside its
    data directory, links resolved (ER_PATH_IN_DATADIR), before copying, and
    such a clone drops nothing. myflames checks what it can see: absolute, and
    not under @@datadir as text. directory_probe(path), when given, runs on the
    RECIPIENT host and returns {exists, realpath} for the destination and the
    datadir; without one the existence check is not_checked, never guessed
    from this machine's files. Cross-series clones are refused conservatively.
    """
    import posixpath
    source, target = donor['server'], recipient['server']
    checks = []
    def add(name, ok, text):
        checks.append(_verification(name, 'passed' if ok else 'failed', text))
    add('engine', source['engine'] == target['engine'] == 'mysql', 'MySQL only; MariaDB has no clone plugin. Use mariadb-backup on the source host.')
    sv, tv = version_tuple(source['version']), version_tuple(target['version'])
    same_series = sv[:2] == tv[:2]
    patch_ok = sv == tv or (sv[:2] == (8, 0) and min(sv, tv) >= (8, 0, 37)) or sv[:2] >= (8, 4)
    add('version', min(sv, tv) >= (8, 0, 17) and same_series and patch_ok,
        'Same major.minor required; 8.0 patches must match unless both are 8.0.37+. Cross-series clones are conservatively refused.')
    for side, facts in (('donor', donor), ('recipient', recipient)):
        add(side + '_plugin', any(str(r[0]).lower() == 'clone' and r[1] == 'ACTIVE' for r in facts['plugins']),
            'Active clone plugin required on ' + side + " (INSTALL PLUGIN clone SONAME 'mysql_clone.so').")
        operation = 'clone_donor' if side == 'donor' or data_directory else 'clone_recipient'
        needed = 'BACKUP_ADMIN' if operation == 'clone_donor' else 'CLONE_ADMIN'
        if 'privileges' in facts:
            allowed = privileges.has(facts['privileges'], needed)
        else:
            # Older recorded facts contain only plain grants: presence proves
            # permission, absence cannot prove roles lack it.
            grants = facts.get('grants', {})
            allowed = True if grants.get('checked') and needed in dbops.global_privileges(grants.get('grants', [])) else None
        checks.append(_verification(side + '_privilege', 'passed' if allowed is True else
                                    'failed' if allowed is False else 'not_checked',
                                    needed + ' required on the ' + side + ' account; effective grants are a preflight hint.'))
    svs, tvs = source['variables'], target['variables']
    for key in ('version_compile_os', 'version_compile_machine', 'character_set_server',
                'character_set_filesystem', 'collation_server', 'innodb_page_size'):
        add(key, bool(svs.get(key)) and svs.get(key) == tvs.get(key), 'Donor and recipient must match ' + key + '.')
    add('collations', bool(donor['collations']) and set(donor['collations']) <= set(recipient['collations']),
        'All donor collations must exist on recipient.')
    source_plugins = {r[0].lower() for r in donor['plugins'] if len(r) > 2 and r[2]}
    target_plugins = {r[0].lower() for r in recipient['plugins'] if len(r) > 2 and r[2]}
    add('plugins', source_plugins <= target_plugins, 'Donor dynamic plugins must already be active on recipient (conservative loadability check).')
    for side, vs in (('donor', svs), ('recipient', tvs)):
        add(side + '_packet', str(vs.get('max_allowed_packet', '')).isdigit() and int(vs['max_allowed_packet']) >= 2 * 1024 * 1024,
            'max_allowed_packet must be at least 2 MiB.')
    host, port = donor_endpoint(donor_connection, donor_address)
    endpoint = '%s:%d' % (host, port)
    valid = [p.strip() for p in (tvs.get('clone_valid_donor_list') or '').split(',')]
    add('valid_donor', endpoint in valid, 'Recipient clone_valid_donor_list must contain ' + endpoint +
        ' (the donor as the recipient reaches it); myflames never sets it.')
    add('different_server', not _same_server(source, target), 'Donor and recipient must differ.')
    if data_directory:
        absolute = data_directory.startswith('/') and '\\' not in data_directory
        add('directory_absolute', absolute, 'DATA DIRECTORY must be an absolute recipient-host path.')
        datadir_text = posixpath.normpath(tvs.get('datadir') or '/') if tvs.get('datadir') else ''
        wanted = posixpath.normpath(data_directory) if absolute else ''
        inside = bool(datadir_text and wanted) and posixpath.commonpath([wanted, datadir_text]) == datadir_text
        if absolute:
            add('directory_outside_datadir_text', not inside,
                'DATA DIRECTORY must be outside the recipient data directory (' + (tvs.get('datadir') or '?') + ').')
        checked = directory_probe(data_directory) if directory_probe and absolute else None
        if not directory_probe:
            checks.append(_verification('directory_checked', 'not_checked',
                                        'myflames cannot see the recipient host files. The server refuses an existing '
                                        'directory or one inside its data directory (links resolved) before copying.'))
        else:
            datadir_facts = directory_probe(tvs.get('datadir', '')) if absolute else None
            add('directory_checked', bool(checked) and isinstance(checked.get('exists'), bool) and bool(checked.get('realpath')),
                'The recipient-host filesystem probe must answer.')
            if checked:
                real = checked.get('realpath', '')
                datadir = posixpath.normpath((datadir_facts or {}).get('realpath', ''))
                datadir_exists = (datadir_facts or {}).get('exists') is True
                outside = datadir_exists and bool(real.startswith('/') and datadir.startswith('/')) and posixpath.commonpath([real, datadir]) != datadir
                add('directory_absent', checked.get('exists') is False, 'Destination directory must not exist.')
                add('directory_outside_datadir', outside, 'Destination must resolve outside recipient datadir, including symlinks.')
    return checks


def _clone_expect(donor_connection, recipient_connection, require_ssl=True, donor_address=None):
    """Credential-free pair displayed by the confirmation and bound to the plan."""
    def endpoint(connection):
        return {'endpoint': '%s:%s' % (connection.get('host', '127.0.0.1'), connection.get('port', 3306)),
                'connection_key': dbops.connection_identity(connection),
                'type': connection.get('type', 'production'), 'read_only': connection.get('read_only') is True}
    host, port = donor_endpoint(donor_connection, donor_address)
    return {'donor': endpoint(donor_connection), 'recipient': endpoint(recipient_connection),
            'donor_address': '%s:%d' % (host, port), 'require_ssl': require_ssl is not False}


_TLS_REQUIRED_MODES = ('REQUIRED', 'VERIFY_CA', 'VERIFY_IDENTITY')


def require_clone_recipient_tls(donor_connection, recipient_connection, saved=False):
    """Protect the donor password on its separate client-to-recipient hop.

    Known saved credentials always require TLS. A saved profile or a donor
    requiring TLS also rejects explicit downgrades and unprotected remote
    recipients. Legacy implicit loopback connections remain accepted when
    no saved credential is being released.
    """
    recipient_mode = recipient_connection.get('ssl_mode')
    if recipient_mode in _TLS_REQUIRED_MODES:
        return
    if saved or donor_connection.get('_saved_password') is True:
        raise Refused('A saved donor password requires TLS on the recipient connection. '
                      'Choose REQUIRED, VERIFY_CA or VERIFY_IDENTITY for the recipient.')
    sensitive = (donor_connection.get('profile_id') or
                 donor_connection.get('ssl_mode') in _TLS_REQUIRED_MODES)
    host = recipient_connection.get('host') or '127.0.0.1'
    loopback = host.lower() in ('127.0.0.1', '::1', 'localhost')
    if sensitive and (recipient_mode in ('DISABLED', 'PREFERRED') or not loopback):
        raise Refused('The recipient connection must use TLS (REQUIRED, VERIFY_CA or VERIFY_IDENTITY) '
                      'to receive the donor password.')


def refuse_clone_through_ssh(donor_connection, recipient_connection):
    """CLONE INSTANCE is server to server: the recipient connects to the donor
    over its own network, never through this computer's SSH tunnel. Refuse a
    donor or recipient connection through SSH (Refused), before anything is
    read or sent."""
    from .ssh_tunnel import target_text
    donor = target_text(donor_connection or {})
    if donor:
        raise Refused('The donor is reached through SSH host %s. CLONE INSTANCE runs between the two servers: the '
                      'recipient connects to the donor over its own network, never through this computer\'s SSH '
                      'tunnel, so myflames cannot check which server it would copy. Choose a donor connection '
                      'without SSH (the donor as the recipient reaches it), or copy the data with dump and '
                      'restore.' % donor)
    recipient = target_text(recipient_connection or {})
    if recipient:
        raise Refused('The recipient is reached through SSH host %s. CLONE INSTANCE runs on the recipient, which '
                      'connects to the donor over its own network, so the donor address read here may not be the '
                      'one it reaches. Run the clone from a recipient connection without SSH, or copy the data '
                      'with dump and restore.' % recipient)


def prepare_clone(donor_conn, recipient_conn, donor_connection, recipient_connection, data_directory=None,
                  require_ssl=True, directory_probe=None, tools=None, donor_address=None, job=None):
    refuse_clone_through_ssh(donor_connection, recipient_connection)
    if donor_connection.get('ssl_mode') in ('REQUIRED', 'VERIFY_CA', 'VERIFY_IDENTITY') and require_ssl is False:
        raise Refused('The donor requires TLS; clone must use REQUIRE SSL.')
    require_clone_recipient_tls(donor_connection, recipient_connection)
    donor, recipient = _clone_facts(donor_conn, donor_connection), _clone_facts(recipient_conn, recipient_connection)
    # Validate secret too, but never place it in a plan or its binding.
    clone_statement(donor_connection, data_directory, require_ssl, redact=False, donor_address=donor_address)
    checks = clone_preflight(donor, recipient, donor_connection, recipient_connection, data_directory,
                             directory_probe, donor_address)
    host, port = donor_endpoint(donor_connection, donor_address)
    request = {'data_directory': data_directory, 'require_ssl': require_ssl,
               'saved_donor_password': donor_connection.get('_saved_password') is True,
               'donor_key': dbops.connection_identity(donor_connection),
               'donor_address': '%s:%d' % (host, port)}
    target = '%s:%s' % (recipient_connection.get('host', '127.0.0.1'), recipient_connection.get('port', 3306))
    if data_directory:
        target += ':' + data_directory
    warnings = ['CLONE transfers physical data. A recipient may need manual recovery after cancellation.']
    if not data_directory:
        warnings.append('IN-PLACE CLONE DROPS ALL RECIPIENT USER DATA AND RESTARTS THE SERVER. '
                        'Without a restart supervisor the recipient can shut down and require a manual start. This cannot be undone.')
        warnings.append("After it, the recipient has the donor's accounts and passwords (the mysql schema is cloned): "
                        'connect to it with an account from the donor.')
    tools = detect_tools(server=recipient['server'], job=job) if tools is None else tools
    tool = _load_tool(tools, 'mysql')
    expect = _clone_expect(donor_connection, recipient_connection, require_ssl, donor_address)
    plan = _plan('clone', recipient['server'], recipient_connection, request, tool, target,
                 [_charset_guarded_command(clone_statement(donor_connection, data_directory, require_ssl, donor_address=donor_address))],
                 checks, warnings, binding_extra={'donor_identity': donor['server']['identity'], 'expect': expect})
    plan['donor'] = donor['server']
    plan['expect'] = expect
    return plan


def clone_progress(conn):
    reader = Reader(conn, TAG)
    return {'schema_version': 'clone-progress-1.0',
            'progress': reader.rows('SELECT STAGE,STATE,ESTIMATE,DATA,NETWORK,DATA_SPEED FROM performance_schema.clone_progress'),
            'status': reader.rows('SELECT STATE,ERROR_NO,ERROR_MESSAGE,BINLOG_FILE,BINLOG_POSITION,GTID_EXECUTED,'
                                  'BEGIN_TIME,SOURCE,DESTINATION FROM performance_schema.clone_status')}


#: How long an in-place clone waits for the recipient to come back after its
#: restart (a supervisor such as systemd or mysqld_safe restarts it).
RESTART_WAIT = 180
#: Seconds between attempts to reach a restarting recipient.
RESTART_POLL = 2


def _restart_expected(exc):
    """After an in-place clone the server restarts: the client sees 3707
    (ER_RESTART_SERVER_FAILED, no supervisor: the server shuts down) or loses
    the connection (2013) while a supervisor restarts it."""
    text = str(exc)
    return dbops.error_code(text) in (3707, 2013) or 'Lost connection' in text or 'server has gone away' in text


def clone_job(donor_connection, recipient_connection, plan, confirmed=False, typed_target=None,
              audit=None, safety=None, factory=LifecycleConnection, directory_probe=None, start=True, poll_interval=1,
              restart_wait=RESTART_WAIT):
    if isinstance(poll_interval, bool) or not isinstance(poll_interval, (int, float)) or not 0.1 <= poll_interval <= 60:
        raise ValueError('Clone poll interval must be 0.1..60 seconds.')
    refuse_clone_through_ssh(donor_connection, recipient_connection)
    donor_connection, recipient_connection = copy.deepcopy(donor_connection), copy.deepcopy(recipient_connection)
    request = copy.deepcopy(plan.get('request', {}))
    donor_address = request.get('donor_address')
    def rebuild(conn, job):
        require_clone_recipient_tls(donor_connection, recipient_connection,
                                    saved=request.get('saved_donor_password') is True)
        with _connect(factory, donor_connection) as donor:
            return prepare_clone(_BoundedConnection(donor, job), conn, donor_connection, recipient_connection,
                                 request.get('data_directory'), request.get('require_ssl', True), directory_probe,
                                 tools=None, donor_address=donor_address, job=job)
    def action(job, conn, fresh):
        require_clone_recipient_tls(donor_connection, recipient_connection,
                                    saved=request.get('saved_donor_password') is True)
        tool = fresh['tool']
        if request.get('data_directory'):
            job.partial_state = ('A partial copy may remain in %s on the recipient host. Remove it before trying '
                                 'again: the server refuses an existing directory.' % request['data_directory'])
        else:
            job.partial_state = ('The recipient may already have dropped its user data. Check it, and restart it if '
                                 'it is down, before using it or cloning again.')
        stop = threading.Event()
        monitor_refusals = []
        def monitor():
            from .connection_groups import ProfileReadError, ProfileStoreUnavailable
            stage = None
            while not stop.wait(poll_interval):
                try:
                    with _connect(factory, recipient_connection) as control:
                        if hasattr(control, 'query_timeout'):
                            control.query_timeout = 3
                        if hasattr(control, 'connect_timeout'):
                            control.connect_timeout = 3
                        progress = clone_progress(control)
                except ProfileStoreUnavailable:
                    # The saved connections could not be read for this poll
                    # (B25): no login was made, and consent was not lost, so
                    # the next poll asks again.
                    continue
                except ProfileReadError as exc:
                    # A thread exception cannot finish the owner's audit. Keep
                    # this refusal even if a later verification login succeeds.
                    monitor_refusals.append(exc)
                    return
                except ConnectorError:
                    continue  # A supervised in-place clone can restart the server.
                current = _clone_stage(progress)
                with job.lock:
                    job.detail = progress
                    if current and current[2] is not None:
                        job.progress = current[2]
                if current and current[:2] != stage:
                    stage = current[:2]
                    job.emit('Clone stage %s: %s' % stage, 'clone_progress')
        # clone_status keeps the previous clone's row until a new one starts:
        # bind the row read afterwards to this clone by its BEGIN_TIME.
        started = Reader(conn, TAG).rows('SELECT NOW(3)')
        started = started[0][0] if started and started[0] else ''
        thread = threading.Thread(target=monitor, daemon=True)
        thread.start()
        restarted = False
        client_error = None
        try:
            marker_stmt = _session_marker_statement(job)
            clone_sql = clone_statement(donor_connection, request.get('data_directory'), request.get('require_ssl', True),
                                        redact=False, donor_address=donor_address)
            clone_args = (['--local-infile=0', '--batch', '--skip-column-names', '--unbuffered', '--skip-reconnect']
                          + list(dbops.WRITE_CLIENT_FLAGS))
            try:
                _invoke_charset_guarded_sql(job, tool, recipient_connection, clone_args, clone_sql,
                                            prefix_sql=marker_stmt)
            except Exception as exc:
                if (not isinstance(exc, LifecycleError) or request.get('data_directory') or
                        job.cancelled.is_set() or not _restart_expected(exc)):
                    client_error = exc
                else:
                    restarted = True
                    job.emit('The recipient is restarting after the clone (%s). Waiting up to %d s for it to come back.'
                             % ('no supervisor: it shut down' if dbops.error_code(str(exc)) == 3707 else 'connection closed',
                                restart_wait))
        finally:
            stop.set()
            thread.join()
        if monitor_refusals:
            from .connection_groups import ProfileReadError
            if not job.tool_started and isinstance(client_error, (Refused, ProfileReadError)):
                # The client's own guard proves this clone was never spawned.
                # Preserve its refusal and any existing outcome metadata.
                raise client_error
            message = str(monitor_refusals[0])
            if client_error is not None:
                message = str(client_error) + ' ' + message
            if restarted:
                message += (' The recipient was restarting after the clone; myflames could not log in again '
                            'to verify it.')
            refusal = ProfileReadError(message)
            # The client and monitor are independent: a monitor's refusal
            # cannot prove that the clone client did not send its statement.
            refusal.guarded_unknown = True
            refusal.restarted, refusal.needs_restart = restarted, restarted
            if client_error is not None:
                refusal.server_error_code = getattr(client_error, 'server_error_code', dbops.error_code(str(client_error)))
                refusal.marker_seen = getattr(client_error, 'marker_seen', False)
            raise refusal
        if client_error is not None:
            raise client_error
        verification = []
        after, back_error = None, ''
        deadline = time.monotonic() + (restart_wait if restarted else 0)
        while True:
            try:
                after = clone_progress(conn)
                break
            except ConnectorError as exc:
                back_error = str(exc)
                if time.monotonic() >= deadline or dbops.error_code(back_error) == 1045:
                    break
                job.cancelled.wait(RESTART_POLL)
                job.check_cancel()
        if after is None:
            if dbops.error_code(back_error) == 1045:
                reason = ("The recipient answers but refuses the recipient account: after an in-place clone it has the "
                          "donor's accounts. Connect with an account from the donor and check "
                          'performance_schema.clone_status.')
            elif restarted:
                reason = ('The recipient did not come back within %d s. Without a supervisor it shut down after the '
                          'clone: start it by hand to finish, then check performance_schema.clone_status. %s'
                          % (restart_wait, back_error))
            else:
                reason = 'Recipient unavailable after the clone: ' + back_error
            verification.append(_verification('clone_status', 'not_checked', reason))
            return {'status': 'needs_restart' if restarted and dbops.error_code(back_error) != 1045 else 'needs_verification',
                    'restarted': restarted, 'verification': verification}
        statuses = after['status']
        row = statuses[0] if statuses else []
        complete = len(row) > 1 and row[0] == 'Completed' and str(row[1]) == '0'
        destination = request.get('data_directory') or 'LOCAL INSTANCE'
        # BEGIN_TIME, SOURCE and DESTINATION (8.0.17+) tie the row to this clone.
        ours = len(row) < 9 or ((not started or str(row[6] or '') >= started)
                                and str(row[7] or '') == donor_address
                                and str(row[8] or '').rstrip('/') == destination.rstrip('/'))
        verification.append(_verification('clone_status', 'passed' if complete and ours else 'failed',
                                          'Recipient performance_schema.clone_status after the clone' +
                                          ('' if ours else ': the row is from another clone (begin time, source '
                                                           'or destination differ)') + '.',
                                          after=_safe(after, job.passwords)))
        donor_gtid = fresh['donor']['variables'].get('gtid_executed')
        recipient_gtid = row[5] if len(row) > 5 else ''
        same = bool(donor_gtid) and _gtid_text(donor_gtid) == _gtid_text(recipient_gtid)
        if request.get('data_directory') and not recipient_gtid:
            reason = ('A DATA DIRECTORY clone records no GTID_EXECUTED in clone_status; a server started on the '
                      'copy has the cloned set.')
        else:
            reason = ('Donor gtid_executed at preflight against the clone_status GTID_EXECUTED; donor commits '
                      'during the clone make them differ.')
        verification.append(_verification('gtid', 'passed' if same else 'not_checked', reason,
                                          donor=donor_gtid or '', recipient=recipient_gtid or ''))
        status = ('verification_failed' if any(v['status'] == 'failed' for v in verification) else 'completed')
        return {'status': status, 'restarted': restarted, 'verification': verification}
    return _write_job('clone', recipient_connection, plan, rebuild, action, confirmed, typed_target,
                      audit, safety, factory, start, passwords=(donor_connection.get('password'),))


def _clone_stage(progress):
    """(stage, state, percent of all stage estimates) from clone_progress
    rows (STAGE, STATE, ESTIMATE, DATA, ...), or None. The percent is absent
    until the server reports an estimate."""
    rows = [r for r in (progress or {}).get('progress') or [] if len(r) >= 4]
    if not rows:
        return None
    current = next((r for r in rows if r[1] == 'In Progress'), None) or rows[-1]
    try:
        estimate = sum(int(r[2] or 0) for r in rows)
        done = sum(min(int(r[3] or 0), int(r[2] or 0)) for r in rows)
    except (TypeError, ValueError):
        estimate, done = 0, 0
    percent = round(100.0 * done / estimate, 1) if estimate > 0 else None
    return current[0], current[1], percent


def _gtid_text(value):
    """GTID sets compare as text after removing the line breaks and spaces
    the server inserts between UUID groups."""
    return re.sub(r'\s+', '', str(value or '')).lower()


class LifecycleJobs(object):
    """The workspace server's lifecycle jobs (dump, restore, clone).

    At most two run at once and never two on the same target; finished jobs
    are kept for an hour (at most 20) so a page can read the result after a
    reload. When the server stops, shutdown() stops every external tool first
    (before any slower cleanup) and close() then finishes the jobs.
    *tool_groups_file* is the supervisor's record of tool process groups (see
    ToolGroups).
    """
    KEEP, RUNNING, AGE = 20, 2, 3600

    def __init__(self, tool_groups_file=None):
        self.jobs = collections.OrderedDict()
        self.targets = {}
        self.lock = threading.Lock()
        self.closed = False
        self.groups = ToolGroups(tool_groups_file)
        #: Unregistered preflight runners (MySQL Shell dryRun, upgrade check).
        self.runners = set()
        self._kill_threads = []

    def add(self, job, target):
        with self.lock:
            if self.closed:
                raise ValueError('Lifecycle jobs are shutting down; no new operation was started.')
            active = [key for key, item in self.jobs.items() if item.state in ('queued', 'running')]
            if len(active) >= self.RUNNING:
                raise ValueError('Two lifecycle operations are running. Wait for one or cancel it first.')
            resources = getattr(job, 'resources', None) or {'target:' + target}
            if any(self.targets.get(key, set()) & resources for key in active):
                raise ValueError('An operation on %s is already running.' % target)
            finished = [key for key in self.jobs if key not in active]
            for key in finished:
                if len(self.jobs) < self.KEEP and time.monotonic() - self.jobs[key].created < self.AGE:
                    break
                del self.jobs[key]
                self.targets.pop(key, None)
            self.jobs[job.id] = job
            self.targets[job.id] = resources
            job.groups = self.groups
            job.start()
        return job.snapshot()

    def active_operations(self):
        """The operations (dump, restore, clone) queued or running now, oldest
        first: quitting stops them, so Restart to update names them first."""
        with self.lock:
            return [item.operation for item in self.jobs.values() if item.state in ('queued', 'running')]

    @contextlib.contextmanager
    def runner(self, operation, connection):
        """A LifecycleJob for a request's preflight tools, stopped by shutdown()."""
        job = LifecycleJob(operation, lambda job: None, connection)
        job.groups = self.groups
        with self.lock:
            if self.closed:
                raise ValueError('Lifecycle jobs are shutting down; nothing was started.')
            self.runners.add(job)
        try:
            yield job
        finally:
            with self.lock:
                self.runners.discard(job)

    def get(self, key):
        with self.lock:
            job = self.jobs.get(key) if isinstance(key, str) else None
        if job is None:
            raise ValueError('Operation not found. It may have expired.')
        return job

    def shutdown(self, term_wait=1.0, kill_wait=1.0, join_wait=1.5):
        """Stop every owned tool now; the first step when the workspace closes.

        Refuses new jobs, cancels every running job and preflight runner, and
        starts KILL QUERY for each job-owned session on its own thread (the id
        is read before the tool stops), so a slow server cannot delay the
        local termination. Every tool process group gets SIGTERM, then SIGKILL
        after *term_wait* seconds. Jobs then have *join_wait* seconds to
        finish their audit record: cancelled with outcome unknown once
        anything was sent, as for a user's cancel. Bounded; returns the
        process groups still alive.
        """
        with self.lock:
            self.closed = True
            jobs = [job for job in self.jobs.values()
                    if job.state in ('queued', 'running') or (job.thread is not None and job.thread.is_alive())]
            jobs.extend(self.runners)
        sessions = []
        for job in jobs:
            # The flag and the session in one hold of the job's lock, as
            # cancel() does: a marker read after it gets its KILL QUERY from
            # the marker handler, one read before it is in the session here.
            with job.lock:
                job._shutting_down = True
                job.cancelled.set()
                job._kills_idle.notify_all()
                sessions.append((job,) + job._session())
        # No tool starts from here on; one being started is listed first.
        self.groups.close_spawning()
        for job, connection_id, session in sessions:
            if connection_id:
                thread = threading.Thread(target=job._kill_query, args=(connection_id, session),
                                          name='lifecycle-kill-query', daemon=True)
                thread.start()
                self._kill_threads.append(thread)
        alive = self.groups.terminate(term_wait, kill_wait)
        deadline = time.monotonic() + join_wait
        for job in jobs:
            if job.thread is not None:
                job.thread.join(max(0.0, deadline - time.monotonic()))
        return alive

    def close(self):
        self.shutdown()
        with self.lock:
            jobs = list(self.jobs.values())
        for job in jobs:
            if job.state in ('queued', 'running'):
                job.cancel()
        for job in jobs:
            job.close()
        for thread in self._kill_threads:
            thread.join(6)
        self.groups.terminate()
        self.groups.close()
