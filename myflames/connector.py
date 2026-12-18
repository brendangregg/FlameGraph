"""
Live MySQL / MariaDB connector used by the myflames CLI when the user passes
connection flags (``-h``, ``-P``, ``-u``, ``-p``, ``--ssl-*``, ``-D``).

Design notes
------------
The project rule is "stdlib only" — Python has no stdlib MySQL driver. Rather
than reimplementing the wire protocol, this module shells out to the real
``mysql`` or ``mariadb`` CLI binary the user already has on their PATH. This
has three concrete benefits:

1. Authentication plugins (``mysql_native_password``, ``caching_sha2_password``,
   ``auth_gssapi``, etc.) are handled by the real client — we never touch
   handshake code.
2. TLS / SSL verification (``--ssl-mode=VERIFY_IDENTITY``, ``--ssl-ca``, client
   certs) works exactly as it does when the user runs ``mysql`` by hand.
3. Zero third-party dependencies.

Secrets handling
----------------
Passwords MUST NOT appear on argv (visible in ``ps``) or in environment
variables inherited by children. Instead we write a ``--defaults-file``
to a mode-0600 temp file, point the client at it, and unlink it afterwards
(even on exceptions). The same file carries ``ssl-*`` options so there is a
single source of truth.
"""
from contextlib import contextmanager
import collections
import errno
import ntpath
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from .server_info import detect_flavor, duckdb_facet_from, duckdb_route, product_identity
from .text_format import _TERMINAL_CONTROLS, terminal_text

# Bound both pipes independently: stderr can be large even for a tiny result.
MAX_STDOUT_BYTES = 64 * 1024 * 1024
MAX_STDERR_BYTES = 1024 * 1024
# One shared budget for reaping the killed client and joining its pipe workers.
PROCESS_CLEANUP_TIMEOUT = 1.0

# Keep client byte encoding independent of the locale. SET NAMES also fixes
# MariaDB 10.11's server-default fallback when a MySQL client negotiates an
# unknown utf8mb4 collation. Apply it on every connection: the server engine
# is not known at first connect, and a binary named mysql may be either client.
# The init command returns no result set and runs before stdin is consumed,
# preserving batch output and the editor's DELIMITER/marker line numbering.
CLIENT_CHARSET_FLAGS = ("--default-character-set=utf8mb4",
                        "--init-command=SET NAMES utf8mb4")



# Client configuration must come only from the reviewed connection. In
# particular, login files are loaded separately even with --defaults-file.
_CLIENT_ENV = ("PATH", "SYSTEMROOT", "WINDIR", "LANG", "LC_ALL", "LC_CTYPE",
               "TZ", "TMPDIR", "TEMP", "TMP")

# The desktop app names the folder of the MySQL client it bundles (mysql and
# mysqldump, apps/desktop/backend.cjs), which it also appends to PATH last.
BUNDLED_CLIENT_ENV = "MYFLAMES_BUNDLED_CLIENT_DIR"


def bundled_client_dir():
    """The desktop app's bundled client folder, or None (an absolute path only)."""
    value = os.environ.get(BUNDLED_CLIENT_ENV) or ""
    return value if os.path.isabs(value) else None


def _same_dir(a, b):
    """Whether two spellings name one folder: by file identity when both exist
    (case-insensitive volumes, junctions), else by their resolved paths."""
    try:
        return os.path.samefile(a, b)
    except (OSError, ValueError):
        pass
    try:
        return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))
    except (OSError, ValueError):
        return False


def installed_search_path(bundled):
    """PATH without the bundled folder under any spelling (a trailing
    separator, another case, a symlink or junction), for finding installed
    clients first."""
    return os.pathsep.join(entry for entry in (os.environ.get("PATH") or "").split(os.pathsep)
                           if entry and not _same_dir(entry, bundled))


def bundled_program(bundled, name):
    """The bundled *name* (mysql, mysqldump) as an absolute file, or None.

    Built directly, never searched: shutil.which would split a folder whose
    name holds the PATH separator, and on Windows would also look in the
    current directory first.
    """
    candidate = os.path.join(bundled, name + (".exe" if os.name == "nt" else ""))
    if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
        return candidate
    return None


@contextmanager
def client_environment():
    """Keep a private, empty home alive for the entire client invocation."""
    with tempfile.TemporaryDirectory(prefix="myflames-client-") as home:
        env = {key: os.environ[key] for key in _CLIENT_ENV if key in os.environ}
        env.update(HOME=home, USERPROFILE=home,
                   MYSQL_TEST_LOGIN_FILE=os.path.join(home, "no-login-file"))
        yield env


def _option_value(value):
    """Encode one MySQL option-file string, including Windows path separators."""
    value = str(value)
    if "\0" in value:
        raise ValueError("An option-file value cannot contain NUL.")
    value = value.replace("\\", "\\\\").replace('"', '\\"')
    for char, escape in (("\n", "\\n"), ("\r", "\\r"), ("\t", "\\t"), ("\b", "\\b")):
        value = value.replace(char, escape)
    return '"' + value + '"'


def _client_text(data):
    """Decode client stdout.

    On Windows, MySQL's client writes stdout in text mode (every LF becomes
    CRLF), while MariaDB 10.9.2+ sets stdout to binary mode (MDEV-27142, so
    structural newlines are bare LF and any CRLF comes from the data). Undo
    text-mode translation on Windows only when the text contains no bare LF
    (a text-mode client never writes one; a binary-mode client's output has
    bare LF line ends, such as after the XML declaration). On other systems
    a CRLF can only come from the data itself, so it is kept.
    """
    text = (data or b"").decode("utf-8", errors="replace")
    if os.name == "nt" and "\r\n" in text and text.count("\n") == text.count("\r\n"):
        return text.replace("\r\n", "\n")
    return text


def _run_bounded(argv, timeout, input=None, env=None, tail_timeout=None, on_tail_start=None,
                 stdout_limit=None, stderr_limit=None, kill_tree=False, on_output=None,
                 idle_timeout=None, on_spawn=None, tool_groups=None):
    """Drain both pipes concurrently on POSIX and Windows with fixed byte caps.

    A separate stdin writer prevents a large script from blocking output
    drainage. On timeout, overflow or interruption, kill and reap the client
    and join pipe workers within a shared cleanup deadline. A read-only
    caller may give (raw marker row, seconds) to start a separate tail budget
    once that complete row arrives. That mode retains stdout on timeout.
    Its optional on_tail_start callback runs once in the stdout reader at
    that boundary, before waiting for the tail; it must not block.
    Probes opt into a private process group so descendants holding a pipe
    cannot extend the deadline after the original process exits.
    An optional idle budget resets on any stdout/stderr bytes, independently
    of the overall deadline, and retains both bounded pipes on timeout.
    on_spawn runs immediately after Popen succeeds, before stdin is sent;
    callers can distinguish setup failures from uncertain process outcomes.
    tool_groups registers the private process group with desktop shutdown
    before stdin is sent, and refuses new work once shutdown starts.
    Both options are opt-in: existing callers keep their deadline semantics.
    """
    from . import read_cancel
    read_cancel.check()
    stdout_limit = MAX_STDOUT_BYTES if stdout_limit is None else stdout_limit
    stderr_limit = MAX_STDERR_BYTES if stderr_limit is None else stderr_limit
    tail_marker = (re.compile(rb'(?:^|\n)' + re.escape(tail_timeout[0].encode('ascii')) + rb'\r?\n')
                   if tail_timeout is not None else None)
    deadline = time.monotonic() + timeout
    process_options = {}
    kill_tree = kill_tree or tool_groups is not None
    if kill_tree:
        if os.name == 'nt':
            process_options['creationflags'] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            process_options['start_new_session'] = True
    read_cancel.check()

    def spawn():
        return subprocess.Popen(argv, stdin=subprocess.PIPE if input is not None else None,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, bufsize=0,
                                **process_options)

    # POSIX lists private process groups. Windows desktop shutdown owns the
    # backend's entire task tree; its ToolGroups must not contain POSIX ids.
    registered_groups = tool_groups if os.name == 'posix' else None
    if tool_groups is not None and tool_groups.closed:
        raise ConnectorError("The workspace is closing; the client was not started.")
    proc, recorded = registered_groups.start(spawn) if registered_groups is not None else (spawn(), True)
    changed = threading.Event()
    failed = []
    buffers = [bytearray(), bytearray()]
    workers = []
    pipe_workers = {}
    tail_deadline = []
    timed_out = None
    interrupted = None
    # One slot per reader avoids an older concurrent timestamp replacing a
    # newer one. Count bytes, not lines or display callbacks: Shell can emit
    # carriage returns, partial lines or stderr-only progress.
    last_output = [time.monotonic()] * 2 if idle_timeout is not None else None

    def drain(pipe, index, limit, label):
        try:
            try:
                while True:
                    chunk = pipe.read(min(65536, limit - len(buffers[index]) + 1))
                    if not chunk:
                        break
                    if last_output is not None:
                        last_output[index] = time.monotonic()
                    if len(buffers[index]) + len(chunk) > limit:
                        failed.append(ConnectorError("Lost connection to the MySQL client: %s response exceeds "
                                                     "the %d-byte limit; "
                                                     "the client was stopped and the outcome is unknown."
                                                     % (label, limit)))
                        break
                    old_size = len(buffers[index])
                    buffers[index].extend(chunk)
                    if on_output is not None:
                        # The callback must be bounded and nonblocking. It sees
                        # bytes before decoding so callers can retain split UTF-8.
                        try:
                            on_output(label, chunk)
                        except Exception:
                            pass  # Display failure must never interrupt a write.
                    if index == 0 and tail_marker is not None and not tail_deadline:
                        # Include a split marker, but never rescan a large result.
                        start = max(0, old_size - len(tail_timeout[0]) - 3)
                        if tail_marker.search(buffers[0], start):
                            tail_deadline.append(time.monotonic() + tail_timeout[1])
                            if on_tail_start is not None:
                                on_tail_start()
                            changed.set()
            finally:
                # A failed close leaves client observation incomplete too.
                pipe.close()
        except OSError:
            failed.append(ConnectorError("Lost connection to the MySQL client while reading; "
                                         "the outcome is unknown."))
        except BaseException:
            # A dead reader cannot prove that the client's output is complete,
            # even when the client itself has already exited successfully.
            failed.append(ConnectorError("Lost connection to the MySQL client while reading; "
                                         "the client output was not read completely and "
                                         "the outcome is unknown."))
        finally:
            changed.set()

    def send():
        early_exit = False
        try:
            try:
                # FileIO.write can be short (notably on Windows).
                data = memoryview(input)
                while data:
                    written = proc.stdin.write(data[:65536])
                    if not written:
                        raise BrokenPipeError()
                    data = data[written:]
            except BrokenPipeError:
                # The return code/stderr explains an early client exit.
                early_exit = True
            finally:
                try:
                    proc.stdin.close()
                except BrokenPipeError:
                    # A close-only failure cannot establish an early exit.
                    if not early_exit:
                        raise
        except BaseException:
            failed.append(ConnectorError("Lost connection to the MySQL client while sending SQL; "
                                         "the outcome is unknown."))
        finally:
            changed.set()

    try:
        if not recorded:
            # No input has been sent. The finally block kills and reaps the
            # unlisted child, so a failed registry write cannot strand it.
            raise ConnectorError("Could not record the client process group; nothing was sent.")
        if on_spawn is not None:
            on_spawn()
        for args in ((proc.stdout, 0, stdout_limit, "stdout"),
                     (proc.stderr, 1, stderr_limit, "stderr")):
            worker = threading.Thread(target=drain, args=args, daemon=True)
            worker.start()
            workers.append(worker)
            pipe_workers[args[0]] = worker
        if input is not None:
            worker = threading.Thread(target=send, daemon=True)
            worker.start()
            workers.append(worker)
            pipe_workers[proc.stdin] = worker
        while True:
            changed.clear()
            read_cancel.check()
            if tool_groups is not None and tool_groups.closed:
                interrupted = ConnectorError("The workspace is closing; client observation was interrupted "
                                             "and the outcome is unknown.")
                interrupted.workspace_shutdown = True
                raise interrupted
            if failed:
                raise failed[0]
            now = time.monotonic()
            remaining = (tail_deadline[0] if tail_deadline else deadline) - now
            if remaining <= 0:
                raise subprocess.TimeoutExpired(argv, tail_timeout[1] if tail_deadline else timeout)
            if last_output is not None:
                idle_remaining = max(last_output) + idle_timeout - now
                if idle_remaining <= 0:
                    exc = subprocess.TimeoutExpired(argv, idle_timeout)
                    exc.idle_timeout = idle_timeout
                    raise exc
                remaining = min(remaining, idle_remaining)
            if not any(worker.is_alive() for worker in workers):
                if last_output is None:
                    proc.wait(timeout=remaining)
                    break
                # A client can close both pipes and keep running. Continue
                # checking both budgets instead of blocking in wait().
                if proc.poll() is not None:
                    break
            changed.wait(min(remaining, 0.05))
        if failed:
            # A reader or sender can fail after the last loop check and then
            # finish; incomplete client I/O is never a normal completion.
            raise failed[0]
        result = subprocess.CompletedProcess(argv, proc.returncode, bytes(buffers[0]), bytes(buffers[1]))
        return result
    except subprocess.TimeoutExpired as exc:
        timed_out = exc
        raise
    finally:
        if kill_tree:
            # Kill even when the leader exited: its descendants can still
            # hold stdout/stderr open and keep the pipe workers blocked.
            if os.name == 'nt':
                command = [ntpath.join(os.environ.get('SYSTEMROOT', r'C:\Windows'),
                                       'System32', 'taskkill.exe'),
                           '/PID', str(proc.pid), '/T', '/F']
                try:
                    subprocess.run(command, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   timeout=1, env=env)
                except (OSError, subprocess.TimeoutExpired):
                    pass  # Still kill/reap the direct child below.
            else:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass  # The group may be gone or not yet signalable on macOS.
                except OSError as exc:
                    if exc.errno not in (errno.EPERM, errno.ESRCH):
                        raise
                # A failed group kill must still reach the direct-child kill,
                # reap and pipe-worker joins below.
        if proc.poll() is None:
            proc.kill()
        cleanup_deadline = time.monotonic() + PROCESS_CLEANUP_TIMEOUT
        try:
            proc.wait(timeout=max(0.0, cleanup_deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            pass  # A killed child can still be stuck in an OS operation.
        for worker in workers:
            worker.join(timeout=max(0.0, cleanup_deadline - time.monotonic()))
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            worker = pipe_workers.get(pipe)
            # Closing a buffered stream while another thread holds its lock
            # can block too. Each worker closes its own pipe when it exits.
            if pipe is not None and (worker is None or not worker.is_alive()):
                pipe.close()
        if timed_out is not None and tail_timeout is not None:
            # Preserve only the bounded output captured before cleanup ends.
            timed_out.output = bytes(buffers[0])
        if timed_out is not None and idle_timeout is not None:
            timed_out.output = bytes(buffers[0])
            timed_out.stderr = bytes(buffers[1])
        if interrupted is not None:
            interrupted.output = bytes(buffers[0])
            interrupted.stderr = bytes(buffers[1])
        if registered_groups is not None:
            # Keep the group published until its descendants are gone, even
            # when the leader exited before a pipe-holding child did.
            registered_groups.settle(proc.pid, wait=max(0.0, cleanup_deadline - time.monotonic()))

#: A statement error the client prints in batch mode: "ERROR 1146 (42S02) at line 3: ...".
_STATEMENT_ERROR = re.compile(r"^ERROR \d+(?: \([^)]*\))? at line \d+", re.M)

#: With an expired password, the batch-mode client exits 1 with empty stderr
#: and prints only this hint on stdout (client/mysql.cc), never the server
#: diagnostic. Map it to the server's ER_MUST_CHANGE_PASSWORD_LOGIN text
#: (mysql-server share/messages_to_clients.txt:7059) so callers matching
#: error 1862 see the message they expect.
_EXPIRED_PASSWORD_HINT = ("Please use --connect-expired-password option or invoke "
                          "mysql in interactive mode.")
EXPIRED_PASSWORD_MESSAGE = ("ERROR 1862 (HY000): Your password has expired. To log in "
                            "you must change it using a client that supports expired passwords.")


class ConnectorError(RuntimeError):
    """Raised when the CLI binary returns a non-zero exit code or malformed
    output. Read errors preserve stderr for connection diagnostics; write
    errors redact credentials before exposing the client's message."""


class ClientMissingError(ConnectorError):
    """A missing or unusable application client selection can be corrected."""

    code = "client-missing"
    MESSAGE = "myflames could not find the MySQL or MariaDB command-line client (mysql or mariadb)."

    def __init__(self, message=None):
        super().__init__(self.MESSAGE if message is None else message)


def client_missing_error(exc):
    """Find the typed cause through redaction/prefix wrappers, without text matching.

    An unrelated cleanup failure must not inherit a missing-client diagnosis:
    only myflames' wrapper types (ConnectorError, ValueError) pass on their
    context, suppressed or not, because they suppress it only to redact.
    """
    pending, seen = [exc], set()
    while pending:
        current = pending.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, ClientMissingError):
            return current
        if isinstance(current, BaseException):
            if current.__cause__ is not None:
                pending.append(current.__cause__)
            elif isinstance(current, (ConnectorError, ValueError)) and current.__context__ is not None:
                # myflames' own wrappers re-raise with "from None" to keep
                # secrets out of tracebacks (ui._lifecycle_reraise, _redact),
                # not to change the cause; other types never inherit it.
                pending.append(current.__context__)
    return None


_CLIENT_CHOICES = {'mysql': None, 'mariadb': None}
_CLIENT_CHOICES_LOCK = threading.RLock()
_CLIENT_CHOICES_GENERATION = 0
# Selection metadata only, never credentials or transport. New connections
# refresh inventory after five seconds even when PATH has not changed (for
# example, after installing another client in an existing search directory).
_CLIENT_RESOLUTIONS = collections.OrderedDict()
_CLIENT_RESOLUTION_SECONDS = 5.0
_CONTACT_LOCK = threading.Lock()
_CONTACT_FLIGHTS = {}


def set_client_choices(choices):
    """Publish per-engine choices; existing connections follow the generation."""
    global _CLIENT_CHOICES, _CLIENT_CHOICES_GENERATION
    values = {engine: (choices or {}).get(engine) for engine in ('mysql', 'mariadb')}
    with _CLIENT_CHOICES_LOCK:
        if values != _CLIENT_CHOICES:
            _CLIENT_CHOICES = values
            _CLIENT_CHOICES_GENERATION += 1
            _CLIENT_RESOLUTIONS.clear()


def client_choices():
    """Return an independent copy of both engine choices."""
    with _CLIENT_CHOICES_LOCK:
        return dict(_CLIENT_CHOICES)


class ClientAuthPluginError(ClientMissingError):
    """The selected client cannot load the account's authentication plugin."""

    code = 'client-auth-plugin'


def _auth_plugin_error(stderr, binary, used=None, stdout=None):
    """Recognize a connection-phase diagnostic, never output from executed SQL."""
    if stdout or _STATEMENT_ERROR.search(stderr):
        return None
    # An echoed SQL packet means authentication already completed. Its text
    # can contain both fake ERROR lines and fake closing separators, so no
    # diagnostic after an echo can safely authorize replaying the statements.
    diagnostic = stderr.replace('\r\n', '\n')
    if re.search(r'^--------------(?:\n|\Z)', diagnostic, re.M):
        return None
    first = re.search(r'^ERROR[^\r\n]*', diagnostic, re.M)
    # Connector/C errmsg.h: CR_AUTH_PLUGIN_CANNOT_LOAD is 2059. MariaDB
    # words this as "Plugin <name> could not be loaded: <reason>".
    match = (re.match(r"ERROR 2059 \(HY000\): (?:Authentication plugin '([A-Za-z0-9_]+)' cannot be loaded(?:$|:|\.)"
                      r"|Plugin ([A-Za-z0-9_]+) could not be loaded:)",
                      first.group()) if first else None)
    if match is None:
        return None
    plugin = match.group(1) or match.group(2)
    used = used or {}
    return ClientAuthPluginError(
        '%s %s (%s) cannot sign in to this server: the account uses the %s plugin, '
        'which these client tools do not include. Choose client tools that include it '
        'in Settings > Client tools.' % (used.get('program') or os.path.basename(binary),
                                       used.get('version') or 'unknown version',
                                       used.get('origin_label') or 'Explicit client', plugin))


def _client_auth_error(stderr, binary, used=None, stdout=None):
    """Describe even the unprobed fast-path client, only after a 2059 failure."""
    if _auth_plugin_error(stderr, binary, used, stdout=stdout) is None:
        return None
    if used and os.path.realpath(used['path']) != os.path.realpath(binary):
        used = None
    if used is None:
        from . import client_tools
        found = client_tools.discover_choices(client_choices(), names=client_tools.QUERY_DISCOVERY_NAMES)
        used = next((client_tools._use(g, 'client', name, 'unknown_server')
                     for g in found['installations'] for name, program in g['programs'].items()
                     if name in ('mysql', 'mariadb') and
                     os.path.realpath(program['path']) == os.path.realpath(binary)), None)
    return _auth_plugin_error(stderr, binary, used, stdout=stdout)


_MACOS_ADMIN_GID = 80
MAX_SHELL_TRUST_ENTRIES = 40000
_SHELL_TRUST_CACHE = collections.OrderedDict()
_SHELL_TRUST_LOCK = threading.Lock()
_SHELL_TRUST_CACHE_SECONDS = 5.0
# Tests substitute a private tree; never change the machine's global config.
MYSQLSH_SYSTEM_CONFIG_DIR = '/etc/mysql'
# Fixed at import so tests that stand in a Windows-shaped os module keep
# logical paths; extended_path and logical_path take nt= to force a form.
_NT_HOST = os.name == 'nt'
_EXTENDED_PREFIX = '\\\\?\\'
_EXTENDED_UNC_PREFIX = '\\\\?\\UNC\\'


def extended_path(path, nt=None):
    """Spell a path the way an OS call inside a MySQL Shell tree must get it.

    Windows refuses most paths of 260 or more characters unless the machine
    sets LongPathsEnabled; an installed Shell holds files up to about 310
    characters deep under a Microsoft Store copy's tools folder. On Windows
    this returns the extended-length form (\\\\?\\C:\\... or
    \\\\?\\UNC\\server\\share\\...), which this process may use up to 32,767
    characters. abspath first applies the normalization Windows applies to an
    ordinary path, so both spellings name the same file. Elsewhere, and for a
    path that is already extended, the path is returned unchanged.

    Only OS calls get this form. Guards, comparisons (commonpath refuses to
    mix the two forms), messages, records and returned values keep the
    logical path. nt=None means this host.
    """
    if nt is None:
        nt = _NT_HOST
    path = os.fspath(path)
    if not nt or not isinstance(path, str) or path.startswith((_EXTENDED_PREFIX, '\\\\.\\')):
        return path
    full = ntpath.normpath(ntpath.abspath(path))
    if full.startswith((_EXTENDED_PREFIX, '\\\\.\\')):
        return full  # Already a device path (CON becomes \\.\CON); keep it.
    if full.startswith('\\\\'):
        return _EXTENDED_UNC_PREFIX + full[2:]
    if not re.match(r'[A-Za-z]:\\', full):
        return path  # Not a full local path: leave it to fail as it would.
    return _EXTENDED_PREFIX + full


def logical_path(path, nt=None):
    """Undo extended_path for a comparison: \\\\?\\C:\\x is C:\\x, \\\\?\\UNC\\s\\x is \\\\s\\x.

    Any other extended form (a volume GUID path) stays as it is, so the
    callers' "must be local" checks still refuse it.
    """
    if nt is None:
        nt = _NT_HOST
    if not nt or not isinstance(path, str):
        return path
    if path.startswith(_EXTENDED_UNC_PREFIX):
        return '\\\\' + path[len(_EXTENDED_UNC_PREFIX):]
    if re.match(r'\\\\\?\\[A-Za-z]:(?:\\|$)', path):
        return path[len(_EXTENDED_PREFIX):]
    return path


def _private_group(gid, _read=None):
    """Return whether gid is the current user's Linux user-private group."""
    limit = 4 * 1024 * 1024
    try:
        egid = os.getegid()
        euid = os.geteuid()
        if not isinstance(gid, int) or isinstance(gid, bool) or gid != egid:
            return False
        import pwd
        username = pwd.getpwuid(euid).pw_name
    except (ImportError, KeyError, OSError, AttributeError, OverflowError, TypeError, ValueError):
        return False
    if not isinstance(username, str) or not username:
        return False

    def read_bounded(path):
        with open(path, 'rb') as handle:
            raw = handle.read(limit + 1)
        if len(raw) > limit:
            raise ValueError('System user or group file exceeds 4 MiB.')
        return raw.decode('utf-8')

    def load(path):
        data = (_read or read_bounded)(path)
        if isinstance(data, bytes):
            if len(data) > limit:
                raise ValueError('System user or group file exceeds 4 MiB.')
            text = data.decode('utf-8')
        elif isinstance(data, str):
            if len(data) > limit or len(data.encode('utf-8')) > limit:
                raise ValueError('System user or group file exceeds 4 MiB.')
            text = data
        else:
            raise TypeError('System user or group reader must return str or bytes.')
        if '\0' in text:
            raise ValueError('System user or group file contains a NUL byte.')
        return text

    try:
        group_text = load('/etc/group')
        passwd_text = load('/etc/passwd')
    except (OSError, UnicodeError, ValueError, TypeError):
        return False

    found_group = False
    for line in group_text.split('\n'):
        if not line or line.startswith('#'):
            continue
        if line.startswith(('+', '-')):
            return False
        fields = line.split(':')
        if len(fields) != 4:
            return False
        group_name, _pw, gid_text, members_text = fields
        if not re.fullmatch(r'[0-9]{1,10}', gid_text):
            return False
        if int(gid_text) != gid:
            continue
        if not group_name or group_name != username:
            return False
        if members_text not in ('', username):
            return False
        found_group = True
    if not found_group:
        return False

    found_user = False
    for line in passwd_text.split('\n'):
        if not line or line.startswith('#'):
            continue
        if line.startswith(('+', '-')):
            return False
        fields = line.split(':')
        if len(fields) != 7:
            return False
        pw_name, _pw_pass, uid_text, gid_text, _gecos, _home, _shell = fields
        if not (re.fullmatch(r'[0-9]{1,10}', uid_text) and re.fullmatch(r'[0-9]{1,10}', gid_text)):
            return False
        if int(gid_text) != gid:
            continue
        if found_user or not pw_name or pw_name != username or int(uid_text) != euid:
            return False
        found_user = True
    return found_user


_MAX_SYMLINK_HOPS = 40
_NO_ACL_ERRNOS = frozenset(
    code for code in (
        getattr(errno, 'ENODATA', None),
        getattr(errno, 'ENOTSUP', None),
        getattr(errno, 'EOPNOTSUPP', None),
    ) if code is not None
)


def _has_no_acl(path, getxattr):
    """Return whether a Linux element carries no POSIX or NFSv4 ACL."""
    if getxattr is None:
        return False
    for attr in ('system.posix_acl_access', 'system.nfs4_acl'):
        try:
            getxattr(path, attr, follow_symlinks=False)
        except OSError as exc:
            if exc.errno not in _NO_ACL_ERRNOS:
                return False
        else:
            return False
    return True


def _split_posix_components(value):
    """Split a POSIX path into components, preserving trailing directory checks."""
    parts = value.split('/')
    if value != '/' and value.endswith('/'):
        parts.append('.')
    return parts


def _check_client_trust(path, _lstat=None, _read=None, _readlink=None, _getxattr=None):
    """Refuse chosen clients whose file or containing folders are untrusted."""
    message = "The database client or a folder above it can be changed by other users."
    if os.name == 'nt':
        # Do not even resolve a UNC/device path: that can contact a server.
        def local_path(value):
            return not value.replace('/', '\\').startswith('\\\\')

        if (not local_path(path) or
                ntpath.basename(path).lower() not in ('mysql.exe', 'mariadb.exe', 'mysqldump.exe',
                                                       'mariadb-dump.exe', 'mariadb-backup.exe',
                                                       'mariadb-upgrade.exe', 'mysqlpump.exe', 'mysqlsh.exe')):
            raise ValueError("Choose a local client named mysql.exe or mariadb.exe.")
        resolved = os.path.realpath(path)
        if not local_path(resolved):
            raise ValueError("Choose a local client named mysql.exe or mariadb.exe.")
        resolved = ntpath.normcase(ntpath.normpath(resolved))
        # This location restriction is a minimum Windows trust check. An
        # ACL check via ctypes is a later improvement, not a version check.
        # The desktop app runs the backend with an isolated USERPROFILE and
        # names the real one in MYFLAMES_USER_PROFILE.
        for key in ('ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432',
                    'LOCALAPPDATA', 'MYFLAMES_USER_PROFILE', 'USERPROFILE'):
            root = os.environ.get(key)
            if not root or not ntpath.isabs(root) or not local_path(root):
                continue
            root = os.path.realpath(root)
            if not local_path(root):
                continue
            root = ntpath.normcase(ntpath.normpath(root))
            try:
                if ntpath.commonpath((root, resolved)) == root:
                    return
            except ValueError:
                continue  # Different drive letters cannot share a root.
        raise ValueError("Choose a database client in Program Files or your user profile.")

    if isinstance(path, os.PathLike):
        path = os.fspath(path)
    if not isinstance(path, str) or not path:
        raise ValueError("The database client must be an existing regular file.")

    euid = os.geteuid()
    lstat = _lstat or os.lstat
    readlink = _readlink or os.readlink
    checked = {}
    private_groups = {}
    hops = 0

    def check_element(element):
        if element in checked:
            return checked[element]
        info = lstat(element)
        if info.st_uid not in (0, euid):
            raise ValueError(message)
        # Symlink modes do not govern replacement; their owner and parent do.
        if not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022:
            # macOS: the admin group (gid 80) can already act as root, and
            # Homebrew (/opt/homebrew/bin) and /Applications give it write
            # access; any write for others is still refused.
            admin_only = (sys.platform == 'darwin' and info.st_gid == _MACOS_ADMIN_GID and
                          not info.st_mode & 0o002)
            root_sticky = (stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and
                           info.st_mode & stat.S_ISVTX)
            if not admin_only and not root_sticky:
                private_only = False
                if sys.platform.startswith('linux') and not info.st_mode & 0o002:
                    gid = info.st_gid
                    if gid not in private_groups:
                        private_groups[gid] = (_private_group(gid) if _read is None
                                               else _private_group(gid, _read=_read))
                    if private_groups[gid]:
                        getxattr = _getxattr if _getxattr is not None else getattr(os, 'getxattr', None)
                        private_only = _has_no_acl(element, getxattr)
                if not private_only:
                    raise ValueError(message)
        if not stat.S_ISLNK(info.st_mode):
            checked[element] = info
        return info

    try:
        pending = collections.deque()
        if not path.startswith('/'):
            pending.extend(os.getcwd().split('/'))
        pending.extend(_split_posix_components(path))

        current = '/'
        current_info = check_element(current)

        while pending:
            part = pending.popleft()
            if not part or part == '.':
                if part == '.' and not stat.S_ISDIR(current_info.st_mode):
                    raise ValueError("The database client must be an existing regular file."
                                     if hops == 0 else message)
                continue
            if not stat.S_ISDIR(current_info.st_mode):
                raise ValueError("The database client must be an existing regular file."
                                 if hops == 0 else message)
            if part == '..':
                current = current.rsplit('/', 1)[0] or '/'
                current_info = check_element(current)
                continue
            candidate = ('/' + part) if current == '/' else (current + '/' + part)
            info = check_element(candidate)
            if stat.S_ISLNK(info.st_mode):
                hops += 1
                if hops > _MAX_SYMLINK_HOPS:
                    raise ValueError(message)
                target = readlink(candidate)
                if not isinstance(target, str) or not target or '\0' in target:
                    raise ValueError(message)
                if target.startswith('/'):
                    current = '/'
                    current_info = check_element(current)
                pending.extendleft(reversed(_split_posix_components(target)))
            else:
                current = candidate
                current_info = info
    except (FileNotFoundError, NotADirectoryError) as exc:
        if hops == 0:
            raise ValueError("The database client must be an existing regular file.") from exc
        raise ValueError(message) from exc
    except OSError as exc:
        raise ValueError(message) from exc


def checked_program(path, realpath=None, bundled=False):
    """Check both spellings immediately before use; execute the resolved file.

    Only the actual app bundle is exempt, never a chosen installation merely
    passed as an extra discovery folder. Keep the pinned target checked too.
    """
    if os.name == 'nt' and path.replace('/', '\\').startswith('\\\\'):
        raise ClientMissingError('Choose a local client named mysql.exe or mariadb.exe.')
    real = os.path.realpath(path)
    bundle = bundled_client_dir()
    exempt = bool(bundled and bundle and _same_dir(os.path.dirname(real), bundle))
    try:
        if not exempt:
            _check_client_trust(path)
            _check_client_trust(real)
            if realpath is not None:
                _check_client_trust(realpath)
        if realpath is not None and os.path.normcase(real) != os.path.normcase(os.path.realpath(realpath)):
            raise ValueError('The database client target changed.')
        if not os.path.isfile(real) or not os.access(real, os.X_OK):
            raise ValueError('The database client is not executable.')
    except (OSError, ValueError) as exc:
        raise ClientMissingError(str(exc)) from exc
    return real


def _check_shell_tree_trust(real):
    """Check Shell's startup code and libraries, including linked subtrees.

    The executable's ancestors alone do not protect Shell's rc scripts,
    plugins, Python packages or authentication libraries. Bound every lstat
    in this additional check, including the ancestors of symlink targets.
    """
    message = 'MySQL Shell or a folder it loads can be changed by other users.'
    remaining = [MAX_SHELL_TRUST_ENTRIES]

    # Paths stay logical in this walk; only the OS calls get extended_path,
    # because a Store copy's Shell holds files past the Windows path limit.
    def lstat(path):
        if remaining[0] <= 0:
            raise ValueError('MySQL Shell has too many files to check safely (limit %d).' %
                             MAX_SHELL_TRUST_ENTRIES)
        remaining[0] -= 1
        return os.lstat(extended_path(path))

    def resolve(path):
        # realpath keeps the prefix it was given. Drop it only when the logical
        # spelling names the same path again: Windows strips trailing periods
        # and spaces from an ordinary path, so a final path ending in "foo."
        # would otherwise be read as its twin "foo". A path that does not
        # round-trip keeps its prefix, and the "must be local" check refuses it.
        final = os.path.realpath(extended_path(path))
        logical = logical_path(final)
        if logical != final and (ntpath.normcase(extended_path(logical, nt=True)) !=
                                 ntpath.normcase(final)):
            return final
        return logical

    def trailing_alias(name):
        # Windows drops trailing periods and spaces from an ordinary path, so
        # an entry "foo." (creatable only through \\?\) would be checked as
        # its twin "foo". POSIX names are literal.
        if os.name == 'nt' and name.endswith(('.', ' ')):
            raise ValueError('A MySQL Shell file name ends in a period or a space, '
                             'which Windows cannot check safely.')

    windows_root = None
    if os.name == 'nt':
        normalized = ntpath.normcase(ntpath.normpath(real))
        for key in ('ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432',
                    'LOCALAPPDATA', 'MYFLAMES_USER_PROFILE', 'USERPROFILE'):
            root = os.environ.get(key)
            if (not root or not ntpath.isabs(root) or root.replace('/', '\\').startswith('\\\\')):
                continue
            root = os.path.realpath(root)
            if root.replace('/', '\\').startswith('\\\\'):
                continue
            root = ntpath.normcase(ntpath.normpath(root))
            try:
                if ntpath.commonpath((root, normalized)) == root:
                    windows_root = root
                    break
            except ValueError:
                pass
        if windows_root is None:
            raise ValueError('Choose MySQL Shell in Program Files or your user profile.')

    def check_node(path, optional=False):
        try:
            info = lstat(path)
        except FileNotFoundError:
            if optional:
                return None
            raise
        if os.name == 'nt':
            # A junction or reparse point must stay in the executable's own
            # allowed root, even if another allowed root would accept it.
            if path.replace('/', '\\').startswith('\\\\'):
                raise ValueError('MySQL Shell folders must be local.')
            # Compare the logical form: \\?\UNC\ still reads as \\server.
            resolved = resolve(path)
            if resolved.replace('/', '\\').startswith('\\\\'):
                raise ValueError('MySQL Shell folders must be local.')
            resolved = ntpath.normcase(ntpath.normpath(resolved))
            try:
                inside = ntpath.commonpath((windows_root, resolved)) == windows_root
            except ValueError:
                inside = False
            if not inside:
                raise ValueError('A MySQL Shell folder resolves outside its trusted installation root.')
        else:
            if info.st_uid not in (0, os.geteuid()):
                raise ValueError(message)
            if stat.S_ISLNK(info.st_mode):
                target = resolve(path)
                _check_client_trust(target, _lstat=lstat)
                # Sticky directories are allowed only as ancestors, never
                # as a directory from which Shell itself loads code.
                target_info = lstat(target)
                admin_only = (sys.platform == 'darwin' and target_info.st_gid == _MACOS_ADMIN_GID and
                              not target_info.st_mode & 0o002)
                if target_info.st_mode & 0o022 and not admin_only:
                    raise ValueError(message)
            elif info.st_mode & 0o022:
                admin_only = (sys.platform == 'darwin' and info.st_gid == _MACOS_ADMIN_GID and
                              not info.st_mode & 0o002)
                if not admin_only:
                    raise ValueError(message)
        return info

    def walk(path):
        first = check_node(path, optional=True)
        pending = [(path, first)]
        while pending:
            current, info = pending.pop()
            if info is None:
                continue
            # DirEntry.is_symlink misses Windows junctions. Resolve both kinds
            # of link, validate the target, and walk it, including at the root.
            if stat.S_ISLNK(info.st_mode) or (getattr(info, 'st_file_attributes', 0) or 0) & 0x400:
                current = resolve(current)
                info = check_node(current)
            if not stat.S_ISDIR(info.st_mode):
                continue
            identity = os.path.normcase(resolve(current))
            if identity in visited:
                continue  # Safe sibling cycles and shared targets are walked once.
            visited.add(identity)
            # An extended scandir root gives extended entry.path values on
            # Windows; build each child from the logical folder instead.
            with os.scandir(extended_path(current)) as entries:
                for entry in entries:
                    trailing_alias(entry.name)
                    path = os.path.join(current, entry.name)
                    child = check_node(path)
                    if (stat.S_ISDIR(child.st_mode) or stat.S_ISLNK(child.st_mode) or
                            (getattr(child, 'st_file_attributes', 0) or 0) & 0x400):
                        pending.append((path, child))

    visited = set()
    bin_dir = os.path.dirname(real)
    prefix = os.path.dirname(bin_dir) if os.path.basename(bin_dir).lower() == 'bin' else None
    try:
        # macOS also executes credential-store helpers beside mysqlsh.
        # Windows loads DLLs (including Python) and bin/sasl2 modules here.
        walk(bin_dir)
        for suffix in ('js', 'py'):
            check_node(os.path.join(bin_dir, 'mysqlshrc.' + suffix), optional=True)
        if prefix:
            check_node(prefix)
            for name in ('share', 'lib', 'libexec'):
                check_node(os.path.join(prefix, name), optional=True)
            for relative in (('share', 'mysqlsh'), ('lib', 'mysqlsh'),
                             ('lib', 'mysql'), ('libexec', 'mysqlsh')):
                walk(os.path.join(prefix, *relative))
            lib = os.path.join(prefix, 'lib')
            if os.name == 'nt' and os.path.isdir(extended_path(lib)):
                with os.scandir(extended_path(lib)) as entries:
                    for entry in entries:
                        trailing_alias(entry.name)
                        if entry.name.lower().startswith('python'):
                            walk(os.path.join(lib, entry.name))
        if os.name != 'nt':
            check_node(MYSQLSH_SYSTEM_CONFIG_DIR, optional=True)
            config = os.path.join(MYSQLSH_SYSTEM_CONFIG_DIR, 'mysqlsh')
            check_node(config, optional=True)
            for suffix in ('js', 'py'):
                check_node(os.path.join(config, 'mysqlshrc.' + suffix), optional=True)
    except OSError as exc:
        raise ValueError('MySQL Shell startup files could not be checked safely.') from exc


def _shell_trust_cache_key(real):
    """Cheap invalidation for discovery only. Execution always walks afresh.

    A prefix mtime cannot detect chmod of a descendant. Keep cached inventory
    brief, also fingerprint startup roots, and never use it to authorize exec.
    """
    bin_dir = os.path.dirname(real)
    prefix = os.path.dirname(bin_dir) if os.path.basename(bin_dir).lower() == 'bin' else bin_dir
    paths = [prefix, bin_dir, os.path.join(prefix, 'share'), os.path.join(prefix, 'lib'),
             os.path.join(prefix, 'libexec'), os.path.join(prefix, 'share', 'mysqlsh'),
             os.path.join(prefix, 'lib', 'mysqlsh'), os.path.join(prefix, 'lib', 'mysql'),
             os.path.join(prefix, 'libexec', 'mysqlsh')]
    if os.name != 'nt':
        paths.extend([MYSQLSH_SYSTEM_CONFIG_DIR, os.path.join(MYSQLSH_SYSTEM_CONFIG_DIR, 'mysqlsh')])
    signature = []
    for current in paths:
        try:
            info = os.stat(current)
        except FileNotFoundError:
            signature.append(None)
            continue
        signature.append((os.path.realpath(current), info.st_dev, info.st_ino,
                          info.st_mtime, info.st_ctime, info.st_mode, info.st_uid, info.st_gid))
    return (real, tuple(signature), tuple(os.environ.get(key) for key in (
        'ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'LOCALAPPDATA',
        'MYFLAMES_USER_PROFILE', 'USERPROFILE')))


def checked_shell_program(path, realpath=None, cache=False):
    """Check every Shell, with an optional short cache for read-only inventory.

    Every execution caller uses the default fresh walk. Version probes also
    recheck immediately before spawning, even after cached discovery.
    """
    real = checked_program(path, realpath, bundled=False)
    try:
        key = _shell_trust_cache_key(real) if cache else None
        if key is not None:
            with _SHELL_TRUST_LOCK:
                checked_at = _SHELL_TRUST_CACHE.get(key)
                if checked_at is not None and time.monotonic() - checked_at < _SHELL_TRUST_CACHE_SECONDS:
                    _SHELL_TRUST_CACHE.move_to_end(key)
                    return real
        _check_shell_tree_trust(real)
        if key is not None and _shell_trust_cache_key(real) == key:
            with _SHELL_TRUST_LOCK:
                _SHELL_TRUST_CACHE[key] = time.monotonic()
                _SHELL_TRUST_CACHE.move_to_end(key)
                while len(_SHELL_TRUST_CACHE) > 64:
                    _SHELL_TRUST_CACHE.popitem(last=False)
    except OSError as exc:
        with _SHELL_TRUST_LOCK:
            for previous in list(_SHELL_TRUST_CACHE):
                if previous[0] == real:
                    del _SHELL_TRUST_CACHE[previous]
        raise ClientMissingError('MySQL Shell startup files could not be checked safely.') from exc
    except ValueError as exc:
        with _SHELL_TRUST_LOCK:
            for previous in list(_SHELL_TRUST_CACHE):
                if previous[0] == real:
                    del _SHELL_TRUST_CACHE[previous]
        raise ClientMissingError(str(exc)) from exc
    return real


def client_tls_options(options, engine, public_key=False):
    """Shared option-file TLS mapping for connectors, editor, CSV and tools.

    MariaDB include/sslopt-longopts.h:22-39,59-62; MySQL
    client/include/sslopt-longopts.h:28 and
    client/include/caching_sha2_passwordopt-longopts.h:42.
    """
    lines = []
    mode = options.get('ssl_mode')
    if engine == 'mariadb' and mode:
        mode = mode.upper()
        if mode == 'DISABLED':
            lines.append('skip-ssl')
        elif mode in ('REQUIRED', 'VERIFY_CA', 'VERIFY_IDENTITY'):
            lines.append('ssl')
            if mode.startswith('VERIFY'):
                lines.append('ssl-verify-server-cert')
        elif mode != 'PREFERRED':
            raise ValueError('Invalid TLS mode.')
    elif mode:
        lines.append('ssl-mode=' + _option_value(mode))
    for key in ('ssl_ca', 'ssl_cert', 'ssl_key', 'ssl_cipher'):
        if options.get(key):
            lines.append(key.replace('_', '-') + '=' + _option_value(options[key]))
    if public_key and engine != 'mariadb' and (mode or '').upper() != 'DISABLED':
        lines.append('get-server-public-key=ON')
    return lines


#: MariaDB clients, and MySQL clients before 8.0.28, read one option-file
#: line into a fixed 4,096-byte buffer (mariadb-server mysys/my_default.c:602,
#: :670): a longer line is split, and the rest is parsed as another option,
#: which the client names in its "unknown option" error. Keep encoded lines
#: under 4,000 bytes so no password tail is ever parsed or printed. MySQL
#: 8.0.28 and later grows the line buffer (mysql-server
#: mysys/my_default.cc:1279-1315) and has no practical limit.
OPTION_LINE_BYTES = 4000


def option_line_bytes_limit(engine, version_tuple):
    """The option-file line budget for this client family, or None without one."""
    if engine == 'mariadb':
        return OPTION_LINE_BYTES
    if engine == 'mysql' and (version_tuple is None or tuple(version_tuple) < (8, 0, 28)):
        # An unprobed MySQL-family client gets the safe budget too: when the
        # version check cannot run, the client cannot run either.
        return OPTION_LINE_BYTES
    return None


def check_option_lines(content, engine, version_tuple):
    """Refuse, before any file exists, a defaults file a client would split.

    *version_tuple* may be a callable: the client's version is looked up only
    when a line is over the budget, so ordinary calls never probe the client.
    """
    sizes = [len(line.encode('utf-8')) for line in content.splitlines()]
    if not sizes or max(sizes) <= OPTION_LINE_BYTES:
        return
    if callable(version_tuple):
        version_tuple = version_tuple()
    limit = option_line_bytes_limit(engine, version_tuple)
    if limit is None:
        return
    for size in sizes:
        if size > limit:
            raise ConnectorError(
                "This client reads at most %d bytes per option-file line (every MariaDB "
                "client, and MySQL clients before 8.0.28); one of this connection's option "
                "lines is %d bytes, and the client would split it and print the tail of the "
                "password in its error. Use a shorter password or a MySQL 8.0.28+ client; "
                "nothing was written." % (limit, size))


def probe_client(path, check_trust=True, chosen=None):
    """Validate one absolute client path and return its bounded version banner.

    *check_trust* False is reserved for the app bundle. Installed programs
    always pass the trust check before probing. *chosen* is the path the person chose when *path* is its
    resolved file: the name rule applies to that choice (a ``mysql`` link to
    ``mysql-8.4`` is valid), and the resolved file is the one probed."""
    if (not isinstance(path, str) or not path or len(path) > 4096 or
            any(c in path for c in '\0\r\n') or not os.path.isabs(path)):
        raise ValueError("Choose an absolute path to the database client.")
    name = os.path.basename(chosen or path)
    if (name.lower() if os.name == 'nt' else name) not in ('mysql', 'mariadb', 'mysql.exe', 'mariadb.exe'):
        raise ValueError("Choose a client named mysql, mariadb, mysql.exe or mariadb.exe.")
    if check_trust:
        _check_client_trust(path)
    if not os.path.isfile(path):
        raise ValueError("The database client must be an existing regular file.")
    try:
        with client_environment() as env:
            result = _run_bounded([path, '--no-defaults', '--version'], timeout=5, input=b'', env=env,
                                  stdout_limit=16384, stderr_limit=16384, kill_tree=True)
    except subprocess.TimeoutExpired:
        raise ValueError("The database client version check timed out after 5 seconds.") from None
    except (OSError, ConnectorError):
        raise ValueError("Could not run the database client version check.") from None
    version = (result.stdout + b'\n' + result.stderr).decode('utf-8', 'replace').strip()
    if result.returncode != 0:
        raise ValueError("The database client version check exited unsuccessfully.")
    if re.search(r'\b(?:mysql|mariadb)\b', version, re.I) is None:
        raise ValueError("The database client version output must name MySQL or MariaDB.")
    return {'path': path, 'name': name, 'version': version[:4096]}


class PartialReadError(ConnectorError):
    """A read batch failed; its caller must validate any completed prefix.

    Output is deliberately absent from the error message and never accepted
    as a successful reading by the ordinary connector methods.
    """

    def __init__(self, message, stdout):
        super().__init__(message)
        self.stdout = stdout


def _server_read_error(stderr):
    """Recognize a server diagnostic, excluding client error numbers.

    MariaDB can echo the complete packet before its closing separator.
    Only the first diagnostic after that echo determines the error kind.
    """
    boundary = stderr.rfind("\n--------------\n")
    diagnostic = stderr[boundary + len("\n--------------\n"):] if boundary >= 0 else stderr
    error = re.search(r"^ERROR\s+(\d+)\b", diagnostic, re.M)
    return error is not None and not 2000 <= int(error.group(1)) <= 2999


def _unsupported_identity_read(exc):
    """Only an unsupported identity statement can become an endpoint fact.

    MySQL share/messages_to_clients.txt: ER_PARSE_ERROR (1064),
    ER_NO_SUCH_TABLE (1146), ER_UNKNOWN_SYSTEM_VARIABLE (1193),
    ER_NOT_SUPPORTED_YET (1235). ProxySQL Admin uses 1045 for SQLite
    refusals with its own prefix (proxysql.py's _NO_SUCH_TABLE comment),
    excluding "Access denied" diagnostics.
    Ordinary access denial, session state and transient failures say nothing
    about this endpoint's support for @@version/@@version_comment.
    """
    message = re.sub(r'\Amysql client exited -?\d+:[ \t]*', '', str(exc), count=1)
    diagnostic = re.search(r'^ERROR[^\r\n]*', message, re.M)
    if diagnostic is None:
        return False
    match = re.match(r'ERROR\s+(\d+)(?:\s+\([^)]*\))?\s+at line \d+:\s*(.*)\Z',
                     diagnostic.group())
    if match is None:
        return False
    detail = match.group(2)
    if 'access denied' in detail.lower():
        return False
    code = int(match.group(1))
    return (code in (1064, 1146, 1193, 1235) or
            (code == 1045 and detail.startswith('ProxySQL Admin Error:')))


class _InvocationDefaults(str):
    """Keep an option file paired with the client whose engine it describes."""
    def __new__(cls, path, binary, client_engine=None, used=None):
        value = str.__new__(cls, path)
        value.binary = binary
        value.client_engine = client_engine
        value.client_use = dict(used) if used is not None else None
        return value


_NON_BATCH_RUN_FLAGS = frozenset({
    "--xml", "-X", "--html", "-H", "--table", "-t", "--vertical", "-E", "--column-names",
})


def _run_flags_strip_safe(extra_flags):
    """True when mysql/mariadb stdout is plain batch lines safe for stripping a
    private post-guard SELECT '<marker>' acknowledgement."""
    for flag in extra_flags or ():
        if flag in _NON_BATCH_RUN_FLAGS or flag.startswith(("--xml=", "--html=", "--table=", "--vertical=")):
            return False
    return True


def _packet_has_charset_guard(body):
    """True when a single COM_QUERY packet body is ASCII or already executes
    our ASCII @@SESSION.character_set_client guard before any non-ASCII SQL."""
    if not body or body.isascii():
        return True
    from . import dbops
    lines = body.replace("\r\n", "\n").split("\n")
    idx = next((i for i, line in enumerate(lines) if line.strip()), None)
    if idx is not None and all(line.isascii() for line in lines[:idx]):
        first_line = lines[idx]
        if dbops.CHARSET_CLIENT_CLAUSE in first_line and re.match(
                r"^(?:/\*myflames:[^*\r\n]*\*/ )?SET @myflames_target = \(SELECT 1 FROM ", first_line):
            clause_end = first_line.find(");", first_line.find(dbops.CHARSET_CLIENT_CLAUSE))
            if clause_end != -1 and first_line[:clause_end + 2].isascii():
                return True
    guard_stmt = dbops.charset_session_guard()[0]
    guard_pos = body.find(guard_stmt)
    marker_pos = body.find("SELECT 'myflames_evidence_")
    if 0 <= guard_pos < marker_pos and body[:marker_pos].isascii():
        return True
    return False


def _parse_delimiter_script(sql):
    """Parse a DELIMITER script into directives and COM_QUERY packets, or
    return None when packet boundaries are malformed or ambiguous."""
    if not sql:
        return []
    from . import dbops
    lines = sql.split("\n")
    if sql.endswith("\n"):
        lines = lines[:-1]
    delim = ";"
    segments = []
    buf = []
    semi_buf = []

    def flush_semi():
        if not semi_buf:
            return True
        chunk = "\n".join(semi_buf)
        semi_buf.clear()
        units = dbops.split_statements(chunk)
        if any(u.get("unclosed") or u.get("issues") or u.get("delimiter") != ";" for u in units):
            return False
        if chunk.isascii():
            segments.append(("semi_ascii", chunk))
            return True
        for unit in units:
            segments.append(("semi", unit["text"]))
        return True

    for line in lines:
        line_no_cr = line[:-1] if line.endswith("\r") else line
        if not buf:
            stripped = line.strip()
            if not stripped:
                if semi_buf:
                    semi_buf.append(line)
                else:
                    segments.append(("raw", line_no_cr))
                continue
            if re.match(r"^[ \t]*DELIMITER\b", line_no_cr, re.I):
                match = re.match(r"^[ \t]*DELIMITER[ \t]+(\S+)[ \t]*$", line_no_cr, re.I)
                if not match:
                    return None
                if not flush_semi():
                    return None
                delim = match.group(1)
                segments.append(("raw", line_no_cr))
                continue
            if delim == ";":
                semi_buf.append(line)
                continue
        if line.strip() == delim:
            body = "\n".join(buf)
            if not body.isascii() and delim in body:
                return None
            segments.append(("packet", body, delim, True))
            buf = []
        elif line_no_cr.endswith(delim):
            prefix = line_no_cr[:-len(delim)]
            if prefix:
                buf.append(prefix)
            body = "\n".join(buf)
            if not body.isascii() and delim in body:
                return None
            segments.append(("packet", body, delim, True))
            buf = []
        else:
            buf.append(line)
    if not flush_semi():
        return None
    if buf:
        body = "\n".join(buf)
        if not body.isascii() and delim in body:
            return None
        segments.append(("packet", body, delim, False))
    return segments


def _has_in_packet_charset_guard(sql):
    """True when *sql* is a well-formed DELIMITER-framed script in which every
    non-ASCII COM_QUERY packet carries our ASCII @@SESSION.character_set_client
    guard before any non-ASCII body."""
    if not sql or not re.match(r"^[ \t]*DELIMITER[ \t]+", sql, re.I):
        return False
    segments = _parse_delimiter_script(sql)
    if not segments:
        return False
    saw_packet = False
    for seg in segments:
        kind = seg[0]
        if kind == "packet":
            saw_packet = True
            if not _packet_has_charset_guard(seg[1]):
                return False
        elif kind == "semi_ascii":
            saw_packet = True
        elif kind == "semi":
            saw_packet = True
            if not seg[1].isascii():
                return False
    return saw_packet


def _wrap_non_ascii_packets(sql, emit_marker=True):
    """Guard every unguarded non-ASCII COM_QUERY packet in *sql* with our ASCII
    @@SESSION.character_set_client assertion (and optional post-guard marker).

    Returns ``(wire_sql, guard_meta)`` where ``guard_meta`` is ``None`` when no
    packet needed wrapping, or ``{"lines": (...), "markers": (...)}``.
    """
    if not sql or sql.isascii() or _has_in_packet_charset_guard(sql):
        return sql, None
    from . import dbops
    guard = dbops.charset_session_guard()[0]
    nonce = uuid.uuid4().hex
    if not re.match(r"^[ \t]*DELIMITER[ \t]+", sql, re.I):
        delimiter = dbops.choose_packet_delimiter((guard, sql))
        if emit_marker:
            marker = "myflames_guard_ok_%s_0" % nonce
            wrapped = "DELIMITER %s\n%s SELECT '%s'; %s\n%s\n" % (delimiter, guard, marker, sql, delimiter)
            return wrapped, {"lines": (2,), "markers": (marker,)}
        wrapped = "DELIMITER %s\n%s\n%s\n%s\n" % (delimiter, guard, sql, delimiter)
        return wrapped, {"lines": (2,), "markers": ()}
    segments = _parse_delimiter_script(sql)
    if segments is None:
        raise ConnectorError("Refused non-ASCII SQL with uncertain DELIMITER packet boundaries.")
    parts = []
    guarded_lines = []
    guarded_markers = []
    wire_line = 1
    for seg in segments:
        kind = seg[0]
        if kind == "raw":
            block = seg[1] + "\n"
            parts.append(block)
            wire_line += 1
        elif kind == "semi_ascii":
            block = seg[1] + "\n"
            parts.append(block)
            wire_line += block.count("\n")
        elif kind == "semi":
            unit_text = seg[1]
            if unit_text.isascii():
                # Put the terminator on its own line so a trailing -- or #
                # comment cannot swallow ';' and break a following DELIMITER.
                block = unit_text + "\n;\n"
                parts.append(block)
                wire_line += block.count("\n")
            else:
                safe_delim = dbops.choose_packet_delimiter((guard, unit_text))
                if emit_marker:
                    marker = "myflames_guard_ok_%s_%d" % (nonce, len(guarded_lines))
                    block = ("DELIMITER %s\n%s SELECT '%s'; %s\n%s\nDELIMITER ;\n"
                             % (safe_delim, guard, marker, unit_text, safe_delim))
                    guarded_markers.append(marker)
                else:
                    block = ("DELIMITER %s\n%s\n%s\n%s\nDELIMITER ;\n"
                             % (safe_delim, guard, unit_text, safe_delim))
                guarded_lines.append(wire_line + 1)
                parts.append(block)
                wire_line += block.count("\n")
        elif kind == "packet":
            body, delim, terminated = seg[1], seg[2], seg[3]
            if _packet_has_charset_guard(body):
                block = body + ("\n" + delim + "\n" if terminated else "\n")
                parts.append(block)
                wire_line += block.count("\n")
            else:
                if emit_marker:
                    marker = "myflames_guard_ok_%s_%d" % (nonce, len(guarded_lines))
                    prefix = "%s SELECT '%s'; " % (guard, marker)
                else:
                    marker = None
                    prefix = guard + "\n"
                if terminated and delim not in prefix:
                    block = prefix + body + "\n" + delim + "\n"
                    guarded_lines.append(wire_line)
                else:
                    safe_delim = dbops.choose_packet_delimiter((prefix, body))
                    block = ("DELIMITER %s\n%s%s\n%s\nDELIMITER %s\n"
                             % (safe_delim, prefix, body, safe_delim, delim))
                    guarded_lines.append(wire_line + 1)
                if marker is not None:
                    guarded_markers.append(marker)
                parts.append(block)
                wire_line += block.count("\n")
    if not guarded_lines:
        raise ConnectorError("Refused non-ASCII SQL with uncertain DELIMITER packet boundaries.")
    return "".join(parts), {"lines": tuple(guarded_lines), "markers": tuple(guarded_markers)}


def _wrap_non_ascii_run(sql, extra_flags=None):
    """Wrap unguarded non-ASCII one-shot SQL packets in DELIMITER-framed
    COM_QUERY packets prefixed by @@SESSION.character_set_client (plus a
    private post-guard marker on strip-safe batch output formats)."""
    return _wrap_non_ascii_packets(sql, emit_marker=_run_flags_strip_safe(extra_flags))


def _charset_guard_run_failed(stderr, stdout_bytes, guard_meta=None):
    """True when an auto-guarded one-shot run failed at a guarded packet line
    with ERROR 1242 before its post-guard acknowledgement marker (or, when no
    marker was emitted, before producing any stdout)."""
    from . import dbops
    match = dbops._target_error_match(stderr or "")
    if not match or int(match.group(1)) != 1242:
        return False
    err_line = int(match.group(2))
    if guard_meta is None:
        return not stdout_bytes and err_line == 2
    lines = guard_meta.get("lines") or ()
    if err_line not in lines:
        return False
    markers = guard_meta.get("markers") or ()
    if markers:
        idx = lines.index(err_line)
        acked = set(dbops.target_guard_markers(_client_text(stdout_bytes or b"")))
        return markers[idx] not in acked
    return not stdout_bytes


def _wrap_non_ascii_script(sql):
    """Wrap every non-ASCII statement in a --force stdin script in its own
    single-packet DELIMITER block with @@SESSION.character_set_client check and
    private acknowledgement marker."""
    if not sql or sql.isascii():
        return sql, None
    from . import dbops
    units = dbops.split_statements(sql)
    if any(u.get("unclosed") or u.get("issues") or u.get("delimiter") != ";" for u in units):
        raise ConnectorError("Refused non-ASCII script with uncertain statement boundaries.")
    guard = dbops.charset_session_guard()[0]
    delimiter = dbops.choose_packet_delimiter((guard, sql))
    nonce = uuid.uuid4().hex
    parts = []
    line_map = {}
    guarded = []
    wire_line = 1
    for idx, unit in enumerate(units):
        text = unit["text"]
        orig_line = sql.count("\n", 0, unit["start"]) + 1
        if text.isascii():
            # Put the terminator on its own line so a trailing -- or # comment
            # cannot swallow ';' and break the following DELIMITER directive.
            block = text + "\n;\n"
            text_lines = text.count("\n") + 1
            for offset in range(text_lines):
                line_map[wire_line + offset] = orig_line + offset
            line_map[wire_line + text_lines] = orig_line + text_lines - 1
            parts.append(block)
            wire_line += text_lines + 1
        else:
            marker = "myflames_guard_ok_%s_%d" % (nonce, idx)
            packet_start = wire_line + 1
            block = ("DELIMITER %s\n%s SELECT '%s'; %s\n%s\nDELIMITER ;\n"
                     % (delimiter, guard, marker, text, delimiter))
            guarded.append((packet_start, marker, orig_line))
            span = block.count("\n")
            for offset in range(span):
                line_map[wire_line + offset] = orig_line
            parts.append(block)
            wire_line += span
    return "".join(parts), {"line_map": line_map, "guarded": guarded}


def _finish_non_ascii_script(stdout_text, stderr_text, meta):
    """Verify every guarded non-ASCII script packet acknowledged its charset
    guard, strip private markers, and remap error line numbers back to the
    caller's original script lines."""
    from . import dbops
    markers = tuple(marker for _line, marker, _orig in meta["guarded"])
    acked = set(m for m in dbops.target_guard_markers(stdout_text) if m in markers)
    errors_by_line = {}
    for match in re.finditer(r"^ERROR (\d+)(?: \([^)]*\))? at line (\d+):", stderr_text, re.M):
        errors_by_line.setdefault(int(match.group(2)), int(match.group(1)))
    for packet_start, marker, _orig in meta["guarded"]:
        if marker in acked:
            continue
        if packet_start not in errors_by_line:
            raise ConnectorError(
                "Could not confirm the server's client character set check for a non-ASCII script statement."
            )
        code = errors_by_line[packet_start]
        if not (2000 <= code <= 2999):
            raise ConnectorError(dbops.CHARSET_GUARD_REFUSAL)
    cleaned_stdout = dbops.strip_target_guard_markers(stdout_text, markers)
    line_map = meta["line_map"]
    def _remap(match):
        wire = int(match.group(2))
        orig = line_map.get(wire, wire)
        return "%s%d:" % (match.group(1), orig)
    cleaned_stderr = re.sub(r"^(ERROR \d+(?: \([^)]*\))? at line )(\d+):", _remap, stderr_text, flags=re.M)
    return cleaned_stdout, cleaned_stderr


def _wrap_non_ascii_write(sql):
    """Wrap every unguarded non-ASCII write packet in a DELIMITER-framed packet
    with @@SESSION.character_set_client check and private acknowledgement marker."""
    wrapped, guard_meta = _wrap_non_ascii_packets(sql, emit_marker=True)
    if guard_meta is None:
        return wrapped, None
    from . import dbops
    lines = guard_meta["lines"]
    markers = guard_meta["markers"]
    count = len(lines)
    packet_lines = dbops.TargetPacketLines(lines, markers, tuple(range(count)), (1,) * count)
    return wrapped, packet_lines


class MySQLConnection:
    """A thin wrapper around the ``mysql`` / ``mariadb`` CLI binary.

    Instances are reusable across threads. Each client invocation owns a
    separate defaults-file and removes it as soon as the subprocess exits.
    """

    # Options recognised by every version of the mysql/mariadb CLI that we
    # care about.  Listed here so _build_defaults_file() can whitelist them.
    _SSL_KEYS = ("ssl_mode", "ssl_ca", "ssl_cert", "ssl_key", "ssl_cipher")

    def __init__(
        self,
        host,
        port=3306,
        user=None,
        password=None,
        database=None,
        ssl_mode=None,
        ssl_ca=None,
        ssl_cert=None,
        ssl_key=None,
        ssl_cipher=None,
        binary=None,
        connect_timeout=10,
        query_timeout=30,
        ssh_host=None,
        ssh_user=None,
        ssh_port=None,
        client_selection_hint=None,
    ):
        self.host = host
        self.port = int(port) if port is not None else 3306
        self.user = user
        self.password = password
        self.database = database
        self.ssl_mode = ssl_mode
        self.ssl_ca = ssl_ca
        self.ssl_cert = ssl_cert
        self.ssl_key = ssl_key
        self.ssl_cipher = ssl_cipher
        self.connect_timeout = connect_timeout
        self.query_timeout = query_timeout
        # Through SSH (ssh_tunnel.py): every client invocation connects to the
        # local end of the shared tunnel instead of host and port, which are
        # then what the SSH host connects to.
        self.ssh_host = ssh_host or None
        self.ssh_user = ssh_user or None
        self.ssh_port = ssh_port or None
        self._legacy_lease = None
        self._held_lease = None
        # Binary autodetection happens lazily in _resolve_binary so the
        # constructor can be unit-tested without the binary installed.
        self._binary_override = binary
        self._binary_cached = None
        self._binary_generation = None
        self._binary_lock = threading.RLock()
        self._binary_context = None
        self._binary_candidate = None
        self._binary_identity = None
        self._defaults_file_path = None
        self._defaults_file_home = None
        self._version_cache = None
        self._version_comment_cache = None
        self._villagesql_version_cache = None
        self._duckdb_facet_cache = None
        self._is_mariadb_cache = None
        # Server-built, request-local selection advice for bounded peer reads.
        # It never enters endpoint facts and cannot establish server identity.
        self._client_selection_hint = None
        if client_selection_hint is not None:
            from . import client_tools
            self._client_selection_hint = (client_tools._server(client_selection_hint)
                                           if isinstance(client_selection_hint, dict) else None)
            if self._client_selection_hint is None:
                raise ValueError('A client selection hint requires a valid engine and version.')

    # ---- binary + defaults-file plumbing --------------------------------

    @staticmethod
    def _which(name, path=None):
        """Wrapper around shutil.which so tests can monkeypatch it."""
        return shutil.which(name, path=path)

    def _endpoint_key(self):
        from . import client_tools
        return client_tools.endpoint_key(vars(self))

    @staticmethod
    def _other_auth_client(used, discovered, keys, choices, errors):
        """Select one alternate for a missing plugin, preserving Settings.

        Account-specific authentication failures never change endpoint facts
        or a shared client's selection. Discovery and execution retain their
        ordinary trust and login-consent checks.
        """
        from . import client_tools
        other = 'mariadb' if used['engine'] == 'mysql' else 'mysql'
        if choices.get(other) and not keys.get(other):
            raise ClientMissingError(errors[other])
        # Chosen-only discovery skips PATH probes until an automatic other
        # engine is actually needed by a missing authentication plugin.
        retry_discovered = (client_tools.discover(names=client_tools.QUERY_DISCOVERY_NAMES)
                            if any(choices.values()) and not choices.get(other)
                            else discovered)
        candidates = dict(retry_discovered, installations=[
            group for group in retry_discovered['installations'] if group['engine'] == other])
        alternate = client_tools.select(candidates, dict(engine=other, version='5.7.0'), keys)['client']
        if alternate is not None:
            program = next(group['programs'][alternate['program']]
                           for group in candidates['installations'] if group['key'] == alternate['installation'])
            alternate['_identity'] = program.get('_identity')
        return alternate

    def _unidentified_auth_retry(self, client_engine):
        """Resolve one read's alternate without caching it for the endpoint."""
        from . import client_tools, read_cancel
        if (self._binary_override or self._client_selection_hint is not None or
                client_engine not in ('mysql', 'mariadb') or
                not client_tools.first_contact_unidentified(self._endpoint_key())):
            return None
        while True:
            read_cancel.check()
            with _CLIENT_CHOICES_LOCK:
                generation, choices = _CLIENT_CHOICES_GENERATION, dict(_CLIENT_CHOICES)
            try:
                discovered = client_tools.discover_choices(
                    choices, automatic=not any(choices.values()), names=client_tools.QUERY_DISCOVERY_NAMES)
                keys, errors = client_tools.choice_keys(discovered, choices)
                alternate = self._other_auth_client(dict(engine=client_engine), discovered, keys, choices, errors)
                if alternate is not None:
                    identity = alternate.get('_identity')
                    path = self._checked_client(alternate, keys)
                    if identity is not None and client_tools._probe_key(
                            alternate['program'], alternate['path']) != identity:
                        continue
            except ClientMissingError:
                with _CLIENT_CHOICES_LOCK:
                    if generation != _CLIENT_CHOICES_GENERATION or choices != _CLIENT_CHOICES:
                        continue
                raise
            # As with normal resolution, a Settings edit during discovery or
            # the last trust check invalidates the entire selection.
            with _CLIENT_CHOICES_LOCK:
                if generation != _CLIENT_CHOICES_GENERATION or choices != _CLIENT_CHOICES:
                    continue
            read_cancel.check()
            return (path, alternate) if alternate is not None else None

    def _first_contact(self, discovered, keys, choices, errors):
        """Single flight per endpoint, using this object's credentials/transport.

        Valid facts and answered but unidentified replies persist in the LRU.
        All waiters share failures; later requests retry transport/login errors.
        """
        from . import client_tools, read_cancel
        endpoint = self._endpoint_key()
        while True:
            read_cancel.check()
            with _CONTACT_LOCK:
                facts = client_tools.server_facts(endpoint)
                if facts is not None:
                    return facts
                if client_tools.first_contact_unidentified(endpoint):
                    return None
                flight = _CONTACT_FLIGHTS.get(endpoint)
                owner = flight is None
                if owner:
                    flight = {'done': threading.Event(), 'facts': None, 'error': None}
                    _CONTACT_FLIGHTS[endpoint] = flight
            if owner:
                break
            while not flight['done'].wait(0.05):
                read_cancel.check()
            read_cancel.check()
            if isinstance(flight['error'], read_cancel.CancelledRead):
                # Discovery is shared across otherwise unrelated reads and
                # writes. A departing owner's cancellation is not our own:
                # retry with this caller's credentials and request context.
                continue
            if flight['error'] is not None:
                raise flight['error']
            return flight['facts']
        try:
            used = client_tools.first_contact_client(discovered, keys)
            if used is None:
                for error in errors.values():
                    if error:
                        raise ClientMissingError(error)
                raise ClientMissingError()
            for attempt in range(2):
                try:
                    binary = self._checked_client(used, keys)
                    try:
                        text = self._run_with_binary('SELECT @@version, @@version_comment', binary, used=used)
                    except ConnectorError as exc:
                        if 'ERROR 1047' in str(exc) and 'WSREP has not yet prepared node for application use' in str(exc):
                            text = self._run_with_binary(
                                "SELECT @@version, @@version_comment "
                                "FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = 'information_schema'",
                                binary, used=used)
                        else:
                            raise
                    break
                except ClientAuthPluginError:
                    if attempt:
                        raise
                    used = self._other_auth_client(used, discovered, keys, choices, errors)
                    if used is None:
                        raise
                except ConnectorError as exc:
                    if _unsupported_identity_read(exc):
                        client_tools.remember_unidentified_server(endpoint)
                        flight['facts'] = client_tools.server_facts(endpoint)
                        return flight['facts']
                    raise
            row = text.strip().split('\n')[0].split('\t') if text.strip() else []
            if len(row) >= 2:
                version, comment = (self._unescape_mysql(v) for v in row[:2])
                client_tools.remember_server(endpoint, detect_flavor(version, comment), version)
                flight['facts'] = client_tools.server_facts(endpoint)
                if flight['facts'] is not None and flight['facts']['version'] == version:
                    self._version_cache, self._version_comment_cache = version, comment
            if flight['facts'] is None and text.strip():
                # ProxySQL Admin can accept the SELECT but return only one
                # column (or an unsupported ProxySQL version). It answered;
                # retrying cannot improve client selection. Keep its engine
                # unknown and allow later explicit valid facts to supersede it.
                client_tools.remember_unidentified_server(endpoint)
                flight['facts'] = client_tools.server_facts(endpoint)
            return flight['facts']
        except BaseException as exc:
            flight['error'] = exc
            raise
        finally:
            with _CONTACT_LOCK:
                _CONTACT_FLIGHTS.pop(endpoint, None)
                flight['done'].set()

    @staticmethod
    def _checked_client(used, keys):
        """Recheck installed files and real folders before every credential use."""
        return checked_program(used['path'], used.get('realpath'), used.get('bundled', False))

    def _resolve_binary(self):
        """Resolve a query client by endpoint facts and per-engine Settings."""
        if self._binary_override:
            self._binary_cached = self._binary_override
            return self._binary_cached
        # Query execution remains concurrent. Only selection/cache publication
        # is serialized so a shared connection cannot mix two choices' metadata.
        with self._binary_lock:
            return self._resolve_automatic_binary()

    def _resolution_context(self, generation):
        from . import client_tools
        endpoint = self._endpoint_key()
        return (generation, os.environ.get('PATH'), bundled_client_dir(), endpoint,
                client_tools.server_facts(endpoint) or self._client_selection_hint,
                client_tools.first_contact_unidentified(endpoint),
                tuple(sorted(client_choices().items())), os.getcwd())

    def _resolve_automatic_binary(self):
        from . import client_tools, read_cancel
        while True:
            read_cancel.check()
            with _CLIENT_CHOICES_LOCK:
                generation = _CLIENT_CHOICES_GENERATION
                choices = dict(_CLIENT_CHOICES)
            context = self._resolution_context(generation)
            cache_key = context[:4] + (tuple(sorted(context[4].items())) if context[4] else None,) + context[5:]
            if self._binary_context != context:
                with _CLIENT_CHOICES_LOCK:
                    shared = _CLIENT_RESOLUTIONS.get(cache_key)
                    if shared is not None:
                        if time.monotonic() - shared[0] < _CLIENT_RESOLUTION_SECONDS:
                            _CLIENT_RESOLUTIONS.move_to_end(cache_key)
                            self._binary_cached = shared[1]
                            self._binary_candidate = dict(shared[2])
                            self._binary_identity = shared[3]
                            self._client_use = dict(shared[4]) if shared[4] is not None else None
                            self._binary_context = context
                            self._binary_generation = generation
                        else:
                            _CLIENT_RESOLUTIONS.pop(cache_key, None)
            if (self._binary_cached and self._binary_generation == generation
                    and self._binary_context == context):
                candidate = self._binary_candidate
                try:
                    path = self._checked_client(candidate, {})
                except ClientMissingError:
                    # Automatic selection may find another trusted client;
                    # a broken explicit Settings choice still fails below.
                    self._binary_context = None
                else:
                    identity = client_tools._probe_key(candidate['program'], candidate['path'])
                    if identity is not None and identity == self._binary_identity:
                        with _CLIENT_CHOICES_LOCK:
                            if context == self._resolution_context(_CLIENT_CHOICES_GENERATION):
                                read_cancel.check()
                                return path
                        continue
                self._binary_cached = None
                with _CLIENT_CHOICES_LOCK:
                    _CLIENT_RESOLUTIONS.pop(cache_key, None)
            facts = context[4]
            contact_attempted = False
            candidates = [c for c in client_tools.snapshot(names=client_tools.QUERY_DISCOVERY_NAMES)
                          if c['name'] in ('mysql', 'mariadb') and not c.get('trust_error')]
            if not any(choices.values()) and len(candidates) <= 1:
                # Snapshot covers PATH without current-directory/PATHEXT fallback.
                if not candidates:
                    raise ClientMissingError()
                candidate = candidates[0]
                identity = candidate.get('identity') or client_tools._probe_key(candidate['name'], candidate['path'])
                path = checked_program(candidate['path'], candidate['realpath'], candidate['bundled'])
                checked_candidate = dict(candidate, program=candidate['name'])
                used = None
            else:
                discovered = (client_tools.discover_choices(choices, automatic=False, names=client_tools.QUERY_DISCOVERY_NAMES)
                              if any(choices.values()) else
                              client_tools.discover_choices(choices, names=client_tools.QUERY_DISCOVERY_NAMES))
                keys, errors = client_tools.choice_keys(discovered, choices)
                with _CLIENT_CHOICES_LOCK:
                    if generation != _CLIENT_CHOICES_GENERATION:
                        continue
                facts = client_tools.server_facts(self._endpoint_key()) or self._client_selection_hint
                if facts and errors[facts['engine']]:
                    raise ClientMissingError(errors[facts['engine']])
                if facts is None and any(errors.values()) and not any(keys.values()):
                    # No valid choice can identify this endpoint. A trusted
                    # automatic client may read its identity, but cannot repair
                    # the stored choice for the engine it discovers.
                    discovered = client_tools.discover(names=client_tools.QUERY_DISCOVERY_NAMES)
                client_count = len({p['realpath'] for g in discovered['installations']
                                    for name, p in g['programs'].items() if name in ('mysql', 'mariadb')} |
                                   {c['realpath'] for c in candidates})
                if facts is None and (any(errors.values()) or max(len(candidates), client_count) >= 2):
                    contact_attempted = True
                    facts = self._first_contact(discovered, keys, choices, errors)
                if facts and errors[facts['engine']]:
                    raise ClientMissingError(errors[facts['engine']])
                if facts and any(choices.values()) and not choices.get(facts['engine']):
                    discovered = client_tools.discover_choices(choices, names=client_tools.QUERY_DISCOVERY_NAMES)
                    keys, errors = client_tools.choice_keys(discovered, choices)
                relevant = (facts['engine'],) if facts else ('mysql', 'mariadb')
                for engine in relevant:
                    if errors[engine]:
                        raise ClientMissingError(errors[engine])
                used = client_tools.select(discovered, facts, keys)['client']
                # Unknown servers still honor an explicit choice for the
                # fallback client's engine (select intentionally remains pure).
                if facts is None:
                    used = client_tools.first_contact_client(discovered, keys)
                if used is None:
                    raise ClientMissingError()
                # Discovery records identity before its version probe. It is
                # distinct from the final stat that validates publication.
                program = next(group['programs'][used['program']]
                               for group in discovered['installations'] if group['key'] == used['installation'])
                identity = program.get('_identity') or client_tools._probe_key(used['program'], used['path'])
                try:
                    path = self._checked_client(used, keys)
                except ClientMissingError:
                    with _CLIENT_CHOICES_LOCK:
                        if generation != _CLIENT_CHOICES_GENERATION:
                            continue
                    raise
                checked_candidate = used
            # Facts may have become known during first contact. Everything
            # else must still describe the environment that chose this client.
            resolved_context = self._resolution_context(generation)
            if (context[:4] != resolved_context[:4] or context[6:] != resolved_context[6:]
                    or facts != resolved_context[4]):
                continue
            # Empty successful replies still retry. An unidentified endpoint
            # evicted during selection must also be probed again.
            cacheable = not contact_attempted or facts is not None or resolved_context[5]
            if client_tools._probe_key(checked_candidate['program'], checked_candidate['path']) != identity:
                # A replacement must be selected and probed on the next pass;
                # never cache its identity with this file's earlier metadata.
                continue
            cacheable = cacheable and identity is not None
            read_cancel.check()
            with _CLIENT_CHOICES_LOCK:
                if generation != _CLIENT_CHOICES_GENERATION:
                    continue
                self._binary_generation = generation
                self._binary_cached = path
                self._binary_context = resolved_context if cacheable else None
                self._binary_candidate = checked_candidate
                self._binary_identity = identity
                self._client_use = used
                # Hints are request-local. Share only actual endpoint facts,
                # including answered but unidentified endpoints.
                if (cacheable and self._client_selection_hint is None
                        and (resolved_context[4] is not None or resolved_context[5])):
                    cache_key = (resolved_context[:4] +
                                 (tuple(sorted(facts.items())) if facts else None,) + resolved_context[5:])
                    _CLIENT_RESOLUTIONS[cache_key] = (
                        time.monotonic(), path, dict(checked_candidate), identity,
                        dict(used) if used is not None else None)
                    _CLIENT_RESOLUTIONS.move_to_end(cache_key)
                    while len(_CLIENT_RESOLUTIONS) > 256:
                        _CLIENT_RESOLUTIONS.popitem(last=False)
                return path

    def _build_defaults_file_content(self, endpoint=None, client_engine=None):
        """Build the text that goes into the defaults-file.

        Only the ``[client]`` section is used so both ``mysql`` and
        ``mariadb`` read it. Values with a ``#`` or ``=`` inside are rare
        but we quote defensively to avoid the CLI parser tripping.
        *endpoint* is ``(host, port)`` of an SSH tunnel's local end, which
        replaces this connection's host and port (always over TCP).
        """
        # A port in an option file does not prevent localhost from selecting
        # the client's default Unix socket. Pin the reviewed transport instead.
        # LifecycleConnection also accepts an explicit socket; keep it usable
        # by inherited write methods as well as its control-query path.
        socket = getattr(self, "socket", None)
        if endpoint is not None and socket:
            raise ConnectorError("A connection through SSH uses TCP, not a socket.")
        if endpoint is None and getattr(self, "ssh_host", None):
            # Never connect directly to a server that is reached through SSH.
            raise ConnectorError("This connection goes through SSH host %s, but no tunnel was opened; "
                                 "nothing was sent." % getattr(self, "ssh_host", None))
        lines = ["[client]", "protocol=" + ("SOCKET" if socket else "TCP")]
        host, port = endpoint if endpoint is not None else (self.host, self.port)
        host = "localhost" if socket else host
        if host:
            lines.append("host=" + _option_value(host))
        if socket:
            lines.append("socket=" + _option_value(socket))
        if port:
            lines.append("port=" + str(port))
        if self.user:
            lines.append("user=" + _option_value(self.user))
        if self.password is not None:
            lines.append("password=" + _option_value(self.password))
        lines.extend(client_tls_options({key: getattr(self, key) for key in self._SSL_KEYS},
                                        client_engine or 'mysql', public_key=True))
        if self.connect_timeout:
            lines.append("connect-timeout=" + str(int(self.connect_timeout)))
        return "\n".join(lines) + "\n"

    def _drop_legacy_file(self):
        """Remove the legacy helper's option file and its private folder."""
        path, self._defaults_file_path = self._defaults_file_path, None
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass
        home = getattr(self, "_defaults_file_home", None)
        self._defaults_file_home = None
        if home is not None:
            try:
                home.cleanup()
            except OSError:
                pass

    def _ensure_defaults_file(self):
        """Legacy option-file helper; callers own it until :meth:`close`.

        Client invocations use :meth:`_invocation_defaults` instead, so
        close() cannot remove a file being used by another invocation.
        """
        lease = getattr(self, "_legacy_lease", None)
        if lease is not None and not lease.alive():
            # Its ssh ended, so the port in the file may now be another
            # program's: never connect there again. A new tunnel, a new file.
            self._legacy_lease = None
            lease.release()
            self._drop_legacy_file()
        if self._defaults_file_path and os.path.exists(self._defaults_file_path):
            return self._defaults_file_path
        if getattr(self, "ssh_host", None):
            # The tunnel stays held until close(), like the file.
            if getattr(self, "_legacy_lease", None) is None:
                self._legacy_lease = self._acquire_tunnel()
            endpoint = ("127.0.0.1", self._legacy_lease.port)
        else:
            endpoint = None
        # The folder object stays on the connection: its cleanup (or, at the
        # latest, its interpreter-exit finalizer) removes file and folder.
        home = tempfile.TemporaryDirectory(prefix="myflames-cnf-")
        try:
            os.chmod(home.name, 0o700)
            self._defaults_file_path = self._create_defaults_file(
                endpoint, directory=home.name,
                client_version=((lambda: self._client_version_tuple(self._binary_cached))
                                if self._binary_cached else None))
        except BaseException:
            home.cleanup()
            raise
        self._defaults_file_home = home
        return self._defaults_file_path

    def _create_defaults_file(self, endpoint=None, client_engine=None, directory=None,
                              client_version=None):
        """Write a fresh, private option file without storing shared state.

        The file lives in a private mode-0700 folder (*directory* when the
        caller owns one, a new one otherwise) so an interrupted process leaves
        no password file in the shared temp folder."""
        self._check_login_consent()
        # mkstemp creates the file with mode 0600 on POSIX. Windows has no
        # os.fchmod and ignores the mode; the file sits in a private folder of
        # the user's own %TEMP% directory, whose ACL keeps other accounts out.
        if client_engine is None and self._binary_cached:
            client_engine = self._defaults_engine(self._binary_cached)
        if client_engine is not None:
            content = self._build_defaults_file_content(endpoint, client_engine=client_engine)
        else:
            content = (self._build_defaults_file_content() if endpoint is None
                       else self._build_defaults_file_content(endpoint))
        check_option_lines(content, client_engine, client_version)
        owned = directory is None
        if owned:
            directory = tempfile.mkdtemp(prefix="myflames-cnf-")
            os.chmod(directory, 0o700)
        try:
            fd, path = tempfile.mkstemp(prefix="myflames-", suffix=".cnf", dir=directory)
            try:
                with os.fdopen(fd, "wb") as handle:
                    if hasattr(os, "fchmod"):
                        os.fchmod(handle.fileno(), 0o600)
                    handle.write(content.encode("utf-8"))
            except BaseException:
                # Never leave a file that may hold the password behind.
                try:
                    os.unlink(path)
                except OSError:
                    pass
                raise
            return path
        except BaseException:
            if owned:
                try:
                    os.rmdir(directory)
                except OSError:
                    pass
            raise

    def _acquire_tunnel(self):
        """A lease on this connection's SSH tunnel (ssh_tunnel.TUNNELS)."""
        self._check_login_consent()
        from .ssh_tunnel import TUNNELS, spec_of
        try:
            spec = spec_of(self)
        except ValueError as exc:
            raise ConnectorError(str(exc)) from None
        return TUNNELS.acquire(spec)

    def _client_engine_facts(self, binary, used=None):
        """Return the existing option-file family and the confirmed lexer family.

        Preserve the option-file fallback when a probe fails, but do not let
        that fallback authorize a particular SQL framing interpretation.
        """
        used = used or getattr(self, '_client_use', None)
        if used and os.path.realpath(used['path']) == os.path.realpath(binary):
            return used['engine'], used['engine']
        else:
            # A mysql symlink can be a MariaDB client. Probe the program, never
            # infer its engine from its filename or the server's engine.
            from . import client_tools
            name = os.path.splitext(os.path.basename(binary))[0]
            fields = client_tools.probe(name, binary) if os.path.isfile(binary) else {}
            return fields.get('engine', 'mysql'), fields.get('engine') if fields.get('available') else None

    def client_engine(self, binary, used=None):
        """The actual binary's family, independent of its filename or server."""
        return self._client_engine_facts(binary, used)[1]

    def _client_version_tuple(self, binary, used=None):
        """The selected client's probed version, when a probe knows it."""
        if not binary:
            return None
        used = used or getattr(self, '_client_use', None)
        if used and os.path.realpath(used['path']) == os.path.realpath(binary):
            fields = used
        else:
            # Probe the program like _client_engine_facts; never infer the
            # version from the filename or the server's version.
            from . import client_tools
            name = os.path.splitext(os.path.basename(binary))[0]
            fields = client_tools.probe(name, binary) if os.path.isfile(binary) else {}
        version = fields.get('version_tuple')
        return tuple(version) if version else None

    def _defaults_engine(self, binary, used=None):
        return self._client_engine_facts(binary, used)[0]

    @contextmanager
    def _invocation_defaults(self, binary=None, used=None):
        """Keep credentials local to one invocation, including spawn failures.

        Through SSH the option file names the tunnel's local end, and the
        invocation holds the tunnel until it ends. The option file lives in a
        private TemporaryDirectory: its interpreter-exit finalizer removes the
        password file even when a daemon request thread never runs again."""
        self._check_login_consent()
        binary = binary or self._resolve_binary()
        used = used or getattr(self, '_client_use', None)
        used = (dict(used) if used and os.path.realpath(used['path']) == os.path.realpath(binary) else None)
        engine, client_engine = self._client_engine_facts(binary, used)
        lease = self._acquire_tunnel() if getattr(self, "ssh_host", None) else None
        try:
            with tempfile.TemporaryDirectory(prefix="myflames-cnf-") as home:
                os.chmod(home, 0o700)
                path = self._create_defaults_file(
                    None if lease is None else ("127.0.0.1", lease.port),
                    client_engine=engine, directory=home,
                    client_version=lambda: self._client_version_tuple(binary, used))
                try:
                    yield _InvocationDefaults(path, binary, client_engine, used)
                finally:
                    try:
                        os.unlink(path)
                    except OSError:
                        pass
        finally:
            if lease is not None:
                lease.release()

    def hold_transport(self):
        """Keep this connection's SSH tunnel open until close(), for a client
        that outlives one invocation (a Query editor session). No-op without SSH."""
        if getattr(self, "ssh_host", None) and getattr(self, "_held_lease", None) is None:
            self._held_lease = self._acquire_tunnel()

    def _tunnel_note(self, since):
        """What ssh logged about a forward that could not reach the database
        during an invocation that started at *since*, as a sentence, or ''."""
        if not getattr(self, "ssh_host", None):
            return ""
        from .ssh_tunnel import channel_note
        return channel_note(self, since)

    def close(self):
        """Delete only the legacy helper's file. Idempotent; calls own theirs.
        Releases the SSH tunnel this object held (legacy file, editor session)."""
        self._drop_legacy_file()
        for name in ("_legacy_lease", "_held_lease"):
            lease = getattr(self, name, None)
            if lease is not None:
                setattr(self, name, None)
                lease.release()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def __del__(self):
        # Safety net: make sure the temp file is not left behind if the
        # caller forgot to call close().
        try:
            self.close()
        except Exception:
            pass

    # ---- command assembly -----------------------------------------------

    def _build_argv(self, sql, extra_flags=None, defaults_path=None, binary=None):
        """Assemble the full argv for a ``mysql -e '<sql>'`` invocation.

        The first argument is ``--defaults-file=...`` and it MUST be
        first per the mysql CLI documentation. Subsequent flags enable a
        clean machine-readable output format:
          -B/--batch          tab-separated, no borders
          -N/--skip-column-names
          -s/--silent         suppress decorations

        Note: ``--raw`` is deliberately NOT used. Without ``--raw`` the
        client escapes embedded newlines/tabs as ``\\n`` / ``\\t`` so each
        row stays on one physical line — which is what :meth:`query_rows`
        expects. Callers that want raw bytes (like the Run analysis capture
        in live.py) pass ``--raw`` themselves.

        Pass an invocation-owned ``defaults_path`` when starting a client.
        Omitting it retains the legacy helper's close()-managed lifetime.
        """
        binary = binary or getattr(defaults_path, "binary", None) or self._resolve_binary()
        if defaults_path is None:
            defaults_path = self._ensure_defaults_file()
        argv = [
            binary,
            "--defaults-file=" + defaults_path,
            # Refuse LOCAL file requests from a hostile server; the CSV
            # import session alone overrides this later in argv.
            "--local-infile=0",
            "--batch", "--skip-column-names", "--silent",
        ]
        argv.extend(CLIENT_CHARSET_FLAGS)
        if self.database:
            argv += ["-D", self.database]
        if extra_flags:
            argv += list(extra_flags)
        argv += ["-e", sql]
        return argv

    @staticmethod
    def _unescape_mysql(s):
        """Reverse the escaping the mysql CLI applies in non-raw batch mode.

        Sequences produced by the client are (per ``mysql --help``):
          \\n  → newline
          \\t  → tab
          \\0  → NUL
          \\\\ → backslash
        The transformation is deliberately minimal — we don't touch other
        backslash sequences because the client doesn't emit them.
        """
        if s is None:
            return s
        out = []
        i = 0
        n = len(s)
        while i < n:
            ch = s[i]
            if ch == "\\" and i + 1 < n:
                nxt = s[i + 1]
                if nxt == "n":
                    out.append("\n"); i += 2; continue
                if nxt == "t":
                    out.append("\t"); i += 2; continue
                if nxt == "0":
                    out.append("\0"); i += 2; continue
                if nxt == "\\":
                    out.append("\\"); i += 2; continue
            out.append(ch)
            i += 1
        return "".join(out)

    # ---- query execution -------------------------------------------------

    def _check_login_consent(self):
        """Saved-peer probes authorize each login, not just this Python object.

        Only the trusted profile opener installs the guard. Check before
        acquiring transport and again at spawn, after any setup that can wait.
        """
        from . import read_cancel
        read_cancel.check()
        request_guard = read_cancel.current_guard()
        if request_guard is not None:
            request_guard()
        guard = getattr(self, '_login_guard', None)
        if guard is not None:
            guard()
        read_cancel.check()

    def _run_client(self, argv, **options):
        """Check immediately before spawning, and retain sent probe attempts."""
        self._check_login_consent()
        if getattr(self, '_login_guard', None) is not None:
            self._group_login_started = True
        return _run_bounded(argv, **options)

    def run(self, sql, extra_flags=None, timeout=None, tail_timeout=None, on_tail_start=None,
            retain_partial_stdout=False, charset_guard=True):
        """Run SQL through the resolved client and return its decoded stdout."""
        return self._run_with_binary(sql, None, extra_flags, timeout, tail_timeout, on_tail_start,
                                     retain_partial_stdout=retain_partial_stdout,
                                     charset_guard=charset_guard)

    def _run_with_binary(self, sql, binary, extra_flags=None, timeout=None, tail_timeout=None,
                         on_tail_start=None, used=None, retain_partial_stdout=False,
                         charset_guard=True):
        """Run *sql* and return the raw stdout as a ``str``.

        Raises :class:`ConnectorError` with stderr attached on failure.
        ``retain_partial_stdout=True`` retains completed stdout privately in
        :class:`PartialReadError` only on a server SQL error, so client and
        transport errors keep their ordinary type and never attach stdout.
        ``tail_timeout=(marker, seconds)`` is for framed read-only batches:
        unbuffered output starts a separate deadline at the complete marker
        row, and any non-zero client exit (except auth-plugin errors) or
        timeout retains stdout in :class:`PartialReadError` for the caller to
        validate against the markers. Optional on_tail_start runs at that
        marker, even if the tail fails.
        """
        automatic = binary is None and not self._binary_override
        started = time.monotonic()
        wire_sql, guard_meta = _wrap_non_ascii_run(sql, extra_flags=extra_flags) if charset_guard else (sql, None)
        try:
            binary = binary or self._resolve_binary()
            with self._invocation_defaults(binary, used) as defaults_path, client_environment() as env:
                flags = list(extra_flags or [])
                if guard_meta and '--skip-reconnect' not in flags:
                    flags.append('--skip-reconnect')
                options = {}
                if tail_timeout is not None:
                    flags.append('--unbuffered')
                    options['tail_timeout'] = tail_timeout
                    if on_tail_start is not None:
                        options['on_tail_start'] = on_tail_start
                argv = self._build_argv(wire_sql, extra_flags=flags, defaults_path=defaults_path, binary=binary)
                proc = self._run_client(argv, timeout=timeout or self.query_timeout, env=env, **options)
        except subprocess.TimeoutExpired as exc:
            from .dbops import redact, strip_target_guard_markers
            message = (
                "Query timed out after {}s: {}".format(
                    exc.timeout, redact(sql or "", self.password)[:120]
                )
            )
            if tail_timeout is not None:
                out_text = _client_text(exc.output)
                if guard_meta and guard_meta["markers"]:
                    out_text = strip_target_guard_markers(out_text, guard_meta["markers"])
                raise PartialReadError(message, out_text) from None
            raise ConnectorError(message) from None
        except FileNotFoundError as e:
            raise ConnectorError(
                "Cannot execute MySQL client binary: {}".format(e)
            ) from e
        if proc.returncode != 0:
            stderr = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
            auth = _client_auth_error(stderr, argv[0], getattr(defaults_path, 'client_use', used),
                                      stdout=proc.stdout)
            if auth is not None:
                # An unidentified statement says nothing about another
                # account's plugins. Retry a genuine failed handshake once;
                # the explicit binary prevents another retry on this call.
                retry = (self._unidentified_auth_retry(getattr(defaults_path, 'client_engine', None))
                         if automatic else None)
                if retry is not None:
                    return self._run_with_binary(
                        sql, retry[0], extra_flags, timeout, tail_timeout, on_tail_start,
                        used=retry[1], retain_partial_stdout=retain_partial_stdout,
                        charset_guard=charset_guard)
                raise auth
            if not stderr and _EXPIRED_PASSWORD_HINT in _client_text(proc.stdout):
                raise ConnectorError(EXPIRED_PASSWORD_MESSAGE + self._tunnel_note(started))
            if guard_meta and _charset_guard_run_failed(stderr, proc.stdout, guard_meta):
                from .dbops import CHARSET_GUARD_REFUSAL
                raise ConnectorError(CHARSET_GUARD_REFUSAL + self._tunnel_note(started))
            message = (
                "mysql client exited {}: {}".format(proc.returncode, stderr or "no stderr")
                + self._tunnel_note(started)
            )
            # Framed tail_timeout batches keep completed stdout on any failed
            # exit (their caller validates the markers); retain_partial_stdout
            # keeps it only for a server diagnostic, so a client or transport
            # error never authorizes a read fallback.
            if tail_timeout is not None or (retain_partial_stdout and _server_read_error(stderr)):
                out_text = _client_text(proc.stdout)
                if guard_meta and guard_meta["markers"]:
                    from .dbops import strip_target_guard_markers
                    out_text = strip_target_guard_markers(out_text, guard_meta["markers"])
                raise PartialReadError(message, out_text)
            raise ConnectorError(message)
        out_text = _client_text(proc.stdout)
        if guard_meta and guard_meta["markers"]:
            from .dbops import strip_target_guard_markers
            out_text = strip_target_guard_markers(out_text, guard_meta["markers"])
        return out_text

    def run_script(self, sql, extra_flags=None, timeout=None, charset_guard=True):
        """Run read-only *sql* sent on standard input with ``--force`` and
        return ``(stdout, stderr)`` as text.

        Unlike :meth:`run`, a failing statement neither stops the client nor
        raises: its ``ERROR n (state) at line N: ...`` line stays in stderr
        for the caller, so one client process can read many definitions and
        still tell which ones failed (schema_versions.py). The client exits 0
        after statement errors under ``--force``; a non-zero exit without
        such a line (a refused login) raises. ``--skip-reconnect`` keeps the
        session settings made at the start of the script from vanishing.
        """
        return self._run_script_with_binary(sql, extra_flags, timeout, charset_guard=charset_guard)

    def _run_script_with_binary(self, sql, extra_flags, timeout, binary=None, used=None,
                                charset_guard=True):
        wire_sql, guard_meta = _wrap_non_ascii_script(sql) if charset_guard else (sql, None)
        try:
            with self._invocation_defaults(binary, used) as defaults_path:
                argv = [getattr(defaults_path, "binary", None) or self._resolve_binary(), "--defaults-file=" + defaults_path,
                        "--local-infile=0",
                        "--batch", "--skip-column-names", "--silent", "--skip-reconnect", "--force",
                        "--comments", "--binary-mode"]
                argv.extend(CLIENT_CHARSET_FLAGS)
                if self.database:
                    argv += ["-D", self.database]
                if extra_flags:
                    argv += list(extra_flags)
                with client_environment() as env:
                    proc = self._run_client(argv, input=(wire_sql or "").encode("utf-8"),
                                        timeout=timeout or self.query_timeout, env=env)
        except subprocess.TimeoutExpired:
            raise ConnectorError("Query timed out after {}s.".format(timeout or self.query_timeout)) from None
        except FileNotFoundError as e:
            raise ConnectorError("Cannot execute MySQL client binary: {}".format(e)) from e
        stderr = (proc.stderr or b"").decode("utf-8", errors="replace")
        if proc.returncode != 0:
            auth = _client_auth_error(stderr, argv[0], getattr(defaults_path, 'client_use', used),
                                      stdout=proc.stdout)
            if auth is not None:
                retry = (self._unidentified_auth_retry(getattr(defaults_path, 'client_engine', None))
                         if binary is None else None)
                if retry is not None:
                    return self._run_script_with_binary(sql, extra_flags, timeout, retry[0], retry[1],
                                                        charset_guard=charset_guard)
                raise auth
        if proc.returncode != 0 and not _STATEMENT_ERROR.search(stderr):
            if not stderr.strip() and _EXPIRED_PASSWORD_HINT in _client_text(proc.stdout):
                raise ConnectorError(EXPIRED_PASSWORD_MESSAGE)
            raise ConnectorError(
                "mysql client exited {}: {}".format(proc.returncode, stderr.strip() or "no stderr"))
        stdout_text = _client_text(proc.stdout)
        if guard_meta is not None:
            return _finish_non_ascii_script(stdout_text, stderr, guard_meta)
        return stdout_text, stderr

    # Compatibility for callers that inspect the write environment allowlist.
    _STDIN_ENV = _CLIENT_ENV

    def run_stdin(self, sql, extra_flags=None, timeout=None, charset_guard=True):
        """Compatibility name for :meth:`run_write` (SQL never on argv)."""
        return self.run_write(sql, extra_flags=extra_flags, timeout=timeout, charset_guard=charset_guard)

    @staticmethod
    def _write_guard_markers(sql):
        """Recognize the editor's exact generated tag without trusting rows.

        The shared builder also accepts a privately tagged guard. Strip only
        that locally generated leading comment for marker discovery, never
        from the SQL sent to the server.
        """
        from .dbops import target_script_markers
        untagged = re.sub(r"^/\*myflames:editor:[0-9a-f]{32}\*/ ", "", sql or "", flags=re.M)
        return target_script_markers(untagged)

    def run_write(self, sql, extra_flags=None, timeout=None, charset_guard=True):
        """Run *sql* sent on the client's standard input and return stdout.

        For any statement that carries a secret (a password in CREATE USER,
        ALTER USER or SET PASSWORD): :meth:`run` passes SQL as ``-e SQL``,
        which every local user can read in ``ps``. Here argv holds only the
        option file and flags. The client runs with an empty temporary HOME
        and an allowlisted environment (no ``MYSQL_PWD``, ``MYSQL_HOST``,
        ``~/.my.cnf`` startup SQL or login path) and without automatic
        reconnect, so a session setting made earlier in the script (such as
        ``sql_mode``) cannot vanish halfway. Batch mode stops at the first
        error. Errors redact the connection password and SQL credential
        clauses before they leave the connector.
        """
        from .dbops import (CHARSET_GUARD_REFUSAL, redact, strip_target_guard_markers,
                            target_error_text, target_guard_failed)
        wire_sql, auto_packet_lines = _wrap_non_ascii_write(sql) if charset_guard else (sql, None)
        try:
            return strip_target_guard_markers(self._run_write(wire_sql, extra_flags, timeout),
                                              self._write_guard_markers(wire_sql))
        except subprocess.TimeoutExpired as exc:
            from .dbops import target_guard_markers
            error = ConnectorError("Query timed out after {}s; the outcome is unknown.".format(
                timeout or self.query_timeout))
            private = set(self._write_guard_markers(wire_sql))
            error.guard_markers = tuple(m for m in target_guard_markers(_client_text(exc.output)) if m in private)
            raise error from None
        except ClientAuthPluginError:
            raise
        except (ConnectorError, OSError) as exc:
            if auto_packet_lines is not None and isinstance(exc, ConnectorError):
                failure = target_guard_failed(exc, auto_packet_lines)
                if failure is not None and failure.get("outcome") == "identity_mismatch":
                    raise ConnectorError(CHARSET_GUARD_REFUSAL) from None
            text = target_error_text(exc) if (wire_sql or "").startswith("DELIMITER ") else str(exc)
            error = ConnectorError(redact(text, self.password))
            # Preserve only private guard acknowledgements, never arbitrary
            # result rows (CREATE USER can return a generated password).
            error.guard_markers = getattr(exc, "guard_markers", ())
            raise error from None

    def _run_write(self, sql, extra_flags, timeout):
        with self._invocation_defaults() as defaults_path:
            # Never replay writes, even for an apparent authentication error.
            # The caller must review the failure before choosing to retry.
            return self._run_write_with_defaults(sql, extra_flags, timeout, defaults_path)

    def _run_write_with_defaults(self, sql, extra_flags, timeout, defaults_path):
        from .dbops import WRITE_CLIENT_FLAGS
        argv = [getattr(defaults_path, "binary", None) or self._resolve_binary(), "--defaults-file=" + defaults_path,
                "--local-infile=0",
                "--batch", "--skip-column-names", "--silent", "--skip-reconnect"]
        argv.extend(CLIENT_CHARSET_FLAGS)
        if self.database:
            argv += ["-D", self.database]
        if extra_flags:
            argv += list(extra_flags)
        argv += list(WRITE_CLIENT_FLAGS)
        with client_environment() as env:
            proc = self._run_client(argv, input=(sql or "").encode("utf-8"),
                                timeout=timeout or self.query_timeout, env=env)
        if proc.returncode != 0:
            stderr = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
            auth = _client_auth_error(stderr, argv[0], getattr(defaults_path, 'client_use', None),
                                      stdout=proc.stdout)
            if auth is not None:
                raise auth
            if not stderr and _EXPIRED_PASSWORD_HINT in _client_text(proc.stdout):
                raise ConnectorError(EXPIRED_PASSWORD_MESSAGE)
            error = ConnectorError(
                "mysql client exited {}: {}".format(proc.returncode, stderr or "no stderr")
            )
            from .dbops import target_guard_markers
            private = set(self._write_guard_markers(sql))
            error.guard_markers = tuple(m for m in target_guard_markers(_client_text(proc.stdout)) if m in private)
            raise error
        return _client_text(proc.stdout)

    def query_rows(self, sql, timeout=None):
        """Run *sql* and return a list of list-of-strings (one per row).

        Empty rows are skipped. Values are un-escaped (``\\n`` → newline,
        etc.) so callers can work with multi-line text like SHOW CREATE
        TABLE output directly. No type coercion is done — callers convert
        to int/float as needed.
        """
        text = self.run(sql, timeout=timeout) if timeout else self.run(sql)
        rows = []
        # Batch mode escapes only \0, \t, \n and \\ inside values, so a raw
        # \r (a CRLF statement) or other line-break characters can appear in
        # a value; only \n separates rows. str.splitlines() would split those.
        for line in text.replace("\r\n", "\n").split("\n"):
            if not line:
                continue
            rows.append([self._unescape_mysql(col) for col in line.split("\t")])
        return rows

    def query_kv(self, sql):
        """Run a two-column SELECT and return a ``{key: value}`` dict.

        Used by SHOW VARIABLES and SHOW STATUS which both return the same
        Variable_name / Value shape.
        """
        out = {}
        for row in self.query_rows(sql):
            if len(row) >= 2:
                out[row[0]] = row[1]
            elif row:
                out[row[0]] = ""
        return out

    def query_dicts(self, sql, columns):
        """Run a SELECT and return rows as list of dicts using *columns*
        as field names. The CLI is invoked with ``--skip-column-names`` so
        we need the caller to supply the expected column order."""
        result = []
        for row in self.query_rows(sql):
            d = {}
            for i, col in enumerate(columns):
                d[col] = row[i] if i < len(row) else ""
            result.append(d)
        return result

    # ---- server metadata -------------------------------------------------

    def server_version(self):
        """Return ``@@version`` string; cached after the first call."""
        if self._version_cache is None:
            try:
                rows = self.query_rows("SELECT @@version")
            except ConnectorError as exc:
                if 'ERROR 1047' in str(exc) and 'WSREP has not yet prepared node for application use' in str(exc):
                    rows = self.query_rows(
                        "SELECT @@version FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = 'information_schema'")
                else:
                    raise
            self._version_cache = rows[0][0] if rows and rows[0] else ""
        from . import client_tools
        client_tools.remember_server(self._endpoint_key(), detect_flavor(
            self._version_cache, self._version_comment_cache or ''), self._version_cache)
        return self._version_cache

    def server_version_comment(self):
        """Return ``@@version_comment``; cached independently of the version."""
        if self._version_comment_cache is None:
            try:
                rows = self.query_rows("SELECT @@version_comment")
            except ConnectorError as exc:
                if 'ERROR 1047' in str(exc) and 'WSREP has not yet prepared node for application use' in str(exc):
                    rows = self.query_rows(
                        "SELECT @@version_comment FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = 'information_schema'")
                else:
                    raise
            self._version_comment_cache = rows[0][0] if rows and rows[0] else ""
        return self._version_comment_cache

    def villagesql_server_version(self, version=None, version_comment=None):
        """Optional VillageSQL codebase, cached even when unavailable.

        The product is checked first: other servers reject this variable.
        Callers that already read identity can avoid duplicate metadata reads.
        """
        version = self.server_version() if version is None else version
        if version_comment is None:
            try:
                version_comment = self.server_version_comment()
            except ConnectorError:
                version_comment = ""
        if product_identity(version, version_comment)["flavor"] != "villagesql":
            return None
        if self._villagesql_version_cache is None:
            try:
                rows = self.query_rows("SELECT @@villagesql_server_version")
                self._villagesql_version_cache = rows[0][0] if rows and rows[0] else ""
            except ConnectorError:
                self._villagesql_version_cache = ""
        return self._villagesql_version_cache or None

    def duckdb_facet(self, version=None, version_comment=None, timeout=None):
        """``{"route", "enabled", "duckdb_version"}`` or None; cached even when unavailable.

        The product is identified first: MySQL-family servers other than
        AliSQL return None and send no query. MariaDB reads the
        ``Duckdb_version`` status row (the ha_duckdb plugin); AliSQL reads
        ``duckdb_mode``. A read that fails or times out (*timeout* seconds,
        the connection's query timeout by default) leaves ``enabled`` None.
        The cache is kept per route and server version, so a changed
        identity reads again.
        """
        version = self.server_version() if version is None else version
        if version_comment is None:
            try:
                version_comment = self.server_version_comment()
            except ConnectorError:
                version_comment = ""
        route = duckdb_route(product_identity(version, version_comment))
        if route is None:
            return None
        key = (route, version)
        if self._duckdb_facet_cache is None or self._duckdb_facet_cache[0] != key:
            statement = ("SHOW GLOBAL STATUS LIKE 'Duckdb_version'" if route == "mariadb-plugin"
                         else "SHOW GLOBAL VARIABLES LIKE 'duckdb_mode'")
            try:
                rows = self.query_rows(statement, timeout=timeout) if timeout else self.query_rows(statement)
                facet = duckdb_facet_from(route, rows)
            except ConnectorError:
                facet = {"route": route, "enabled": None, "duckdb_version": None}
            self._duckdb_facet_cache = (key, facet)
        return dict(self._duckdb_facet_cache[1])

    def is_mariadb(self):
        """Return True if the server is MariaDB (cached)."""
        if self._is_mariadb_cache is None:
            ver = self.server_version() or ""
            # A version suffix is sufficient; otherwise the comment can identify
            # MariaDB even when the version contains only digits.
            comment = "" if detect_flavor(ver) == "mariadb" else self.server_version_comment()
            self._is_mariadb_cache = detect_flavor(ver, comment) == "mariadb"
            from . import client_tools
            client_tools.remember_server(self._endpoint_key(), detect_flavor(ver, comment), ver)
        return self._is_mariadb_cache


#: Module-level name for the batch-mode unescape, so modules that import it
#: keep the real function even when a test replaces the connection class.
unescape_mysql = MySQLConnection._unescape_mysql
