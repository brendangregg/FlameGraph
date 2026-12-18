# Copyright 2026 Vinicius Grippa / myflames contributors
# SPDX-License-Identifier: Apache-2.0
"""One bounded SSH invocation of an already reviewed Galera host argv.

This is a transport, not an authorization boundary. Recovery endpoints must
build argv themselves, check consent and host identity, consume the bound
review token and record the audit attempt immediately before calling run.
No endpoint, CLI or MCP entry point calls this module. There are no retries,
probes, password lookups or automatic connections here.

OpenSSH sends a command string to the remote login shell. Only the fixed
program names and shell-neutral argument alphabet below are accepted; no
quoting or shell expansion is required. Cancellation after spawn cannot
prove what the remote host did, even if the local SSH process was killed.
"""
import math
import os
import re
import subprocess
import threading
import time

from . import dbops, sftp, ssh_tunnel
from .connector import terminal_text
from .text_format import _TERMINAL_CONTROLS

# zsh expands a leading =word before executing the remote command.
RUNNABLE = re.compile(r'(?![=])[A-Za-z0-9_./=:,@+-]{1,4096}')
ALLOWED_PROGRAMS = ('mysqld', 'mariadbd', 'systemctl', 'galera_new_cluster')
_SUDO = ('sudo', '-n', '--')
_CLEANUP_SECONDS = 2.0
_DEFAULT_CAP = object()
#: bpftrace output read from one recording. off_cpu at 120 s printed 8.8 MB
#: on bpftrace 0.26 in the lab (2026-12-18), so 8 MiB was too small.
TRACE_OUTPUT_CAP = 32 << 20
TRACE_STDIN_CAP = 64 << 10
_BPFTRACE = re.compile(r'/usr/(?:local/)?s?bin/bpftrace\Z')

# Fixed /usr/bin/env prefix for older bpftrace releases (before config blocks
# in 0.20, CHANGELOG #2815, and before the user symbol cache fix in 0.19,
# CHANGELOG "Improve user symbol resolution", #2386).
#
# - BPFTRACE_MAP_KEYS_MAX (default 4096, v0.17.0 man_adoc_bpftrace.adoc:196-202)
#   also sizes BPF_MAP_TYPE_STACK_TRACE maps before 0.20; off_cpu on 0.17 (and
#   0.14) fails with "failed to look up stack id -17" (-EEXIST stack map
#   collisions) at 4096. 16384 (4x default, power of 2 matching stackmap bucket
#   sizing) sizes ustack(64) at 8 MiB (16384 * 512 B) and kstack(32) at 4 MiB
#   (16384 * 256 B) for ~12 MiB of stack maps, plus ~6 MiB for off_cpu's four
#   per-TID hash maps and ~3-11 MiB (8-64 CPUs) per per-CPU aggregation map
#   (~21-28 MiB total for off_cpu; ~9-31 MiB for syscalls' three per-CPU maps),
#   giving headroom for mysqld thread/socket maps without excess locked memory.
# - BPFTRACE_CACHE_USER_SYMBOLS defaults to 0 when ASLR is on before 0.19
#   (v0.17.0 man_adoc_bpftrace.adoc:211-218), resolving every user stack again
#   at exit (lab: off_cpu on Debian 12 / 0.17 killed at 170 s; 0.14 needs
#   +103 s). Every catalog recording filters to one mysqld PID, so caching
#   (value 1) is correct here.
TRACE_ENV_BIN = '/usr/bin/env'
#: The full sudo listing, in the C locale so its section headers are the
#: untranslated ones the readiness parser reads (sudo translates them, and ssh
#: may pass the local LANG). env runs as the SSH user, before sudo.
SUDO_LIST_C = (TRACE_ENV_BIN, 'LC_ALL=C', 'sudo', '-n', '-l')
TRACE_MAP_KEYS_MAX = 16384
TRACE_CACHE_USER_SYMBOLS = 1
TRACE_ENV_MAP_KEYS_NAME = 'BPFTRACE_MAP_KEYS_MAX'
TRACE_ENV_CACHE_SYMBOLS_NAME = 'BPFTRACE_CACHE_USER_SYMBOLS'
_TRACE_ENV_MAP_KEYS = '%s=%d' % (TRACE_ENV_MAP_KEYS_NAME, TRACE_MAP_KEYS_MAX)
_TRACE_ENV_CACHE_SYMBOLS = '%s=%d' % (TRACE_ENV_CACHE_SYMBOLS_NAME, TRACE_CACHE_USER_SYMBOLS)
_TRACE_ENV_PREFIXES = (
    (),
    (TRACE_ENV_BIN, _TRACE_ENV_MAP_KEYS),
    (TRACE_ENV_BIN, _TRACE_ENV_MAP_KEYS, _TRACE_ENV_CACHE_SYMBOLS),
)
_TRACE_VERSION_RE = re.compile(r'^v?([0-9]+)\.([0-9]+)(?:\.([0-9]+))?(?:[-+][A-Za-z0-9._-]+)?\Z')


def _trace_version_tuple(version):
    if version is None:
        return None
    if not isinstance(version, str):
        raise ValueError('Invalid bpftrace version.')
    match = _TRACE_VERSION_RE.match(version.strip())
    if not match:
        raise ValueError('Invalid bpftrace version.')
    return (int(match.group(1)), int(match.group(2)))


def trace_env_names(version):
    """Return the environment variable names required for ``version``."""
    ver = _trace_version_tuple(version)
    if ver is None or ver >= (0, 20):
        return ()
    if ver < (0, 19):
        return (TRACE_ENV_MAP_KEYS_NAME, TRACE_ENV_CACHE_SYMBOLS_NAME)
    return (TRACE_ENV_MAP_KEYS_NAME,)


def trace_env_prefix(version):
    """Return the fixed pre-sudo ``/usr/bin/env`` argv tuple for ``version``."""
    ver = _trace_version_tuple(version)
    if ver is None or ver >= (0, 20):
        return ()
    if ver < (0, 19):
        return (TRACE_ENV_BIN, _TRACE_ENV_MAP_KEYS, _TRACE_ENV_CACHE_SYMBOLS)
    return (TRACE_ENV_BIN, _TRACE_ENV_MAP_KEYS)


def trace_defaults_line(path, version):
    """Return the sudoers ``Defaults!<path> env_keep += ...`` line, or None."""
    if not isinstance(path, str) or _BPFTRACE.fullmatch(path) is None:
        raise ValueError('An allowlisted bpftrace path is required.')
    names = trace_env_names(version)
    if not names:
        return None
    return 'Defaults!%s env_keep += "%s"' % (path, ' '.join(names))


def trace_tail(path, version=None):
    """Return the exact post-sudo trace argv tuple for ``path``."""
    if not isinstance(path, str) or _BPFTRACE.fullmatch(path) is None:
        raise ValueError('An allowlisted bpftrace path is required.')
    _trace_version_tuple(version)
    return (path, '-f', 'json', '-')


def trace_argv(path, version=None, sudo=False):
    """Return the exact trace argv list, placing ``/usr/bin/env`` before ``sudo -n --``."""
    prefix = trace_env_prefix(version)
    tail = trace_tail(path, version=version)
    return list(prefix + (_SUDO if sudo else ()) + tail)


def _trace_tail(args):
    return (len(args) == 4
            and _BPFTRACE.fullmatch(args[0]) is not None
            and args[1:] == ('-f', 'json', '-'))


def _trace_command(args):
    if len(args) < 4:
        return False
    tail = args[-4:]
    if not _trace_tail(tail):
        return False
    head = args[:-4]
    if head[-3:] == _SUDO:
        head = head[:-3]
    return head in _TRACE_ENV_PREFIXES


# These properties are also the complete read protocol. No caller can add a
# shell fragment, another systemctl verb, or a sudo execution in read mode.
SERVICE_PROPERTIES = ('Id,LoadState,ActiveState,SubState,MainPID,ExecMainStartTimestamp,'
                      'FragmentPath,NRestarts,TimeoutStopUSec,TimeoutStartUSec')
SERVICE_CANDIDATES = ('mysqld.service', 'mysql.service', 'mariadb.service')
REMOTE_ACTION_VERBS = ('restart', 'stop', 'start')
BOOTSTRAP_UNIT = 'mysql@bootstrap.service'


def _validate_service_action(tail):
    from .workspace_store import remote_unit
    if tail == ('galera_new_cluster',):
        return
    if len(tail) == 3 and tail[0] == 'systemctl':
        verb, unit = tail[1], tail[2]
        if not isinstance(unit, str):
            raise ValueError('A systemd service unit is required.')
        remote_unit(unit)
        allowed = ('start', 'stop') if unit == BOOTSTRAP_UNIT else REMOTE_ACTION_VERBS
        if verb in allowed:
            return
    if len(tail) == 4 and tail[:3] == ('systemctl', 'start', '--no-block'):
        unit = tail[3]
        if not isinstance(unit, str):
            raise ValueError('A systemd service unit is required.')
        remote_unit(unit)
        if unit != BOOTSTRAP_UNIT:
            return
    raise ValueError('Only fixed systemctl restart/stop/start, systemctl start --no-block '
                     '(or start/stop on mysql@bootstrap.service) and galera_new_cluster '
                     'commands are allowed.')


def _command(argv, read_only=False, remote_action=False, trace=False):
    # Copy before validation: a caller mutating its list cannot change what
    # was validated while SSH options or credentials are being prepared.
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ValueError('Expected a nonempty list of reviewed command arguments.')
    args = tuple(argv)
    if any(not isinstance(arg, str) or RUNNABLE.fullmatch(arg) is None for arg in args):
        raise ValueError('Command arguments must use only letters, digits, _ . / = : , @ + or - '
                         '(1 to 4096 characters), and must not start with =.')
    if type(read_only) is not bool:
        raise ValueError('The host read flag must be a boolean.')
    if type(remote_action) is not bool:
        raise ValueError('The remote action flag must be a boolean.')
    if type(trace) is not bool:
        raise ValueError('The trace flag must be a boolean.')
    if sum((read_only, remote_action, trace)) > 1:
        raise ValueError('Host read, remote action and trace modes are exclusive.')
    if trace:
        if not _trace_command(args):
            raise ValueError('Only an allowlisted bpftrace -f json - with optional fixed /usr/bin/env '
                             'prefix before optional sudo -n -- is allowed.')
        return ' '.join(args)
    if read_only:
        from .workspace_store import remote_unit
        if len(args) == 2 and _BPFTRACE.fullmatch(args[0]) and args[1] == '--version':
            pass
        elif args[:5] == ('sudo', '-n', '-l', '-l', '--') and _trace_tail(args[5:]):
            pass
        elif args[:3] == ('systemctl', 'show', '--property=' + SERVICE_PROPERTIES):
            tail = args[3:]
            if tail and tail[0] in ('--timestamp=unix', '--timestamp=utc'):
                tail = tail[1:]
            if not tail or tail[0] != '--' or not tail[1:]:
                raise ValueError('Expected fixed service status arguments.')
            units = tail[1:]
            for unit in units:
                remote_unit(unit)
            if len(units) != 1 and units != SERVICE_CANDIDATES:
                raise ValueError('Expected one saved service unit or the fixed candidates.')
        elif args == ('systemctl', 'is-enabled', '--', BOOTSTRAP_UNIT):
            pass
        elif args == SUDO_LIST_C or args == ('sudo', '-n', '-l', '-l'):
            pass
        elif args[:5] == ('sudo', '-n', '-l', '-l', '--') and len(args) > 5:
            _validate_service_action(args[5:])
        else:
            raise ValueError('Only service status and sudo permission reads are allowed.')
        return ' '.join(args)
    if remote_action:
        if args[:3] != _SUDO or len(args) < 4:
            raise ValueError('Remote management actions require the exact prefix sudo -n --.')
        _validate_service_action(args[3:])
        return ' '.join(args)
    at = 0
    if args[0] == 'sudo':
        if args[:3] != _SUDO or len(args) < 4:
            raise ValueError('Reviewed sudo commands require the exact prefix sudo -n --.')
        at = 3
    tail = args[at:]
    if tail[0] in ('systemctl', 'galera_new_cluster'):
        _validate_service_action(tail)
        return ' '.join(args)
    if tail[0] not in ALLOWED_PROGRAMS:
        raise ValueError('This program is not allowed for Galera host commands.')
    return ' '.join(args)


class HostResult(dict):
    """The result of :func:`run`. Its ``output`` item is display text, with
    the SSH secret replaced. The same text before that replacement is kept
    as an attribute, not an item, so a caller that stores, copies into a
    new dict or serializes the result never carries it: read it only
    through :func:`parse_text`."""

    __slots__ = ('_parse_text',)


def parse_text(result):
    """The host output for reading typed facts (a MainPID, a unit state, a
    recovered position) before the SSH secret was replaced in it.

    The replacement is literal, so a short secret such as ``42`` turns
    ``MainPID=4242`` into ``MainPID=[redacted][redacted]`` and the fact
    reads as missing. Control characters are escaped as in ``output``.
    Never store or show this text: show ``output``, and redact any text
    fact parsed from it. A result that did not come from run() gives its
    ``output``.
    """
    text = getattr(result, '_parse_text', None)
    if isinstance(text, str):
        return text
    output = result.get('output') if isinstance(result, dict) else None
    return output if isinstance(output, str) else ''


_TERMINAL_TRANS = {
    cp: '\\u%04x' % cp
    for cp in (
        tuple(range(0x00, 0x09))
        + tuple(range(0x0B, 0x20))
        + tuple(range(0x7F, 0xA0))
        + (0x061C, 0x200E, 0x200F)
        + tuple(range(0x202A, 0x202F))
        + tuple(range(0x2066, 0x206A))
    )
}


def _bounded_terminal_text(text, cap):
    """Escape terminal controls up to *cap* output characters without building 6x."""
    if not text:
        return text, False
    if cap <= 0:
        return '', True
    if _TERMINAL_CONTROLS.search(text) is None:
        if len(text) > cap:
            return text[:cap], True
        return text, False
    out = []
    total = 0
    idx = 0
    length = len(text)
    over = False
    while idx < length:
        chunk = text[idx:idx + 65536]
        idx += len(chunk)
        if _TERMINAL_CONTROLS.search(chunk) is not None:
            chunk = chunk.translate(_TERMINAL_TRANS)
        if total + len(chunk) > cap:
            need = cap - total
            if need > 0:
                out.append(chunk[:need])
            over = True
            break
        out.append(chunk)
        total += len(chunk)
    return ''.join(out), over


def _safe_output(data, secret, incomplete=False):
    # A cap or interruption can split the final password in the middle,
    # including within a UTF-8 character. Remove that suffix before decoding.
    if incomplete and secret:
        encoded = secret.encode('utf-8')
        for length in range(min(len(data), len(encoded) - 1), 0, -1):
            if data.endswith(encoded[:length]):
                data = data[:-length] + b'[redacted]'
                break
    return terminal_text(dbops.redact(data.decode('utf-8', 'replace'), secret))


def run(argv, ssh_record, secret, timeout_s, cancel=None, cap=_DEFAULT_CAP,
        host_key_alias=None, on_spawn=None, read_only=False, before_login=None,
        remote_action=False, trace=False, stdin_bytes=None, parse_only=False):
    """Run once and return exit_code, output, truncated, outcome and reason.

    ``ssh_record`` comes from ssh_connections.get and includes its private
    ``_known_hosts`` path. ``secret`` is explicitly supplied, never fetched
    here. ``host_key_alias`` is required: the reviewed lookup name the pinned
    trust file is searched under. ``cancel`` is a threading.Event or another
    object with is_set().
    Invalid arguments and authentication setup raise before the remote SSH
    spawn. A failed spawn is error; any interruption after spawn is unknown.
    ``on_spawn()`` runs immediately after Popen succeeds, before helper binding
    or output setup, and must not do network or other slow work. Failures before
    that point never signal a possible run.
    Output is capped in bytes before UTF-8 decoding, and the sanitized text
    is capped at the same budget in characters (each control character
    expands to its six-character escape), so the result never exceeds it.
    """
    command = _command(argv, read_only=read_only, remote_action=remote_action, trace=trace)
    if type(parse_only) is not bool:
        raise ValueError('The parse-only flag must be a boolean.')
    if parse_only and not trace:
        raise ValueError('Only trace mode supports parse-only output.')
    if stdin_bytes is not None and (not trace or type(stdin_bytes) is not bytes
                                    or len(stdin_bytes) > TRACE_STDIN_CAP):
        raise ValueError('Only trace mode accepts program bytes, at most 64 KiB.')
    if (type(timeout_s) not in (int, float) or not math.isfinite(timeout_s) or timeout_s <= 0):
        raise ValueError('The SSH command timeout must be a finite positive number of seconds.')
    if cap is _DEFAULT_CAP:
        cap = TRACE_OUTPUT_CAP if trace else 1 << 20
    if type(cap) is not int or cap < 0:
        raise ValueError('The SSH command output cap must be a non-negative integer.')
    if trace:
        cap = min(cap, TRACE_OUTPUT_CAP)
    if cancel is not None and not callable(getattr(cancel, 'is_set', None)):
        raise ValueError('The cancellation flag must provide is_set().')
    if on_spawn is not None and not callable(on_spawn):
        raise ValueError('The spawn callback must be callable.')
    if before_login is not None and not callable(before_login):
        raise ValueError('The login guard must be callable.')
    if not isinstance(ssh_record, dict):
        raise ValueError('Expected a saved SSH connection.')
    record = dict(ssh_record)
    # A host command may never omit the workspace's explicit host-key trust.
    sftp.quoted_path(record.get('_known_hosts'))
    # The pinned trust file binds to this node only through the reviewed
    # lookup name; without it the run must not reach any spawn.
    if not isinstance(host_key_alias, str) or not host_key_alias:
        raise ValueError('A host command requires the reviewed SSH host-key alias.')
    spec = ssh_tunnel.ssh_fields({'ssh_host': record.get('host'), 'ssh_user': record.get('user'),
                                  'ssh_port': record.get('port')})
    if not spec:
        raise ValueError('An SSH host is required.')
    if secret is not None:
        secret = sftp.check_password(secret)
        if secret in command:
            raise ValueError('An SSH secret cannot be part of a host command.')
    result = HostResult(exit_code=None, output='', truncated=False, outcome='error', reason=None)
    if cancel is not None and cancel.is_set():
        result['reason'] = 'Cancelled before SSH started; nothing was run.'
        return result

    helper, process, worker, writer = None, None, None, None
    output = bytearray()
    stopped, changed, drained, overflow = (threading.Event() for _ in range(4))
    failed = []
    env = {}

    def drain():
        try:
            while not stopped.is_set():
                chunk = process.stdout.read(min(65536, cap - len(output) + 1))
                if not chunk:
                    break
                remaining = cap - len(output)
                output.extend(chunk[:remaining])
                if len(chunk) > remaining:
                    overflow.set()
                    break
        except Exception:
            failed.append(True)
        finally:
            try:
                process.stdout.close()
            except (OSError, ValueError):
                failed.append(True)
            drained.set()
            changed.set()

    def feed():
        # A remote process can stop reading stdin. Keep this bounded by the
        # same timeout/cancel loop as stdout, then reap before joining it.
        try:
            view = memoryview(stdin_bytes or b'')
            while view and not stopped.is_set() and not (cancel is not None and cancel.is_set()):
                sent = process.stdin.write(view)
                if not sent:
                    raise OSError('SSH stdin closed.')
                view = view[sent:]
        except (OSError, ValueError):
            failed.append(True)
        finally:
            try:
                process.stdin.close()
            except (OSError, ValueError):
                failed.append(True)
            changed.set()

    try:
        env, helper = sftp._ssh_environment(secret)
        binary = sftp.find_ssh()
        options = sftp.ssh_options(record, has_secret=secret is not None, binary=binary,
                                   host_key_alias=host_key_alias, pin_known_hosts=True)
        ssh_argv = [binary, '-T'] + options + ['-o', 'RequestTTY=no', '--', spec['ssh_host'], command]
        if cancel is not None and cancel.is_set():
            result['reason'] = 'Cancelled before SSH started; nothing was run.'
            return result
        if before_login is not None:
            before_login()
        deadline = time.monotonic() + timeout_s
        try:
            process = subprocess.Popen(ssh_argv, stdin=subprocess.PIPE if trace else subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, env=env, bufsize=0, **sftp._ssh_process_options())
        except (OSError, subprocess.SubprocessError) as exc:
            result['reason'] = terminal_text(dbops.redact('Could not start SSH: ' + str(exc), secret))
            return result
        result['outcome'] = 'unknown'
        try:
            if on_spawn is not None:
                on_spawn()
            if helper is not None:
                helper.bind(process.pid)
            if cancel is not None and cancel.is_set():
                result['reason'] = 'SSH was cancelled; it may have run.'
            elif deadline - time.monotonic() <= 0:
                result['reason'] = 'SSH timed out; it may have run.'
            else:
                if os.name == 'nt':
                    ssh_tunnel._join_job(process)
                reader = threading.Thread(target=drain, name='galera-ssh-output', daemon=True)
                reader.start()
                worker = reader  # Only a started thread may be joined in cleanup.
                if trace:
                    writer = threading.Thread(target=feed, name='trace-ssh-input', daemon=True)
                    writer.start()
                while True:
                    changed.clear()
                    if cancel is not None and cancel.is_set():
                        result['reason'] = 'SSH was cancelled; it may have run.'
                        break
                    if overflow.is_set():
                        result['truncated'] = True
                        result['reason'] = 'SSH output exceeded the %d-byte limit; it may have run.' % cap
                        break
                    if failed:
                        result['reason'] = 'SSH output could not be read completely; it may have run.'
                        break
                    exit_code = process.poll()
                    if drained.is_set() and exit_code is not None:
                        result['exit_code'] = exit_code
                        if exit_code == 0:
                            result['outcome'] = 'ok'
                        elif exit_code == 255 or exit_code < 0:
                            result['reason'] = 'SSH ended without confirming the command result; it may have run.'
                        else:
                            result['outcome'] = 'error'
                            result['reason'] = 'The host command exited with status %d.' % exit_code
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        result['reason'] = 'SSH timed out; it may have run.'
                        break
                    changed.wait(min(remaining, 0.05))
        except Exception as exc:
            result['reason'] = terminal_text(dbops.redact('SSH was interrupted; it may have run. ' + str(exc), secret))
    finally:
        stopped.set()
        try:
            if process is not None:
                # Reuse client tree cleanup, including Windows taskkill /T
                # and a direct-child fallback. The leader may have exited
                # while a child still owns its output pipe.
                from .managed_shell import _kill_probe
                try:
                    _kill_probe(process, env)
                except OSError:
                    try:
                        if process.poll() is None:
                            process.kill()
                    except OSError:
                        result.update(outcome='unknown', reason='SSH cleanup could not be confirmed; it may have run.')
                cleanup_deadline = time.monotonic() + _CLEANUP_SECONDS
                try:
                    process.wait(timeout=max(0.0, cleanup_deadline - time.monotonic()))
                except (OSError, subprocess.TimeoutExpired):
                    result.update(outcome='unknown', reason='SSH cleanup could not be confirmed; it may have run.')
                if worker is not None:
                    worker.join(max(0.0, cleanup_deadline - time.monotonic()))
                if writer is not None:
                    writer.join(max(0.0, cleanup_deadline - time.monotonic()))
                if worker is not None and worker.is_alive():
                    result.update(outcome='unknown', reason='SSH output did not finish; it may have run.')
                else:
                    for pipe in (process.stdin, process.stdout, process.stderr):
                        if pipe is not None:
                            try:
                                pipe.close()
                            except (OSError, ValueError):
                                pass
        finally:
            if helper is not None:
                helper.close()
        # A final reader event may race with cancellation or timeout. Preserve
        # truncation and never turn an incomplete read into a successful exit.
        result['truncated'] = result['truncated'] or overflow.is_set()
        if result['truncated'] or failed:
            result['outcome'] = 'unknown'
        raw_text = output.decode('utf-8', 'replace')
        if parse_only:
            # Trace callers parse _parse_text directly and never display output,
            # so skip the full redacted copy and release the bytearray early.
            output.clear()
            text, text_over = _bounded_terminal_text(raw_text, cap)
            del raw_text
            out_text = ''
            out_over = False
        else:
            # Typed facts are parsed from the text before the secret is replaced
            # (parse_text); only the display text below carries the replacement.
            safe_raw = raw_text
            if result['outcome'] == 'unknown' and secret:
                encoded = secret.encode('utf-8')
                for length in range(min(len(output), len(encoded) - 1), 0, -1):
                    if output.endswith(encoded[:length]):
                        safe_raw = (bytes(output[:-length]) + b'[redacted]').decode('utf-8', 'replace')
                        break
            output.clear()
            text, text_over = _bounded_terminal_text(raw_text, cap)
            del raw_text
            redacted = dbops.redact(safe_raw, secret)
            del safe_raw
            out_text, out_over = _bounded_terminal_text(redacted, cap)
            del redacted
        # terminal_text expands every control character to a six-character
        # escape, so the byte-capped read can still return far more than the
        # cap in characters. Apply the same budget to the sanitized text.
        if out_over or text_over:
            result['truncated'] = True
            result['outcome'] = 'unknown'
            if result['reason'] is None:
                result['reason'] = ('The command output exceeded the %d-byte limit after terminal '
                                    'sanitization; it may have run.' % cap)
        result['output'] = out_text
        result._parse_text = text
    return result
