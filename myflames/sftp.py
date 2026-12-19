"""Bounded SFTP v3 over system OpenSSH, with no third-party dependencies.

Wire format: https://www.ietf.org/archive/id/draft-ietf-secsh-filexfer-02.txt.
One session serializes operations; transfers pipeline at most eight requests.
stdin/stdout carry only SFTP packets. ssh_watchdog cannot be reused because it
replaces both streams with DEVNULL. We instead own the process group, kill it
on close/error/timeout, and register exit cleanup. Unlike the tunnel watchdog,
this does not guarantee cleanup following SIGKILL of the Python parent.

Password mode uses a single-use askpass file, strict host-key verification,
and no password in argv or environment. OpenSSH 8.4+ is required for forced
askpass. Windows script-based askpass is unverified and fails closed with
SftpAuthError; keys/agent still uses the Windows kill-on-close job. The POSIX
askpass helper uses /bin/sh, including in the packaged app.
"""
import atexit
import collections
import os
import posixpath
import queue
import re
import secrets
import shlex
import shutil
import signal
import stat as statmod
import struct
import subprocess
import tempfile
import threading
import time

from . import dbops, read_cancel, secret_store, ssh_tunnel
from .connector import ConnectorError, terminal_text

INIT, VERSION, OPEN, CLOSE, READ, WRITE, LSTAT, FSTAT = 1, 2, 3, 4, 5, 6, 7, 8
EXTENDED, EXTENDED_REPLY = 200, 201
SETSTAT, FSETSTAT, OPENDIR, READDIR, REMOVE, MKDIR, RMDIR, REALPATH, STAT, RENAME = 9, 10, 11, 12, 13, 14, 15, 16, 17, 18
STATUS, HANDLE, DATA, NAME, ATTRS = 101, 102, 103, 104, 105
CHUNK_SIZE = 256 * 1024
# Every SFTP server must accept 32 KiB of data per READ or WRITE. A larger
# chunk is used only up to the limits a server states (limits@openssh.com):
# OpenSSH's sftp-server closes the session on any message over 256 KiB,
# headers included, so a 256 KiB WRITE is never sent as is.
SAFE_CHUNK = 32 * 1024
PIPELINE = 8
PACKET_TIMEOUT = 30.0
# One packet timeout bounds each READ; a trickling peer (one byte per READ)
# must not stretch a small evidence read beyond one shared deadline.
READ_SMALL_DEADLINE = 30.0
# A kill between askpass creation and sign-in leaves the 0600 secret file
# behind; sign-in never legitimately takes an hour, so older helpers are
# stale and swept.
ASKPASS_MAX_AGE = 3600
MAX_PACKET = 1024 * 1024
MAX_ENTRIES = 100000
_STATUS_NAMES = {1: 'End of file', 2: 'No such file', 3: 'Permission denied', 4: 'Failure',
                 5: 'Bad message', 6: 'No connection', 7: 'Connection lost', 8: 'Operation unsupported'}
_OPEN_SESSIONS = set()
_OPEN_SESSIONS_LOCK = threading.Lock()
_CACHE_LOCK = threading.RLock()
_SESSIONS = collections.OrderedDict()


class SftpError(ConnectorError):
    """Protocol/transport error. ``code`` is the SFTP status, when supplied.

    ``read_small`` supplies a stable ``reason`` for evidence collection;
    other operations retain their existing status and authentication errors.
    """

    def __init__(self, message, code=None, reason=None):
        super().__init__(message)
        self.code = code
        if reason is not None:
            self.reason = reason


class SftpAuthError(SftpError):
    """SSH could not authenticate, or cannot safely deliver a saved password."""

    reason = 'auth_failed'


class SftpHostKeyUnknown(SftpError):
    reason = 'host_key_unknown'


class SftpHostKeyChanged(SftpError):
    reason = 'host_key_changed'


class SftpSshMissing(SftpError):
    reason = 'ssh_missing'


class SftpCancelled(SftpError):
    """The caller cancelled a transfer between chunks."""


class SftpLocalError(SftpError):
    """A problem with the local file (it shrank, the disk refused a write).

    It fails one file, not the session: ``code`` is 0, never the None that
    marks a transport or protocol failure (sftp_jobs._session_failure).
    """

    def __init__(self, message):
        super().__init__(message, code=0)


def remote_path(path):
    if not isinstance(path, str) or not path or len(path) > 4096 or '\x00' in path:
        raise ValueError('Enter a remote path of 1 to 4096 characters without a null character.')
    return posixpath.normpath(path)


def entry_name(name):
    """A READDIR name is one component, never a server-selected path."""
    if not isinstance(name, str) or not name or name == '..' or '/' in name or '\x00' in name:
        raise SftpError('The SFTP server returned an unsafe directory entry name.')
    return name


def _u32(number):
    return struct.pack('>I', number)


def _string(value):
    raw = value.encode('utf-8') if isinstance(value, str) else value
    return _u32(len(raw)) + raw


class _Cursor(object):
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, count):
        if count < 0 or count > len(self.data) - self.at:
            raise SftpError('The SFTP server returned an incomplete packet.')
        result = self.data[self.at:self.at + count]
        self.at += count
        return result

    def uint(self):
        return struct.unpack('>I', self.take(4))[0]

    def uint64(self):
        return struct.unpack('>Q', self.take(8))[0]

    def string(self):
        return self.take(self.uint())

    def text(self):
        try:
            return self.string().decode('utf-8')
        except UnicodeError:
            raise SftpError('The SFTP server returned a name that is not UTF-8.') from None

    def end(self):
        if self.at != len(self.data):
            raise SftpError('The SFTP server returned unexpected packet data.')

    def attrs(self):
        flags = self.uint()
        if flags & ~0x8000000f:
            raise SftpError('The SFTP server returned unknown file attribute flags.')
        size = self.uint64() if flags & 1 else None
        if flags & 2:
            self.uint(), self.uint()  # uid, gid are not part of our public view.
        mode = self.uint() if flags & 4 else None
        mtime = None
        if flags & 8:
            self.uint()
            mtime = self.uint()
        if flags & 0x80000000:
            count = self.uint()
            if count > len(self.data) // 8:
                raise SftpError('The SFTP server returned too many extended attributes.')
            for _ in range(count):
                self.string(), self.string()
        return {'size': size, 'mtime': mtime, 'is_dir': bool(mode is not None and statmod.S_ISDIR(mode)),
                'mode': mode}


class _Askpass(object):
    """A private executable wrapper and a one-use, exclusively created file.

    The helper answers only the ssh process myflames started: ssh runs askpass
    as its own child, while a ProxyJump or ProxyCommand ssh (a grandchild that
    inherits SSH_ASKPASS) would hand the secret to the bastion. ``bind(pid)``
    records that ssh's pid right after it starts; the helper waits up to 5 s
    for it and refuses any other parent. Absolute /bin tools: no PATH lookup.
    """

    def __init__(self, password):
        self.directory = tempfile.mkdtemp(prefix='myflames-ssh-')
        self.helper = os.path.join(self.directory, 'askpass')
        self.secret_file = os.path.join(self.directory, secrets.token_hex(16))
        self.pid_file = os.path.join(self.directory, 'parent')
        try:
            os.chmod(self.directory, 0o700)
            self._write(self.secret_file, (password + '\n').encode('utf-8'), 0o600)
            # Unlink before writing stdout, including on a broken output pipe.
            quoted, pid = shlex.quote(self.secret_file), shlex.quote(self.pid_file)
            script = ('#!/bin/sh\n'
                      'i=0\n'
                      'while [ ! -s %s ] && [ $i -lt 100 ]; do /bin/sleep 0.05; i=$((i+1)); done\n'
                      '[ -s %s ] && [ "$PPID" = "$(/bin/cat %s)" ] || exit 1\n'
                      'exec 3<%s || exit 1\n'
                      '/bin/rm -f -- %s\n'
                      '/bin/cat <&3\n') % (pid, pid, pid, quoted, quoted)
            self._write(self.helper, script.encode('utf-8'), 0o700)
        except BaseException:
            self.close()
            raise

    def bind(self, pid):
        """The pid of the ssh this helper may answer (written once, 0600)."""
        self._write(self.pid_file, str(int(pid)).encode('ascii'), 0o600)

    @staticmethod
    def _write(path, data, mode):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), mode)
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)

    def close(self):
        shutil.rmtree(self.directory, ignore_errors=True)


_ASKPASS_ENTRY = re.compile(r'(askpass|parent|[0-9a-f]{32})\Z')


def sweep_askpass_folders(root=None, now=None):
    """Remove askpass folders an earlier myflames process left behind (it was
    killed between helper creation and sign-in): only folders named like ours,
    owned by this user, past the age a sign-in could take, holding nothing but
    the helper's own files, and never through a link. Returns the removed."""
    root = root or tempfile.gettempdir()
    now = time.time() if now is None else now
    removed = []
    try:
        names = os.listdir(root)
    except OSError:
        return removed
    for name in names:
        if not name.startswith('myflames-ssh-'):
            continue
        path = os.path.join(root, name)
        try:
            info = os.lstat(path)
            if not statmod.S_ISDIR(info.st_mode):
                continue
            if hasattr(os, 'getuid') and info.st_uid != os.getuid():
                continue
            if now - info.st_mtime < ASKPASS_MAX_AGE:
                continue
            entries = os.listdir(path)
            if any(not _ASKPASS_ENTRY.match(entry) or os.path.islink(os.path.join(path, entry))
                   or not os.path.isfile(os.path.join(path, entry)) for entry in entries):
                continue
            shutil.rmtree(path)
            removed.append(path)
        except OSError:
            continue
    return removed


def check_password(password):
    if not isinstance(password, str) or not 1 <= len(password) <= 1024:
        raise ValueError('The SSH password must be a string of 1 to 1024 characters.')
    if any(c in password for c in ('\x00', '\r', '\n')):
        raise ValueError('The SSH password cannot contain a null character or a line break.')
    try:
        password.encode('utf-8')
    except UnicodeError:
        raise ValueError('The SSH password must contain valid Unicode characters.') from None
    return password


def quoted_path(path):
    # ssh expands %-tokens and ${VAR} in IdentityFile and known-hosts paths,
    # so a path with % or $ would name another file: refused, not escaped.
    if (not isinstance(path, str) or not os.path.isabs(path) or any(c in path for c in '"%$')
            or any(ord(c) < 32 or ord(c) == 127 for c in path)):
        raise ValueError('SSH file paths must be absolute and contain no quotes, %, $ or control characters.')
    return '"' + path + '"'


_KEYCHAIN_OPTION = {}
_SESSION_OPTION_KEYS = {}
_SESSION_PINS = (('forkafterauthentication', 'ForkAfterAuthentication', 'no'),
                 ('sessiontype', 'SessionType', 'default'),
                 ('stdinnull', 'StdinNull', 'no'))
_DEFAULT_GLOBAL = ('/etc/ssh/ssh_known_hosts', '/etc/ssh/ssh_known_hosts2')


def _paths_of(value):
    """The paths of one ssh -G list. ssh prints them unquoted and separated by
    spaces, so a path may contain spaces (/Users/John Smith/.ssh/known_hosts,
    "/team /known_hosts"). A missing file trusts nothing, so the filesystem
    settles each boundary: cut after a name that is an existing file, or before
    a word that starts a new path when joining both names nothing that exists.
    Relative paths are resolved like ssh does, from this process's folder
    (ssh inherits it)."""
    words = value.strip().split(' ')
    paths, current = [], ''
    for word in words:
        if not current:
            current = word
            continue
        joined = current + ' ' + word
        starts = word.startswith(('/', '~')) or re.match(r'[A-Za-z]:[\\/]', word) is not None
        if os.path.isfile(os.path.expanduser(current)) or (starts and not os.path.exists(os.path.expanduser(joined))):
            paths.append(current)
            current = word
        else:
            current = joined
    if current:
        paths.append(current)
    # Windows: the null device stays NUL (abspath would turn it into \\.\NUL,
    # which no pinned-file comparison expects).
    return [path if (os.name == 'nt' and path.upper() == 'NUL') else os.path.abspath(os.path.expanduser(path))
            for path in paths if path]


def known_hosts_config(binary, spec):
    """(user files, global files) ssh consults for this endpoint, from
    ``ssh -G``; the OpenSSH defaults when it cannot say. Sessions keep the
    user files and use the global list plus myflames' file; the host-key scan
    searches exactly those, so both judge trust from the same files.

    Windows: no global files. Windows OpenSSH reads
    %ProgramData%\\ssh\\ssh_known_hosts (``ssh -G`` prints it as
    ``__PROGRAMDATA__\\ssh/ssh_known_hosts``); myflames takes host keys only
    from the user's own files and its own file there."""
    argv = [binary, '-G']
    if spec.get('ssh_port'):
        argv += ['-p', str(spec['ssh_port'])]
    if spec.get('ssh_user'):
        argv += ['-l', spec['ssh_user']]
    found = {}
    try:
        out = subprocess.run(argv + ['--', spec['ssh_host']], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, env=ssh_tunnel.ssh_environment(), timeout=10)
        for line in out.stdout.decode('utf-8', 'replace').splitlines():
            key, _, value = line.partition(' ')
            if key in ('userknownhostsfile', 'globalknownhostsfile') and value.strip():
                found[key] = _paths_of(value)
    except (OSError, subprocess.SubprocessError):
        pass
    home = os.path.join(ssh_tunnel.ssh_home(), '.ssh')
    user = found.get('userknownhostsfile') or [os.path.join(home, 'known_hosts'), os.path.join(home, 'known_hosts2')]
    if os.name == 'nt':
        return user, []
    global_files = found.get('globalknownhostsfile') or (list(_DEFAULT_GLOBAL) if os.name == 'posix' else [])
    return user, global_files


def _knows_use_keychain(binary):
    """Whether this ssh is Apple's, which accepts UseKeychain (others reject it)."""
    if binary not in _KEYCHAIN_OPTION:
        try:
            known = subprocess.run([binary, '-o', 'UseKeychain=no', '-G', 'localhost'],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   env=ssh_tunnel.ssh_environment(), timeout=5).returncode == 0
        except (OSError, subprocess.SubprocessError):
            known = False
        _KEYCHAIN_OPTION[binary] = known
    return _KEYCHAIN_OPTION[binary]


_TRANSPORT_OPTION_PROBES = {}


def _knows_transport_option(binary, assignment):
    """Whether this ssh accepts one option, probed without connecting.

    ``ssh -G`` omits keywords it accepts but never prints a default for
    (KnownHostsCommand on OpenSSH 10.5), so presence in the dump cannot be
    the only check. A completed answer is cached; a missing binary is not.
    """
    key = (binary, assignment)
    if key not in _TRANSPORT_OPTION_PROBES:
        try:
            known = subprocess.run([binary, '-o', assignment, '-G', 'localhost'],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   env=ssh_tunnel.ssh_environment(), timeout=5).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False
        _TRANSPORT_OPTION_PROBES[key] = known
    return _TRANSPORT_OPTION_PROBES[key]


def _session_config(binary, spec, clean=False):
    """Read local configuration once, without opening an SSH connection.

    A clean read detects keywords the executable supports, independent of the
    user's settings. Endpoint reads retain those settings for the run guard.
    Older clients omit newer keywords; a failed read is distinct from that.
    """
    argv = [binary, '-G']
    if clean:
        argv += ['-F', 'NUL' if os.name == 'nt' else '/dev/null']
    if spec.get('ssh_port'):
        argv += ['-p', str(spec['ssh_port'])]
    if spec.get('ssh_user'):
        argv += ['-l', spec['ssh_user']]
    try:
        result = subprocess.run(argv + ['--', spec['ssh_host']], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=ssh_tunnel.ssh_environment(), timeout=10)
        if result.returncode:
            return None
        config = {}
        for line in result.stdout.decode('utf-8').splitlines():
            key, separator, value = line.partition(' ')
            if not separator or not key:
                return None
            if key in config and key in ('forkafterauthentication', 'sessiontype', 'stdinnull', 'remotecommand'):
                return None
            config[key] = value.strip()
        return config or None
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return None


def _session_option_keys(binary):
    """Cache only successful capability reads, never a transient failure."""
    if binary not in _SESSION_OPTION_KEYS:
        config = _session_config(binary, {'ssh_host': 'localhost'}, clean=True)
        if config is None:
            return frozenset()
        _SESSION_OPTION_KEYS[binary] = frozenset(config)
    return _SESSION_OPTION_KEYS[binary]


def session_overrides_ok(binary, record):
    """Return ``(ok, reason)`` for session settings in the user's ssh_config.

    Run review calls this before applying our command-line pins. An unsupported
    keyword is absent on older clients, while an unreadable configuration or a
    session-changing setting refuses run mode. No login or secret is needed.
    """
    spec = ssh_tunnel.ssh_fields({'ssh_host': record.get('host'), 'ssh_user': record.get('user'),
                                  'ssh_port': record.get('port')})
    config = _session_config(binary, spec) if spec else None
    if config is None:
        return False, 'The SSH session configuration could not be checked. Nothing was run.'
    for key, option, value in _SESSION_PINS:
        allowed = ('no', 'false') if value == 'no' else (value,)
        if key in config and config[key].lower() not in allowed:
            return False, 'Run over SSH requires %s=%s in the SSH configuration.' % (option, value)
    if config.get('remotecommand', 'none').lower() not in ('none', ''):
        return False, 'Run over SSH requires an SSH connection without RemoteCommand.'
    return True, None


def find_ssh():
    try:
        return ssh_tunnel.find_ssh()
    except ssh_tunnel.TunnelError:
        raise SftpSshMissing('ssh was not found. Install the OpenSSH client and try again.') from None


def ssh_options(record, has_secret=False, binary=None, host_key_alias=None, pin_known_hosts=False):
    """SSH options shared by SFTP and reviewed host commands, without a target.

    ``record`` has the saved SSH fields host/user/port/auth/key_path and the
    server-owned ``_known_hosts`` path (None only for the legacy SFTP seam).
    Local ``ssh -G`` reads configuration, never connects or trusts a key.
    The secret itself is handled only by ``_ssh_environment`` and askpass.
    Recovery pins its exact reviewed lookup name and the workspace trust file;
    ordinary Files sessions keep the user's configured trust files by default.
    """
    if not isinstance(record, dict) or type(has_secret) is not bool:
        raise ValueError('Expected SSH connection settings and a secret-presence boolean.')
    spec = ssh_tunnel.ssh_fields({'ssh_host': record.get('host'), 'ssh_user': record.get('user'),
                                  'ssh_port': record.get('port')})
    if not spec:
        raise ValueError('An SSH host is required.')
    auth, key_path = record.get('auth', 'agent'), record.get('key_path', '')
    known_hosts = record.get('_known_hosts')
    if auth not in ('agent', 'key', 'password'):
        raise ValueError('Choose agent, key or password for SSH authentication.')
    if auth == 'agent' and has_secret:
        raise ValueError('Agent authentication does not use a saved secret.')
    if auth == 'password' and not has_secret:
        raise SftpAuthError('Enter an SSH password for password sign-in.')
    if auth == 'key':
        quoted_path(key_path)
        secret_store.check_public_path(os.path.realpath(key_path))
    elif key_path:
        raise ValueError('A key file is only used with key authentication.')
    if known_hosts is not None:
        quoted_path(known_hosts)
    if type(pin_known_hosts) is not bool:
        raise ValueError('Pin known hosts must be a boolean.')
    if pin_known_hosts:
        quoted_path(known_hosts)
    if host_key_alias is not None and (not isinstance(host_key_alias, str)
            or re.fullmatch(r'[A-Za-z0-9._:\[\]-]{1,4096}', host_key_alias) is None):
        raise ValueError('The SSH host-key alias must be an explicit host lookup name.')
    binary = binary or find_ssh()
    options = ['-o', 'LogLevel=ERROR', '-o', 'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no',
               '-o', 'PermitLocalCommand=no', '-o', 'ControlMaster=no', '-o', 'ControlPath=none',
               '-o', 'ClearAllForwardings=yes', '-o', 'ForwardAgent=no', '-o', 'ForwardX11=no',
               '-o', 'ConnectTimeout=10', '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=2']
    keys = _session_option_keys(binary)
    for key, option, value in _SESSION_PINS:
        if key in keys:
            options += ['-o', option + '=' + value]
    if host_key_alias is not None:
        options += ['-o', 'HostKeyAlias=' + host_key_alias]
    if pin_known_hosts:
        # Pinned files alone do not decide the accepted key: loopback and
        # proxy host authentication skip the check, and DNS or command lookup
        # adds names outside them. Pin every shortcut off (R1).
        options += ['-o', 'NoHostAuthenticationForLocalhost=no', '-o', 'VerifyHostKeyDNS=no',
                    '-o', 'CheckHostIP=no']
        for assignment in ('KnownHostsCommand=none', 'NoHostAuthenticationForProxyCommand=no'):
            if (assignment.split('=', 1)[0].lower() in keys
                    or _knows_transport_option(binary, assignment)):
                options += ['-o', assignment]
        options += ['-o', 'UserKnownHostsFile=' + quoted_path(known_hosts),
                    '-o', 'GlobalKnownHostsFile=' + ssh_tunnel.null_file()]
    elif known_hosts is not None:
        paths = []
        # Windows: myflames' file alone, never the machine-wide one
        # (known_hosts_config); the user's own files still apply.
        for path in ([] if os.name == 'nt' else known_hosts_config(binary, spec)[1]):
            try:
                paths.append(quoted_path(path))
            except ValueError:
                pass
        options += ['-o', 'GlobalKnownHostsFile=' + ' '.join(paths + [quoted_path(known_hosts)])]
    elif os.name == 'nt':
        # No myflames file given (the legacy seam): still never the machine-wide file.
        options += ['-o', 'GlobalKnownHostsFile=' + ssh_tunnel.null_file()]
    if auth == 'key':
        options += ['-o', 'IdentityFile=' + quoted_path(key_path), '-o', 'IdentitiesOnly=yes',
                    '-o', 'PreferredAuthentications=publickey']
    if not has_secret:
        options += ['-o', 'BatchMode=yes']
    else:
        options += ['-o', 'BatchMode=no', '-o', 'NumberOfPasswordPrompts=1']
        if auth == 'key':
            # Never copy a myflames-held passphrase into the agent or Keychain.
            options += ['-o', 'AddKeysToAgent=no']
            if _knows_use_keychain(binary):
                options += ['-o', 'UseKeychain=no']
        if auth == 'password':
            options += ['-o', 'PreferredAuthentications=password', '-o', 'PubkeyAuthentication=no']
    if spec.get('ssh_port'):
        options += ['-p', str(spec['ssh_port'])]
    if spec.get('ssh_user'):
        options += ['-l', spec['ssh_user']]
    return options


def _ssh_environment(secret):
    """Return the allowlisted environment and optional single-use helper.

    The caller binds the helper to the spawned SSH pid, then closes it on
    every exit path. Only the helper's path is present in the environment.
    """
    env = ssh_tunnel.ssh_environment()
    helper = None
    if secret is not None:
        secret = check_password(secret)
        if os.name == 'nt':
            raise SftpAuthError('SSH password and key passphrase sign-in are unavailable on Windows in this build. '
                                'Use SSH keys without a passphrase or an agent.')
        # A killed process never closed its helper: sweep stale leftovers
        # before this login adds its own folder.
        sweep_askpass_folders()
        try:
            helper = _Askpass(secret)
        except Exception:
            raise SftpAuthError('The private SSH password helper could not be created.') from None
        env.update(SSH_ASKPASS=helper.helper, SSH_ASKPASS_REQUIRE='force', DISPLAY='myflames:0')
    return env, helper


def _ssh_process_options():
    """Own the SSH process group, or adopt a suspended Windows child."""
    if os.name == 'posix':
        return {'start_new_session': True}
    if os.name == 'nt':
        from .win_job import CREATE_SUSPENDED
        return {'creationflags': (getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0)
                                  | getattr(subprocess, 'CREATE_NO_WINDOW', 0) | CREATE_SUSPENDED)}
    raise SftpError('SSH is unavailable on this operating system.')


class SftpSession(object):
    """One SSH subprocess. ``before_login`` rechecks consent just before spawn.

    ``_process`` is the pipe-based test transport seam, with no login to guard.
    """

    def __init__(self, spec, auth='agent', key_path='', secret=None, known_hosts=None,
                 _process=None, packet_timeout=PACKET_TIMEOUT, before_login=None,
                 host_key_alias=None, pin_known_hosts=False):
        self.spec = ssh_tunnel.ssh_fields(spec)
        if not self.spec:
            raise ValueError('An SSH host is required for file transfer.')
        if auth not in ('agent', 'key', 'password'):
            raise ValueError('Choose agent, key or password for SSH authentication.')
        if auth == 'agent' and secret is not None:
            raise ValueError('Agent authentication does not use a saved secret.')
        if auth == 'password' and secret is None:
            raise SftpAuthError('Enter an SSH password for password sign-in.')
        if auth == 'key':
            quoted_path(key_path)
        elif key_path:
            raise ValueError('A key file is only used with key authentication.')
        if known_hosts is not None:
            quoted_path(known_hosts)
        self.auth, self.key_path, self.known_hosts = auth, key_path, known_hosts
        self.host_key_alias, self.pin_known_hosts = host_key_alias, pin_known_hosts
        self._password = check_password(secret) if secret is not None else None
        if self._password is not None and os.name == 'nt':
            raise SftpAuthError('SSH password and key passphrase sign-in are unavailable on Windows in this build. '
                                'Use SSH keys without a passphrase or an agent.')
        if auth == 'key':
            secret_store.check_public_path(os.path.realpath(key_path))
        self.packet_timeout = packet_timeout
        self._before_login = before_login
        self.lock = threading.RLock()
        self._close_lock = threading.Lock()
        self._closed = threading.Event()
        self._incoming = queue.Queue(maxsize=PIPELINE + 2)
        self._outgoing = queue.Queue(maxsize=1)
        self._threads = []
        self._stderr = bytearray()
        self._stderr_lock = threading.Lock()
        self._pending, self._waiting = {}, set()
        self._next_id = 0
        self._askpass = None
        self._ready = False  # True once the server answered INIT (signed in).
        self.extensions = frozenset()  # Names the server advertised in VERSION.
        self.process = None
        self._owns_group = _process is None
        try:
            self.process = _process if _process is not None else self._spawn()
            with _OPEN_SESSIONS_LOCK:
                _OPEN_SESSIONS.add(self)
            for target, name in ((self._reader, 'sftp-read'), (self._writer, 'sftp-write'),
                                 (self._read_stderr, 'sftp-stderr')):
                thread = threading.Thread(target=target, name=name, daemon=True)
                self._threads.append(thread)
                thread.start()
            self._send_packet(bytes([INIT]) + _u32(3))
            packet = _Cursor(self._packet())
            if packet.take(1) != bytes([VERSION]) or packet.uint() != 3:
                raise SftpError('The server does not support SFTP version 3.')
            self._ready = True
            extensions = set()
            while packet.at < len(packet.data):
                name, _value = packet.string(), packet.string()  # Bounded name/value pairs.
                extensions.add(name)
            self.extensions = frozenset(extensions)
            self.read_chunk = self.write_chunk = SAFE_CHUNK
            if b'limits@openssh.com' in extensions:
                self._limits()
            if self._askpass:
                self._askpass.close()  # Authentication is finished.
                self._askpass = None
        except BaseException:
            self.close()
            raise

    def _limits(self):
        """Chunk sizes from the server's stated limits, never above CHUNK_SIZE."""
        reply = self._request(EXTENDED, _string('limits@openssh.com'), EXTENDED_REPLY)
        _packet_length, read_length, write_length = reply.uint64(), reply.uint64(), reply.uint64()
        reply.uint64()  # Open handles: one per transfer here.
        reply.end()
        if read_length:
            self.read_chunk = min(CHUNK_SIZE, read_length)
        if write_length:
            self.write_chunk = min(CHUNK_SIZE, write_length)

    def safe(self, text):
        return terminal_text(dbops.redact(text, self._password))

    def _spawn(self):
        binary = find_ssh()
        record = dict(host=self.spec['ssh_host'], user=self.spec.get('ssh_user'), port=self.spec.get('ssh_port'),
                      auth=self.auth, key_path=self.key_path, _known_hosts=self.known_hosts)
        argv = [binary, '-T', '-s'] + ssh_options(record, has_secret=self._password is not None, binary=binary,
                                                host_key_alias=self.host_key_alias,
                                                pin_known_hosts=self.pin_known_hosts)
        env, self._askpass = _ssh_environment(self._password)
        argv += ['--', self.spec['ssh_host'], 'sftp']
        kwargs = dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, bufsize=0)
        kwargs.update(_ssh_process_options())
        if self._before_login is not None:
            self._before_login()
        try:
            process = subprocess.Popen(argv, **kwargs)
            self.process = process
            if self._askpass is not None:
                self._askpass.bind(process.pid)
            if os.name == 'nt':
                ssh_tunnel._join_job(process)
            return process
        except Exception as exc:
            raise SftpError(self.safe('Could not start SSH for file transfer: ' + str(exc))) from None

    def _enqueue(self, item):
        while not self._closed.is_set():
            try:
                self._incoming.put(item, timeout=0.1)
                return
            except queue.Full:
                pass

    def _read_exact(self, size):
        out = bytearray()
        while len(out) < size:
            part = self.process.stdout.read(size - len(out))
            if not part:
                raise EOFError()
            out.extend(part)
        return bytes(out)

    def _reader(self):
        try:
            while not self._closed.is_set():
                length = struct.unpack('>I', self._read_exact(4))[0]
                if not 1 <= length <= MAX_PACKET:
                    raise SftpError('The SFTP server returned an oversized or empty packet.')
                self._enqueue(self._read_exact(length))
        except (OSError, ValueError, EOFError, SftpError) as exc:
            self._enqueue(exc)

    def _writer(self):
        while not self._closed.is_set():
            try:
                data, done, result = self._outgoing.get(timeout=0.1)
            except queue.Empty:
                continue
            try:
                view = memoryview(data)
                while view:
                    written = self.process.stdin.write(view)
                    if not written:
                        raise OSError('SSH closed its input stream.')
                    view = view[written:]
                self.process.stdin.flush()
            except (OSError, ValueError) as exc:
                result.append(exc)
            finally:
                done.set()

    def _read_stderr(self):
        try:
            while not self._closed.is_set():
                data = self.process.stderr.read(4096)
                if not data:
                    break
                with self._stderr_lock:
                    self._stderr.extend(data)
                    del self._stderr[:-16384]
        except (OSError, ValueError):
            pass

    def _failure(self):
        # EOF on stdout can precede the stderr drainer by a scheduling slice.
        if len(self._threads) > 2:
            self._threads[2].join(0.1)
        with self._stderr_lock:
            raw = bytes(self._stderr).decode('utf-8', 'replace').replace('\r\n', '\n').replace('\r', '\n')
            detail = self.safe(raw)
        if self._askpass is not None:
            detail = detail.replace(self._askpass.directory, '[SSH credential helper]')
        target = ssh_tunnel.target_text(self.spec)
        lowered = detail.lower()
        if 'remote host identification has changed' in lowered or re.search(r'host key for .* has changed', lowered):
            offending = re.search(r'offending \S+ key in (.+?):(\d+)', detail, re.IGNORECASE)
            where = (' The trusted key is in %s, line %s: remove that line only after the administrator confirms '
                     'the new key, then connect again to trust it.' % (offending.group(1), offending.group(2))
                     if offending else '')
            return SftpHostKeyChanged('%s has a different host key from the trusted one. '
                                      'Verify the change with the host administrator.%s' % (target, where))
        if re.search(r'no .* host key is known for', lowered) or 'host key verification failed' in lowered:
            return SftpHostKeyUnknown('%s is not a trusted host yet.' % target)
        if 'permission denied' in lowered or 'authentication failed' in lowered:
            method = {'agent': 'your keys or agent', 'key': 'the selected key or its passphrase',
                      'password': 'the saved password'}[self.auth]
            return SftpAuthError('SSH sign-in failed for %s: the server did not accept %s.' % (target, method))
        if detail:
            return SftpError('SSH file transfer stopped. ' + detail[:400])
        if self._ready:
            return SftpError('The SSH connection to %s was lost.' % target)
        # ssh at LogLevel=ERROR says nothing when the server drops the
        # connection before sign-in, which OpenSSH 9.8+ does for a while after
        # failed sign-ins from the same address (PerSourcePenalties).
        return SftpError('%s closed the connection before sign-in. After failed sign-ins a server may refuse '
                         'connections from this computer for a short time: wait a moment and try again.' % target)

    def _timeout(self):
        self.close()
        raise SftpError('SSH file transfer timed out waiting for an SFTP packet; SSH was stopped.')

    def _send_packet(self, packet):
        if self._closed.is_set():
            raise SftpError('The SFTP session is closed.')
        done, result = threading.Event(), []
        self._outgoing.put((_u32(len(packet)) + packet, done, result))
        if not done.wait(self.packet_timeout):
            self._timeout()
        if result:
            error = self._failure()
            self.close()
            raise error

    def _packet(self, timeout=None):
        try:
            packet = self._incoming.get(timeout=self.packet_timeout if timeout is None else max(0, timeout))
        except queue.Empty:
            self._timeout()
        if isinstance(packet, BaseException):
            error = packet if isinstance(packet, SftpError) else self._failure()
            self.close()
            raise error
        return packet

    def _send(self, kind, payload=b''):
        self._next_id = self._next_id % 0xffffffff + 1
        rid = self._next_id
        self._waiting.add(rid)
        self._send_packet(bytes([kind]) + _u32(rid) + payload)
        return rid

    def _response(self, rid, expected):
        deadline = time.monotonic() + self.packet_timeout
        while rid not in self._pending:
            packet = _Cursor(self._packet(deadline - time.monotonic()))
            kind, received = packet.take(1)[0], packet.uint()
            if received not in self._waiting or received in self._pending:
                self.close()
                raise SftpError('The SFTP server returned an unknown or duplicate request ID.')
            self._pending[received] = (kind, packet)
        kind, packet = self._pending.pop(rid)
        self._waiting.remove(rid)
        if kind == STATUS:
            code = packet.uint()
            message = self.safe(packet.string().decode('utf-8', 'replace'))
            packet.string()  # language tag
            packet.end()
            if code:
                raise SftpError('%s: %s' % (_STATUS_NAMES.get(code, 'SFTP error %d' % code), message), code)
            if expected != STATUS:
                raise SftpError('The SFTP server returned success without the requested data.')
        elif kind != expected:
            raise SftpError('The SFTP server returned an unexpected reply type.')
        return packet

    def _request(self, kind, payload, expected=STATUS):
        return self._response(self._send(kind, payload), expected)

    def _handle(self, kind, payload):
        packet = self._request(kind, payload, HANDLE)
        handle = packet.string()
        packet.end()
        if len(handle) > 256 or not handle:
            raise SftpError('The SFTP server returned an invalid file handle.')
        return handle

    def _finish_handle(self, handle):
        # Drain outstanding pipeline replies before CLOSE. Cancellation must
        # not leave replies to poison the next operation on a cached session.
        if self._closed.is_set():
            return
        for rid in list(self._waiting):
            try:
                self._response(rid, self._pending.get(rid, (STATUS,))[0])
            except SftpError:
                if self._closed.is_set():
                    return
        self._request(CLOSE, _string(handle))

    def stat(self, path, follow_symlinks=True):
        with self.lock:
            packet = self._request(STAT if follow_symlinks else LSTAT, _string(remote_path(path)), ATTRS)
            attrs = packet.attrs()
            packet.end()
            return attrs

    def lstat(self, path):
        return self.stat(path, follow_symlinks=False)

    def read_small(self, path, limit=65536):
        """Read one small regular file into memory, without a local file.

        LSTAT refuses links and special files before OPEN; FSTAT checks the
        opened handle before any READ. SFTP v3 supplies no inode identity or
        no-follow OPEN flag, so this detects type/size changes, not a same-size
        replacement or a concurrent rewrite. Parent symlinks are permitted.
        The caller reports REALPATH separately when presenting evidence.
        """
        return self._read_small(path, limit, pseudo=False)

    def read_pseudo(self, path, limit=65536):
        """Read a regular procfs or sysfs file through EOF, ignoring its size."""
        return self._read_small(path, limit, pseudo=True)

    def _read_small(self, path, limit, pseudo):
        if (not isinstance(path, str) or not path.startswith('/') or '..' in path
                or re.fullmatch(r'[A-Za-z0-9_./-]{1,4096}', path) is None):
            raise SftpError('Use an absolute remote path without parent traversal or special characters.', reason='io')
        if type(limit) is not int or not 0 <= limit <= 65536:
            raise ValueError('The small-file limit must be an integer between 0 and 65536 bytes.')

        def regular(attrs):
            if attrs['mode'] is None or not statmod.S_ISREG(attrs['mode']):
                raise SftpError('The remote path must be a regular file.', reason='not_regular')
            if not pseudo and attrs['size'] is None:
                raise SftpError('The SFTP server did not report the file size.', reason='io')

        with self.lock:
            try:
                before = self.lstat(path)
                regular(before)
                size = before['size']
                if not pseudo and size > limit:
                    raise SftpError('The remote file exceeds the %d-byte limit.' % limit, reason='too_large')
                handle = self._handle(OPEN, _string(remote_path(path)) + _u32(1) + _u32(0))
                try:
                    packet = self._request(FSTAT, _string(handle), ATTRS)
                    opened = packet.attrs()
                    packet.end()
                    regular(opened)
                    if not pseudo and opened['size'] != size:
                        raise SftpError('The remote file changed while it was opened; read it again.', reason='changed')
                    output = bytearray()
                    deadline = time.monotonic() + READ_SMALL_DEADLINE
                    while pseudo or len(output) < size:
                        read_cancel.check()
                        if time.monotonic() >= deadline:
                            raise SftpError('The SFTP server did not finish the file read within %g seconds.'
                                            % READ_SMALL_DEADLINE, reason='io')
                        # A one-byte probe distinguishes an exact limit from a
                        # file that is too large, including when limit is zero.
                        amount = min(self.read_chunk, (limit + 1 if pseudo else size) - len(output))
                        try:
                            packet = self._request(READ, _string(handle) + struct.pack('>QI', len(output), amount), DATA)
                        except SftpError as exc:
                            if exc.code == 1:
                                if pseudo:
                                    break
                                raise SftpError('The remote file became shorter while reading.', code=1, reason='changed') from None
                            raise
                        chunk = packet.string()
                        packet.end()
                        if not chunk:
                            raise SftpError('The remote file became shorter while reading.', reason='changed')
                        if len(chunk) > amount:
                            raise SftpError('The SFTP server returned an oversized file chunk.', reason='io')
                        output.extend(chunk)
                        if pseudo and len(output) > limit:
                            raise SftpError('The remote file exceeds the %d-byte limit.' % limit, reason='too_large')
                except BaseException:
                    # A failed CLOSE must not erase a permission or file-change
                    # reason from the read. The session still owns its cleanup.
                    try:
                        self._finish_handle(handle)
                    except SftpError:
                        pass
                    raise
                self._finish_handle(handle)
                return bytes(output)
            except SftpError as exc:
                reason = {2: 'missing', 3: 'permission'}.get(exc.code, getattr(exc, 'reason', 'io'))
                if reason not in ('missing', 'not_regular', 'too_large', 'changed', 'permission', 'io'):
                    reason = 'io'
                message = str(exc)
                if reason == 'permission':
                    message = ('The SSH user cannot read %s (permission denied). Add it to the group that owns '
                               'the data directory, often mysql, then read again.' % path)
                raise SftpError(message, code=exc.code, reason=reason) from None

    def read_head(self, path, size):
        """Read up to ``size`` (1..64) leading bytes of one regular remote file.

        Same checks as read_small: LSTAT refuses links and special files before
        OPEN, and FSTAT checks the opened handle before the one READ, which the
        packet timeout bounds. SFTP v3 has no no-follow OPEN, so a link swapped
        in between can still reach another regular file.
        """
        if (not isinstance(path, str) or not path.startswith('/') or '..' in path
                or re.fullmatch(r'[A-Za-z0-9_./-]{1,4096}', path) is None):
            raise SftpError('Use an absolute remote path without parent traversal or special characters.', reason='io')
        if type(size) is not int or not 1 <= size <= 64:
            raise ValueError('The head read size must be an integer between 1 and 64 bytes.')

        with self.lock:
            try:
                before = self.lstat(path)
                if before['mode'] is None or not statmod.S_ISREG(before['mode']):
                    raise SftpError('The remote path must be a regular file.', reason='not_regular')
                handle = self._handle(OPEN, _string(remote_path(path)) + _u32(1) + _u32(0))
                try:
                    packet = self._request(FSTAT, _string(handle), ATTRS)
                    opened = packet.attrs()
                    packet.end()
                    if opened['mode'] is None or not statmod.S_ISREG(opened['mode']):
                        raise SftpError('The remote path must be a regular file.', reason='not_regular')
                    read_cancel.check()
                    try:
                        packet = self._request(READ, _string(handle) + struct.pack('>QI', 0, size), DATA)
                        chunk = packet.string()
                        packet.end()
                        if len(chunk) > size:
                            raise SftpError('The SFTP server returned an oversized file chunk.', reason='io')
                    except SftpError as exc:
                        if exc.code == 1:
                            chunk = b''
                        else:
                            raise
                except BaseException:
                    try:
                        self._finish_handle(handle)
                    except SftpError:
                        pass
                    raise
                self._finish_handle(handle)
                return bytes(chunk)
            except SftpError as exc:
                reason = {2: 'missing', 3: 'permission'}.get(exc.code, getattr(exc, 'reason', 'io'))
                if reason not in ('missing', 'not_regular', 'too_large', 'changed', 'permission', 'io'):
                    reason = 'io'
                message = str(exc)
                if reason == 'permission':
                    message = ('The SSH user cannot read %s (permission denied). Add it to the group that owns '
                               'the data directory, often mysql, then read again.' % path)
                raise SftpError(message, code=exc.code, reason=reason) from None

    def statvfs(self, path):
        """Return OpenSSH statvfs fields when the server advertises support."""
        with self.lock:
            if b'statvfs@openssh.com' not in self.extensions:
                raise SftpError('The SFTP server does not support statvfs.', reason='unsupported')
            reply = self._request(EXTENDED, _string('statvfs@openssh.com') +
                                  _string(remote_path(path)), EXTENDED_REPLY)
            names = ('bsize', 'frsize', 'blocks', 'bfree', 'bavail', 'files',
                     'ffree', 'favail', 'fsid', 'flag', 'namemax')
            result = {name: reply.uint64() for name in names}
            reply.end()
            return result

    def realpath(self, path):
        with self.lock:
            packet = self._request(REALPATH, _string(remote_path(path)), NAME)
            if packet.uint() != 1:
                raise SftpError('The SFTP server returned more than one canonical path.')
            result = remote_path(packet.text())
            packet.string(), packet.attrs()
            packet.end()
            return result

    def listdir(self, path, limit=None, timeout_s=None):
        if limit is not None and (type(limit) is not int or limit < 0):
            raise ValueError('The directory listing limit must be a non-negative integer.')
        if timeout_s is not None and (type(timeout_s) not in (int, float) or not (0 <= timeout_s < float('inf'))):
            raise ValueError('The directory listing timeout must be a finite non-negative number.')
        deadline = None if timeout_s is None else time.monotonic() + timeout_s
        # A bounded listing (Host's thread list) also caps the bytes of names
        # it keeps; File transfer, which passes neither, keeps MAX_ENTRIES only.
        max_name_bytes = 1024 * 1024 if (limit is not None or timeout_s is not None) else None
        with self.lock:
            handle = self._handle(OPENDIR, _string(remote_path(path)))
            result = []
            seen = 0
            name_bytes = 0
            try:
                if limit != 0:
                    while True:
                        if deadline is not None and time.monotonic() >= deadline:
                            raise SftpError(
                                'The SFTP directory listing exceeded the %g-second deadline.' % timeout_s,
                                reason='deadline')
                        try:
                            packet = self._request(READDIR, _string(handle), NAME)
                        except SftpError as exc:
                            if exc.code == 1:
                                break
                            raise
                        count = packet.uint()
                        if not count or count > MAX_ENTRIES - seen or count > len(packet.data) // 12:
                            raise SftpError('The SFTP directory listing is empty or too large.')
                        seen += count
                        reached = False
                        for _ in range(count):
                            name = packet.text()
                            packet.string()  # longname is display data, never parsed.
                            attrs = packet.attrs()
                            # OpenSSH lists "." and ".." in every folder: skip them,
                            # and refuse any other name that could act as a path.
                            if name not in ('.', '..'):
                                clean = entry_name(name)
                                size = len(clean.encode('utf-8'))
                                if max_name_bytes is not None and name_bytes + size > max_name_bytes:
                                    raise SftpError(
                                        'The SFTP directory listing exceeded the 1 MiB name limit.',
                                        reason='too_large')
                                name_bytes += size
                                attrs['name'] = clean
                                result.append(attrs)
                                if limit is not None and len(result) >= limit:
                                    reached = True
                                    break
                        if reached:
                            break
                        packet.end()
            except BaseException:
                try:
                    self._finish_handle(handle)
                except SftpError:
                    pass
                raise
            self._finish_handle(handle)
            return result

    def mkdir(self, path):
        with self.lock:
            # No permissions attribute: the server applies its umask, as an
            # interactive mkdir or FileZilla's New folder would.
            self._request(MKDIR, _string(remote_path(path)) + _u32(0))

    def rmdir(self, path):
        with self.lock:
            self._request(RMDIR, _string(remote_path(path)))

    def remove(self, path):
        with self.lock:
            self._request(REMOVE, _string(remote_path(path)))

    def rename(self, source, target):
        with self.lock:
            self._request(RENAME, _string(remote_path(source)) + _string(remote_path(target)))

    def setstat(self, path, mode):
        if type(mode) is not int or not 0 <= mode <= 0o777:
            raise ValueError('File permissions must be an integer between 0 and 0777.')
        with self.lock:
            self._request(SETSTAT, _string(remote_path(path)) + _u32(4) + _u32(mode))

    @staticmethod
    def _cancel(event):
        if event.is_set():
            raise SftpCancelled('File transfer cancelled.')

    def get(self, remote, local_fd, size, progress_cb, cancel_event):
        """Read exactly *size* bytes, repairing short DATA replies without gaps."""
        if type(size) is not int or size < 0:
            raise ValueError('The file size must be a non-negative integer.')
        with self.lock:
            self._cancel(cancel_event)
            handle = self._handle(OPEN, _string(remote_path(remote)) + _u32(1) + _u32(0))
            pending, offset, done = collections.deque(), 0, 0
            try:
                while offset < size or pending:
                    self._cancel(cancel_event)
                    while offset < size and len(pending) < PIPELINE:
                        self._cancel(cancel_event)
                        amount = min(self.read_chunk, size - offset)
                        rid = self._send(READ, _string(handle) + struct.pack('>QI', offset, amount))
                        pending.append((rid, offset, amount))
                        offset += amount
                    rid, at, amount = pending.popleft()
                    packet = self._response(rid, DATA)
                    chunk = packet.string()
                    packet.end()
                    if not chunk or len(chunk) > amount:
                        raise SftpError('The SFTP server returned an invalid file chunk.')
                    self._cancel(cancel_event)
                    _write_local(local_fd, chunk)
                    done += len(chunk)
                    progress_cb(done)
                    if len(chunk) < amount:
                        self._cancel(cancel_event)
                        rid = self._send(READ, _string(handle) + struct.pack('>QI', at + len(chunk), amount - len(chunk)))
                        pending.appendleft((rid, at + len(chunk), amount - len(chunk)))
                self._cancel(cancel_event)
                return done
            finally:
                self._finish_handle(handle)

    def put(self, local_fd, remote, size, progress_cb, cancel_event, overwrite=False, mode=None):
        """Create exclusively; an authorized replacement first removes the old
        regular file. v3 has no O_NOFOLLOW, so TRUNC after LSTAT would follow a
        symlink swapped in by another remote user. REMOVE plus EXCL refuses
        that race, but cannot restore the previous contents on interruption.
        Remove only a file we successfully opened on transfer failure.

        ``mode`` is set on the open handle (FSETSTAT) before CLOSE: a SETSTAT
        by path after CLOSE would follow a link swapped in meanwhile and
        chmod another file (a 0600 ~/.my.cnf made 0644).
        """
        if type(size) is not int or size < 0 or type(overwrite) is not bool:
            raise ValueError('The file size must be a non-negative integer and overwrite must be a boolean.')
        if mode is not None and (type(mode) is not int or not 0 <= mode <= 0o777):
            raise ValueError('File permissions must be an integer between 0 and 0777.')
        path = remote_path(remote)
        with self.lock:
            self._cancel(cancel_event)
            if overwrite:
                try:
                    previous = self.lstat(path)
                except SftpError as exc:
                    if exc.code != 2:
                        raise
                    previous = None
                if previous is not None:
                    if previous['mode'] is None or not statmod.S_ISREG(previous['mode']):
                        raise SftpError('The remote target must be a regular file, not a symbolic link or folder.')
                    self._cancel(cancel_event)
                    self.remove(path)
            self._cancel(cancel_event)
            flags = 2 | 8 | 32  # WRITE | CREAT | EXCL, including replacements.
            handle = self._handle(OPEN, _string(path) + _u32(flags) + _u32(4) + _u32(0o600))
            pending, offset, done = collections.deque(), 0, 0
            success = False
            try:
                while offset < size or pending:
                    self._cancel(cancel_event)
                    while offset < size and len(pending) < PIPELINE:
                        self._cancel(cancel_event)
                        amount = min(self.write_chunk, size - offset)
                        chunk = _read_local(local_fd, amount)
                        if not chunk:
                            raise SftpLocalError('The local file became shorter during upload.')
                        rid = self._send(WRITE, _string(handle) + struct.pack('>Q', offset) + _string(chunk))
                        pending.append((rid, len(chunk)))
                        offset += len(chunk)
                    rid, amount = pending.popleft()
                    self._response(rid, STATUS)
                    done += amount
                    progress_cb(done)
                self._cancel(cancel_event)
                if mode is not None:
                    self._request(FSETSTAT, _string(handle) + _u32(4) + _u32(mode))
                self._finish_handle(handle)
                success = True
                return done
            finally:
                if not success:
                    try:
                        self._finish_handle(handle)
                    finally:
                        if not self._closed.is_set():
                            try:
                                self.remove(path)
                            except SftpError:
                                raise SftpError('Upload stopped, but the partial remote file could not be removed.') from None

    def alive(self):
        return not self._closed.is_set() and self.process is not None and self.process.poll() is None

    def close(self):
        with self._close_lock:
            if self._closed.is_set():
                return
            self._closed.set()
            process = self.process
            if process is not None:
                try:
                    if self._owns_group and os.name == 'posix':
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except OSError:
                            pass
                    elif process.poll() is None:
                        process.kill()
                    process.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired):
                    pass
                for thread in self._threads:
                    if thread is not threading.current_thread():
                        thread.join(2)
                for stream in (process.stdin, process.stdout, process.stderr):
                    try:
                        stream.close()
                    except (OSError, ValueError):
                        pass
            if self._askpass is not None:
                self._askpass.close()
                self._askpass = None
            with _OPEN_SESSIONS_LOCK:
                _OPEN_SESSIONS.discard(self)

    def __enter__(self):
        return self

    def __exit__(self, *unused):
        self.close()


def _read_local(fd, count):
    return os.read(fd, count) if isinstance(fd, int) else fd.read(count)


def _write_local(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view) if isinstance(fd, int) else fd.write(view)
        if not written:
            raise SftpLocalError('The local file could not accept the downloaded data.')
        view = view[written:]


def _close_entry(entry):
    if entry.get('timer') is not None:
        entry['timer'].cancel()
    session = entry.get('session')
    if session is not None:
        # Safe while the session is busy: close kills its process and the
        # in-flight operation fails with a transport error.
        session.close()


def drop(key):
    # Closing runs outside the cache lock: a busy session's close must not
    # block an edit or delete of any other SSH connection.
    with _CACHE_LOCK:
        closing = []
        for cache_key, entry in list(_SESSIONS.items()):
            if cache_key[0] == key:
                del _SESSIONS[cache_key]
                closing.append(entry)
    for entry in closing:
        _close_entry(entry)


def close_all():
    with _OPEN_SESSIONS_LOCK:
        sessions = list(_OPEN_SESSIONS)
    for session in sessions:
        session.close()


atexit.register(close_all)
