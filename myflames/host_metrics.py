"""Linux host metrics for the mysqld host, read over an open SFTP session.

Tier A of the host and eBPF work: counters from procfs, sysfs and the cgroup
v2 files, read over SFTP only (never a shell, never a new SSH connection),
turned into the ``host-1.0`` report. Every path ever read matches ALLOWED.
Host text is untrusted: it is parsed into numbers and short words, never
evaluated, and names are passed through unchanged for the caller to escape.

Sources (upstream locations; the downloaded copies live in the batch refs):
  /proc/<pid>/stat       man-pages proc_pid_stat(5): comm in parentheses, field
                         12 majflt, 14 utime, 15 stime, 20 num_threads,
                         22 starttime (clock ticks since boot).
  /proc/<pid>/status     man-pages proc_pid_status(5): RssAnon, RssFile, VmSwap,
                         voluntary_ctxt_switches, nonvoluntary_ctxt_switches.
  /proc/<pid>/io         man-pages proc_pid_io(5): read_bytes, write_bytes,
                         syscr, syscw. Readable only with ptrace access.
  /proc/<pid>/limits     man-pages proc_pid_limits(5).
  /proc/<pid>/mountinfo  man-pages proc_pid_mountinfo(5): fields (3) major:minor,
                         (5) mount point, (6) options, (9) fs type, (10) source.
  /proc/<pid>/task       man-pages proc_pid_task(5): one directory per thread
                         with the same stat and status files.
  /proc/stat             man-pages proc_stat(5): cpu line (user nice system idle
                         iowait irq softirq steal guest guest_nice, in USER_HZ
                         ticks; guest time is already inside user and nice),
                         ctxt, procs_running, procs_blocked.
  /proc/meminfo          man-pages proc_meminfo(5): MemTotal, MemAvailable,
                         SwapTotal, SwapFree (kB).
  /proc/vmstat           man-pages proc_vmstat(5): pswpin, pswpout (since
                         2.6.0), counted in pages (mm/page_io.c
                         count_vm_events(PSWPIN|PSWPOUT, pages)).
  /proc/diskstats        Documentation/admin-guide/iostats.rst (17 fields after
                         the three name columns; field 9 is a gauge, the rest
                         are counters).
  /proc/pressure/*       Documentation/accounting/psi.rst: "some|full avg10=..
                         total=<us>"; cpu full is reported as zero for
                         compatibility since 5.13 and is not used.
  cgroup v2 files        Documentation/admin-guide/cgroup-v2.rst: "0::<path>" in
                         /proc/<pid>/cgroup, cpu.stat (nr_periods, nr_throttled,
                         throttled_usec), cpu.max ("$MAX $PERIOD", "max" for no
                         limit), memory.current, memory.max, memory.high,
                         memory.events (oom, oom_kill, max, high).
  /proc/net/snmp         include/uapi/linux/snmp.h and net/ipv4/proc.c: Tcp
  /proc/net/netstat      RetransSegs and OutSegs live in snmp; ListenOverflows
                         and ListenDrops live in netstat (TcpExt).
  /proc/net/tcp          net/ipv4/tcp_ipv4.c get_tcp4_sock: for a LISTEN socket
                         the rx_queue column is sk_ack_backlog, the CURRENT
                         accept-queue length. The configured backlog limit is
                         not exposed, so backlog_limit stays null; compare the
                         queue with min(back_log, net.core.somaxconn).
  /sys/block/<d>/queue   Documentation/ABI/stable/sysfs-block: scheduler (the
                         active one in brackets), rotational, read_ahead_kb,
                         write_cache. A partition has no queue/ of its own:
                         its disk's is used.
  statvfs                openssh-portable PROTOCOL 4.4: f_frsize, f_blocks,
                         f_bavail (non-root), f_favail.
  transparent hugepage   Documentation/admin-guide/mm/transhuge.rst.
  sysctls                Documentation/admin-guide/sysctl/vm.rst and
                         Documentation/networking/ip-sysctl.rst.

Facts the batch references do not settle (kept as stated assumptions, see the
report notes and each comment): /proc/sys/kernel/{hostname,osrelease},
/etc/os-release, /proc/net/tcp6 column layout, the 512-byte unit of diskstats
sectors, USER_HZ of 100, partition naming (sdXN, nvmeXnYpZ), the "[x]" marker
in the transparent hugepage files, and the eBPF readiness files (BTF,
lockdown, perf_event_paranoid, unprivileged_bpf_disabled, kptr_restrict),
whose names come from the lab facts of 2026-12-18.
"""
import contextlib
import datetime
import posixpath
import re
import struct
import time

from . import ebpf_catalog

SCHEMA = 'host-1.0'
SAMPLE_SCHEMA = 'host-sample-1.0'
DEFAULT_INTERVAL = 10.0
MIN_INTERVAL = 1.0
MAX_INTERVAL = 60.0
MAX_THREADS = 4096
FILE_LIMIT = 65536
SAMPLE_BUDGET_S = 15.0
CLOCK_TICKS_PER_S = 100  # USER_HZ; the sample cannot ask sysconf remotely.
SECTOR_BYTES = 512  # diskstats sector unit (assumed: the references only say "sectors").
TOP_THREADS = 20
TOP_THREAD_NAMES = 30
MAX_DEADLINE_ENTRIES = 40
SLEEP_STEP_S = 0.5
ROLES = ('datadir', 'redo', 'binlog', 'tmpdir')
BPFTRACE_PATHS = ('/usr/bin/bpftrace', '/usr/sbin/bpftrace',
                  '/usr/local/bin/bpftrace', '/usr/local/sbin/bpftrace')

_PID = r'(?P<pid>[0-9]{1,10})'
_TID = r'(?P<tid>[0-9]{1,10})'
_DISK = r'(?P<disk>[A-Za-z0-9][A-Za-z0-9_.-]{0,63})'
# One cgroup component never starts with a dot, so "." and ".." cannot match.
_CGROUP = r'/sys/fs/cgroup(?P<cg>(?:/[A-Za-z0-9_-][A-Za-z0-9_.-]*){0,16})'

# Compiled patterns of every path read; nothing else is ever read. Patterns
# carry a pid and tid group where one exists: _Reader refuses another process.
ALLOWED = tuple(re.compile(pattern) for pattern in (
    r'/proc/(stat|loadavg|uptime|meminfo|diskstats|vmstat)',
    r'/proc/pressure/(cpu|memory|io)',
    r'/proc/net/(tcp|tcp6)',
    r'/proc/' + _PID + r'/net/(snmp|netstat|tcp|tcp6)',
    r'/proc/self/mountinfo',
    r'/proc/sys/kernel/(hostname|osrelease)',
    r'/proc/sys/kernel/(perf_event_paranoid|unprivileged_bpf_disabled|kptr_restrict)',
    r'/proc/sys/vm/(swappiness|dirty_ratio|dirty_background_ratio|dirty_bytes|'
    r'dirty_background_bytes|overcommit_memory|overcommit_ratio)',
    r'/proc/sys/net/core/somaxconn',
    r'/proc/sys/net/ipv4/tcp_keepalive_time',
    r'/etc/os-release',
    r'/usr/lib/os-release',
    r'/sys/kernel/mm/transparent_hugepage/(enabled|defrag)',
    r'/sys/kernel/security/lockdown',
    r'/proc/' + _PID + r'/(stat|status|io|limits|cgroup|oom_score_adj|mountinfo)',
    r'/proc/' + _PID + r'/task/' + _TID + r'/(stat|status)',
    r'/sys/block/' + _DISK + r'/queue/(scheduler|rotational|read_ahead_kb|write_cache)',
    _CGROUP + r'/(cpu\.stat|cpu\.max|memory\.current|memory\.max|memory\.high|memory\.events)',
))
# Directory listing (SFTP READDIR) and existence checks (SFTP LSTAT) are not
# file reads; they have their own short lists.
ALLOWED_LISTINGS = (re.compile(r'/proc/' + _PID + r'/task'),)
ALLOWED_EXISTS = (re.compile(r'/sys/kernel/btf/vmlinux'),
                  re.compile('(?:' + '|'.join(re.escape(p) for p in BPFTRACE_PATHS) + ')'))
ALLOWED_HEADS = (re.compile(r'/usr/bin/env'),
                 re.compile('(?:' + '|'.join(re.escape(p) for p in BPFTRACE_PATHS) + ')'))

_SYSCTLS = (
    ('vm.swappiness', '/proc/sys/vm/swappiness'),
    ('vm.dirty_ratio', '/proc/sys/vm/dirty_ratio'),
    ('vm.dirty_background_ratio', '/proc/sys/vm/dirty_background_ratio'),
    ('vm.dirty_bytes', '/proc/sys/vm/dirty_bytes'),
    ('vm.dirty_background_bytes', '/proc/sys/vm/dirty_background_bytes'),
    ('vm.overcommit_memory', '/proc/sys/vm/overcommit_memory'),
    ('vm.overcommit_ratio', '/proc/sys/vm/overcommit_ratio'),
    ('net.core.somaxconn', '/proc/sys/net/core/somaxconn'),
    ('net.ipv4.tcp_keepalive_time', '/proc/sys/net/ipv4/tcp_keepalive_time'),
)


def _allowed(path, patterns=ALLOWED):
    """Return the match when ``path`` is on the allowlist, else None."""
    if not isinstance(path, str) or len(path) > 4096 or '\x00' in path or '..' in path.split('/'):
        return None
    for pattern in patterns:
        found = pattern.fullmatch(path)
        if found is not None:
            return found
    return None


class HostReadCancelled(Exception):
    """The caller's cancel flag was set while the two samples were being taken."""


# ---------------------------------------------------------------- reading

class _Reader(object):
    """Allowlisted, budgeted reads. Failures become ``unreadable`` entries."""

    def __init__(self, remote, pid, clock, budget_s):
        self.remote, self.pid, self.clock = remote, pid, clock
        self.deadline = clock() + budget_s
        self.unreadable, self.notes, self._seen, self.times = [], [], set(), {}

    def note(self, text):
        if text not in self.notes:
            self.notes.append(text)

    def fail(self, path, reason):
        if isinstance(path, str) and len(path) > 200:  # paths from SQL can be long: keep entries short
            path = path[:197] + '...'
        if (path, reason) not in self._seen:
            self._seen.add((path, reason))
            self.unreadable.append({'path': path, 'reason': reason})

    def _gate(self, path, patterns):
        found = _allowed(path, patterns)
        if found is None:
            self.fail(path if isinstance(path, str) and len(path) <= 200 else '(refused)', 'not_allowed')
            return False
        groups = found.groupdict()
        if 'pid' in groups and int(groups['pid']) != self.pid:
            self.fail(path, 'not_allowed')
            return False
        if self.clock() >= self.deadline:
            self.fail(path, 'deadline')
            return False
        return True

    def read(self, path):
        """Return the file text, or None with an ``unreadable`` entry."""
        if not self._gate(path, ALLOWED):
            return None
        before = self.clock()
        try:
            data = self.remote.read_pseudo(path, FILE_LIMIT)
        except Exception as exc:  # SftpError and transport errors: never an exception for the caller.
            self.fail(path, _reason(exc))
            return None
        finally:
            self.times[path] = (before + self.clock()) / 2.0
        return data.decode('utf-8', 'replace')

    def listing(self, path):
        if not self._gate(path, ALLOWED_LISTINGS):
            return None
        timeout_s = self.deadline - self.clock()
        if timeout_s <= 0:
            self.fail(path, 'deadline')
            return None
        try:
            return [item['name'] for item in self.remote.listdir(path, limit=MAX_THREADS + 1,
                                                                   timeout_s=timeout_s)]
        except Exception as exc:
            self.fail(path, _reason(exc))
            return None

    def exists(self, path):
        """True, False, or None when the answer is unknown."""
        if not self._gate(path, ALLOWED_EXISTS):
            return None
        try:
            self.remote.lstat(path)
            return True
        except Exception as exc:
            reason = _reason(exc)
            if reason == 'missing':
                return False
            self.fail(path, reason)
            return None

    def statvfs(self, path, mounts, view=None):
        """statvfs of a mount point taken from the kernel's own mountinfo, only
        when that mount is the same filesystem in the reader's own view."""
        if path not in mounts or re.fullmatch(r'/[A-Za-z0-9_./-]{0,4000}', path) is None or '..' in path.split('/'):
            self.fail(path, 'not_allowed')
            return None
        if view != 'same':
            self.note(_fxm1_capacity_note(path, view))
            return None
        if self.clock() >= self.deadline:
            self.fail(path, 'deadline')
            return None
        before = self.clock()
        try:
            return self.remote.statvfs(path)
        except Exception as exc:
            self.fail(path, _reason(exc))
            return None
        finally:
            self.times['statvfs:' + path] = (before + self.clock()) / 2.0

    def realpath(self, path):
        """SFTP REALPATH of a folder from SQL, within the sample budget; None
        when it cannot be resolved (the caller keeps the given path)."""
        real = getattr(self.remote, 'realpath', None)
        if real is None:
            return None
        if self.clock() >= self.deadline:
            self.fail(path[:200], 'deadline')
            return None
        try:
            found = real(path)
        except Exception:
            return None
        if not isinstance(found, str) or not found.startswith('/') or '\x00' in found or len(found) > 4096:
            return None
        return posixpath.normpath(found)

    def finish(self):
        """Unreadable list with the deadline skips summarized past a cap."""
        deadline = [item for item in self.unreadable if item['reason'] == 'deadline']
        other = [item for item in self.unreadable if item['reason'] != 'deadline']
        if len(deadline) > MAX_DEADLINE_ENTRIES:
            extra = len(deadline) - MAX_DEADLINE_ENTRIES
            deadline = deadline[:MAX_DEADLINE_ENTRIES] + [
                {'path': '(%d more reads)' % extra, 'reason': 'deadline', 'count': extra}]
        if deadline:
            self.note('The %g-second read budget ran out: %d reads were skipped, so the figures that '
                      'need them are empty.' % (SAMPLE_BUDGET_S, len(self.unreadable) - len(other)))
        return other + deadline


def _reason(exc):
    reason = getattr(exc, 'reason', None)
    if reason in ('missing', 'permission', 'too_large', 'not_regular', 'changed', 'unsupported', 'io', 'deadline'):
        return reason
    return 'io'


# ---------------------------------------------------------------- parsers

def _int(value, default=None):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _float(value, default=None):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _single_int(text):
    if text is None:
        return None
    return _int(text.strip().split()[0] if text.split() else None)


def parse_proc_stat(text):
    """proc_stat(5): aggregate cpu ticks, per-CPU count, ctxt, procs_*."""
    out = {'cpu': None, 'cpus': 0, 'ctxt': None, 'procs_running': None, 'procs_blocked': None}
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == 'cpu':
            values = [_int(v) for v in parts[1:9]]
            if len(values) == 8 and None not in values:
                out['cpu'] = values
        elif re.fullmatch(r'cpu[0-9]+', parts[0]):
            out['cpus'] += 1
        elif parts[0] in ('ctxt', 'procs_running', 'procs_blocked') and len(parts) > 1:
            out[parts[0]] = _int(parts[1])
    return out


def parse_pid_stat(text):
    """proc_pid_stat(5). comm may contain spaces and parentheses: split at the last ')'."""
    start, end = text.find('('), text.rfind(')')
    if start < 0 or end < start:
        return None
    rest = text[end + 1:].split()
    if len(rest) < 20:
        return None
    # Field n (n >= 3) is rest[n - 3].
    values = {'comm': text[start + 1:end], 'majflt': _int(rest[9]), 'utime': _int(rest[11]),
              'stime': _int(rest[12]), 'num_threads': _int(rest[17]), 'starttime': _int(rest[19])}
    return values if None not in values.values() else None


def parse_kv(text, separator=':'):
    out = {}
    for line in text.splitlines():
        key, found, value = line.partition(separator)
        if found:
            out[key.strip()] = value.strip()
    return out


def _kb(value):
    parts = (value or '').split()
    number = _int(parts[0]) if parts else None
    return None if number is None else number * 1024


def parse_limits(text):
    """proc_pid_limits(5): "Max open files  soft  hard  units" (limits may be "unlimited")."""
    out = {}
    for key, name in (('open_files', 'Max open files'), ('processes', 'Max processes')):
        found = re.search(r'^%s\s+(\S+)\s+(\S+)' % re.escape(name), text, re.M)
        if found:
            out[key] = {'soft': _limit(found.group(1)), 'hard': _limit(found.group(2))}
    return out


def _limit(value):
    return 'unlimited' if value == 'unlimited' else _int(value)


def parse_psi(text):
    """psi.rst: {"some": {"avg10": f, "total": us}, "full": {...}}."""
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if parts and parts[0] in ('some', 'full'):
            fields = dict(item.split('=', 1) for item in parts[1:] if '=' in item)
            avg, total = _float(fields.get('avg10')), _int(fields.get('total'))
            if avg is not None and total is not None:
                out[parts[0]] = {'avg10': avg, 'total': total}
    return out


def parse_vmstat(text):
    """pswpin and pswpout from /proc/vmstat ("name value" lines), as ints."""
    out = {}
    for line in (text or '').splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] in ('pswpin', 'pswpout'):
            out[parts[0]] = _int(parts[1])
    return out


def parse_meminfo(text):
    info = parse_kv(text)
    return {key: _kb(info.get(key)) for key in ('MemTotal', 'MemAvailable', 'SwapTotal', 'SwapFree')}


def parse_diskstats(text):
    """iostats.rst: {name: (major, minor, [counters...])}; partitions may be short."""
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 7:
            continue
        values = [_int(v) for v in parts[3:]]
        major, minor = _int(parts[0]), _int(parts[1])
        if None in values or major is None or minor is None:
            continue
        out[parts[2]] = {'major': major, 'minor': minor, 'f': values}
    return out


def _fxm1_capacity_note(mount, view):
    reason = ('the database server sees a different filesystem there than the SSH login (another mount '
              'namespace, such as a systemd private mount or a container)' if view == 'other' else
              'the two mount tables could not be compared')
    return 'Free space on %s is unknown: %s.' % (mount, reason)


def _fxm1_table(reader, path, text):
    """Parsed mount table, or None when unreadable or not fully parsed."""
    if text is None:
        return None
    mounts = parse_mountinfo(text)
    if not mounts or len(mounts) != len(text.splitlines()):
        reader.fail(path, 'parse')
        return None
    return mounts


def _fxm1_identity(mount):
    return (mount['mount'], mount['dev'], mount['root'], mount['fs_type'])


def _fxm1_mount_namespace(target, own):
    """Whole-table comparison, reported as a fact. Capacity does not depend on
    it: a systemd unit with ProtectSystem= or ProtectHome= (MariaDB's own unit,
    support-files/mariadb.service.in) runs mysqld in a private mount namespace
    whose data mounts are still the host's."""
    if target is None or own is None:
        return None
    same = set(map(_fxm1_identity, target)) == set(map(_fxm1_identity, own))
    return 'same' if same else 'other'


def _fxm1_view(target, own, directory):
    """'same' when ``directory`` resolves to the same mount (point, device,
    root and type) in mysqld's table and the SFTP reader's table, 'other' when
    it does not, None when either table is unknown."""
    if target is None or own is None:
        return None
    mine, theirs = _best_mount(own, directory), _best_mount(target, directory)
    if mine is None or theirs is None:
        return 'other'
    return 'same' if _fxm1_identity(mine) == _fxm1_identity(theirs) else 'other'


def _fxm1_socket_inodes(text):
    # net/ipv4/tcp_ipv4.c get_tcp4_sock: queues and timers each share a
    # colon-delimited column. Inode is parts[9], before refcount and extras.
    inodes = set()
    for line in text.splitlines()[1:]:
        parts = line.split()
        inode = _int(parts[9]) if len(parts) >= 10 else None
        if inode is not None and inode > 0:
            inodes.add(inode)
    return inodes


def _fxm1_network_namespace(listener, target_views, own_views):
    """Prove a shared network namespace by a positive listener inode match."""
    if not listener or listener.get('inode') is None:
        return None
    inode = listener['inode']
    if any(inode in _fxm1_socket_inodes(text) for text in own_views if text is not None):
        return 'same'
    if all(text is not None for text in target_views + own_views):
        return 'other'
    return None


def _fxm1_level_read(reader, path, level_exists=True):
    """A missing interface file is optional only when cpu.stat proved the level exists."""
    text = reader.read(path)
    missing = {'path': path, 'reason': 'missing'}
    if level_exists and text is None and missing in reader.unreadable:
        reader.unreadable.remove(missing)
        reader._seen.discard((path, 'missing'))
        return None, True
    return text, False


def _fxm1_limit(reader, path, cpu=False, level_exists=True):
    # Documentation/admin-guide/cgroup-v2.rst: interface files depend on
    # parent subtree_control; a missing file differs from an unreadable one.
    text, missing = _fxm1_level_read(reader, path, level_exists=level_exists)
    if not level_exists:
        return {'value': None, 'state': 'unknown'}
    if missing:
        return {'value': None, 'state': 'unlimited'}
    if text is None:
        return {'value': None, 'state': 'unknown'}
    parts = text.split()
    if cpu:
        valid = len(parts) == 2 and (_int(parts[1]) or 0) > 0
        unlimited = valid and parts[0] == 'max'
        valid = valid and (unlimited or (_int(parts[0]) or 0) > 0)
        value = _cpu_max(text) if valid and not unlimited else None
    else:
        unlimited = parts == ['max']
        value = _cgroup_limit(text)
        valid = unlimited or (len(parts) == 1 and value is not None and value >= 0)
    if not valid:
        reader.fail(path, 'parse')
    return {'value': value if valid else None,
            'state': 'unlimited' if unlimited else 'limit' if valid else 'unknown'}


def _fxm1_effective(levels, key):
    """Find the tightest known limit, retaining every unreadable level."""
    value, source, unknown = None, None, []
    for level in levels or []:
        limit = level[key]
        if limit['state'] == 'unknown':
            unknown.append(level['path'])
        elif limit['state'] == 'limit':
            candidate = limit['value']
            # Compare exact quota ratios, not their rounded display CPUs.
            tighter = (candidate['quota_us'] * value['period_us'] < value['quota_us'] * candidate['period_us']
                       if key == 'cpu_max' and value is not None else value is None or candidate < value)
            if tighter:
                value, source = candidate, level['path']
    state = 'limit' if value is not None else 'unknown' if levels is None or unknown else 'unlimited'
    return value, state, source, unknown


def _fxm1_throttling(before, after, seconds):
    a, b = (before or {}).get('cpu_stat') or {}, (after or {}).get('cpu_stat') or {}
    return {'throttled_periods': _delta(a.get('nr_throttled'), b.get('nr_throttled')),
            'throttled_usec': _delta(a.get('throttled_usec'), b.get('throttled_usec')),
            'throttled_periods_per_s': _rate(a.get('nr_throttled'), b.get('nr_throttled'), seconds),
            'throttled_ms_per_s': _rate(a.get('throttled_usec'), b.get('throttled_usec'), seconds, 0.001)}


def parse_mountinfo(text):
    """proc_pid_mountinfo(5): list of {dev, root, mount, options, fs_type, source}."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if '-' not in parts[6:]:
            continue
        sep = parts.index('-', 6)
        if len(parts) < sep + 3:
            continue
        out.append({'dev': parts[2], 'root': parts[3], 'mount': parts[4],
                    'options': parts[5], 'fs_type': parts[sep + 1], 'source': parts[sep + 2]})
    return out


def parse_pairs(text, prefix):
    """/proc/net/snmp and /proc/net/netstat: a names line, then a values line, per prefix."""
    lines = text.splitlines()
    for index in range(len(lines) - 1):
        names, values = lines[index].split(), lines[index + 1].split()
        if names and values and names[0] == values[0] == prefix + ':' and len(names) == len(values):
            return {n: _int(v) for n, v in zip(names[1:], values[1:])}
    return {}


def parse_listen(text, port):
    """tcp_ipv4.c: state 0A is LISTEN; rx_queue is the current accept queue.

    The tcp6 layout (net/ipv6/tcp_ipv6.c) is not in the references and is
    assumed to use the same columns with longer addresses.
    """
    listener = None
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 5 or parts[3] != '0A':
            continue
        local = parts[1].rpartition(':')[2]
        rx = parts[4].partition(':')[2]
        if (re.fullmatch(r'[0-9A-Fa-f]{1,8}', local) and re.fullmatch(r'[0-9A-Fa-f]{1,8}', rx)
                and int(local, 16) == port):
            queue = int(rx, 16)
            inode = _int(parts[9]) if len(parts) >= 10 else None
            if listener is None or queue > listener['queue']:
                listener = {'queue': queue, 'inode': inode if inode is not None and inode > 0 else None}
    return listener


def _hm3_read_os_release(reader):
    """os-release(5): /etc/os-release takes precedence; fall back to /usr/lib/os-release."""
    path = '/etc/os-release'
    text = reader.read(path)
    if text is not None:
        return text
    for reason in ('not_regular', 'missing'):
        entry = {'path': path, 'reason': reason}
        if entry in reader.unreadable:
            fallback = reader.read('/usr/lib/os-release')
            if fallback is not None:
                reader.unreadable.remove(entry)
                reader._seen.discard((path, reason))
            return fallback
    return None


def parse_os_release(text):
    out = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        key, found, value = stripped.partition('=')
        key = key.strip()
        if found and key in ('ID', 'VERSION_ID', 'PRETTY_NAME'):
            val = value.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                quote = val[0]
                val = val[1:-1]
                if quote == '"':
                    val = re.sub(r'\\(["\\$`])', r'\1', val)
            out[key] = val or None
    return {'id': out.get('ID'), 'version_id': out.get('VERSION_ID'), 'pretty_name': out.get('PRETTY_NAME')}


def _bracketed(text):
    """The active choice of "always [madvise] never" (marker is assumed, see module doc)."""
    found = re.search(r'\[([A-Za-z+_-]+)\]', text or '')
    if found:
        return found.group(1)
    word = (text or '').strip()
    return word if re.fullmatch(r'[A-Za-z+_-]{1,32}', word) else None


def _cgroup_path(text):
    """cgroup-v2.rst: "0::$PATH" for the unified hierarchy; any other lines mean v1."""
    lines = [line for line in text.splitlines() if line.strip()]
    for line in lines:
        if line.startswith('0::'):
            path = line[3:].strip()
            if path.endswith(' (deleted)'):
                return None, 2
            return path, 2
    return None, (1 if lines else None)


def _flat_keys(text):
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and _int(parts[1]) is not None:
            out[parts[0]] = int(parts[1])
    return out


def _cgroup_limit(text):
    """memory.max / memory.high: "max" means no limit."""
    word = (text or '').strip()
    return None if word in ('', 'max') else _int(word)


def _cpu_max(text):
    parts = (text or '').split()
    if len(parts) != 2 or parts[0] == 'max':
        return None
    quota, period = _int(parts[0]), _int(parts[1])
    if not quota or not period:
        return None
    return {'quota_us': quota, 'period_us': period, 'cpus': round(quota / float(period), 2)}


# ---------------------------------------------------------------- sampling

def _cgroup_dir(path):
    """/sys/fs/cgroup plus a validated cgroup path, or None."""
    if not isinstance(path, str) or not path.startswith('/'):
        return None
    parts = [p for p in path.split('/') if p]
    if len(parts) > 16:
        return None
    return '/sys/fs/cgroup' + ''.join('/' + p for p in parts)


def _parent_disk(name):
    """Partition to disk name. Naming rules are assumed (not in the references)."""
    for pattern in (r'(nvme[0-9]+n[0-9]+)p[0-9]+', r'(mmcblk[0-9]+)p[0-9]+',
                    r'((?:sd|vd|xvd|hd)[a-z]+)[0-9]+'):
        found = re.fullmatch(pattern, name)
        if found:
            return found.group(1)
    return None


def _role_paths(paths):
    """Role -> absolute directory, or a list when tmpdir names several."""
    if not isinstance(paths, dict):
        return {}
    out = {}
    datadir = paths.get('datadir')
    if not isinstance(datadir, str) or '\x00' in datadir or len(datadir) > 4096:
        datadir = None
    for role in ROLES:
        value = paths.get(role)
        if not isinstance(value, str) or not value or '\x00' in value or len(value) > 4096:
            continue
        # Unix tmpdir uses ':' as DELIM: mysql-server/mysys/mf_tempdir.cc:52-79
        # and mariadb-server/mysys/mf_tempdir.c:20-53. Host is Linux-only.
        values = value.split(':') if role == 'tmpdir' else [value]
        for value in values:
            if not value:
                continue
            if role == 'binlog' and not value.endswith('/'):
                value = posixpath.dirname(value) or '.'  # File prefix; see remote_trace._paths.
            if not value.startswith('/') and datadir is not None and datadir.startswith('/'):
                value = posixpath.join(datadir, value)
            if value.startswith('/'):
                value = posixpath.normpath(value)
                if (len(value) <= 4096 and '\x00' not in value and
                        not any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)):
                    directories = out.setdefault(role, [])
                    if value not in directories:
                        directories.append(value)
    return {role: directories[0] if len(directories) == 1 else directories
            for role, directories in out.items()}


def take_sample(remote, pid, paths=None, clock=None, budget_s=SAMPLE_BUDGET_S):
    """One raw, JSON-serializable sample of counters and static facts."""
    if type(pid) is not int or pid <= 0:
        raise ValueError('The server process ID must be a positive integer.')
    clock = clock or time.time
    reader = _Reader(remote, pid, clock, budget_s)
    sample = {'schema': SAMPLE_SCHEMA, 'pid': pid, 't': clock(), 'paths': {}}
    base = '/proc/%d' % pid

    stat_text = reader.read('/proc/stat')
    sample['stat'] = parse_proc_stat(stat_text) if stat_text is not None else None
    for key, path in (('loadavg', '/proc/loadavg'), ('uptime', '/proc/uptime'), ('meminfo', '/proc/meminfo')):
        sample[key] = reader.read(path)
    sample['loadavg'] = [_float(v) for v in (sample['loadavg'] or '').split()[:3]] or None
    uptime = (sample['uptime'] or '').split()
    sample['uptime'] = _float(uptime[0]) if uptime else None
    sample['meminfo'] = parse_meminfo(sample['meminfo']) if sample['meminfo'] is not None else None
    vmstat = reader.read('/proc/vmstat')
    sample['vmstat'] = parse_vmstat(vmstat) if vmstat is not None else None

    sample['psi'] = {}
    for resource in ('cpu', 'memory', 'io'):
        text = reader.read('/proc/pressure/' + resource)
        sample['psi'][resource] = parse_psi(text) if text is not None else None

    # The server process.
    proc_text = reader.read(base + '/stat')
    sample['proc'] = parse_pid_stat(proc_text) if proc_text is not None else None
    if proc_text is not None and sample['proc'] is None:
        reader.fail(base + '/stat', 'parse')
    status = reader.read(base + '/status')
    status = parse_kv(status) if status is not None else {}
    sample['status'] = {'rss_anon_bytes': _kb(status.get('RssAnon')), 'rss_file_bytes': _kb(status.get('RssFile')),
                        # proc_pid_status(5): VmRSS includes all three resident components.
                        'rss_shmem_bytes': _kb(status.get('RssShmem')), 'vm_rss_bytes': _kb(status.get('VmRSS')),
                        'swap_bytes': _kb(status.get('VmSwap'))}
    score = reader.read(base + '/oom_score_adj')
    sample['oom_score_adj'] = _single_int(score)
    limits = reader.read(base + '/limits')
    sample['limits'] = parse_limits(limits) if limits is not None else {}
    io_text = reader.read(base + '/io')
    io_fields = parse_kv(io_text) if io_text is not None else {}
    sample['io'] = ({key: _int(io_fields.get(key)) for key in ('read_bytes', 'write_bytes', 'syscr', 'syscw')}
                    if io_text is not None else None)

    # Static host facts.
    sample['hostname'] = (reader.read('/proc/sys/kernel/hostname') or '').strip() or None
    sample['kernel'] = (reader.read('/proc/sys/kernel/osrelease') or '').strip() or None
    release = _hm3_read_os_release(reader)
    sample['os'] = parse_os_release(release) if release is not None else None
    sample['thp'] = {name: _bracketed(reader.read('/sys/kernel/mm/transparent_hugepage/' + name))
                     for name in ('enabled', 'defrag')}
    sample['sysctls'] = {name: _single_int(reader.read(path)) for name, path in _SYSCTLS}

    # Network.
    # net/ipv4/proc.c registers these per network namespace. fs/proc/base.c
    # exposes the target's net directory without requiring its owner-only ns links.
    snmp, netstat = reader.read(base + '/net/snmp'), reader.read(base + '/net/netstat')
    tcp = parse_pairs(snmp, 'Tcp') if snmp is not None else {}
    ext = parse_pairs(netstat, 'TcpExt') if netstat is not None else {}
    sample['net'] = {'retrans_segs': tcp.get('RetransSegs'), 'out_segs': tcp.get('OutSegs'),
                     'listen_overflows': ext.get('ListenOverflows'), 'listen_drops': ext.get('ListenDrops')}
    port = paths.get('port') if isinstance(paths, dict) else None
    port = port if type(port) is int and 0 <= port < 65536 else None
    # skip_networking sets the SQL-visible port to zero in both engines:
    # mysql-server/sql/mysqld.cc:13358; mariadb-server/sql/mysqld.cc:9134-9135.
    if port == 0:
        reader.note('The SQL server reports port 0, so no TCP listen queue is read.')
    elif port is None:
        reader.note('The SQL server port is unavailable, so no TCP listen queue is read.')
    listener = None
    target_views = [reader.read(base + '/net/' + name) for name in ('tcp', 'tcp6')] if port else []
    own_views = [reader.read('/proc/net/' + name) for name in ('tcp', 'tcp6')] if port else []
    for text in target_views:
        if text is not None:
            found = parse_listen(text, port)
            if found is not None and (listener is None or found['queue'] > listener['queue']):
                listener = found
    sample['listen'] = {'port': port, 'queue': listener['queue'] if listener else None}
    sample['net']['namespace'] = _fxm1_network_namespace(listener, target_views, own_views)

    # Mounts, cgroup and disks.
    mounts = _fxm1_table(reader, base + '/mountinfo', reader.read(base + '/mountinfo'))
    own_mounts = _fxm1_table(reader, '/proc/self/mountinfo', reader.read('/proc/self/mountinfo'))
    sample['mount_namespace'] = _fxm1_mount_namespace(mounts, own_mounts)
    cgroup_text = reader.read(base + '/cgroup')
    path, version = _cgroup_path(cgroup_text) if cgroup_text is not None else (None, None)
    sample['cgroup'] = _read_cgroup(reader, path, version, own_mounts or [])
    sample['disks'] = _read_disks(reader, mounts or [], own_mounts, _role_paths(paths))

    sample['threads'], sample['threads_truncated'] = _read_threads(reader, base, sample['proc'])
    sample['times'] = dict(reader.times)
    sample['unreadable'] = reader.finish()
    sample['notes'] = list(reader.notes)
    sample['t_end'] = clock()
    return sample


def _read_cgroup(reader, path, version, mounts):
    result = {'path': path, 'version': version, 'cpu_stat': None, 'cpu_max': None,
              'memory': None, 'events': None, 'levels': None}
    if version == 1:
        reader.note('The server runs under cgroup v1, whose limits are not read.')
        return result
    if path is None:
        return result
    if not any(m['fs_type'] == 'cgroup2' and m['mount'] == '/sys/fs/cgroup' and m.get('root') == '/'
               for m in mounts):
        reader.note('No cgroup v2 filesystem with root / is mounted at /sys/fs/cgroup in the SFTP reader\'s '
                    'mount table, so its cgroup files were not read.')
        return result
    folder = _cgroup_dir(path)
    if folder is None or _allowed(folder + '/cpu.max') is None:
        reader.fail('/sys/fs/cgroup' + path[:200], 'not_allowed')
        return result
    # cgroup-v2.rst: restrictions are hierarchical; cpu.stat's throttling
    # counters are not. Read each non-root level separately, leaf first.
    levels = []
    current = folder
    while current != '/sys/fs/cgroup':
        text = reader.read(current + '/cpu.stat')
        level_exists = text is not None
        level = {'path': current[len('/sys/fs/cgroup'):],
                 'cpu_stat': _flat_keys(text) if text is not None else None,
                 'cpu_max': _fxm1_limit(reader, current + '/cpu.max', cpu=True, level_exists=level_exists),
                 'memory_max': _fxm1_limit(reader, current + '/memory.max', level_exists=level_exists),
                 'memory_high': _fxm1_limit(reader, current + '/memory.high', level_exists=level_exists)}
        levels.append(level)
        current = posixpath.dirname(current)
    result['levels'] = levels
    leaf = levels[0] if levels else {}
    result['cpu_stat'] = leaf.get('cpu_stat')
    result['cpu_max'] = leaf.get('cpu_max')
    text = reader.read(folder + '/memory.current')
    result['memory'] = {'current': _single_int(text),
                        'max': (leaf.get('memory_max') or {}).get('value'),
                        'high': (leaf.get('memory_high') or {}).get('value')}
    text = reader.read(folder + '/memory.events')
    result['events'] = _flat_keys(text) if text is not None else None
    return result


def _best_mount(mounts, directory):
    best = None
    for item in mounts:
        mount = item['mount']
        if directory == mount or directory.startswith(mount.rstrip('/') + '/'):
            if best is None or len(mount) >= len(best['mount']):
                best = item
    return best


_HM3_DEVICELESS_FS = frozenset((
    'tmpfs', 'ramfs', 'hugetlbfs', 'devtmpfs', 'shm', 'mqueue',
    'nfs', 'nfs4', 'cifs', 'smb3', '9p', 'virtiofs', 'ceph', 'glusterfs', 'afs',
    'overlay', 'overlayfs', 'fuse', 'fusectl',
    'autofs', 'rpc_pipefs', 'proc', 'sysfs', 'cgroup', 'cgroup2', 'devpts',
    'debugfs', 'tracefs', 'securityfs', 'selinuxfs', 'configfs', 'pstore',
    'bpf', 'binfmt_misc', 'efivarfs',
))


def _hm3_source_device(source, diskstats):
    """Map /dev/<name> to an exact diskstats row name, rejecting other path forms."""
    if not isinstance(source, str) or not source.startswith('/dev/'):
        return None
    candidate = source[5:]
    if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', candidate) is None or '..' in candidate:
        return None
    return candidate if candidate in diskstats else None


def _hm3_is_deviceless(item):
    """True for memory-backed, network, or virtual filesystems with no block device."""
    fs_type = (item.get('fs_type') or '').lower()
    if fs_type in _HM3_DEVICELESS_FS or fs_type.startswith('fuse.'):
        return True
    dev = item.get('dev') or ''
    source = item.get('source') or ''
    return dev.startswith('0:') and fs_type not in ('btrfs', 'zfs', 'bcachefs') and not source.startswith('/dev/')


def _hm3_disk_note(mount, fs_type, name=None, dev=None, deviceless=False):
    if deviceless:
        if (fs_type or '').lower() == 'tmpfs':
            return 'Mount %s (tmpfs) has no block device; tmpfs lives in memory and swap.' % mount
        return 'Mount %s (%s) has no block device.' % (mount, fs_type or 'unknown')
    if (fs_type or '').lower() == 'btrfs':
        return ('Mount %s (btrfs) mapped to %s from the mount source; a btrfs filesystem spanning several '
                'devices shows only the device named at mount.' % (mount, name))
    return ('Mount %s (%s) mapped to %s from the mount source because its mount major:minor %s was not in '
            '/proc/diskstats.' % (mount, fs_type or 'unknown', name, dev))


def _read_disks(reader, mounts, own_mounts, roles):
    if not roles:
        reader.note('No data directory paths were supplied, so no disk was read.')
        return []
    if not mounts:
        reader.note('The server\'s mount table could not be read, so no disk was mapped.')
        return []
    diskstats_text = reader.read('/proc/diskstats')
    diskstats = parse_diskstats(diskstats_text) if diskstats_text is not None else {}
    by_dev = {'%d:%d' % (v['major'], v['minor']): name for name, v in diskstats.items()}
    mount_points = set(item['mount'] for item in mounts)
    grouped = {}
    for role in ROLES:
        directories = roles.get(role, [])
        if isinstance(directories, str):
            directories = [directories]
        for directory in directories:
            # The SQL path is mysqld's view. SFTP REALPATH resolves in the SSH
            # login's view, so it is used only where both views agree.
            if _fxm1_view(mounts, own_mounts, directory) == 'same':
                real = reader.realpath(directory)
                if real is None:
                    reader.note('The real path of the %s folder could not be resolved; its given path was used.' % role)
                else:
                    directory = real
            item = _best_mount(mounts, directory)
            if item is None:
                reader.fail(directory, 'unmapped')
                continue
            entry = grouped.setdefault(item['mount'], {'item': item, 'roles': []})
            if role not in entry['roles']:
                entry['roles'].append(role)
    disks = []
    for mount in sorted(grouped):
        item = grouped[mount]['item']
        name = by_dev.get(item['dev'])
        from_source = False
        if name is None:
            name = _hm3_source_device(item.get('source'), diskstats)
            from_source = name is not None
        parent = _parent_disk(name) if name else None
        device = parent or name
        view = _fxm1_view(mounts, own_mounts, mount)
        row = {'device': device, 'partition': name if parent else None, 'name': name, 'mount': mount,
               'identity': {'major_minor': item['dev'], 'name': name},
               'fs_type': item['fs_type'], 'mount_options': item['options'], 'roles': grouped[mount]['roles'],
               'stats': diskstats[name]['f'] if name else None, 'queue': {}, 'vfs': None,
               'filesystem_view': view}
        if name is None:
            if _hm3_is_deviceless(item):
                reader.note(_hm3_disk_note(mount, item.get('fs_type'), deviceless=True))
            else:
                reader.fail(mount, 'unmapped')
        else:
            if from_source:
                reader.note(_hm3_disk_note(mount, item.get('fs_type'), name=name, dev=item['dev']))
            for key in ('scheduler', 'rotational', 'read_ahead_kb', 'write_cache'):
                row['queue'][key] = reader.read('/sys/block/%s/queue/%s' % (device, key))
        vfs = reader.statvfs(mount, mount_points, view)
        if vfs is not None:
            frsize = vfs.get('frsize') or vfs.get('bsize')
            # total_inodes 0: no fixed inode table (btrfs leaves f_files at
            # the zero statfs(2) gives undefined fields), so no inode limit.
            row['vfs'] = {'total_bytes': vfs['blocks'] * frsize, 'free_bytes': vfs['bavail'] * frsize,
                          'free_inodes': vfs['favail'], 'total_inodes': vfs['files']}
        disks.append(row)
    return disks


def _read_threads(reader, base, proc):
    names = reader.listing(base + '/task')
    if names is None:
        return {}, False
    truncated = sum(1 for name in names if name not in ('.', '..')) > MAX_THREADS
    tids = sorted(int(n) for n in names if re.fullmatch(r'[0-9]{1,10}', n))
    tids = tids[:MAX_THREADS]
    threads = {}
    for tid in tids:
        text = reader.read('%s/task/%d/stat' % (base, tid))
        parsed = parse_pid_stat(text) if text is not None else None
        if parsed is not None:
            threads[tid] = {'name': parsed['comm'], 'starttime': parsed['starttime'],
                            'ticks': parsed['utime'] + parsed['stime'],
                            'majflt': parsed['majflt'], 'vol': None, 'invol': None}
    for tid in tids:
        if tid not in threads:
            continue
        text = reader.read('%s/task/%d/status' % (base, tid))
        if text is not None:
            fields = parse_kv(text)
            threads[tid]['vol'] = _int(fields.get('voluntary_ctxt_switches'))
            threads[tid]['invol'] = _int(fields.get('nonvoluntary_ctxt_switches'))
    return {str(tid): value for tid, value in threads.items()}, truncated


# ---------------------------------------------------------------- compare

def _delta(first, second):
    """Counter difference, or None for a missing value or a counter reset."""
    if first is None or second is None or second < first:
        return None
    return second - first


def _fxm2_elapsed(first, second, source, fallback_seconds):
    """Elapsed time between one counter source's midpoint read timestamps."""
    if fallback_seconds is None or fallback_seconds <= 0:
        return None  # compare rejected the sample interval: no rate anywhere
    first_time = (first.get('times') or {}).get(source)
    second_time = (second.get('times') or {}).get(source)
    if first_time is None or second_time is None:
        return fallback_seconds
    elapsed = second_time - first_time
    return elapsed if elapsed > 0 else None


def _fxm2_rate(first, second, source, first_value, second_value, fallback_seconds, scale=1.0, digits=1):
    return _rate(first_value, second_value, _fxm2_elapsed(first, second, source, fallback_seconds),
                 scale=scale, digits=digits)


def _rate(first, second, seconds, scale=1.0, digits=1):
    diff = _delta(first, second)
    if diff is None or not seconds or seconds <= 0:
        return None
    return round(diff * scale / seconds, digits)


def _pct(part, whole, digits=1):
    if part is None or not whole:
        return None
    return round(100.0 * part / whole, digits)


def _section(first, second, key):
    a, b = first.get(key), second.get(key)
    return (a, b) if a is not None and b is not None else (None, None)


def compare(first, second, threads=None, thread_note=None):
    """Build the host-1.0 report from two samples of the same process."""
    for sample in (first, second):
        if not isinstance(sample, dict) or sample.get('schema') != SAMPLE_SCHEMA:
            raise ValueError('Both arguments must be samples from take_sample.')
    if first['pid'] != second['pid']:
        raise ValueError('The two samples belong to different processes.')
    seconds = second['t'] - first['t']
    notes = []
    for sample in (first, second):
        for text in sample.get('notes', []):
            if text not in notes:
                notes.append(text)
    if seconds <= 0:
        notes.append('The two samples have no time between them, so no rate was computed.')
        seconds = None
    unreadable = []
    for sample in (first, second):
        for item in sample.get('unreadable', []):
            if item not in unreadable:
                unreadable.append(item)
    restarted = (first.get('proc') and second.get('proc')
                 and first['proc']['starttime'] != second['proc']['starttime'])
    if restarted:
        notes.append('The server restarted between the two samples, so its per-process rates are empty.')

    meminfo = second.get('meminfo') or {}
    proc = second.get('proc')
    report = {
        'schema': SCHEMA,
        'read_at': datetime.datetime.fromtimestamp(second['t'], datetime.timezone.utc).replace(microsecond=0).isoformat(),
        'interval_s': round(seconds, 2) if seconds else None,
        'host': {'hostname': second.get('hostname'), 'kernel': second.get('kernel'),
                 'os': second.get('os') or {'id': None, 'version_id': None, 'pretty_name': None},
                 'cpus': (second.get('stat') or {}).get('cpus') or None,
                 'mem_total_bytes': meminfo.get('MemTotal'), 'uptime_s': second.get('uptime'),
                 'clock_ticks_per_s': CLOCK_TICKS_PER_S},
        'mysqld': _mysqld(first, second, seconds, restarted),
        'cpu': _cpu(first, second, seconds),
        'pressure': _pressure(first, second, seconds),
        'memory': _memory(first, second, seconds, notes),
        'cgroup': _cgroup(first, second, seconds),
        'mount_namespace': second.get('mount_namespace'),
        'network': _network(first, second, seconds, notes),
        'kernel': dict((name, second.get('sysctls', {}).get(name)) for name, _ in _SYSCTLS),
        'ebpf': None,
        'unreadable': unreadable,
        'notes': notes,
    }
    thread_rows, by_name = _threads(first, second, seconds, restarted, threads)
    report['threads'], report['threads_by_name'] = thread_rows, by_name
    report['thread_kinds_note'] = thread_note
    if thread_note:
        notes.append(thread_note)
    report['disks'] = _disks(first, second, seconds, notes)
    if report['network']['namespace'] == 'other':
        for key in ('net.core.somaxconn', 'net.ipv4.tcp_keepalive_time'):
            report['kernel'][key] = None
        notes.append('The server listener is in another network namespace, so net.core.somaxconn and '
                     'net.ipv4.tcp_keepalive_time from the SSH namespace are unknown for the server.')
    report['mysqld']['cgroup'] = report['cgroup']['path']
    if proc is None:
        report['mysqld']['pid'] = second['pid']
    return report


def _mysqld(first, second, seconds, restarted):
    proc = second.get('proc') or {}
    status = second.get('status') or {}
    out = {'pid': second['pid'], 'start_ticks': proc.get('starttime'), 'comm': proc.get('comm'),
           'threads': proc.get('num_threads'), 'threads_truncated': bool(second.get('threads_truncated')),
           'rss_anon_bytes': status.get('rss_anon_bytes'), 'rss_file_bytes': status.get('rss_file_bytes'),
           'rss_shmem_bytes': status.get('rss_shmem_bytes'), 'vm_rss_bytes': status.get('vm_rss_bytes'),
           'swap_bytes': status.get('swap_bytes'), 'oom_score_adj': second.get('oom_score_adj'),
           'cgroup': None,
           'limits': {'open_files': (second.get('limits') or {}).get('open_files'),
                      'processes': (second.get('limits') or {}).get('processes')},
           'io': None}
    a, b = first.get('io'), second.get('io')
    p1, p2 = first.get('proc') or {}, second.get('proc') or {}
    same_process = p1.get('starttime') is not None and p1.get('starttime') == p2.get('starttime')
    if a and b and not restarted and same_process:
        source = '/proc/%d/io' % second['pid']
        out['io'] = {'read_bytes_per_s': _fxm2_rate(first, second, source, a['read_bytes'], b['read_bytes'], seconds),
                     'write_bytes_per_s': _fxm2_rate(first, second, source, a['write_bytes'], b['write_bytes'], seconds),
                     'read_syscalls_per_s': _fxm2_rate(first, second, source, a['syscr'], b['syscr'], seconds),
                     'write_syscalls_per_s': _fxm2_rate(first, second, source, a['syscw'], b['syscw'], seconds)}
    return out


def _cpu(first, second, seconds):
    out = {'user_pct': None, 'nice_pct': None, 'system_pct': None, 'idle_pct': None, 'iowait_pct': None,
           'irq_pct': None, 'softirq_pct': None, 'steal_pct': None, 'context_switches_per_s': None,
           'procs_running': None, 'procs_blocked': None, 'loadavg': second.get('loadavg')}
    a, b = _section(first, second, 'stat')
    if b is not None:
        out['procs_running'], out['procs_blocked'] = b['procs_running'], b['procs_blocked']
        out['context_switches_per_s'] = _fxm2_rate(first, second, '/proc/stat', a['ctxt'], b['ctxt'], seconds)
        if a['cpu'] and b['cpu']:
            diffs = [_delta(x, y) for x, y in zip(a['cpu'], b['cpu'])]
            total = sum(diffs) if None not in diffs else 0
            if total > 0:
                for key, diff in zip(('user_pct', 'nice_pct', 'system_pct', 'idle_pct', 'iowait_pct', 'irq_pct',
                                      'softirq_pct', 'steal_pct'), diffs):
                    out[key] = _pct(diff, total)
    return out


def _pressure(first, second, seconds):
    out = {}
    for resource in ('cpu', 'memory', 'io'):
        a, b = (first.get('psi') or {}).get(resource), (second.get('psi') or {}).get(resource)
        row = {'some_avg10': None, 'some_pct': None, 'full_pct': None}
        if resource != 'cpu':
            row = {'some_avg10': None, 'some_pct': None, 'full_avg10': None, 'full_pct': None}
        if b and 'some' in b:
            row['some_avg10'] = b['some']['avg10']
            elapsed = _fxm2_elapsed(first, second, '/proc/pressure/' + resource, seconds)
            if a and 'some' in a and elapsed:
                diff = _delta(a['some']['total'], b['some']['total'])
                row['some_pct'] = None if diff is None else round(min(100.0, diff / (elapsed * 1e6) * 100.0), 1)
        if resource != 'cpu' and b and 'full' in b:  # cpu full is undefined at the system level (psi.rst).
            row['full_avg10'] = b['full']['avg10']
            elapsed = _fxm2_elapsed(first, second, '/proc/pressure/' + resource, seconds)
            if a and 'full' in a and elapsed:
                diff = _delta(a['full']['total'], b['full']['total'])
                row['full_pct'] = None if diff is None else round(min(100.0, diff / (elapsed * 1e6) * 100.0), 1)
        out[resource] = row
    return out


def _memory(first, second, seconds, notes):
    meminfo = second.get('meminfo') or {}
    a, b = first.get('proc'), second.get('proc')
    major = None
    if a and b and a['starttime'] == b['starttime']:
        major = _fxm2_rate(first, second, '/proc/%d/stat' % second['pid'], a['majflt'], b['majflt'], seconds)
    notes.append('major_faults_per_s counts the server process only; swap_in_per_s and swap_out_per_s are '
                 'host-wide pages per second (/proc/vmstat pswpin, pswpout).')
    v1, v2 = first.get('vmstat') or {}, second.get('vmstat') or {}
    swap_in_pages = _delta(v1.get('pswpin'), v2.get('pswpin'))
    swap_out_pages = _delta(v1.get('pswpout'), v2.get('pswpout'))
    swap_in = _fxm2_rate(first, second, '/proc/vmstat', v1.get('pswpin'), v2.get('pswpin'), seconds)
    swap_out = _fxm2_rate(first, second, '/proc/vmstat', v1.get('pswpout'), v2.get('pswpout'), seconds)
    thp = second.get('thp') or {}
    return {'total_bytes': meminfo.get('MemTotal'), 'available_bytes': meminfo.get('MemAvailable'),
            'swap_total_bytes': meminfo.get('SwapTotal'), 'swap_free_bytes': meminfo.get('SwapFree'),
            'swap_in_pages': swap_in_pages, 'swap_out_pages': swap_out_pages,
            'swap_in_per_s': swap_in, 'swap_out_per_s': swap_out, 'major_faults_per_s': major,
            'thp': {'enabled': thp.get('enabled'), 'defrag': thp.get('defrag')}}


def _cgroup(first, second, seconds):
    a, b = first.get('cgroup') or {}, second.get('cgroup') or {}
    out = {'path': b.get('path'), 'version': b.get('version'),
           'cpu': {'periods_per_s': None, 'ancestors': []},
           'memory': {'current_bytes': None, 'max_bytes': None, 'high_bytes': None,
                      'events': {'oom': None, 'oom_kill': None, 'max': None, 'high': None}}}
    leaf_path = '/sys/fs/cgroup' + (b.get('path') or '') + '/cpu.stat'
    leaf_seconds = _fxm2_elapsed(first, second, leaf_path, seconds)
    out['cpu'].update(_fxm1_throttling(a if a.get('path') == b.get('path') else None, b, leaf_seconds))
    if b.get('cpu_stat') and a.get('cpu_stat') and a.get('path') == b.get('path'):
        s1, s2 = a['cpu_stat'], b['cpu_stat']
        out['cpu']['periods_per_s'] = _fxm2_rate(first, second, leaf_path, s1.get('nr_periods'),
                                                  s2.get('nr_periods'), seconds)
    value, state, source, unknown = _fxm1_effective(b.get('levels'), 'cpu_max')
    out['cpu'].update({'max': value, 'max_state': state, 'max_source': source, 'unknown_levels': unknown})
    # cpu.max state of the leaf alone: a level with no quota cannot throttle itself (cgroup-v2.rst:134-141,
    # 455-475). The root cgroup has no cpu.max; an unknown path is unknown.
    leaf_levels = b.get('levels')
    if leaf_levels:
        out['cpu']['leaf_max_state'] = leaf_levels[0]['cpu_max']['state']
    elif leaf_levels == [] and b.get('path') == '/' and b.get('version') == 2:
        out['cpu']['leaf_max_state'] = 'unlimited'  # the root cgroup was read: it has no cpu.max
    else:
        out['cpu']['leaf_max_state'] = 'unknown'  # cgroup v2 files were not read (levels None)
    previous = {level['path']: level for level in a.get('levels') or []}
    for level in (b.get('levels') or [])[1:]:
        ancestor = {'path': level['path'], 'max': level['cpu_max']['value'],
                    'max_state': level['cpu_max']['state']}
        source = '/sys/fs/cgroup' + level['path'] + '/cpu.stat'
        ancestor.update(_fxm1_throttling(previous.get(level['path']), level,
                                         _fxm2_elapsed(first, second, source, seconds)))
        out['cpu']['ancestors'].append(ancestor)
    for key in ('max', 'high'):
        value, state, source, unknown = _fxm1_effective(b.get('levels'), 'memory_' + key)
        out['memory'].update({key + '_bytes': value, key + '_state': state,
                              key + '_source': source, key + '_unknown_levels': unknown})
    if b.get('memory'):
        out['memory']['current_bytes'] = b['memory']['current']
    if b.get('events'):  # Cumulative since the cgroup was created, not per window.
        for key in ('oom', 'oom_kill', 'max', 'high'):
            out['memory']['events'][key] = b['events'].get(key)
    return out


def _network(first, second, seconds, notes):
    a, b = first.get('net') or {}, second.get('net') or {}
    out_segs = _delta(a.get('out_segs'), b.get('out_segs'))
    retrans = _delta(a.get('retrans_segs'), b.get('retrans_segs'))
    snmp = '/proc/%d/net/snmp' % second['pid']
    snmp_seconds = _fxm2_elapsed(first, second, snmp, seconds)
    listen = second.get('listen') or {'port': None, 'queue': None}
    notes.append('The listen queue is the current accept queue length; the kernel does not expose the backlog '
                 'limit, so compare it with min(back_log, net.core.somaxconn).')
    return {'namespace': b.get('namespace'),
            'listen_overflows': _delta(a.get('listen_overflows'), b.get('listen_overflows')),
            'listen_drops': _delta(a.get('listen_drops'), b.get('listen_drops')),
            'listen_overflows_total': b.get('listen_overflows'), 'listen_drops_total': b.get('listen_drops'),
            'retrans_segs_per_s': _rate(a.get('retrans_segs'), b.get('retrans_segs'), snmp_seconds, digits=2),
            'out_segs_per_s': _rate(a.get('out_segs'), b.get('out_segs'), snmp_seconds),
            'retrans_pct': round(100.0 * retrans / out_segs, 4) if retrans is not None and out_segs else None,
            'listen': {'port': listen['port'], 'queue': listen['queue'], 'backlog_limit': None}}


def _threads(first, second, seconds, restarted, threads=None):
    a, b = first.get('threads') or {}, second.get('threads') or {}
    if restarted:
        return [], []
    rows, groups = [], {}
    for tid, now in b.items():
        before = a.get(tid)
        stable = (before is not None and before['name'] == now['name']
                  and before.get('starttime') is not None and now.get('starttime') is not None
                  and before['starttime'] == now['starttime'])
        # Only join a TID observed throughout this window. Preserve the raw
        # comm on individual rows and keep comm grouping for unmatched IDs.
        name = (ebpf_catalog.thread_kind(now['name'], tid, threads)
                if stable and threads and (str(tid) in threads or (str(tid).isdigit() and int(tid) in threads)) else now['name'])
        group = groups.setdefault(name, {'name': name, 'threads': 0,
                                                 'measured': 0, 'cpu_pct': None})
        group['threads'] += 1
        if not stable:
            continue
        stat_path = '/proc/%d/task/%s/stat' % (second['pid'], tid)
        thread_seconds = _fxm2_elapsed(first, second, stat_path, seconds)
        ticks = _delta(before['ticks'], now['ticks'])
        cpu = None if ticks is None or not thread_seconds else round(
            100.0 * ticks / CLOCK_TICKS_PER_S / thread_seconds, 1)
        if cpu is not None:
            group['cpu_pct'] = round((group['cpu_pct'] or 0.0) + cpu, 1)
            group['measured'] += 1
        status_path = '/proc/%d/task/%s/status' % (second['pid'], tid)
        status_seconds = _fxm2_elapsed(first, second, status_path, seconds)
        rows.append({'tid': int(tid), 'name': now['name'], 'kind': name, 'cpu_pct': cpu,
                     'voluntary_switches_per_s': _rate(before['vol'], now['vol'], status_seconds),
                     'involuntary_switches_per_s': _rate(before['invol'], now['invol'], status_seconds),
                     'major_faults': _delta(before['majflt'], now['majflt'])})
    for group in groups.values():
        if group['measured'] == 0:
            group['cpu_pct'] = None
    rows.sort(key=lambda r: (-(r['cpu_pct'] if r['cpu_pct'] is not None else -1.0), r['tid']))
    by_name = sorted(groups.values(), key=lambda g: (-(g['cpu_pct'] if g['cpu_pct'] is not None else -1.0),
                                                       -g['threads'], g['name']))
    return rows[:TOP_THREADS], by_name[:TOP_THREAD_NAMES]


def _disks(first, second, seconds, notes):
    before = dict((row['mount'], row) for row in first.get('disks') or [])
    out = []
    for row in second.get('disks') or []:
        old = before.get(row['mount'])
        item = {'device': row['device'], 'partition': row['partition'], 'mount': row['mount'],
                'fs_type': row['fs_type'], 'mount_options': row['mount_options'], 'roles': row['roles'],
                'reads': None, 'writes': None,
                'reads_per_s': None, 'writes_per_s': None, 'read_kib_per_s': None, 'write_kib_per_s': None,
                'read_await_ms': None, 'write_await_ms': None, 'util_pct': None, 'queue_depth': None}
        queue = row['queue']
        item['scheduler'] = _bracketed(queue.get('scheduler'))
        rotational = _single_int(queue.get('rotational'))
        item['rotational'] = None if rotational is None else bool(rotational)
        item['read_ahead_kb'] = _single_int(queue.get('read_ahead_kb'))
        item['write_cache'] = (queue.get('write_cache') or '').strip() or None
        vfs = row['vfs'] or {}
        item['total_bytes'], item['free_bytes'] = vfs.get('total_bytes'), vfs.get('free_bytes')
        item['free_inodes'] = vfs.get('free_inodes')
        item['total_inodes'] = vfs.get('total_inodes')
        item['filesystem_view'] = row.get('filesystem_view')
        s2, s1 = row.get('stats'), (old or {}).get('stats')
        oi, ni = (old or {}).get('identity'), row.get('identity')
        oi, ni = (oi if isinstance(oi, dict) else {}), (ni if isinstance(ni, dict) else {})
        # A delta needs the same device known in both samples; a failed read in one sample
        # (no name) is not a device change, and samples without identity give no delta.
        same_device = (oi.get('major_minor') is not None and oi.get('major_minor') == ni.get('major_minor')
                       and oi.get('name') is not None and oi.get('name') == ni.get('name'))
        device_changed = old is not None and (
            (oi.get('major_minor') is not None and ni.get('major_minor') is not None
             and oi['major_minor'] != ni['major_minor'])
            or (oi.get('name') is not None and ni.get('name') is not None and oi['name'] != ni['name']))
        identity_changed = not same_device
        if device_changed:
            notes.append('The device at mount %s changed between samples, so its disk rates and latency are unknown.'
                         % row['mount'])
        if s2 and len(s2) >= 9:
            item['in_flight'] = s2[8]
        else:
            item['in_flight'] = None
        disk_seconds = _fxm2_elapsed(first, second, '/proc/diskstats', seconds)
        if not identity_changed and old is not None and s2 and s1 and len(s1) >= 11 and len(s2) >= 11:
            ios_r, ios_w = _delta(s1[0], s2[0]), _delta(s1[4], s2[4])
            item['reads'], item['writes'] = ios_r, ios_w
            ms_r, ms_w = _delta(s1[3], s2[3]), _delta(s1[7], s2[7])
            # Await is defined only when at least one request completed in the window.
            item['read_await_ms'] = None if not ios_r or ms_r is None else round(ms_r / float(ios_r), 2)
            item['write_await_ms'] = None if not ios_w or ms_w is None else round(ms_w / float(ios_w), 2)
            if disk_seconds:
                item['reads_per_s'] = _rate(s1[0], s2[0], disk_seconds)
                item['writes_per_s'] = _rate(s1[4], s2[4], disk_seconds)
                item['read_kib_per_s'] = _rate(s1[2], s2[2], disk_seconds, SECTOR_BYTES / 1024.0)
                item['write_kib_per_s'] = _rate(s1[6], s2[6], disk_seconds, SECTOR_BYTES / 1024.0)
                busy = _delta(s1[9], s2[9])
                item['util_pct'] = (None if busy is None else
                                    round(min(100.0, busy / (disk_seconds * 1000.0) * 100.0), 1))
                weighted = _delta(s1[10], s2[10])
                item['queue_depth'] = None if weighted is None else round(weighted / (disk_seconds * 1000.0), 2)
        elif s2 and len(s2) < 11:
            notes.append('The kernel gave only a short counter line for %s, so its latency and utilization are empty.'
                         % row['name'])
        out.append(item)
    return out


# ---------------------------------------------------------------- report

def _check_interval(interval):
    if type(interval) not in (int, float) or isinstance(interval, bool) or not MIN_INTERVAL <= interval <= MAX_INTERVAL:
        raise ValueError('The host read interval must be a number of seconds between %g and %g.'
                         % (MIN_INTERVAL, MAX_INTERVAL))


def host_report(remote, pid, paths=None, interval=DEFAULT_INTERVAL, sleep=time.sleep, clock=time.time,
                cancel=None, run=None):
    """Two samples ``interval`` seconds apart, compared into a host-1.0 report."""
    _check_interval(interval)

    def check():
        if cancel is not None and cancel.is_set():
            raise HostReadCancelled('The host read was cancelled.')

    check()
    first = take_sample(remote, pid, paths, clock=clock)
    # The window is measured from the first sample's start; its own reads count.
    while True:
        check()
        left = interval - (clock() - first['t'])
        if left <= 0:
            break
        sleep(min(SLEEP_STEP_S, left))
    check()
    second = take_sample(remote, pid, paths, clock=clock)
    report = compare(first, second)
    if run is not None:
        report['ebpf'] = readiness(remote, run, clock=clock)
    return report


# --------------------------------------------------------------- readiness

_INSTALL = {
    # Package manager by os-release ID; package name "bpftrace" as seen on the
    # lab hosts (Ubuntu 24.04, Rocky 9, Fedora). Not in the batch references.
    'ubuntu': 'sudo apt install bpftrace', 'debian': 'sudo apt install bpftrace',
    'fedora': 'sudo dnf install bpftrace', 'rocky': 'sudo dnf install bpftrace',
    'rhel': 'sudo dnf install bpftrace', 'almalinux': 'sudo dnf install bpftrace',
    'centos': 'sudo dnf install bpftrace',
}


_BPFTRACE_VERSION_RE = re.compile(
    r'(?:^|\s)bpftrace\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:[-+][A-Za-z0-9._-]+)?(?=\s|\Z)'
)
_SUDO_MATCHING_HDR = re.compile(r'^Matching Defaults entries for \S+ on \S+:\Z')
_SUDO_CMD_DEFAULTS_HDR = re.compile(r'^Runas and Command-specific defaults for \S+(?: on \S+)?:\Z')
_SUDO_USER_CMNDS_HDR = re.compile(r'^User \S+ may run the following commands on \S+:\Z')
_SUDO_DEFAULTS_CMD_RE = re.compile(r'^Defaults!([^\s,]+(?:,\s*[^\s,]+)*)\s+(.+)\Z')
_SUDO_DEFAULTS_RUNAS_RE = re.compile(r'^Defaults>[^\s,]+(?:,\s*[^\s,]+)*\s+(.+)\Z')
_SUDO_IDENT_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')


def _run_result(run, argv):
    from . import galera_host
    try:
        result = run(argv)
    except Exception:
        return None, '', False
    if not isinstance(result, dict):
        return None, '', False
    return result.get('exit_code'), galera_host.parse_text(result), bool(result.get('truncated'))


def _parse_defaults_settings(text):
    """Parse a comma-separated sudoers Defaults option list; return None on syntax errors."""
    items = []
    i = 0
    n = len(text)
    while i < n:
        while i < n and text[i] in ' \t':
            i += 1
        if i >= n:
            return None
        neg = False
        if text[i] == '!':
            neg = True
            i += 1
        match = _SUDO_IDENT_RE.match(text, i)
        if match is None:
            return None
        name = match.group(0)
        i = match.end()
        while i < n and text[i] in ' \t':
            i += 1
        if neg:
            if i < n and text[i] != ',':
                return None
            items.append((name, '!', ''))
        elif i >= n or text[i] == ',':
            items.append((name, 'flag', ''))
        else:
            if text.startswith('+=', i) or text.startswith('-=', i):
                op = text[i:i + 2]
                i += 2
            elif text[i] == '=':
                op = '='
                i += 1
            else:
                return None
            while i < n and text[i] in ' \t':
                i += 1
            if i >= n:
                return None
            if text[i] == '"':
                i += 1
                start = i
                while i < n and text[i] != '"':
                    i += 1
                if i >= n:
                    return None
                value = text[start:i]
                i += 1
            else:
                start = i
                while i < n and text[i] not in ' \t,"':
                    i += 1
                if i == start or (i < n and text[i] == '"'):
                    return None
                value = text[start:i]
            while i < n and text[i] in ' \t':
                i += 1
            if i < n and text[i] != ',':
                return None
            items.append((name, op, value))
        if i < n:
            i += 1  # consume ','
            if i >= n:
                return None
    return items if items else None


def _extract_env_keep_names(value, allowed_exact):
    found = set()
    for token in value.split():
        if token in allowed_exact:
            found.add(token)
        elif '=' in token:
            key, _, _ = token.partition('=')
            if key in allowed_exact and token == allowed_exact[key]:
                found.add(key)
    return found


def _parse_sudo_env_keep(output, path, required_names):
    """Conservatively parse applicable Defaults in a `sudo -n -l` listing."""
    from . import galera_host
    if not required_names:
        return 'not_needed'
    if not isinstance(output, str) or not output.strip():
        return 'unknown'
    allowed_exact = {
        galera_host.TRACE_ENV_MAP_KEYS_NAME: galera_host._TRACE_ENV_MAP_KEYS,
        galera_host.TRACE_ENV_CACHE_SYMBOLS_NAME: galera_host._TRACE_ENV_CACHE_SYMBOLS,
    }
    section = None
    saw_listing = False
    saw_cmd_defaults = False
    cmd_entries = []
    matching_lines = []

    def enter_header(line):
        nonlocal section, saw_listing, saw_cmd_defaults
        if _SUDO_MATCHING_HDR.fullmatch(line):
            section = 'matching'
            saw_listing = True
            return True
        if _SUDO_CMD_DEFAULTS_HDR.fullmatch(line):
            if saw_cmd_defaults:
                return False
            section = 'cmd_defaults'
            saw_cmd_defaults = True
            saw_listing = True
            return True
        if _SUDO_USER_CMNDS_HDR.fullmatch(line):
            section = 'user_cmds'
            saw_listing = True
            return True
        return False

    for raw in output.splitlines():
        line = raw.rstrip('\r')
        if line == '':
            section = None
            continue
        if section is None:
            if line.startswith('sudo: '):
                continue
            if not enter_header(line):
                return 'unknown'
            continue
        if line[0] in (' ', '\t'):
            if section == 'matching':
                matching_lines.append(line.strip())
            elif section == 'cmd_defaults':
                stripped = line.strip()
                if not stripped:
                    continue
                if stripped.startswith('Defaults'):
                    cmd_entries.append(stripped)
                elif cmd_entries:
                    cmd_entries[-1] = cmd_entries[-1] + ' ' + stripped
                else:
                    return 'unknown'
            continue
        if not enter_header(line):
            return 'unknown'

    if not saw_listing:
        return 'unknown'
    def unsafe_environment(settings):
        return any((name == 'env_reset' and op == '!') or
                   (name == 'env_delete' and op in ('=', '+='))
                   for name, op, _ in settings)

    if matching_lines:
        settings = _parse_defaults_settings(' '.join(matching_lines))
        if settings is None or unsafe_environment(settings):
            return 'unknown'
    if not saw_cmd_defaults or not cmd_entries:
        return 'missing'

    kept = set()
    ambiguous = False
    for entry in cmd_entries:
        if entry.startswith('Defaults>'):
            match = _SUDO_DEFAULTS_RUNAS_RE.match(entry)
            if match is None:
                return 'unknown'
            settings = _parse_defaults_settings(match.group(1))
            if settings is None:
                return 'unknown'
            if unsafe_environment(settings) or any(name == 'env_keep' and op in ('!', '=', '-=') for name, op, _ in settings):
                ambiguous = True
            continue
        if not entry.startswith('Defaults!'):
            return 'unknown'
        match = _SUDO_DEFAULTS_CMD_RE.match(entry)
        if match is None:
            return 'unknown'
        targets = [t.strip() for t in match.group(1).split(',')]
        settings = _parse_defaults_settings(match.group(2))
        if settings is None:
            return 'unknown'
        has_alias = any(
            not t.startswith('/') or t.endswith('/') or any(c in t for c in '*?[]!')
            for t in targets
        )
        if has_alias and any(name in ('env_keep', 'env_reset', 'env_delete') for name, _, _ in settings):
            ambiguous = True
        if path in targets:
            if unsafe_environment(settings):
                ambiguous = True
            for name, op, value in settings:
                if name != 'env_keep':
                    continue
                if op == '!':
                    kept.clear()
                elif op == '=':
                    kept = _extract_env_keep_names(value, allowed_exact)
                elif op == '+=':
                    kept.update(_extract_env_keep_names(value, allowed_exact))
                elif op == '-=':
                    kept.difference_update(_extract_env_keep_names(value, allowed_exact))

    if ambiguous:
        return 'unknown'
    return 'present' if set(required_names).issubset(kept) else 'missing'


# ELF64 little-endian constants from include/uapi/linux/elf.h and
# include/uapi/linux/elf-em.h: EI_CLASS=4 (ELFCLASS64=2), EI_DATA=5
# (ELFDATA2LSB=1), EM_X86_64=62, EM_AARCH64=183.
_ARCH_ELF_HEAD_BYTES = 20
_ARCH_ELF_MACHINES = {
    62: 'x86_64',
    183: 'aarch64',
}


def _arch_from_elf(head):
    if not isinstance(head, (bytes, bytearray)) or len(head) < _ARCH_ELF_HEAD_BYTES:
        return None
    if head[:4] != b'\x7fELF':
        return None
    if head[4] != 2 or head[5] != 1:
        return None
    machine = struct.unpack_from('<H', head, 18)[0]
    return _ARCH_ELF_MACHINES.get(machine)


def _arch_read_head(reader, path):
    read_head = getattr(reader.remote, 'read_head', None)
    if read_head is None or not reader._gate(path, ALLOWED_HEADS):
        return None, None
    try:
        return read_head(path, _ARCH_ELF_HEAD_BYTES), None
    except Exception as exc:
        return None, _reason(exc)


def _arch_detect(reader, bpftrace_path):
    if bpftrace_path is not None:
        head, err = _arch_read_head(reader, bpftrace_path)
        if head is not None:
            return _arch_from_elf(head)
        if err != 'not_regular':
            if err is not None:
                reader.fail(bpftrace_path, err)
            return None
    head, err = _arch_read_head(reader, '/usr/bin/env')
    if head is not None:
        return _arch_from_elf(head)
    if err is not None and (bpftrace_path is not None or err != 'missing'):
        reader.fail('/usr/bin/env', err)
    return None


def readiness(remote, run, clock=time.time, user=None):
    """The "ebpf" section: bpftrace path and version, kernel switches, sudo and install command."""
    reader = _Reader(remote, 0, clock, SAMPLE_BUDGET_S)
    path = None
    for candidate in BPFTRACE_PATHS:
        if reader.exists(candidate):
            path = candidate
            break
    version = None
    if path is not None:
        code, output, truncated = _run_result(run, (path, '--version'))
        found = _BPFTRACE_VERSION_RE.search(output) if code == 0 and not truncated else None
        version = found.group(1) if found else None
    arch = _arch_detect(reader, path)
    btf = reader.exists('/sys/kernel/btf/vmlinux')
    lockdown = reader.read('/sys/kernel/security/lockdown')
    mode = _bracketed(lockdown) if lockdown is not None else None
    sysctls = dict((name, _single_int(reader.read('/proc/sys/kernel/' + name)))
                   for name in ('unprivileged_bpf_disabled', 'perf_event_paranoid', 'kptr_restrict'))
    release = _hm3_read_os_release(reader)
    distro = (parse_os_release(release) if release is not None else {}).get('id')
    root_login = (user == 'root') if isinstance(user, str) else None
    is_root = root_login is True
    sudo = {
        'status': 'unknown',
        'detail': 'bpftrace is not installed, so sudo was not checked.',
        'sudoers_line': None,
        'env_keep': 'not_needed' if is_root else 'unknown',
        'defaults_line': None,
    }
    if path is not None and version is None:
        sudo['detail'] = 'The bpftrace version could not be read, so sudo was not checked.'
    elif path is not None:
        from . import galera_host
        # Never grant sudo on /usr/bin/env: the sudoers rule always matches
        # <bpftrace> -f json -, and older releases rely on Defaults!<bpftrace>
        # env_keep += "..." so /usr/bin/env before sudo survives env_reset.
        trace_tail = galera_host.trace_tail(path, version=version)
        env_names = galera_host.trace_env_names(version)
        needs_env_keep = bool(env_names) and not is_root
        defaults_line = galera_host.trace_defaults_line(path, version) if needs_env_keep else None
        code, output, _ = _run_result(run, ('sudo', '-n', '-l', '-l', '--') + trace_tail)
        if code == 0:
            if needs_env_keep:
                list_code, list_output, list_truncated = _run_result(run, galera_host.SUDO_LIST_C)
                env_keep = (
                    _parse_sudo_env_keep(list_output, path, env_names)
                    if list_code == 0 and not list_truncated else 'unknown'
                )
                shown_defaults = None if env_keep == 'present' else defaults_line
                if env_keep == 'present':
                    detail = 'sudo -n allows bpftrace and keeps the required environment variables for this user.'
                elif env_keep == 'missing':
                    detail = ('sudo -n allows bpftrace, but the sudoers Defaults line to keep %s is missing.'
                              % ' and '.join(env_names))
                else:
                    detail = ('sudo -n allows bpftrace, but sudoers env_keep for %s could not be verified.'
                              % ' and '.join(env_names))
            else:
                env_keep = 'not_needed'
                shown_defaults = None
                detail = 'sudo -n allows bpftrace for this user.'
            sudo = {
                'status': 'allowed',
                'detail': detail,
                'sudoers_line': None,
                'env_keep': env_keep,
                'defaults_line': shown_defaults,
            }
        elif code is None:
            sudo = {
                'status': 'unknown',
                'detail': 'The sudo check could not run.',
                'sudoers_line': None,
                'env_keep': 'unknown' if needs_env_keep else 'not_needed',
                'defaults_line': defaults_line,
            }
        else:
            subject = user if isinstance(user, str) and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]{0,31}', user) \
                and user.casefold() != 'all' else '<ssh user>'
            status = 'password_required' if 'password is required' in output else 'not_allowed'
            sudo = {
                'status': status,
                'detail': ('sudo -n needs a password for bpftrace.' if status == 'password_required'
                           else 'sudo -n does not allow bpftrace for this user.'),
                'sudoers_line': '%s ALL=(root) NOPASSWD: %s' % (subject, ' '.join(trace_tail)),
                'env_keep': 'unknown' if needs_env_keep else 'not_needed',
                'defaults_line': defaults_line,
            }
    return {'bpftrace': {'path': path, 'version': version}, 'arch': arch, 'btf': btf, 'lockdown': mode,
            'unprivileged_bpf_disabled': sysctls['unprivileged_bpf_disabled'],
            'perf_event_paranoid': sysctls['perf_event_paranoid'], 'kptr_restrict': sysctls['kptr_restrict'],
            'sudo': sudo, 'root_login': root_login,
            'install_command': None if path is not None else _INSTALL.get(distro),
            'unreadable': reader.finish()}


# ----------------------------------------------------------------- session

@contextlib.contextmanager
def session_for(store, profile_id, open_new=False):
    """Yield the profile's Remote management SFTP session, or None.

    With ``open_new`` false (every automatic caller: Health, Refresh all, the
    report) a session is never opened: only one a user click already opened
    and that is still alive is yielded. ``open_new`` is true only for the
    user's own click (Read host, Record).
    """
    from . import sftp_api
    link = store.remote_access_effective(profile_id)
    ssh_id = link.get('ssh_connection_id') if isinstance(link, dict) else None
    with contextlib.ExitStack() as stack:
        session = None
        if ssh_id:
            try:
                session = stack.enter_context(sftp_api.cached_session(store, ssh_id, bool(open_new)))
            except ValueError:  # The linked SSH connection no longer exists.
                session = None
        yield session
