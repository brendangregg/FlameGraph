# Copyright 2026 Vinicius Grippa / myflames contributors
# SPDX-License-Identifier: Apache-2.0
"""On-demand, read-only service evidence for one saved database connection.

The only host commands are a fixed systemctl show and per-verb sudo permission
listings (restart, start, stop, start --no-block for Galera restart_all, and
cluster bootstrap helpers). Sudo listings match sudoers rules without executing
service changes. All files are read through the bounded regular-file SFTP
reader. Nothing in this module starts, stops, restarts, probes in the
background or trusts a key.
"""
import datetime
import inspect
import ipaddress
import math
import re

from . import dbops, galera_host, read_cancel, request_secrets, secret_store, sftp, ssh_connections, ssh_tunnel
from .connector import ConnectorError, terminal_text
from .workspace_store import ENDPOINT_FIELDS, RemoteAccessConflict, _endpoint_fingerprint, _remote_key, _stale_reason, remote_unit

SCHEMA = 'remote-service-1.1'
PATHS = tuple('/api/remote/' + suffix for suffix in
              ('access/list', 'access/get', 'access/save', 'access/delete', 'service', 'check'))
SQL_IDENTITY = 'SELECT @@pid_file, @@hostname, UNIX_TIMESTAMP(), @@version'
SQL_UPTIME = "SHOW GLOBAL STATUS LIKE 'Uptime'"
SQL_MAIN_PID = "SELECT THREAD_OS_ID FROM performance_schema.threads WHERE NAME = 'thread/sql/main'"
TIMEOUT = 20
OUTPUT_CAP = 65536
SERVICE_VERBS = ('restart', 'start', 'stop')
SUDO_VERBS = SERVICE_VERBS + ('restart_all', 'galera_new_cluster')
_UNSET = object()


def _safe(text, *secrets):
    if text is None:
        return None
    from . import remote_actions
    return remote_actions._redact_text(text, *secrets)


def _finite(value):
    try:
        number = float(value)
        return number if math.isfinite(number) and number >= 0 else None
    except (ValueError, TypeError, OverflowError):
        return None


def _integer(value):
    if not isinstance(value, str) or re.fullmatch(r'[0-9]{1,20}', value) is None:
        return None
    return int(value)


def _positive_pid(value):
    if type(value) is int:
        return value if value > 0 else None
    pid = _integer(value)
    return pid if pid is not None and pid > 0 else None


_SHOW_PROPERTY_LINE = re.compile(r'^[A-Za-z][A-Za-z0-9_]*=', re.M)
_TIMESTAMP_VALUE_ERROR = re.compile(r'\binvalid value:\s*unix\.', re.I)
_TIMESTAMP_FLAG_ERROR = re.compile(
    r'(?:unrecognized|unknown|invalid|unsupported|not supported)[^\n]*--timestamp\b'
    r'|--timestamp\b[^\n]*(?:unrecognized|unknown|invalid|unsupported|not supported)',
    re.I,
)


def read_systemd_show(run_read, units):
    """Read fixed service properties, with one bounded older-systemd fallback."""
    argv = ['systemctl', 'show', '--property=' + galera_host.SERVICE_PROPERTIES,
            '--timestamp=unix', '--'] + list(units)
    # Validate even injected readers: this helper can never retry a write or
    # expand the existing one-unit / fixed-candidates read allowlist.
    galera_host._command(argv, read_only=True)
    result = run_read(argv)
    code = result.get('exit_code')
    output = galera_host.parse_text(result)
    # Unix formatting was added in v251 (NEWS, "systemctl's --timestamp="):
    # https://github.com/systemd/systemd/blob/v251/NEWS
    # v247-v250 accept --timestamp=utc (v249 prints "Invalid value: unix." for
    # unix, without naming timestamp); falling back to --timestamp=utc preserves
    # UTC timestamps in every host timezone. Older systemd (< v247) reports an
    # unknown/unrecognized option naming --timestamp, where the flag is dropped.
    # Output that already includes Name=value property lines (for example
    # ExecMainStartTimestamp=@... on a failed/not-found unit) is never retried.
    # A host without systemd (exit 127, "not been booted with systemd",
    # "Failed to connect to bus") is not retried. Only a completed command error
    # with a short, complete reply is eligible; SSH 255/signals are not exits
    # proving command completion. The retry keeps the guarded reader.
    if (result.get('outcome') == 'error' and type(code) is int and 0 < code < 255 and code != 127
            and not result.get('truncated') and isinstance(output, str)
            and len(output.encode('utf-8')) <= 4096
            and not _SHOW_PROPERTY_LINE.search(output)):
        retry_argv = None
        if _TIMESTAMP_VALUE_ERROR.search(output):
            retry_argv = ['--timestamp=utc' if arg == '--timestamp=unix' else arg for arg in argv]
        elif _TIMESTAMP_FLAG_ERROR.search(output):
            retry_argv = [arg for arg in argv if arg != '--timestamp=unix']
        if retry_argv is not None:
            galera_host._command(retry_argv, read_only=True)
            result = run_read(retry_argv)
    return result


def _epoch(value):
    """Never infer a remote timezone from this computer's local timezone."""
    if not isinstance(value, str) or not value:
        return None
    if re.fullmatch(r'@?[0-9]+(?:\.[0-9]+)?', value):
        number = _finite(value.lstrip('@'))
        return number if number is not None and number > 0 else None
    # Text fallback on older systemd. Strip systemd's C-locale weekday so
    # parsing does not depend on LC_TIME. Unknown timezone abbreviations remain
    # unknown, since e.g. CST has several meanings on different hosts.
    text = re.sub(r'^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) ', '', value)
    for suffix in (' UTC', ' GMT'):
        if text.endswith(suffix):
            text = text[:-len(suffix)] + ' +0000'
            break
    else:
        text = re.sub(r' ([+-][0-9]{2})\Z', r' \g<1>00', text)
    try:
        return datetime.datetime.strptime(text, '%Y-%m-%d %H:%M:%S %z').timestamp()
    except (ValueError, OverflowError):
        pass
    try:
        parsed = datetime.datetime.fromisoformat(value.replace('Z', '+00:00'))
        return parsed.timestamp() if parsed.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def _iso(epoch):
    if epoch is None:
        return None
    try:
        return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        return None


def _duration(value):
    if not isinstance(value, str) or not value or value == 'infinity':
        return None
    if re.fullmatch(r'[0-9]+', value):
        number = _finite(value)
        return number / 1000000 if number is not None else None
    factors = {'us': 0.000001, 'ms': 0.001, 's': 1, 'min': 60, 'h': 3600, 'd': 86400, 'w': 604800}
    total = 0.0
    for token in value.split():
        match = re.fullmatch(r'([0-9]+(?:\.[0-9]+)?)(us|ms|s|min|h|d|w)', token)
        if match is None:
            return None
        number = _finite(match.group(1))
        if number is None:
            return None
        total += number * factors[match.group(2)]
    return total if math.isfinite(total) else None


def parse_show(text, units, hide=()):
    """Parse systemd blocks, deduplicated by canonical Id; malformed facts stay null.

    systemctl prints properties in systemd's own order with a blank line
    between units, and reports the canonical Id for aliases (for example
    mariadb.service for mysql.service and mysqld.service). A repeated Id also
    starts a block so missing separators cannot merge two services' process
    evidence. Duplicate keys invalidate that fact instead of taking the last
    value, and inconsistent duplicate blocks for the same Id provide no
    evidence.

    *hide* lists the secrets in play. *text* is the host output before they
    were replaced (galera_host.parse_text), so numbers and times read whatever
    the secret is. A state word that holds one of them is unreadable, and so
    is an Id the host chose (an alias target) that holds one: a requested
    unit is part of the command, which galera_host.run refuses when it holds
    the secret, but a host-chosen Id is not checked anywhere else.
    """
    hidden = [form for secret in hide if isinstance(secret, str) and secret
              for form in (secret, terminal_text(secret))]

    def readable(value):
        return not any(form in value for form in hidden)

    requested = tuple(units)
    if not requested:
        raise ValueError('Expected at least one service unit.')
    for unit in requested:
        if not isinstance(unit, str):
            raise ValueError('Expected a service unit name.')
        remote_unit(unit)
    blocks, order, block, duplicates = {}, [], {}, set()
    keys = set(galera_host.SERVICE_PROPERTIES.split(','))

    def finish():
        unit = block.get('Id')
        if not isinstance(unit, str) or (unit not in requested and not readable(unit)):
            return
        try:
            remote_unit(unit)
        except ValueError:
            return
        if unit not in blocks and len(blocks) >= len(requested):
            return
        facts = dict(block)
        if unit not in blocks:
            blocks[unit] = facts
            order.append(unit)
        elif blocks[unit] != facts:
            blocks[unit] = None

    for line in str(text).splitlines() + ['']:
        if not line:
            finish()
            block, duplicates = {}, set()
            continue
        key, separator, value = line.partition('=')
        if not separator or key not in keys:
            continue
        if key == 'Id' and key in block:
            finish()
            block, duplicates = {}, set()
        if key in block:
            duplicates.add(key)
        block[key] = None if key in duplicates else value
    result = []
    for unit in order:
        facts = blocks.get(unit)
        if not facts:
            continue
        state = lambda key: (facts.get(key) if re.fullmatch(r'[a-z][a-z-]{0,63}', facts.get(key) or '')
                             and readable(facts.get(key)) else None)
        result.append({'unit': unit, 'load_state': state('LoadState'), 'active_state': state('ActiveState'),
                       'sub_state': state('SubState'), 'main_pid': _integer(facts.get('MainPID')),
                       'started_at': _iso(_epoch(facts.get('ExecMainStartTimestamp'))),
                       'restarts': _integer(facts.get('NRestarts')), 'fragment_path': facts.get('FragmentPath') or None,
                       'timeout_stop_s': _duration(facts.get('TimeoutStopUSec')),
                       'timeout_start_s': _duration(facts.get('TimeoutStartUSec'))})
    return result


def parse_pid(data):
    if (not isinstance(data, bytes) or len(data) > 64
            or re.fullmatch(rb'[0-9]+\n?', data) is None):
        return None
    # PID 0 is not the service's process and cannot establish host identity.
    pid = int(data)
    return pid if pid > 0 else None


def choose_unit(saved, services, pid):
    if saved is not None:
        remote_unit(saved)
        exact = next((item for item in services if item['unit'] == saved), None)
        if exact is not None:
            return exact
        # A single queried alias resolves to its canonical Id (for example
        # mysql.service -> mariadb.service).
        return services[0] if len(services) == 1 else None
    if pid is not None and pid > 0:
        matches = [item for item in services if item['main_pid'] == pid]
        if len(matches) == 1:
            return matches[0]
    active = [item for item in services if item['active_state'] == 'active']
    return active[0] if len(active) == 1 else None


def _hostname_label(value):
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped:
        return None
    first = stripped.split('.')[0].casefold()
    return first or None


def prove(sql, service, pid, host_hostname, pid_source=None, ssh_user=None):
    service = service or {}
    if type(pid) is not int or pid <= 0:
        pid = None
    main_pid = service.get('main_pid')
    pid_ok = pid == main_pid if pid is not None and main_pid is not None else None
    # MainPID=0 explicitly means no process, never a matching PID.
    if main_pid == 0 and pid is not None:
        pid_ok = False
    started = _epoch(service.get('started_at'))
    now, uptime = _finite(sql.get('now')), _finite(sql.get('uptime'))
    time_ok = abs(started - (now - uptime)) <= 10 if None not in (started, now, uptime) else None

    sql_host, ssh_host = _hostname_label(sql.get('hostname')), _hostname_label(host_hostname)
    hostname_ok = sql_host == ssh_host if sql_host is not None and ssh_host is not None else None
    active_state = service.get('active_state')
    not_active = bool(sql.get('answered')) and active_state is not None and active_state != 'active'

    if pid_ok is False or time_ok is False or (pid_ok is None and hostname_ok is False) or not_active:
        status = 'failed'
        if not_active:
            detail = 'The unit is not active while the SQL server answers.'
        elif pid_ok is False:
            detail = 'The SQL process ID differs from the service MainPID.'
        elif time_ok is False:
            detail = 'The service start time differs by more than 10 seconds from SQL time minus Uptime.'
        else:
            detail = 'SSH /etc/hostname differs from SQL @@hostname while the process ID is unavailable.'
    elif pid_ok is True and time_ok is True and hostname_ok is False:
        status = 'warning'
        detail = 'The process ID and service start time match, but SSH /etc/hostname differs from SQL @@hostname.'
    elif pid_ok is True and time_ok is True and (pid_source == 'performance_schema' or hostname_ok is True):
        status = 'proved'
        detail = 'The process ID and service start time identify the SQL server on this host.'
    elif pid is None and time_ok is True and hostname_ok is True:
        status = 'warning'
        user_text = ssh_user or '<ssh user>'
        pid_file = sql.get('pid_file')
        pid_file_text = pid_file if _safe_path(pid_file, max_len=255) else 'the pid file'
        detail = 'Enable performance_schema, or add %s to the group that can read %s.' % (user_text, pid_file_text)
    else:
        status = 'unknown'
        detail = 'The process ID and service start time could not identify this SQL server.'

    main_pid_text = main_pid if main_pid is not None else 'unknown'
    if pid is not None:
        if pid_source in ('performance_schema', 'pid_file'):
            pid_detail = 'PID %d (%s); service MainPID %s.' % (pid, pid_source, main_pid_text)
        else:
            pid_detail = 'PID %d; service MainPID %s.' % (pid, main_pid_text)
    else:
        pid_detail = 'PID unavailable (neither performance_schema nor pid_file provided a process ID); service MainPID %s.' % main_pid_text

    return {'status': status, 'detail': detail, 'checks': [
        {'id': 'pid', 'ok': pid_ok, 'detail': pid_detail},
        {'id': 'start_time', 'ok': time_ok, 'detail':
         'Service start is within 10 seconds of SQL time minus Uptime.' if time_ok is True else
         'Service start differs by more than 10 seconds from SQL time minus Uptime.' if time_ok is False else
         'The service start time or SQL time and Uptime are unknown.'},
        {'id': 'hostname', 'ok': hostname_ok, 'detail':
         'SSH /etc/hostname matches SQL @@hostname.' if hostname_ok is True else
         'SSH /etc/hostname differs from SQL @@hostname.' if hostname_ok is False else
         'SSH /etc/hostname or SQL @@hostname is unavailable.'}]}


_HOSTILE_SUDO = re.compile(r'[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\ufffd]')
_SUDO_PLAIN_USER = re.compile(r'[a-z_][a-z0-9_-]*\Z')
_SUDO_OPTION_TOKEN = re.compile(r'!?[A-Za-z0-9_]+\Z')
_SUDO_DEFAULTS_HDR = re.compile(r'Matching Defaults entries for \S+ on \S+:\Z')
_SUDO_USER_HDR = re.compile(r'User \S+ may run the following commands on \S+:\Z')


_SUDO_ACTION_ARGS = {
    'restart': ('restart',),
    'start': ('start',),
    'stop': ('stop',),
    'restart_all': ('start', '--no-block'),
}
_SUDO_COMPANION_ARGS = (
    ('restart',),
    ('start',),
    ('stop',),
    ('start', '--no-block'),
)
_SUDO_BOOTSTRAP_COMPANION_ARGS = (
    ('start',),
    ('stop',),
)


def _resolve_sudo_target(verb=_UNSET, action=_UNSET, default='restart'):
    if verb is not _UNSET and action is not _UNSET:
        if verb != action:
            raise ValueError('Specify only one of verb or action.')
        return verb
    if action is not _UNSET:
        return action
    if verb is not _UNSET:
        return verb
    return default


def _is_all_user(user):
    return isinstance(user, str) and user.casefold() == 'all'


def _check_sudo_verb_arg(unit, target):
    if not isinstance(target, str) or target not in SUDO_VERBS:
        raise ValueError('Unsupported sudo verb or action.')
    if target in _SUDO_ACTION_ARGS:
        if not isinstance(unit, str):
            raise ValueError('A systemd service unit is required.')
        remote_unit(unit)
        if unit == galera_host.BOOTSTRAP_UNIT and target in ('restart', 'restart_all'):
            raise ValueError('Restart and restart_all sudo checks do not apply to the bootstrap unit.')


def _sudo_action_args(unit, action='restart'):
    _check_sudo_verb_arg(unit, action)
    if action not in _SUDO_ACTION_ARGS:
        raise ValueError('Unsupported systemd sudo check action.')
    return _SUDO_ACTION_ARGS[action]


def _sudo_command_suffix(unit, action='restart'):
    return ' '.join(_sudo_action_args(unit, action)) + ' ' + unit


def _sudo_command_label(unit, verb='restart'):
    _check_sudo_verb_arg(unit, verb)
    if verb == 'galera_new_cluster':
        return 'galera_new_cluster'
    return 'systemctl ' + _sudo_command_suffix(unit, verb)


def sudo_check_argv(unit, action=_UNSET, *, verb=_UNSET):
    """Return the exact read-only sudo -l -l argv for one service verb or action."""
    target = _resolve_sudo_target(verb=verb, action=action)
    _check_sudo_verb_arg(unit, target)
    if target == 'galera_new_cluster':
        return ['sudo', '-n', '-l', '-l', '--', 'galera_new_cluster']
    return ['sudo', '-n', '-l', '-l', '--', 'systemctl'] + list(_SUDO_ACTION_ARGS[target]) + [unit]


def _sudo_argv(unit, verb='restart'):
    return sudo_check_argv(unit, verb=verb)


def _sudoers_line(user, unit, systemctl_path='/usr/bin/systemctl', verb=None):
    if _is_all_user(user):
        return None
    if not user:
        subject = '<ssh user>'
    elif not isinstance(user, str) or ssh_tunnel._SSH_USER.fullmatch(user) is None:
        return None
    elif _SUDO_PLAIN_USER.fullmatch(user) is not None:
        subject = user
    else:
        subject = '"%s"' % user
    if verb == 'galera_new_cluster':
        path = '/bin/galera_new_cluster' if systemctl_path == '/bin/galera_new_cluster' else '/usr/bin/galera_new_cluster'
        return '%s ALL=(root) NOPASSWD: %s' % (subject, path)
    if systemctl_path not in ('/usr/bin/systemctl', '/bin/systemctl'):
        systemctl_path = '/usr/bin/systemctl'
    if unit == galera_host.BOOTSTRAP_UNIT:
        return '%s ALL=(root) NOPASSWD: %s start %s, %s stop %s' % (
            subject, systemctl_path, unit, systemctl_path, unit)
    return '%s ALL=(root) NOPASSWD: %s restart %s, %s start %s, %s stop %s, %s start --no-block %s' % (
        subject, systemctl_path, unit, systemctl_path, unit, systemctl_path, unit, systemctl_path, unit)


def _expected_sudo_commands(unit, verb=_UNSET, action=_UNSET):
    target = _resolve_sudo_target(verb=verb, action=action)
    _check_sudo_verb_arg(unit, target)
    if target == 'galera_new_cluster':
        return ('/usr/bin/galera_new_cluster', '/bin/galera_new_cluster')
    suffix = _sudo_command_suffix(unit, target)
    return ('/usr/bin/systemctl ' + suffix, '/bin/systemctl ' + suffix)


def _systemctl_path(command, unit, verb=_UNSET, action=_UNSET):
    target = _resolve_sudo_target(verb=verb, action=action)
    _check_sudo_verb_arg(unit, target)
    if target == 'galera_new_cluster':
        return '/bin/galera_new_cluster' if command == '/bin/galera_new_cluster' else '/usr/bin/galera_new_cluster'
    if command == '/bin/systemctl ' + _sudo_command_suffix(unit, target):
        return '/bin/systemctl'
    return '/usr/bin/systemctl'


def _clean_sudo_lines(output):
    if not isinstance(output, str) or len(output) > OUTPUT_CAP or _HOSTILE_SUDO.search(output) is not None:
        return None
    return output.split('\n')


def _sudo_printed_command(result, unit, verb=_UNSET, action=_UNSET):
    """Return the single resolved command line older sudo printed, or None."""
    target = _resolve_sudo_target(verb=verb, action=action)
    _check_sudo_verb_arg(unit, target)
    if not isinstance(result, dict):
        return None
    if result.get('truncated') or result.get('outcome') == 'unknown' or result.get('exit_code') != 0:
        return None
    lines = _clean_sudo_lines(result.get('output', ''))
    if lines is None:
        return None
    index = 0
    while index < len(lines) and (lines[index] == '' or lines[index].startswith('sudo: ')):
        index += 1
    remaining = [line for line in lines[index:] if line != '']
    if len(remaining) == 1 and remaining[0] in _expected_sudo_commands(unit, verb=target):
        return remaining[0]
    return None


def sudo_needs_listing(result, unit, verb=_UNSET, action=_UNSET):
    """True when older sudo exited 0 printing only the resolved command path."""
    target = _resolve_sudo_target(verb=verb, action=action)
    return _sudo_printed_command(result, unit, verb=target) is not None


def _parse_sudo_options(raw):
    if not raw or raw != raw.strip():
        return None
    tokens = [part.strip() for part in raw.split(',')]
    if any(_SUDO_OPTION_TOKEN.fullmatch(token) is None for token in tokens):
        return None
    if '!authenticate' in tokens and 'authenticate' in tokens:
        return None
    return set(tokens)


def _parse_matched_entry(lines, unit, verb=_UNSET, action=_UNSET):
    """Parse sudo 1.9.15+ single Sudoers entry output from -l -l -- <cmd>."""
    target = _resolve_sudo_target(verb=verb, action=action)
    index = 0
    while index < len(lines) and (lines[index] == '' or lines[index].startswith('sudo: ')):
        index += 1
    if index >= len(lines):
        return 'unknown', 'This sudo version did not show which rule matched.', None
    first = lines[index]
    if not (first == 'Sudoers entry:' or (first.startswith('Sudoers entry: ') and len(first) > len('Sudoers entry: '))):
        return 'unknown', 'This sudo version did not show which rule matched.', None
    index += 1
    seen = set()
    run_as_users = None
    options_raw = None
    in_commands = False
    command_count = 0
    matched = None
    while index < len(lines):
        line = lines[index]
        index += 1
        if line == '':
            if any(rest != '' for rest in lines[index:]):
                return 'unknown', 'This sudo version did not show which rule matched.', None
            break
        if matched is not None:
            return 'unknown', 'The sudo permission listing used a format myflames does not evaluate.', None
        if not in_commands:
            if line == '    Commands:':
                in_commands = True
                continue
            if line.startswith('    RunAsUsers: ') and 'RunAsUsers' not in seen:
                seen.add('RunAsUsers')
                run_as_users = line[len('    RunAsUsers: '):]
                continue
            if line.startswith('    RunAsGroups: ') and 'RunAsGroups' not in seen:
                seen.add('RunAsGroups')
                continue
            if line.startswith('    Options: ') and 'Options' not in seen:
                seen.add('Options')
                options_raw = line[len('    Options: '):]
                continue
            return 'unknown', 'The sudo permission listing used a format myflames does not evaluate.', None
        if line.startswith('\t') and len(line) > 1:
            command_count += 1
            continue
        if line.startswith('    Matched: ') and command_count > 0:
            matched = line[len('    Matched: '):]
            continue
        return 'unknown', 'The sudo permission listing used a format myflames does not evaluate.', None
    if matched not in _expected_sudo_commands(unit, verb=target):
        return 'unknown', 'This sudo version did not show which rule matched.', None
    if _eval_runas_users(run_as_users) != 'applies':
        return 'unknown', 'The sudo rules use run-as specifications myflames does not evaluate.', matched
    if options_raw is None:
        return 'denied', None, matched
    options = _parse_sudo_options(options_raw)
    if options is None:
        return 'unknown', 'The sudo rules use Defaults or options myflames does not evaluate.', matched
    return ('ok', None, matched) if '!authenticate' in options else ('denied', None, matched)


def _parse_defaults_tokens(lines):
    tokens = []
    for line in lines:
        current = []
        in_quote = False
        escaped = False
        for ch in line:
            if escaped:
                current.append(ch)
                escaped = False
            elif ch == '\\':
                current.append(ch)
                escaped = True
            elif ch == '"':
                in_quote = not in_quote
                current.append(ch)
            elif ch == ',' and not in_quote:
                token = ''.join(current).strip()
                if not token:
                    return None
                tokens.append(token)
                current = []
            else:
                current.append(ch)
        if in_quote or escaped:
            return None
        token = ''.join(current).strip()
        if token:
            tokens.append(token)
    return tokens


def _eval_runas_users(raw):
    """Return 'applies', 'irrelevant', or 'unknown' for a RunAsUsers value."""
    if raw is None or not raw.strip():
        return 'unknown'
    tokens = [part.strip() for part in raw.split(',')]
    if any(not token or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]*', token) is None for token in tokens):
        return 'unknown'
    if 'root' in tokens or 'ALL' in tokens:
        return 'applies'
    # Plain lowercase user names only; uppercase names could be an unexpanded Runas_Alias.
    if all(re.fullmatch(r'[a-z_][a-z0-9_.-]*', token) is not None for token in tokens):
        return 'irrelevant'
    return 'unknown'


def _classify_sudo_command(cmd, unit, printed=None, verb=_UNSET, action=_UNSET):
    """Return 'exact', 'possible', 'irrelevant', or 'unknown' for one Commands entry line."""
    target = _resolve_sudo_target(verb=verb, action=action)
    _check_sudo_verb_arg(unit, target)
    if not cmd or cmd[0].isspace() or cmd[-1].isspace():
        return 'unknown'
    if cmd == 'ALL' or (printed is not None and cmd == printed):
        return 'exact'
    if cmd in _expected_sudo_commands(unit, verb=target):
        return 'possible'
    if target in _SUDO_ACTION_ARGS:
        target_args = _SUDO_ACTION_ARGS[target]
        pool = _SUDO_BOOTSTRAP_COMPANION_ARGS if unit == galera_host.BOOTSTRAP_UNIT else _SUDO_COMPANION_ARGS
        companions = tuple(
            path + ' ' + ' '.join(parts) + ' ' + unit
            for parts in pool if parts != target_args
            for path in ('/usr/bin/systemctl', '/bin/systemctl')
        )
        if cmd in companions:
            return 'irrelevant'
    if not cmd.startswith('/') or any(ch in cmd for ch in '*?[\\^$!\t'):
        return 'unknown'
    exe, _sep, _args = cmd.partition(' ')
    if (exe.endswith('/') or '//' in exe or '..' in exe.split('/')
            or re.fullmatch(r'/[A-Za-z0-9_./+-]+', exe) is None):
        return 'unknown'
    target_exe = 'galera_new_cluster' if target == 'galera_new_cluster' else 'systemctl'
    if exe.rsplit('/', 1)[-1] == target_exe:
        return 'unknown'
    return 'irrelevant'


def _parse_sudo_listing(lines, unit, printed=None, verb=_UNSET, action=_UNSET):
    """Allowlist parser for older sudo `sudo -n -l -l` output (fail closed)."""
    target = _resolve_sudo_target(verb=verb, action=action)
    state = 'header'
    seen_defaults = False
    defaults_lines = []
    entries = []
    current = None

    def finish_entry():
        nonlocal current
        if current is None:
            return True
        if not current['in_commands'] or not current['commands']:
            return False
        entries.append(current)
        current = None
        return True

    for line in lines:
        if state == 'header':
            if line == '' or line.startswith('sudo: '):
                continue
            if not seen_defaults and _SUDO_DEFAULTS_HDR.fullmatch(line) is not None:
                seen_defaults = True
                state = 'defaults'
                continue
            if _SUDO_USER_HDR.fullmatch(line) is not None:
                state = 'entries'
                continue
            return 'unknown', 'The sudo permission listing used a format myflames does not evaluate.'
        if state == 'defaults':
            if line.startswith('    ') and line[4:].strip():
                defaults_lines.append(line[4:])
                continue
            if line == '':
                state = 'after_defaults'
                continue
            if _SUDO_USER_HDR.fullmatch(line) is not None:
                state = 'entries'
                continue
            return 'unknown', 'The sudo permission listing used a format myflames does not evaluate.'
        if state == 'after_defaults':
            if line == '':
                continue
            if _SUDO_USER_HDR.fullmatch(line) is not None:
                state = 'entries'
                continue
            return 'unknown', 'The sudo permission listing used a format myflames does not evaluate.'
        if line == '':
            if not finish_entry():
                return 'unknown', 'The sudo permission listing used a format myflames does not evaluate.'
            continue
        if line == 'Sudoers entry:' or (line.startswith('Sudoers entry: ') and len(line) > len('Sudoers entry: ')):
            if not finish_entry():
                return 'unknown', 'The sudo permission listing used a format myflames does not evaluate.'
            current = {'run_as_users': None, 'run_as_groups': None, 'options': None,
                       'commands': [], 'in_commands': False, 'seen': set()}
            continue
        if current is None:
            return 'unknown', 'The sudo permission listing used a format myflames does not evaluate.'
        if not current['in_commands']:
            if line == '    Commands:':
                current['in_commands'] = True
                continue
            if line.startswith('    RunAsUsers: ') and 'RunAsUsers' not in current['seen']:
                current['seen'].add('RunAsUsers')
                current['run_as_users'] = line[len('    RunAsUsers: '):]
                continue
            if line.startswith('    RunAsGroups: ') and 'RunAsGroups' not in current['seen']:
                current['seen'].add('RunAsGroups')
                current['run_as_groups'] = line[len('    RunAsGroups: '):]
                continue
            if line.startswith('    Options: ') and 'Options' not in current['seen']:
                current['seen'].add('Options')
                current['options'] = line[len('    Options: '):]
                continue
            return 'unknown', 'The sudo permission listing used a format myflames does not evaluate.'
        if line.startswith('\t') and len(line) > 1:
            current['commands'].append(line[1:])
            continue
        return 'unknown', 'The sudo permission listing used a format myflames does not evaluate.'

    if state != 'entries' or not finish_entry():
        return 'unknown', 'The sudo permission listing used a format myflames does not evaluate.'

    defaults_tokens = _parse_defaults_tokens(defaults_lines)
    if defaults_tokens is None:
        return 'unknown', 'The sudo rules use Defaults or options myflames does not evaluate.'
    for token in defaults_tokens:
        if token.startswith('runas_default='):
            val = token[len('runas_default='):].strip().strip('"')
            if val != 'root':
                return 'unknown', 'The sudo rules use Defaults or options myflames does not evaluate.'

    last_definite_nopasswd = None
    possible_after_definite = set()
    for entry in entries:
        runas = _eval_runas_users(entry['run_as_users'])
        if runas == 'irrelevant':
            continue
        kinds = [_classify_sudo_command(cmd, unit, printed, verb=target) for cmd in entry['commands']]
        if all(kind == 'irrelevant' for kind in kinds):
            continue
        if runas == 'unknown':
            return 'unknown', 'The sudo rules use run-as specifications myflames does not evaluate.'
        if 'unknown' in kinds:
            return 'unknown', 'The sudo rules use patterns myflames does not evaluate.'
        if entry['options'] is None:
            nopasswd = False
        else:
            options = _parse_sudo_options(entry['options'])
            if options is None:
                return 'unknown', 'The sudo rules use Defaults or options myflames does not evaluate.'
            nopasswd = '!authenticate' in options
        if 'exact' in kinds:
            last_definite_nopasswd = nopasswd
            possible_after_definite.clear()
        else:
            possible_after_definite.add(nopasswd)

    if last_definite_nopasswd is None:
        if not possible_after_definite:
            return 'denied', None
        if len(possible_after_definite) > 1:
            return 'unknown', 'The sudo rules list another command path and myflames cannot tell whether it matches on this host.'
        deciding_nopasswd = next(iter(possible_after_definite))
    else:
        if any(tag != last_definite_nopasswd for tag in possible_after_definite):
            return 'unknown', 'The sudo rules list another command path and myflames cannot tell whether it matches on this host.'
        deciding_nopasswd = last_definite_nopasswd

    if 'authenticate' in defaults_tokens:
        return 'unknown', 'The sudo rules use Defaults or options myflames does not evaluate.'
    if deciding_nopasswd:
        return 'ok', None
    if '!authenticate' in defaults_tokens:
        return 'unknown', 'The sudo rules use Defaults or options myflames does not evaluate.'
    return 'denied', None


def _is_sudo_missing(output):
    lower = (output or '').lower()
    return bool(re.search(r'sudo(?:\s*:\s*|\s+)(?:(?:command\s+)?not found|no such file)', lower)
                or re.search(r'(?:command\s+)?not found\s*:\s*sudo', lower)
                or 'command not found' in lower)


def _sudo_eval(result, user, unit, listing=None, verb=_UNSET, action=_UNSET):
    """Evaluate sudo check for one exact verb or action; returns (sudo_dict, matched_command)."""
    target = _resolve_sudo_target(verb=verb, action=action)
    _check_sudo_verb_arg(unit, target)
    if _is_all_user(user):
        return ({
            'status': 'unknown',
            'detail': 'A user named ALL conflicts with the sudoers ALL keyword. Use another SSH user name.',
            'sudoers_line': None,
        }, None)
    user_text = user or '<ssh user>'
    line = _sudoers_line(user, unit, verb=target)
    if line is None:
        return ({
            'status': 'unknown',
            'detail': 'The SSH user name cannot be used in a sudoers rule.',
            'sudoers_line': None,
        }, None)
    cmd_text = _sudo_command_label(unit, verb=target)
    denied_detail = '%s cannot run %s through sudo without a password on this host.' % (user_text, cmd_text)
    ok_detail = '%s can run %s through sudo without a password on this host.' % (user_text, cmd_text)
    if not isinstance(result, dict):
        return ({'status': 'unknown', 'detail': 'The sudo permission check did not finish.', 'sudoers_line': line}, None)
    if result.get('truncated'):
        return ({'status': 'unknown',
                 'detail': 'The sudo permission listing exceeded the size limit and could not be checked.',
                 'sudoers_line': line}, None)
    exit_code = result.get('exit_code')
    if exit_code is None or result.get('outcome') == 'unknown':
        return ({'status': 'unknown', 'detail': 'The sudo permission check did not finish.', 'sudoers_line': line}, None)
    output = result.get('output', '')
    if not isinstance(output, str) or len(output) > OUTPUT_CAP:
        return ({'status': 'unknown',
                 'detail': 'The sudo permission listing exceeded the size limit and could not be checked.',
                 'sudoers_line': line}, None)
    if exit_code != 0:
        lower = output.lower()
        if exit_code == 127 and _is_sudo_missing(output):
            return ({'status': 'missing', 'detail': 'sudo is not installed on the SSH host.', 'sudoers_line': line}, None)
        if ('a password is required' in lower or 'may not run' in lower or 'not allowed' in lower
                or (exit_code == 1 and not output.strip())):
            return ({'status': 'denied', 'detail': denied_detail, 'sudoers_line': line}, None)
        return ({'status': 'unknown',
                 'detail': 'The sudo permission check returned an unexpected error.',
                 'sudoers_line': line}, None)

    lines = _clean_sudo_lines(output)
    if lines is None:
        return ({'status': 'unknown',
                 'detail': 'The sudo permission listing used a format myflames does not evaluate.',
                 'sudoers_line': line}, None)
    printed = _sudo_printed_command(result, unit, verb=target)
    matched = printed
    if printed is not None:
        line = _sudoers_line(user, unit, _systemctl_path(printed, unit, verb=target), verb=target)
        if not isinstance(listing, dict):
            return ({'status': 'unknown',
                     'detail': 'This sudo version did not show which rule matched.',
                     'sudoers_line': line}, matched)
        if listing.get('truncated'):
            return ({'status': 'unknown',
                     'detail': 'The sudo permission listing exceeded the size limit and could not be checked.',
                     'sudoers_line': line}, matched)
        listing_code = listing.get('exit_code')
        if listing_code is None or listing.get('outcome') == 'unknown':
            return ({'status': 'unknown', 'detail': 'The sudo permission check did not finish.', 'sudoers_line': line}, matched)
        listing_output = listing.get('output', '')
        if not isinstance(listing_output, str) or len(listing_output) > OUTPUT_CAP:
            return ({'status': 'unknown',
                     'detail': 'The sudo permission listing exceeded the size limit and could not be checked.',
                     'sudoers_line': line}, matched)
        if listing_code != 0:
            return ({'status': 'unknown',
                     'detail': 'The sudo permission listing could not be read.',
                     'sudoers_line': line}, matched)
        listing_lines = _clean_sudo_lines(listing_output)
        if listing_lines is None:
            return ({'status': 'unknown',
                     'detail': 'The sudo permission listing used a format myflames does not evaluate.',
                     'sudoers_line': line}, matched)
        status, detail = _parse_sudo_listing(listing_lines, unit, printed=printed, verb=target)
    else:
        status, detail, matched = _parse_matched_entry(lines, unit, verb=target)
        if matched is not None:
            line = _sudoers_line(user, unit, _systemctl_path(matched, unit, verb=target), verb=target)
    if status == 'ok':
        return ({'status': 'ok', 'detail': ok_detail, 'sudoers_line': line}, matched)
    if status == 'denied':
        return ({'status': 'denied', 'detail': denied_detail, 'sudoers_line': line}, matched)
    return ({'status': 'unknown', 'detail': detail, 'sudoers_line': line}, matched)


def sudo_result(result, user, unit, listing=None, verb=_UNSET, action=_UNSET):
    target = _resolve_sudo_target(verb=verb, action=action)
    evaluated, _matched = _sudo_eval(result, user, unit, listing=listing, verb=target)
    return evaluated


def check_sudo_verb(run_fn, user, unit, verb=_UNSET, action=_UNSET):
    """Run Step 1 (and Step 2 on older sudo) for one exact verb or action; returns (sudo_dict, matched_command)."""
    target = _resolve_sudo_target(verb=verb, action=action)
    _check_sudo_verb_arg(unit, target)
    if _is_all_user(user):
        return _sudo_eval(None, user, unit, verb=target)
    step1 = run_fn(sudo_check_argv(unit, verb=target), allow_truncated=True)
    listing = None
    if sudo_needs_listing(step1, unit, verb=target):
        listing = run_fn(['sudo', '-n', '-l', '-l'], allow_truncated=True)
    return _sudo_eval(step1, user, unit, listing=listing, verb=target)


def _summarize_sudo(verbs, user, unit):
    """Combine per-verb sudo verdicts into a backward-compatible 1.1 sudo object."""
    sudoers_line = next((verbs[v]['sudoers_line'] for v in SERVICE_VERBS
                         if isinstance(verbs[v].get('sudoers_line'), str)
                         and '/systemctl ' in verbs[v]['sudoers_line']),  # a systemctl line (/usr/bin or /bin), not galera_new_cluster
                        verbs['restart']['sudoers_line'])
    statuses = [verbs[v]['status'] for v in SERVICE_VERBS]
    if all(status == 'ok' for status in statuses):
        return {'status': 'ok', 'detail': verbs['restart']['detail'], 'sudoers_line': sudoers_line, 'verbs': verbs}
    if any(status == 'missing' for status in statuses):
        first = next(verbs[v] for v in SERVICE_VERBS if verbs[v]['status'] == 'missing')
        return {'status': 'missing', 'detail': first['detail'], 'sudoers_line': sudoers_line, 'verbs': verbs}
    if any(status == 'unknown' for status in statuses):
        first = next(verbs[v] for v in SERVICE_VERBS if verbs[v]['status'] == 'unknown')
        return {'status': 'unknown', 'detail': first['detail'], 'sudoers_line': sudoers_line, 'verbs': verbs}
    denied = [v for v in SERVICE_VERBS if verbs[v]['status'] == 'denied']
    if len(denied) == len(SERVICE_VERBS):
        detail = verbs['restart']['detail']
    else:
        user_text = user or '<ssh user>'
        detail = '%s cannot run systemctl %s %s through sudo without a password on this host.' % (
            user_text, ', '.join(denied), unit)
    return {'status': 'denied', 'detail': detail, 'sudoers_line': sudoers_line, 'verbs': verbs}


def check_sudo(run, user, unit, action=_UNSET, *, verb=_UNSET):
    """Run the read-only one- or two-step sudo check for one service action or verb."""
    target = _resolve_sudo_target(verb=verb, action=action)
    evaluated, _matched = check_sudo_verb(run, user, unit, verb=target)
    return evaluated


def access(store, profile_id):
    value = store.remote_access_get(profile_id)
    if value is None:
        return None
    ssh = store.get('ssh_connection', value['ssh_connection_id']) if value['ssh_connection_id'] else None
    profile = store.get('profile', profile_id)
    current = {'endpoint_fingerprint': _endpoint_fingerprint(profile)} if profile else None
    return dict(
        ((key, value[key]) for key in ('profile_id', 'ssh_connection_id', 'unit', 'revision')),
        ssh_name=ssh.get('name') if ssh else None,
        valid=bool(current and value['bound'] == current),
        stale_reason=_stale_reason(value['bound'], current))


def suggestions(store, profile):
    host = (profile.get('host') or '').casefold()
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host in ('localhost', 'localhost.localdomain')
    tunnel_host = (profile.get('ssh_host') or '').casefold() if loopback else ''
    result = []
    for ssh in store.list('ssh_connection'):
        ssh_host = ssh['host'].casefold()
        reason = 'same_host' if ssh_host == host else 'tunnel_host' if tunnel_host and ssh_host == tunnel_host else None
        if reason:
            result.append({'ssh_connection_id': ssh['id'], 'name': ssh['name'], 'reason': reason})
    return sorted(result, key=lambda item: (item['name'].casefold(), item['ssh_connection_id']))


def validate_last_proved(last_proved, endpoint_fingerprint, ssh_connection_id,
                         unit=None, host_key_fingerprint=None, host_hostname=None,
                         require_hostname=False, require_host_key=False):
    """Validate persisted same-machine proof against current endpoint, SSH link, unit, host key and hostname."""
    if not isinstance(last_proved, dict):
        return False, 'This server has no saved same-machine proof yet.'
    if not endpoint_fingerprint or last_proved.get('endpoint_fingerprint') != endpoint_fingerprint:
        return False, 'The saved same-machine proof belongs to a different database endpoint.'
    if not ssh_connection_id or last_proved.get('ssh_connection_id') != ssh_connection_id:
        return False, 'The saved same-machine proof belongs to a different SSH connection.'
    saved_unit = last_proved.get('unit')
    if not isinstance(saved_unit, str) or not saved_unit:
        return False, 'The saved same-machine proof does not name a service unit.'
    try:
        remote_unit(saved_unit)
    except ValueError:
        return False, 'The saved same-machine proof names an invalid service unit.'
    if unit is not None and saved_unit != unit:
        return False, 'The saved same-machine proof belongs to a different service unit.'
    saved_fp = last_proved.get('host_key_fingerprint')
    if not isinstance(saved_fp, str) or not saved_fp:
        return False, 'The saved same-machine proof has no pinned host-key fingerprint.'
    if require_host_key:
        if not isinstance(host_key_fingerprint, str) or not host_key_fingerprint:
            return False, 'The SSH host key could not be verified against the saved same-machine proof.'
        if saved_fp != host_key_fingerprint:
            return False, 'The SSH host key changed since this server was last proved.'
    elif host_key_fingerprint is not None and saved_fp != host_key_fingerprint:
        return False, 'The SSH host key changed since this server was last proved.'
    saved_host = _hostname_label(last_proved.get('hostname'))
    live_host = _hostname_label(host_hostname)
    if require_hostname:
        if saved_host is None or live_host is None:
            return False, 'SSH /etc/hostname could not be matched against the saved same-machine proof.'
        if saved_host != live_host:
            return False, 'SSH /etc/hostname differs from the saved same-machine proof.'
    elif live_host is not None and saved_host is not None and saved_host != live_host:
        return False, 'SSH /etc/hostname differs from the saved same-machine proof.'
    return True, None


def last_proved_summary(last_proved, endpoint_fingerprint, ssh_connection_id,
                        unit=None, host_key_fingerprint=None, host_hostname=None,
                        require_hostname=False, require_host_key=False):
    """Return a secret-free last_proved summary dict for remote-service-1.1, or None."""
    if not isinstance(last_proved, dict):
        return None
    valid, _reason = validate_last_proved(
        last_proved, endpoint_fingerprint, ssh_connection_id,
        unit=unit, host_key_fingerprint=host_key_fingerprint,
        host_hostname=host_hostname, require_hostname=require_hostname,
        require_host_key=require_host_key,
    )
    return {
        'proved_at': last_proved.get('proved_at') if isinstance(last_proved.get('proved_at'), str) else None,
        'unit': last_proved.get('unit') if isinstance(last_proved.get('unit'), str) else None,
        'ssh_connection_id': (last_proved.get('ssh_connection_id')
                              if isinstance(last_proved.get('ssh_connection_id'), str) else None),
        'host_key_fingerprint': (last_proved.get('host_key_fingerprint')
                                 if isinstance(last_proved.get('host_key_fingerprint'), str) else None),
        'hostname': last_proved.get('hostname') if isinstance(last_proved.get('hostname'), str) else None,
        'valid': valid,
    }


def record_last_proved(store, profile_id, proof_record, expect_revision=None):
    """Persist last_proved through WorkspaceStore's contract interface when available."""
    if isinstance(proof_record, dict) and hasattr(store, 'path') and callable(getattr(store, 'get', None)):
        ssh_id = proof_record.get('ssh_connection_id')
        if isinstance(ssh_id, str) and ssh_id:
            from . import cluster_recovery
            latest_ssh = ssh_connections.get(store, ssh_id)
            latest_trust = cluster_recovery._host_keys(latest_ssh)
            if latest_trust['fingerprint'] != proof_record.get('host_key_fingerprint'):
                raise ValueError('The SSH host key changed before saving proof.')
    for name in ('remote_access_record_proof', 'remote_access_set_last_proved',
                 'remote_access_save_proof', 'remote_access_update_proof'):
        writer = getattr(store, name, None)
        if not callable(writer):
            continue
        try:
            params = inspect.signature(writer).parameters
        except (TypeError, ValueError):
            params = {}
        if 'expect_revision' in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
            return writer(profile_id, proof_record, expect_revision=expect_revision)
        return writer(profile_id, proof_record)
    return None


def _unchecked_sudo():
    base = {'status': 'unknown', 'detail': 'No service permission check has run.', 'sudoers_line': None}
    return dict(base, verbs={verb: dict(base) for verb in SERVICE_VERBS})


def build_actions(report, sql_answered=None, read_only=False):
    """Build remote-service-1.1 CatalogAction entries for restart, stop and start."""
    specs = (
        ('service_restart', 'restart', 'Restart\u2026', 'Restart this systemd database service via passwordless sudo.'),
        ('service_stop', 'stop', 'Stop\u2026', 'Stop this systemd database service via passwordless sudo.'),
        ('service_start', 'start', 'Start\u2026', 'Start this stopped systemd database service via passwordless sudo.'),
    )
    state = report.get('state')
    service = report.get('service')
    unit = report.get('unit')
    proof = report.get('proof') or {}
    sudo = report.get('sudo') or {}
    verbs = sudo.get('verbs') or {}
    last_proved = report.get('last_proved')
    actions = []
    for action_id, verb, label, description in specs:
        entry = {
            'id': action_id,
            'label': label,
            'scope': 'service',
            'danger': True,
            'description': description,
            'enabled': False,
            'why_not': None,
            'fix': None,
            'sudoers_line': None,
        }
        if read_only:
            entry.update(why_not='This database connection is Read-only.',
                         fix='Turn off Read-only in this connection\'s settings.')
            actions.append(entry)
            continue
        if state == 'no_link':
            entry.update(why_not='No SSH connection is linked to this server.',
                         fix='Link an SSH connection in Remote management.')
            actions.append(entry)
            continue
        if state == 'invalid_link':
            entry.update(why_not='The saved database endpoint changed after this SSH link was saved.',
                         fix='Save the SSH link again in Remote management.')
            actions.append(entry)
            continue
        if state == 'not_systemd':
            entry.update(why_not='This SSH host does not run Linux with systemd.',
                         fix='Manage this service directly on the host.')
            actions.append(entry)
            continue
        if state == 'ssh_error':
            entry.update(why_not=report.get('reason') or 'The SSH connection failed.',
                         fix='Fix the SSH connection or trust its host key in Files > SSH connections.')
            actions.append(entry)
            continue
        if service is None or unit is None:
            entry.update(why_not='No single service unit could be selected.',
                         fix='Save the service unit in Remote management and refresh.')
            actions.append(entry)
            continue
        load_state = service.get('load_state')
        if load_state in ('not-found', 'masked', 'error') or load_state is None:
            entry.update(why_not='The service unit %s is %s.' % (unit, load_state or 'unavailable'),
                         fix='Save the installed service unit in Remote management.')
            actions.append(entry)
            continue
        if unit == galera_host.BOOTSTRAP_UNIT:
            entry.update(why_not='mysql@bootstrap.service is a bootstrap unit, not a normal service unit.',
                         fix='Save the normal service unit in Remote management.')
            actions.append(entry)
            continue
        verb_sudo = verbs.get(verb) or sudo
        sudo_status = verb_sudo.get('status')
        if sudo_status != 'ok':
            sudo_line = verb_sudo.get('sudoers_line')
            fix = ('Install sudo and grant passwordless sudo for systemctl %s %s.' % (verb, unit)
                   if sudo_status == 'missing' else
                   'Use another SSH user name instead of ALL.' if sudo_line is None else
                   'Grant passwordless sudo for systemctl %s %s on this host.' % (verb, unit))
            entry.update(why_not=verb_sudo.get('detail') or 'Passwordless sudo is not verified for this command.',
                         fix=fix, sudoers_line=sudo_line)
            actions.append(entry)
            continue
        active_state = service.get('active_state')
        main_pid = service.get('main_pid')
        if action_id in ('service_restart', 'service_stop'):
            if active_state != 'active':
                entry.update(why_not='The service is not active (%s).' % (active_state or 'unknown'),
                             fix='Start the service instead.' if active_state in ('inactive', 'failed')
                             else 'Wait for the service state to settle and refresh.')
                actions.append(entry)
                continue
            if proof.get('status') != 'proved':
                entry.update(
                    why_not='Same-machine proof is %s: %s' % (
                        proof.get('status') or 'unknown',
                        proof.get('detail') or 'this host is not proved to run this SQL server.'),
                    fix='Establish full same-machine proof before running service actions.')
                actions.append(entry)
                continue
        else:
            if sql_answered is True or active_state == 'active':
                entry.update(why_not='The database service is already running.',
                             fix='Use Restart or Stop instead.')
                actions.append(entry)
                continue
            if active_state not in ('inactive', 'failed') or main_pid != 0:
                entry.update(why_not='The service is not cleanly stopped (state: %s, MainPID: %s).'
                             % (active_state or 'unknown', main_pid),
                             fix='Wait for the service to stop cleanly and refresh.')
                actions.append(entry)
                continue
            if last_proved is None:
                entry.update(why_not='This server has no saved same-machine proof yet.',
                             fix='Read the service while the database is running to save proof before starting it remotely.')
                actions.append(entry)
                continue
            if not last_proved.get('valid'):
                entry.update(why_not='The saved same-machine proof does not match the current endpoint, SSH link, unit, host key or hostname.',
                             fix='Start the service on the host and refresh Service status to establish new proof.')
                actions.append(entry)
                continue
        entry['enabled'] = True
        actions.append(entry)
    return actions


def base_report(store, profile_id):
    """Preflight contains no SQL/SSH or secret lookup, including missing links."""
    value = store.remote_access_get(profile_id) if profile_id else None
    effective = store.remote_access_effective(profile_id) if value is not None else None
    profile = store.get('profile', profile_id) if profile_id else None
    endpoint_fp = _endpoint_fingerprint(profile) if isinstance(profile, dict) else None
    lp = (last_proved_summary(
        value.get('last_proved'), endpoint_fp, value.get('ssh_connection_id'), unit=value.get('unit'))
        if value is not None else None)
    report = {'schema': SCHEMA, 'profile_id': profile_id, 'revision': value['revision'] if value else None,
              'read_at': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'ssh': None,
              'unit': value['unit'] if value else None, 'units': [], 'service': None,
              'proof': prove({}, None, None, None),
              'sudo': _unchecked_sudo(),
              'last_proved': lp,
              'actions': [],
              'systemd': None, 'state': 'no_link', 'reason': 'Link an SSH connection in Remote management.', 'notes': []}
    if value is not None:
        if effective is None:
            current = {'endpoint_fingerprint': endpoint_fp} if endpoint_fp else None
            reason = ("The SSH connection's host or port changed. Link it again."
                      if _stale_reason(value['bound'], current) == 'ssh_target_changed'
                      else 'The saved database endpoint changed. Save the SSH link again.')
            report.update(state='invalid_link', reason=reason)
        elif value['ssh_connection_id']:
            report.update(state='ready', reason=None)
    read_only = bool(profile.get('read_only')) if isinstance(profile, dict) else False
    report['actions'] = build_actions(report, sql_answered=None, read_only=read_only)
    return report


def _ssh_failure(result, record):
    """Use the same classified sentences as the SFTP transport."""
    text = result.get('output', '')
    lower = text.lower()
    target = ssh_tunnel.target_text(ssh_connections.session_spec(record)['spec'])
    if 'remote host identification has changed' in lower or re.search(r'host key for .* has changed', lower):
        return sftp.SftpHostKeyChanged('%s has a different host key from the trusted one. '
                                       'Verify the change with the host administrator.' % target)
    if re.search(r'no .* host key is known for', lower) or 'host key verification failed' in lower:
        return sftp.SftpHostKeyUnknown('%s is not a trusted host yet.' % target)
    if 'permission denied' in lower or 'authentication failed' in lower:
        method = {'agent': 'your keys or agent', 'key': 'the selected key or its passphrase',
                  'password': 'the saved password'}[record['auth']]
        return sftp.SftpAuthError('SSH sign-in failed for %s: the server did not accept %s.' % (target, method))
    return sftp.SftpError('The SSH connection to %s was lost.' % target)


def _secret(record):
    if not record.get('secret_ref'):
        return None
    if not ssh_connections._bound(record):
        raise sftp.SftpAuthError('The saved SSH secret belongs to different connection details.')
    try:
        secret = secret_store.get_secret(record['secret_ref'], record.get('secret_backend'))
    except Exception:
        raise sftp.SftpAuthError('The saved SSH secret could not be read from the credential store.') from None
    if secret is None:
        raise sftp.SftpAuthError('The saved SSH secret is missing. Save it again or forget the saved secret.')
    request_secrets.capture(secret)
    return secret


def _safe_path(path, max_len=4096):
    return (isinstance(path, str) and path.startswith('/') and '..' not in path
            and len(path) <= max_len
            and re.fullmatch(r'[A-Za-z0-9_./-]{1,4096}', path) is not None)


def _file(remote, path, limit, notes):
    # Match read_small's path restriction before calling it so an invalid SQL
    # path is an unavailable file, while protocol/transport IO still aborts.
    if not _safe_path(path):
        notes.append('The SQL pid file path is not a safe absolute SFTP path.')
        return None
    try:
        return remote.read_small(path, limit=limit)
    except sftp.SftpError as exc:
        reason = getattr(exc, 'reason', None)
        if reason not in ('missing', 'permission', 'not_regular', 'too_large', 'changed'):
            raise
        # These refusals establish no process identity; they never authorize a
        # larger read, a sudo file command, or a different path.
        notes.append('%s: %s' % (path, str(exc)))
        return None


def _link_core(value):
    if not isinstance(value, dict):
        return None
    return {key: value.get(key) for key in ('profile_id', 'ssh_connection_id', 'unit', 'bound', 'revision')}


def _pinned_host_key_fingerprint(ssh):
    from . import cluster_recovery
    try:
        return cluster_recovery._host_keys(ssh)['fingerprint']
    except ValueError:
        return None


def read_service(store, profile_id, conn, guard=None, database_password=None, read_only=None):
    report = base_report(store, profile_id)
    if report['state'] != 'ready':
        return report
    link = store.remote_access_effective(profile_id)
    link_core = _link_core(link)
    profile = store.get('profile', profile_id)
    is_read_only = (bool(read_only) if read_only is not None
                    else bool(profile.get('read_only')) if isinstance(profile, dict) else False)
    secret = None
    sql = {'answered': False}
    try:
        from . import cluster_recovery
        ssh = ssh_connections.get(store, link['ssh_connection_id'])
        report['ssh'] = {'id': ssh['id'], 'name': ssh['name'],
                         'target': ssh_tunnel.target_text(ssh_connections.session_spec(ssh)['spec']), 'host_key': 'unknown'}

        def snapshot_host_keys():
            try:
                return cluster_recovery._host_keys(ssh)
            except ValueError:
                return None

        def snapshot_transport_trust(trust_snapshot, unit_name):
            if trust_snapshot is None:
                return None, None
            probe_unit = unit_name or galera_host.SERVICE_CANDIDATES[0]
            probe_verb = 'start' if probe_unit == galera_host.BOOTSTRAP_UNIT else 'restart'
            probe_argv = ['sudo', '-n', '--', 'systemctl', probe_verb, probe_unit]
            try:
                return cluster_recovery._transport_trust(ssh, trust_snapshot, probe_argv), None
            except ValueError as exc:
                return None, str(exc)

        trust_before = snapshot_host_keys()
        probe_unit = link['unit']
        transport_before, transport_error = snapshot_transport_trust(trust_before, probe_unit)
        if transport_error:
            report['notes'].append(transport_error)

        def current():
            read_cancel.check()
            if guard is not None:
                guard()
            if _link_core(store.remote_access_effective(profile_id)) != link_core:
                raise ValueError('Remote management changed. Refresh before reading the host again.')
            if ssh_connections.get(store, ssh['id']) != ssh:
                raise ValueError('The SSH connection changed. Refresh before reading the host again.')
            if snapshot_host_keys() != trust_before:
                raise ValueError('The SSH trusted-key file changed. Refresh before reading the host again.')

        current()
        secret = _secret(ssh)
        pid, pid_source, hostname = None, None, None
        try:
            rows = conn.query_rows(SQL_IDENTITY)
            if rows and len(rows[0]) == 4:
                sql.update(pid_file=rows[0][0], hostname=rows[0][1], now=rows[0][2], answered=True)
        except ConnectorError as exc:
            report['notes'].append('SQL identity could not be read: ' + str(exc))
        read_cancel.check()
        try:
            rows = conn.query_rows(SQL_UPTIME)
            if rows and len(rows[0]) >= 2 and str(rows[0][0]).casefold() == 'uptime':
                sql['uptime'] = rows[0][1]
        except ConnectorError as exc:
            report['notes'].append('SQL Uptime could not be read: ' + str(exc))
        read_cancel.check()
        try:
            rows = conn.query_rows(SQL_MAIN_PID)
            if len(rows) == 1 and len(rows[0]) == 1:
                found = _positive_pid(rows[0][0])
                if found is not None:
                    pid, pid_source = found, 'performance_schema'
        except ConnectorError:
            pass

        def run(argv, allow_truncated=False):
            current()
            result = galera_host.run(argv, ssh, secret, TIMEOUT, cancel=read_cancel.current(),
                                     cap=OUTPUT_CAP, host_key_alias=_host_key_alias(ssh),
                                     read_only=True, before_login=current)
            read_cancel.check()
            if result.get('truncated') and allow_truncated:
                return result
            if result.get('exit_code') in (None, 255) or result.get('outcome') == 'unknown' or result.get('truncated'):
                raise _ssh_failure(result, ssh)
            report['ssh']['host_key'] = 'trusted'
            return result

        units = (link['unit'],) if link['unit'] else galera_host.SERVICE_CANDIDATES
        result = read_systemd_show(run, units)
        output = result.get('output', '')
        lower = output.lower()
        if (result['exit_code'] == 127 or 'system has not been booted with systemd' in lower
                or 'failed to connect to bus' in lower and 'host is down' in lower
                or re.search(r'systemctl: (?:command )?not found', lower)):
            report.update(systemd=False, state='not_systemd', reason='This SSH host does not run Linux with systemd.')
            return report
        # "not-found" units commonly make systemctl exit nonzero. Keep their
        # structured properties and distinguish absence from transport errors.
        # Typed facts come from the text before the SSH secret is replaced.
        services = parse_show(galera_host.parse_text(result), units, hide=(secret,))
        report['systemd'] = True if any(item['load_state'] is not None for item in services) else None
        report['units'] = [{key: item[key] for key in ('unit', 'load_state', 'active_state')} for item in services]
        if report['systemd'] is None:
            report['notes'].append('systemctl did not return readable service properties.')
        current()
        with sftp.SftpSession(secret=secret, before_login=current, host_key_alias=_host_key_alias(ssh),
                              pin_known_hosts=True, packet_timeout=TIMEOUT, **ssh_connections.session_spec(ssh)) as remote:
            current()
            if pid is None and isinstance(sql.get('pid_file'), str) and sql['pid_file'] not in ('', 'NULL'):
                raw = _file(remote, sql['pid_file'], 64, report['notes'])
                found = parse_pid(raw)
                if found is not None:
                    pid, pid_source = found, 'pid_file'
                elif raw is not None:
                    report['notes'].append('The pid file must contain only a process number and an optional newline (64 bytes maximum).')
            current()
            raw = _file(remote, '/etc/hostname', 255, report['notes'])
            if raw is not None:
                try:
                    hostname = raw.decode('utf-8').strip()
                except UnicodeError:
                    report['notes'].append('/etc/hostname is not UTF-8 text.')
        chosen = choose_unit(link['unit'], services, pid)
        if chosen is None and not sql.get('answered'):
            saved_lp = link.get('last_proved')
            if isinstance(saved_lp, dict):
                lp_unit = saved_lp.get('unit')
                lp_fp = trust_before['fingerprint'] if (trust_before is not None and transport_before is not None) else None
                ok_lp, _lp_reason = validate_last_proved(
                    saved_lp, link['bound']['endpoint_fingerprint'], link['ssh_connection_id'],
                    unit=lp_unit, host_key_fingerprint=lp_fp, require_host_key=True)
                if ok_lp and lp_unit:
                    candidate = choose_unit(lp_unit, services, None)
                    if candidate is not None and candidate.get('load_state') not in ('not-found', 'masked', 'error', None):
                        chosen = candidate
        report['service'] = chosen
        report['unit'] = chosen['unit'] if chosen else None
        report['proof'] = prove(sql, chosen, pid, hostname, pid_source=pid_source, ssh_user=ssh['user'])
        if chosen:
            is_bootstrap = chosen['unit'] == galera_host.BOOTSTRAP_UNIT
            check_verbs = ('start', 'stop') if is_bootstrap else SERVICE_VERBS
            if _is_all_user(ssh['user']):
                verbs = {v: sudo_result(None, ssh['user'], chosen['unit'], verb=v) for v in check_verbs}
                if is_bootstrap:
                    verbs['restart'] = dict(verbs['start'])
                report['sudo'] = _summarize_sudo(verbs, ssh['user'], chosen['unit'])
            else:
                step1 = {}
                missing_reply = None
                for verb in check_verbs:
                    if missing_reply is not None:
                        step1[verb] = missing_reply
                        continue
                    reply = run(sudo_check_argv(chosen['unit'], verb=verb), allow_truncated=True)
                    step1[verb] = reply
                    if reply.get('exit_code') == 127 and _is_sudo_missing(reply.get('output', '')):
                        missing_reply = reply
                listing = None
                if any(sudo_needs_listing(step1[v], chosen['unit'], verb=v) for v in check_verbs):
                    listing = run(['sudo', '-n', '-l', '-l'], allow_truncated=True)
                verbs = {v: sudo_result(step1[v], ssh['user'], chosen['unit'], listing=listing, verb=v)
                         for v in check_verbs}
                if is_bootstrap:
                    boot_line = next((verbs[v]['sudoers_line'] for v in check_verbs
                                      if isinstance(verbs[v].get('sudoers_line'), str)
                                      and '/systemctl ' in verbs[v]['sudoers_line']),  # a systemctl line (/usr/bin or /bin), not galera_new_cluster
                                     verbs['start']['sudoers_line'])
                    verbs['restart'] = {
                        'status': 'unknown',
                        'detail': 'mysql@bootstrap.service is a bootstrap unit, not a normal service unit.',
                        'sudoers_line': boot_line,
                    }
                report['sudo'] = _summarize_sudo(verbs, ssh['user'], chosen['unit'])
        else:
            report['notes'].append('No single service unit could be selected. Save the service unit in Remote management.')
        current()
        trust_after = snapshot_host_keys()
        if trust_after != trust_before:
            raise ValueError('The SSH trusted-key file changed. Refresh before reading the host again.')
        transport_ok = False
        if trust_after is not None and transport_before is not None:
            transport_after, transport_after_err = snapshot_transport_trust(trust_after, probe_unit)
            if transport_after != transport_before:
                raise ValueError(
                    transport_after_err or 'The effective SSH configuration changed. Refresh before reading the host again.'
                )
            if chosen is not None and chosen['unit'] != (probe_unit or galera_host.SERVICE_CANDIDATES[0]):
                chosen_transport, chosen_err = snapshot_transport_trust(trust_after, chosen['unit'])
                if chosen_transport is not None:
                    transport_ok = True
                elif chosen_err:
                    report['notes'].append(chosen_err)
            else:
                transport_ok = True
        host_key_fp = trust_after['fingerprint'] if (trust_after is not None and transport_ok) else None
        endpoint_fp = link['bound']['endpoint_fingerprint']
        safe_hostname = _safe(hostname, secret, database_password)[:255] if isinstance(hostname, str) and hostname.strip() else None
        can_store_proof = (
            report['proof']['status'] == 'proved'
            and chosen is not None
            and host_key_fp is not None
            and transport_ok
            and safe_hostname is not None
            and not any(ch.isspace() for ch in safe_hostname)
        )
        if can_store_proof:
            proved_record = {
                'proved_at': report['read_at'],
                'endpoint_fingerprint': endpoint_fp,
                'ssh_connection_id': link['ssh_connection_id'],
                'unit': chosen['unit'],
                'host_key_fingerprint': host_key_fp,
                'hostname': safe_hostname,
            }
            try:
                updated = record_last_proved(store, profile_id, proved_record, expect_revision=link['revision'])
            except RemoteAccessConflict:
                latest_link = store.remote_access_effective(profile_id)
                if isinstance(latest_link, dict) and isinstance(latest_link.get('revision'), int):
                    report['revision'] = latest_link['revision']
                report['notes'].append('The saved same-machine proof could not be updated because Remote management changed concurrently.')
                latest_lp = latest_link.get('last_proved') if isinstance(latest_link, dict) else None
                latest_ssh_id = latest_link.get('ssh_connection_id') if isinstance(latest_link, dict) else link['ssh_connection_id']
                latest_unit = latest_link.get('unit') if isinstance(latest_link, dict) else chosen['unit']
                latest_ep = (latest_link.get('bound') or {}).get('endpoint_fingerprint') if isinstance(latest_link, dict) else endpoint_fp
                report['last_proved'] = last_proved_summary(
                    latest_lp, latest_ep or endpoint_fp, latest_ssh_id,
                    unit=chosen['unit'] if latest_unit is None else latest_unit,
                    host_key_fingerprint=host_key_fp,
                    host_hostname=safe_hostname,
                    require_hostname=False,
                    require_host_key=True,
                )
            else:
                if isinstance(updated, dict) and isinstance(updated.get('revision'), int):
                    report['revision'] = updated['revision']
                report['last_proved'] = last_proved_summary(
                    proved_record, endpoint_fp, link['ssh_connection_id'],
                    unit=chosen['unit'], host_key_fingerprint=host_key_fp,
                    host_hostname=safe_hostname, require_hostname=False,
                    require_host_key=True,
                )
        else:
            report['last_proved'] = last_proved_summary(
                link.get('last_proved'), endpoint_fp, link['ssh_connection_id'],
                unit=chosen['unit'] if chosen else link.get('unit'),
                host_key_fingerprint=host_key_fp,
                host_hostname=safe_hostname,
                require_hostname=not sql.get('answered'),
                require_host_key=True,
            )
    except sftp.SftpError as exc:
        reason = getattr(exc, 'reason', None)
        if report['ssh'] is not None:
            report['ssh']['host_key'] = ('changed' if reason == 'host_key_changed' else 'unknown'
                                         if reason == 'host_key_unknown' else report['ssh']['host_key'])
        report.update(state='ssh_error', reason=_safe(str(exc), secret, database_password))
    finally:
        # Redact only untrusted text (notes, FragmentPath and SSH error text).
        # App-built sentences and sudoers_line use validated user/unit only.
        report['notes'] = [_safe(note, secret, database_password) for note in report['notes']]
        if report['service'] is not None and report['service']['fragment_path'] is not None:
            report['service']['fragment_path'] = _safe(report['service']['fragment_path'], secret, database_password)
        report['actions'] = build_actions(report, sql_answered=bool(sql.get('answered')), read_only=is_read_only)
    return report


def _host_key_alias(record):
    # Same lookup name as galera_host, pinned to the workspace trust file.
    port = record.get('port') or 22
    host = record['host'].lower()
    return '[%s]:%s' % (host, port) if port != 22 else host
