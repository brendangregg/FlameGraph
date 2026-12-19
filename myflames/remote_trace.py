# Copyright 2026 Vinicius Grippa / myflames contributors
# SPDX-License-Identifier: Apache-2.0
"""Reviewed, bounded host recordings. Programs come only from ebpf_catalog.

Plans and results belong to one workspace. Host and the explicit Record
review/run flow may open SFTP; readiness only uses an existing session.
Host commands use the pinned SSH transport; a review never authorizes replacement program text.
"""
import contextlib
import copy
import datetime
import hashlib
import json
import math
import os
import re
import secrets
import threading
import time

from . import (dbops, galera_host, read_cancel, remote_actions, remote_service, review_tokens,
               secret_store, sftp, ssh_connections)
from .connector import ConnectorError

OPERATION = 'remote_trace'
OUTPUT_CAP = galera_host.TRACE_OUTPUT_CAP
MAX_RESULTS = 64
CANCEL_MESSAGE = ('The local SSH process was stopped. The host recording ends by itself '
                  'within its duration and symbol-resolution budget; this host stays busy '
                  'until that time passes.')
FIELDS = {
    '/api/remote/host': frozenset(('connection', 'interval', 'open')),
    '/api/remote/trace/readiness': frozenset(('connection',)),
    '/api/remote/trace/plan': frozenset(('connection', 'catalog_id', 'options')),
    '/api/remote/trace/run': frozenset(('token',)),
    '/api/remote/trace/list': frozenset(('connection',)),
}
for _operation in ('cancel', 'get', 'save', 'delete'):
    FIELDS['/api/remote/trace/' + _operation] = frozenset(('recording_id',))
PATHS = tuple(FIELDS)
_LOCK = threading.RLock()
# Across workspaces in this process as well as across profiles on one host.
_BUSY = {}


def _iso(value=None):
    return datetime.datetime.fromtimestamp(time.time() if value is None else value,
                                           datetime.timezone.utc).isoformat()


def _refuse(message, code='review'):
    raise remote_actions.RemoteActionRefusal(message, code=code)


def _check(payload, operation):
    path = '/api/remote/' + ('host' if operation == 'host' else 'trace/' + operation)
    if not isinstance(payload, dict) or set(payload) != FIELDS[path]:
        _refuse('Send exactly these fields: %s.' % ', '.join(sorted(FIELDS[path])), 'invalid_request')


def _registry(workspace):
    if workspace is None or getattr(workspace, 'store', None) is None:
        raise ValueError('This operation requires a running workspace.')
    with _LOCK:
        value = getattr(workspace, 'remote_traces', None)
        if value is None:
            value = {'tokens': review_tokens.ReviewTokens(), 'plans': {}, 'jobs': {}, 'proofs': {}, 'closed': False}
            workspace.remote_traces = value
        return value


def _target(workspace, connection):
    from . import cluster_recovery
    if not isinstance(connection, dict):
        _refuse('Enter saved connection settings.', 'invalid_request')
    profile_id = remote_actions._check_profile_id(connection.get('profile_id'))
    ctx = remote_actions._resolve_target(workspace.store, connection, profile_id)
    link = workspace.store.remote_access_effective(profile_id)
    if not link or not link.get('ssh_connection_id'):
        _refuse('Link an SSH host in Remote management.', 'no_link')
    ssh = ssh_connections.get(workspace.store, link['ssh_connection_id'])
    trust = cluster_recovery._host_keys(ssh)
    return {'connection': copy.deepcopy(connection), 'profile_id': profile_id, 'ctx': ctx,
            'link': link, 'link_core': remote_service._link_core(link), 'ssh': ssh, 'trust': trust,
            'identity': dbops.connection_identity(ctx['route'], ctx['safety']),
            'host_key': (ssh['host'].lower(), ssh.get('port') or 22)}


def _current(workspace, target):
    from . import cluster_recovery
    remote_actions._recheck_consent(workspace.store, target['connection'], target['profile_id'], target['ctx'])
    if remote_service._link_core(workspace.store.remote_access_effective(target['profile_id'])) != target['link_core']:
        _refuse('The Remote management link changed. Review again; nothing was run.', 'link_changed')
    ssh = ssh_connections.get(workspace.store, target['ssh']['id'])
    if ssh != target['ssh']:
        _refuse('The SSH connection changed. Review again; nothing was run.', 'ssh_changed')
    if cluster_recovery._host_keys(ssh) != target['trust']:
        _refuse('The SSH host key changed. Review again; nothing was run.', 'host_key_changed')


def _runner(workspace, target, secret, cancel=None):
    def run_read(argv):
        return galera_host.run(argv, target['ssh'], secret, remote_service.TIMEOUT,
                               cancel=cancel, cap=65536, read_only=True,
                               host_key_alias=remote_service._host_key_alias(target['ssh']),
                               before_login=lambda: _current(workspace, target))
    return run_read


def _secrets_tuple(values):
    if values is None:
        return ()
    if isinstance(values, str):
        return (values,) if values else ()
    seen = []
    for item in values:
        if isinstance(item, str) and item and item not in seen:
            seen.append(item)
    return tuple(seen)


_PARSER_TRUNCATED_CAPS = {
    'error': 400,
    'notes': 400,
    'frames': 256,
    'file': 256,
    'label': 128,
    'peer': 128,
    'comm': 64,
    'reason': 64,
    'syscall': 64,
    'direction': 32,
    'op': 16,
    'port': 16,
}


def _redact_text(text, secrets=(), truncated=False):
    if not isinstance(text, str):
        return text
    return remote_actions._redact_text(text, *_secrets_tuple(secrets), truncated=truncated)


def _utf8_exceeds(text, limit):
    """Return True when *text*'s UTF-8 encoding exceeds *limit* bytes, without copying all of it."""
    if not text:
        return limit < 0
    if len(text) > limit:
        return True
    if len(text) * 4 <= limit or text.isascii():
        return False
    total = 0
    for start in range(0, len(text), 65536):
        total += len(text[start:start + 65536].encode('utf-8'))
        if total > limit:
            return True
    return False


def _redact_value(value, secrets=(), depth=0, strict=False, truncated_caps=None, parent_key=None):
    """Keep typed facts intact while redacting every free-text field."""
    if depth > 64:
        raise ValueError('Recording nesting exceeds the result limit.')
    if isinstance(value, str):
        cap = truncated_caps.get(parent_key) if truncated_caps and parent_key else None
        return _redact_text(value, secrets, truncated=(cap is not None and len(value) >= cap))
    if isinstance(value, dict):
        return {key: _redact_value(item, secrets, depth + 1, strict=strict,
                                   truncated_caps=truncated_caps, parent_key=key)
                for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_value(item, secrets, depth + 1, strict=strict,
                              truncated_caps=truncated_caps, parent_key=parent_key)
                for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_value(item, secrets, depth + 1, strict=strict,
                                   truncated_caps=truncated_caps, parent_key=parent_key)
                     for item in value)
    if value is None or type(value) in (int, bool) or (type(value) is float and math.isfinite(value)):
        return value
    if strict:
        raise ValueError('The recording parser returned an invalid result.')
    return value


def _reraise_redacted(exc, secrets):
    if isinstance(exc, remote_actions.RemoteActionRefusal):
        raise remote_actions.RemoteActionRefusal(
            _redact_text(str(exc), secrets), code=exc.code,
            fix=_redact_text(exc.fix, secrets) if exc.fix is not None else None,
            sudoers_line=_redact_text(exc.sudoers_line, secrets) if exc.sudoers_line is not None else None
        ) from None
    raise ValueError(_redact_text(str(exc), secrets)) from None


@contextlib.contextmanager
def _sql(workspace, target, secrets_out=None, extra_secrets=()):
    all_secrets = list(_secrets_tuple(extra_secrets))
    session_pw = target['connection'].get('password')
    if isinstance(session_pw, str) and session_pw and session_pw not in all_secrets:
        all_secrets.append(session_pw)
    try:
        cm, password = remote_actions._open_sql(
            workspace, target['ctx']['route'], guard=lambda: _current(workspace, target),
            session_password=session_pw)
        if isinstance(password, str) and password:
            if secrets_out is not None and password not in secrets_out:
                secrets_out.append(password)
            if password not in all_secrets:
                all_secrets.append(password)
        with cm as conn:
            yield conn
    except (remote_actions.RemoteActionRefusal, ValueError, ConnectorError) as exc:
        # A refusal raised inside the SQL context keeps its code (the UI
        # acts on no_session and no_link); only its text is redacted.
        _reraise_redacted(exc, all_secrets)


def _sql_pid(conn):
    """Read the server's main OS thread ID from SQL only (no SFTP @@pid_file read)."""
    try:
        rows = conn.query_rows(remote_service.SQL_MAIN_PID)
        if len(rows) == 1 and len(rows[0]) == 1:
            return remote_service._positive_pid(rows[0][0])
    except ConnectorError:
        pass
    return None


def _thread_snapshot(conn, pid):
    """One bounded, window-local P_S snapshot on the already proved SQL route.

    Never retain this map in the proof cache: OS IDs can be reused. Matching
    the main thread is required even when a pid-file proof was sufficient
    to authorize the host read (containers may expose another PID namespace).
    """
    prefix = 'Thread kinds come from OS thread names only: '
    # Column names and main-thread NAME: ../mysql-server/storage/perfschema/
    # table_threads.cc:54-70; ../mariadb-server/storage/perfschema/table_threads.cc:50-65.
    # Both return SQL NULL for background PROCESSLIST_ID: MariaDB:225-230,
    # MySQL:369-374. Connector.query_rows represents SQL NULL as the string "NULL".
    try:
        rows = conn.query_rows(
            'SELECT THREAD_OS_ID, NAME, TYPE, PROCESSLIST_ID FROM performance_schema.threads '
            'WHERE THREAD_OS_ID IS NOT NULL LIMIT 4096')[:4096]
        if not rows:
            # Read-only global switch: ../mysql-server/sql/sys_vars.cc:570-574;
            # ../mariadb-server/sql/sys_vars.cc:89-92. An empty table alone does
            # not prove that instrumentation is disabled.
            enabled = conn.query_rows('SELECT @@performance_schema')
            if enabled and enabled[0] and str(enabled[0][0]).upper() in ('0', 'OFF'):
                return {'threads': {}, 'note': prefix + 'Performance Schema is off.'}
        indexed, main = {}, []
        for row in rows:
            if len(row) != 4:
                continue
            tid = remote_service._positive_pid(row[0])
            if row[1] == 'thread/sql/main':
                main.append(tid)
            if tid is not None:
                indexed[str(tid)] = {'NAME': row[1], 'TYPE': row[2],
                                     'PROCESSLIST_ID': None if str(row[3]).upper() in ('NULL', '0')
                                     else row[3]}
        if not main:
            return {'threads': {}, 'note': prefix + 'Performance Schema main thread is unavailable; '
                    'the PID namespace cannot be verified.'}
        if main != [pid]:
            return {'threads': {}, 'note': prefix + 'PID namespace differs from the proved mysqld PID.'}
        note = ('Performance Schema thread kinds are limited to 4096 rows; '
                'unmatched threads use OS thread names.') if len(rows) == 4096 else None
        return {'threads': indexed, 'note': note}
    except (ValueError, ConnectorError):
        # Do not expose server errors or make optional labels affect proof or
        # recording authorization. Cancellation still propagates to the caller.
        return {'threads': {}, 'note': prefix + 'Performance Schema read failed.'}


def _pid(conn, remote, sql=None):
    pid = _sql_pid(conn)
    if pid:
        return pid, 'performance_schema'
    if sql is None:
        rows = conn.query_rows(remote_service.SQL_IDENTITY)
        sql = {'pid_file': rows[0][0]} if rows and len(rows[0]) == 4 else {}
    notes = []
    raw = remote_service._file(remote, sql.get('pid_file'), 128, notes)
    return remote_service.parse_pid(raw), 'pid_file'


def _start_time(remote, pid):
    # https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html
    # proc_pid_stat(5), field 22 is starttime in ticks since boot. The comm
    # (field 2) may contain spaces and ')', so split after its final ')'.
    raw = remote.read_pseudo('/proc/%d/stat' % pid, limit=65536)
    try:
        text = raw.decode('utf-8', 'strict') if isinstance(raw, bytes) else raw
        lead, tail = text.rsplit(')', 1)
        if int(lead.split(' ', 1)[0]) != pid or '(' not in lead:
            raise ValueError()
        fields = tail.split()  # field 3 starts at index 0
        if len(fields) < 20 or re.fullmatch(r'[0-9]{1,20}', fields[19]) is None:
            raise ValueError()
        return int(fields[19])
    except (AttributeError, UnicodeError, ValueError, IndexError):
        _refuse('The process start time could not be read. Nothing was run.', 'pid_unreadable')


def _prove(workspace, target, remote, conn, run_read, hide=()):
    rows = conn.query_rows(remote_service.SQL_IDENTITY)
    if not rows or len(rows[0]) != 4:
        _refuse('SQL server identity is unavailable.', 'unproved')
    sql = dict(zip(('pid_file', 'hostname', 'now', 'version'), rows[0]))
    sql['answered'] = True
    rows = conn.query_rows(remote_service.SQL_UPTIME)
    sql['uptime'] = rows[0][1] if rows and len(rows[0]) >= 2 and rows[0][0].lower() == 'uptime' else None
    pid, source = _pid(conn, remote, sql)
    units = (target['link']['unit'],) if target['link'].get('unit') else galera_host.SERVICE_CANDIDATES
    result = remote_service.read_systemd_show(run_read, units)
    if result.get('outcome') != 'ok' or result.get('truncated'):
        _refuse('The service identity could not be read.', 'unproved')
    service = remote_service.choose_unit(target['link'].get('unit'),
                                         remote_service.parse_show(galera_host.parse_text(result), units, hide=hide), pid)
    hostname = remote.read_small('/etc/hostname', limit=4096).decode('utf-8', 'replace').strip()
    proof = remote_service.prove(sql, service, pid, hostname, pid_source=source,
                                 ssh_user=target['ssh'].get('user'))
    if proof['status'] != 'proved':
        _refuse('Remote management must prove this SQL server runs on this host. ' + _redact_text(proof['detail'], hide),
                'unproved')
    proved = {'status': 'proved', 'pid': pid, 'unit': service['unit'],
              'start_time': _start_time(remote, pid), 'pid_source': source}
    if source == 'pid_file':
        # Without Performance Schema a refresh cannot ask SQL for the PID, so
        # it re-checks what SQL reported at this proof: the full @@hostname,
        # @@version and @@pid_file value (one digest; the file is never read
        # again) and SQL now minus Uptime (the server's start), see
        # _cached_readiness.
        proved['sql_boot'] = _sql_boot(sql)
        proved['sql_identity'] = _sql_identity(sql)
    return proved


def _sql_identity(sql):
    """Digest of the full SQL @@hostname (case-folded), the exact @@version and
    the @@pid_file value SQL reports (never the file), or None."""
    host, version, pid_file = sql.get('hostname'), sql.get('version'), sql.get('pid_file')
    if any(not isinstance(v, str) or not v.strip() for v in (host, version, pid_file)):
        return None
    return hashlib.sha256(json.dumps([host.strip().casefold(), version.strip(), pid_file.strip()])
                          .encode('utf-8')).hexdigest()


def _sql_boot(sql):
    now, uptime = remote_service._finite(sql.get('now')), remote_service._finite(sql.get('uptime'))
    return None if now is None or uptime is None else now - uptime


def _sql_still_proved(conn, proof):
    """True when SQL still reports the full hostname, the exact version, the
    same @@pid_file value and the start time a pid-file proof saw. Both
    engines compute Uptime as the statement start minus the fixed server start
    (mysql-server sql/mysqld.cc show_starttime, mariadb-server sql/mysqld.cc
    show_starttime), so now minus Uptime moves only by the second between the
    two statements: 2 s, as plan and run allow (_same_proof). Never reads
    files."""
    if proof.get('sql_boot') is None or proof.get('sql_identity') is None:
        return False
    try:
        rows = conn.query_rows(remote_service.SQL_IDENTITY)
        uptime_rows = conn.query_rows(remote_service.SQL_UPTIME)
    except ConnectorError:
        return False
    if not rows or len(rows[0]) != 4:
        return False
    sql = dict(zip(('pid_file', 'hostname', 'now', 'version'), rows[0]))
    sql['uptime'] = (uptime_rows[0][1] if uptime_rows and len(uptime_rows[0]) >= 2
                     and str(uptime_rows[0][0]).lower() == 'uptime' else None)
    boot = _sql_boot(sql)
    return (boot is not None and abs(boot - proof['sql_boot']) <= 2
            and _sql_identity(sql) == proof['sql_identity'])


def _refresh_pid(conn, proof):
    """The PID an automatic read (Refresh all, Health, the report) checks
    against the proof: SQL's main PID from Performance Schema, or, for a proof
    the click made from @@pid_file while Performance Schema answers nothing,
    the proved PID while SQL still reports the proved identity
    (_sql_still_proved). Never reads the pid file."""
    pid = _sql_pid(conn)
    if (pid is None and isinstance(proof, dict) and proof.get('pid_source') == 'pid_file'
            and _sql_still_proved(conn, proof)):
        pid = proof.get('pid')
    return pid


def _paths(conn):
    # SHOW filters safely omit variables absent on an engine/version.
    # mysql-server/sql/sys_vars.cc and mariadb-server/sql/sys_vars.cc define
    # datadir, tmpdir, log_bin_basename; InnoDB defines log_group_home_dir.
    rows = conn.query_rows("SHOW GLOBAL VARIABLES WHERE Variable_name IN "
                          "('datadir', 'innodb_log_group_home_dir', 'log_bin_basename', 'tmpdir', 'port')")
    values = {str(row[0]).lower(): row[1] for row in rows if len(row) == 2}
    # Both Sys_port definitions allow 0..65535: mysql-server/sql/sys_vars.cc:3479
    # and mariadb-server/sql/sys_vars.cc:3156. Preserve zero (no TCP listener),
    # rather than substituting the client default for the server's actual port.
    port = values.get('port')
    port = int(port) if type(port) is int or (isinstance(port, str) and re.fullmatch(r'[0-9]{1,5}', port)) else None
    if port is not None and not 0 <= port <= 65535:
        port = None
    # Keep the file prefix intact; host_metrics._role_paths owns dirname.
    # rpl_make_log_name: mysql-server/sql/mysqld.cc:4840-4868 and
    # mariadb-server/sql/mysqld.cc:3906-3928. fn_format keeps a supplied
    # relative directory without MY_RELATIVE_PATH (mysys/mf_format.cc:85-96
    # and mysys/mf_format.c:38-52 respectively); _role_paths resolves it.
    result = {'datadir': values.get('datadir'), 'redo': values.get('innodb_log_group_home_dir'),
              'binlog': values.get('log_bin_basename'), 'tmpdir': values.get('tmpdir'), 'port': port}
    return result


def _busy_until(host, fingerprint=None):
    with _LOCK:
        now = time.monotonic()
        for key in list(_BUSY):
            entry = _BUSY[key]
            if not entry['active'] and now >= entry['until']:
                del _BUSY[key]
        matches = []
        entry = _BUSY.get(host)
        if entry is not None:
            matches.append(entry['wall_until'])
        query_claims = set(remote_actions._host_key_claims(fingerprint))
        if query_claims:
            for entry in _BUSY.values():
                entry_claims = entry.get('host_key_claims')
                if entry_claims is None:
                    entry_claims = remote_actions._host_key_claims(entry.get('fingerprint'))
                if query_claims.intersection(entry_claims):
                    matches.append(entry['wall_until'])
        return max(matches) if matches else None


def _readiness_dict(target, proof, ebpf, checked_at):
    from . import ebpf_catalog
    ebpf = copy.deepcopy(ebpf)
    root = target['ssh'].get('user') == 'root'
    ebpf['root_login'] = root
    version = (ebpf.get('bpftrace') or {}).get('version')
    path = (ebpf.get('bpftrace') or {}).get('path')
    ready = bool(path and version and (root or (ebpf.get('sudo') or {}).get('status') == 'allowed'))
    busy = _busy_until(target['host_key'], target['trust']['fingerprint'])
    return {'state': 'busy' if busy else 'ready' if ready else 'unavailable',
            'reason': 'A recording is still active on this SSH host.' if busy else None if ready else
                      'bpftrace and passwordless sudo must be ready before recording.',
            'proof': copy.deepcopy(proof),
            'ssh': {'connection_id': target['ssh']['id'],
                    'user': target['ssh'].get('user'), 'root': root},
            'ebpf': ebpf, 'busy_until': _iso(busy) if busy else None,
            'catalog': ebpf_catalog.entries(version, ebpf),
            'checked_at': checked_at}


_READINESS_STATES = frozenset(('ready', 'unavailable', 'busy'))
_EBPF_ARCHES = frozenset(('x86_64', 'aarch64'))
_LOCKDOWN_MODES = frozenset(('none', 'integrity', 'confidentiality'))
_SUDO_STATUSES = frozenset(('allowed', 'not_allowed', 'password_required', 'unknown'))
_SUDO_ENV_KEEP = frozenset(('present', 'missing', 'unknown', 'not_needed'))
_CATALOG_KINDS = frozenset(('stacks', 'histogram', 'events', 'table'))
_CATALOG_OVERHEADS = frozenset(('low', 'medium', 'high'))
_PROOF_STATUSES = frozenset(('proved',))
_PROOF_PID_SOURCES = frozenset(('performance_schema', 'pid_file'))
_FAMILY_STATUSES = frozenset(('ok', 'watch', 'problem', 'info', 'unknown'))


def _holds_secret(text, secrets):
    """True when any spelling of a known secret occurs in *text*."""
    forms = remote_actions._secret_forms(_secrets_tuple(secrets))
    return any(form in text for form in forms)


def _restore_bpftrace_facts(redacted, original, secrets=None):
    """Restore only validated capability facts after redacting display text.

    The bpftrace version is text the host reports: for a shown response
    (*secrets* given) it is restored only when no known secret spells part of
    it, so a password equal to a version string never comes back. The fixed
    codes below are this module's own words and are always restored.
    """
    from . import host_metrics
    if not isinstance(redacted, dict) or not isinstance(original, dict):
        return
    raw = original.get('bpftrace') or {}
    view = redacted.get('bpftrace') or {}
    if isinstance(raw, dict) and isinstance(view, dict):
        version = raw.get('version')
        path = raw.get('path')
        if (isinstance(version, str) and re.fullmatch(r'[0-9]+\.[0-9]+(?:\.[0-9]+)?', version)
                and (secrets is None or not _holds_secret(version, secrets))):
            view['version'] = version
        if isinstance(path, str) and path in getattr(host_metrics, 'BPFTRACE_PATHS', ()):
            view['path'] = path
    arch = original.get('arch')
    if isinstance(arch, str) and arch in _EBPF_ARCHES:
        redacted['arch'] = arch
    lockdown = original.get('lockdown')
    if isinstance(lockdown, str) and lockdown in _LOCKDOWN_MODES:
        redacted['lockdown'] = lockdown
    raw_sudo = original.get('sudo')
    view_sudo = redacted.get('sudo')
    if isinstance(raw_sudo, dict) and isinstance(view_sudo, dict):
        status = raw_sudo.get('status')
        if isinstance(status, str) and status in _SUDO_STATUSES:
            view_sudo['status'] = status
        env_keep = raw_sudo.get('env_keep')
        if isinstance(env_keep, str) and env_keep in _SUDO_ENV_KEEP:
            view_sudo['env_keep'] = env_keep


def _restore_readiness_facts(redacted, original, secrets=()):
    """Restore validated readiness states, eBPF facts, and catalog codes after
    redacting a shown response (*secrets*: the ones it was redacted with)."""
    if not isinstance(redacted, dict) or not isinstance(original, dict):
        return
    state = original.get('state')
    if isinstance(state, str) and state in _READINESS_STATES:
        redacted['state'] = state
    if isinstance(redacted.get('ebpf'), dict) and isinstance(original.get('ebpf'), dict):
        _restore_bpftrace_facts(redacted['ebpf'], original['ebpf'], secrets)
    raw_proof = original.get('proof')
    view_proof = redacted.get('proof')
    if isinstance(raw_proof, dict) and isinstance(view_proof, dict):
        if raw_proof.get('status') in _PROOF_STATUSES:
            view_proof['status'] = raw_proof['status']
        if raw_proof.get('pid_source') in _PROOF_PID_SOURCES:
            view_proof['pid_source'] = raw_proof['pid_source']
        digest = raw_proof.get('sql_identity')
        if isinstance(digest, str) and re.fullmatch(r'[0-9a-f]{64}', digest):
            view_proof['sql_identity'] = digest
    raw_catalog = original.get('catalog')
    view_catalog = redacted.get('catalog')
    if (isinstance(raw_catalog, list) and isinstance(view_catalog, list)
            and len(raw_catalog) == len(view_catalog)):
        from . import ebpf_catalog
        known_ids = frozenset(
            e.id for e in getattr(ebpf_catalog, 'CATALOG', ())
            if isinstance(getattr(e, 'id', None), str)
        )
        for red_item, raw_item in zip(view_catalog, raw_catalog):
            if not isinstance(red_item, dict) or not isinstance(raw_item, dict):
                continue
            if raw_item.get('id') in known_ids:
                red_item['id'] = raw_item['id']
            if raw_item.get('kind') in _CATALOG_KINDS:
                red_item['kind'] = raw_item['kind']
            if raw_item.get('overhead') in _CATALOG_OVERHEADS:
                red_item['overhead'] = raw_item['overhead']


def _restore_host_family_facts(redacted, original):
    """Restore fixed host-family enum codes after redacting display text."""
    if not isinstance(redacted, dict) or not isinstance(original, dict):
        return
    if original.get('family') == 'host':
        redacted['family'] = 'host'
    if original.get('status') in _FAMILY_STATUSES:
        redacted['status'] = original['status']
    raw_diags = original.get('diagnostics')
    view_diags = redacted.get('diagnostics')
    if isinstance(raw_diags, list) and isinstance(view_diags, list) and len(raw_diags) == len(view_diags):
        for red_diag, raw_diag in zip(view_diags, raw_diags):
            if isinstance(red_diag, dict) and isinstance(raw_diag, dict):
                if raw_diag.get('status') in _FAMILY_STATUSES:
                    red_diag['status'] = raw_diag['status']
    raw_metrics = original.get('metrics')
    view_metrics = redacted.get('metrics')
    if isinstance(raw_metrics, list) and isinstance(view_metrics, list) and len(raw_metrics) == len(view_metrics):
        for red_metric, raw_metric in zip(view_metrics, raw_metrics):
            if isinstance(red_metric, dict) and isinstance(raw_metric, dict):
                if raw_metric.get('status') in _FAMILY_STATUSES:
                    red_metric['status'] = raw_metric['status']
                if raw_metric.get('group') == 'host':
                    red_metric['group'] = 'host'


def _redacted_proof(raw, secrets):
    """Redact a proof's text, then restore its fixed codes (status,
    pid_source) and SQL identity digest (64 hex characters): this module's
    own words, never host text, so a short secret cannot change what the
    refresh, Health and report checks compare."""
    proof = _redact_value(raw, secrets)
    if not isinstance(raw, dict):
        return proof
    digest = raw.get('sql_identity')
    if isinstance(digest, str) and re.fullmatch(r'[0-9a-f]{64}', digest):
        proof['sql_identity'] = digest
    if raw.get('status') in _PROOF_STATUSES:
        proof['status'] = raw['status']
    if raw.get('pid_source') in _PROOF_PID_SOURCES:
        proof['pid_source'] = raw['pid_source']
    return proof


def _same_proof(planned, current):
    """Plan and run must prove the same process; the SQL server start (now
    minus Uptime, whole seconds read by two statements) may move by 2 s."""
    if not isinstance(planned, dict) or not isinstance(current, dict):
        return False
    if ({k: v for k, v in planned.items() if k != 'sql_boot'}
            != {k: v for k, v in current.items() if k != 'sql_boot'}):
        return False
    a, b = planned.get('sql_boot'), current.get('sql_boot')
    if a is None or b is None:
        return a is None and b is None
    return abs(a - b) <= 2


def _readiness(workspace, target, remote, conn, secret, extra_secrets=(), shown=True):
    """Prove the process and read eBPF readiness. The shown answer (default)
    is redacted for display; plan passes shown=False to use the validated
    facts (bpftrace version) that display text may hide, never to show them."""
    from . import host_metrics
    all_secrets = _secrets_tuple(extra_secrets) + _secrets_tuple(secret)
    proof = _redacted_proof(_prove(workspace, target, remote, conn, _runner(workspace, target, secret),
                                   hide=all_secrets),
                            all_secrets)
    _current(workspace, target)
    raw_ebpf = host_metrics.readiness(remote, _runner(workspace, target, secret), user=target['ssh'].get('user'))
    ebpf = _redact_value(raw_ebpf, all_secrets)
    _restore_bpftrace_facts(ebpf, raw_ebpf)
    root = target['ssh'].get('user') == 'root'
    ebpf['root_login'] = root
    checked_at = _iso()
    with _LOCK:
        _registry(workspace)['proofs'][target['profile_id']] = {
            'proof': copy.deepcopy(proof), 'link_core': copy.deepcopy(target['link_core']),
            'trust': copy.deepcopy(target['trust']), 'identity': target['identity'],
            'ebpf': copy.deepcopy(ebpf), 'checked_at': checked_at}
    raw_ready = _readiness_dict(target, proof, ebpf, checked_at)
    if not shown:
        return raw_ready
    ready = _redact_value(raw_ready, all_secrets)
    _restore_readiness_facts(ready, raw_ready, all_secrets)
    return ready


def _cached_readiness(workspace, target, remote, conn, extra_secrets=()):
    """Reuse the proof and eBPF readiness from the last explicit check without
    calling galera_host.run. Rechecks PID from SQL and start time over SFTP."""
    with _LOCK:
        cached = copy.deepcopy(_registry(workspace)['proofs'].get(target['profile_id']))
    if (not isinstance(cached, dict)
            or cached.get('link_core') != target['link_core']
            or cached.get('trust') != target['trust']
            or cached.get('identity') != target['identity']
            or not isinstance(cached.get('proof'), dict)
            or cached['proof'].get('status') != 'proved'
            or cached['proof'].get('pid') is None
            or cached['proof'].get('start_time') is None
            or not isinstance(cached.get('ebpf'), dict)
            or not isinstance(cached.get('checked_at'), str)
            or not cached['checked_at']):
        _refuse('Read host to check this host again.', 'needs_check')
    # With Performance Schema off the click proved the PID from the server's
    # pid file; a refresh never reads that server-chosen path again (see
    # _refresh_pid), and the /proc start time below still pins the process.
    pid = _refresh_pid(conn, cached['proof'])
    if pid is None or pid != cached['proof']['pid']:
        _refuse('Read host to check this host again.', 'needs_check')
    try:
        start_time = _start_time(remote, pid)
    except remote_actions.RemoteActionRefusal as exc:
        if exc.code == 'pid_unreadable':
            _refuse('Read host to check this host again.', 'needs_check')
        raise
    if start_time != cached['proof']['start_time']:
        _refuse('Read host to check this host again.', 'needs_check')
    raw_ready = _readiness_dict(target, cached['proof'], cached['ebpf'], cached['checked_at'])
    ready = _redact_value(raw_ready, extra_secrets)
    _restore_readiness_facts(ready, raw_ready, extra_secrets)
    return ready


def readiness(payload, workspace):
    from . import host_metrics
    _check(payload, 'readiness')
    known = []
    if isinstance(payload.get('connection'), dict):
        session_pw = payload['connection'].get('password')
        if isinstance(session_pw, str) and session_pw:
            known.append(session_pw)
    try:
        target = _target(workspace, payload['connection'])
        # Readiness is read on view open and refresh: never a sign-in.
        with host_metrics.session_for(workspace.store, target['profile_id']) as remote:
            if remote is None:
                return {'state': 'no_session', 'reason': 'Read host to open its SSH session.',
                        'proof': None, 'ssh': None, 'ebpf': None, 'busy_until': None, 'catalog': []}
            secret = remote_service._secret(target['ssh'])
            if secret:
                known.append(secret)
            with _sql(workspace, target, secrets_out=known, extra_secrets=known) as conn:
                ready = _readiness(workspace, target, remote, conn, secret, known)
            shown = _redact_value(ready, known)
            _restore_readiness_facts(shown, ready, known)
            return shown
    except remote_actions.RemoteActionRefusal as exc:
        return {'state': exc.code, 'reason': _redact_text(str(exc), known), 'proof': None, 'ssh': None,
                'ebpf': None, 'busy_until': None, 'catalog': []}


def host(payload, workspace):
    """Read the host over one window (Tier A: no bpftrace, no sudo).

    ``open`` is true only for the user's Read host click, which may sign in;
    Refresh all sends false and uses only the cached SFTP session and cached
    proof/readiness from the last explicit read, never calling galera_host.run.
    """
    from . import health, host_metrics, host_rules
    from .health import _check_interval
    _check(payload, 'host')
    if type(payload['open']) is not bool:
        _refuse('open must be true or false.', 'invalid_request')
    interval = _check_interval(payload['interval'])
    known = []
    if isinstance(payload.get('connection'), dict):
        session_pw = payload['connection'].get('password')
        if isinstance(session_pw, str) and session_pw:
            known.append(session_pw)
    # Each host sample takes its own SSH lease and the wait holds none, so
    # File transfer on the same SSH connection is never blocked for the
    # window. The SQL context spans the window, as Health's does.
    try:
        target = _target(workspace, payload['connection'])
        secret = remote_service._secret(target['ssh'])
        if secret:
            known.append(secret)
        _current(workspace, target)
        with _sql(workspace, target, secrets_out=known, extra_secrets=known) as conn:
            with host_metrics.session_for(workspace.store, target['profile_id'], open_new=payload['open']) as remote:
                if remote is None:
                    if payload['open']:
                        _refuse('Link an SSH connection in Remote management.', 'no_link')
                    _refuse('Read host to open its SSH session.', 'no_session')
                if payload['open']:
                    # Host metrics need no bpftrace or sudo: only the proved PID
                    # matters (_prove refuses an unproved link), so eBPF readiness
                    # never blocks this read.
                    ready = _readiness(workspace, target, remote, conn, secret, known)
                else:
                    ready = _cached_readiness(workspace, target, remote, conn, known)
                pid, start_time, paths = ready['proof']['pid'], ready['proof']['start_time'], _paths(conn)
                variables = _sql_variables(conn)
                sql_first = health.take_sample(conn)
                first = host_metrics.take_sample(remote, pid, paths=paths)
            remaining = interval - (time.time() - first['t'])
            if remaining > 0:
                read_cancel.wait(remaining)
            read_cancel.check()
            with host_metrics.session_for(workspace.store, target['profile_id']) as remote:
                if remote is None:
                    _refuse('The SSH session closed during the reading. Read host again.', 'no_session')
                _current(workspace, target)
                if _start_time(remote, pid) != start_time:
                    _refuse('The database process restarted during the reading. Read host again.', 'pid_changed')
                # Bracket the SQL map with proc snapshots. Matching thread
                # start times then exclude IDs reused around this read.
                thread_snapshot = _thread_snapshot(conn, pid)
                second = host_metrics.take_sample(remote, pid, paths=paths)
            sql_second = health.take_sample(conn)
        report = host_metrics.compare(first, second, threads=thread_snapshot['threads'],
                                      thread_note=thread_snapshot['note'])
        report['ebpf'] = ready['ebpf']
        sql = {'variables': variables, 'status': sql_second['status'],
               'status_rates': _status_rates(sql_first, sql_second)}
        family = host_rules.host_family(report, sql)
        shown = _redact_value({'host': report, 'family': family, 'readiness': ready}, known)
        if isinstance(shown.get('host'), dict) and isinstance(shown['host'].get('ebpf'), dict):
            _restore_bpftrace_facts(shown['host']['ebpf'], report['ebpf'], known)
        _restore_host_family_facts(shown.get('family'), family)
        _restore_readiness_facts(shown.get('readiness'), ready, known)
        return shown
    except (remote_actions.RemoteActionRefusal, ValueError, ConnectorError) as exc:
        _reraise_redacted(exc, known)


def _sql_variables(conn, variables=None):
    """Health's variables plus the ones the host checks read
    (host_rules.SQL_VARIABLES), in one more statement on the same connection."""
    from . import health, host_rules
    variables = dict(health.read_variables(conn) if variables is None else variables)
    wanted = [name for name in host_rules.SQL_VARIABLES if name not in variables]
    if wanted:
        variables.update(health._pairs(health._rows(
            conn, "SHOW GLOBAL VARIABLES WHERE Variable_name IN (%s)" % ", ".join("'%s'" % v for v in wanted))))
    return variables


def _status_rates(first, second):
    """Per-second SQL status rates between two Health samples; a counter
    that went backwards (a restart or a reset) is left out."""
    from . import health
    span = second['t'] - first['t']
    rates = {}
    for name, value in second['status'].items():
        try:
            before, after = float(first['status'][name]), float(value)
            rate = (after - before) / span
            if span > 0 and after >= before and health._number(rate) is not None:
                rates[name] = rate
        except (KeyError, TypeError, ValueError, ZeroDivisionError):
            pass
    return rates


def _options(entry, options):
    if not isinstance(options, dict) or set(options) - set(entry['options']):
        _refuse('Unknown recording options.', 'invalid_options')
    result = {}
    for name, spec in entry['options'].items():
        if spec.get('type') == 'bool':
            value = options.get(name, False)
            if type(value) is not bool or (spec.get('required') and value is not True):
                _refuse('Explicitly acknowledge this recording overhead.', 'invalid_options')
        else:
            value = options.get(name, spec.get('default'))
            if type(value) is not int or not spec['min'] <= value <= spec['max']:
                _refuse('Recording option %s is outside its allowed range.' % name, 'invalid_options')
        result[name] = value
    return result


@contextlib.contextmanager
def _plan_session(workspace, target):
    from . import host_metrics
    # Plan is the explicit Record click, not a refresh or readiness poll, so
    # it may open the session; the link and key are checked first.
    _current(workspace, target)
    with host_metrics.session_for(workspace.store, target['profile_id'], open_new=True) as remote:
        if remote is None:
            _refuse('Link an SSH connection in Remote management.', 'no_link')
        yield remote


def plan(payload, workspace):
    from . import ebpf_catalog
    _check(payload, 'plan')
    # Validate the catalog id before any SQL/SSH access. Entries are immutable
    # named tuples per SPEC; options are validated again using public bounds.
    if not isinstance(payload['catalog_id'], str) or payload['catalog_id'] not in {e.id for e in ebpf_catalog.CATALOG}:
        _refuse('Unknown recording catalog id.', 'invalid_catalog')
    registry = _registry(workspace)
    known = []
    if isinstance(payload.get('connection'), dict):
        session_pw = payload['connection'].get('password')
        if isinstance(session_pw, str) and session_pw:
            known.append(session_pw)
    try:
        target = _target(workspace, payload['connection'])
        secret = remote_service._secret(target['ssh'])
        if secret:
            known.append(secret)
        with _plan_session(workspace, target) as remote, \
                _sql(workspace, target, secrets_out=known, extra_secrets=known) as conn:
            # Internal facts: every refusal below is redacted on the way out
            # (_reraise_redacted) and the plan view carries no host version text.
            ready = _readiness(workspace, target, remote, conn, secret, known, shown=False)
        if ready['state'] != 'ready':
            _refuse(ready['reason'], ready['state'])
        entry = next((e for e in ready['catalog'] if e['id'] == payload['catalog_id']), None)
        if entry is None or entry.get('enabled') is not True:
            sudo_info = (ready.get('ebpf') or {}).get('sudo') or {}
            if (entry is not None and entry.get('kind') == 'stacks' and not ready['ssh']['root']
                    and sudo_info.get('env_keep') in ('missing', 'unknown') and sudo_info.get('defaults_line')):
                # The catalog disabled a stack recording for the missing
                # env_keep line: return that line with the refusal.
                raise remote_actions.RemoteActionRefusal(
                    entry.get('why_not') or 'This recording is unavailable.', code='unavailable',
                    sudoers_line=sudo_info['defaults_line'])
            _refuse((entry or {}).get('why_not') or 'This recording is unavailable.', 'unavailable')
        options = _options(entry, payload['options'])
        version = ready['ebpf']['bpftrace']['version']
        bpftrace_path = ready['ebpf']['bpftrace']['path']
        env_names = galera_host.trace_env_names(version)
        env_note = None
        if env_names and not ready['ssh']['root']:
            sudo_info = ready['ebpf'].get('sudo') or {}
            if sudo_info.get('env_keep') != 'present':
                defaults_line = (sudo_info.get('defaults_line')
                                 or galera_host.trace_defaults_line(bpftrace_path, version))
                catalog_entry = next((e for e in ebpf_catalog.CATALOG if e.id == entry['id']), None)
                kind = entry.get('kind')
                if kind is None and catalog_entry is not None:
                    kind = getattr(catalog_entry, 'kind', None)
                is_stack = (kind == 'stacks') if isinstance(kind, str) else entry['id'] in ('cpu_profile', 'off_cpu')
                if is_stack:
                    raise remote_actions.RemoteActionRefusal(
                        'Stack recordings on bpftrace %s under sudo require sudoers env_keep. '
                        'Add %s to sudoers and check this host again.' % (version, defaults_line),
                        code='unavailable',
                        sudoers_line=defaults_line,
                    )
                env_note = (
                    'sudoers does not confirm env_keep for %s, so bpftrace maps are limited to 4096 keys '
                    'and symbols resolve slowly until you add %s.'
                    % (' and '.join(env_names), defaults_line)
                )
        raw_arch = ready['ebpf'].get('arch')
        arch = raw_arch if isinstance(raw_arch, str) else None
        program = ebpf_catalog.program(entry['id'], options, version, ready['proof']['pid'])
        if not isinstance(program, str) or len(program.encode('utf-8')) > galera_host.TRACE_STDIN_CAP:
            _refuse('The catalog program exceeds the stdin limit.', 'invalid_program')
        # Before 0.20 there is no config block (BPFTRACE_MAP_KEYS_MAX sizes maps
        # and stack maps, v0.17.0 man_adoc_bpftrace.adoc:196-202) and before
        # 0.19 BPFTRACE_CACHE_USER_SYMBOLS defaults to 0 under ASLR (CHANGELOG
        # "Improve user symbol resolution", #2386; v0.17.0 man:211-218).
        # With sudo, /usr/bin/env always runs before sudo -n -- (never as root).
        argv = galera_host.trace_argv(
            bpftrace_path,
            version=version,
            sudo=not ready['ssh']['root'],
        )
        command = galera_host._command(argv, trace=True)
        duration = options['seconds']
        budget = ebpf_catalog.kill_budget(entry['id'], options, version)
        if type(budget) not in (int, float) or not math.isfinite(budget) or not duration <= budget <= 600:
            _refuse('The catalog returned an invalid timeout.', 'invalid_program')
        details = {'catalog_id': entry['id'], 'options': options,
                   'program_sha256': hashlib.sha256(program.encode('utf-8')).hexdigest(), 'argv': argv,
                   'pid': ready['proof']['pid'], 'pid_start_time': ready['proof']['start_time'],
                   'host_key_fingerprint': target['trust']['fingerprint'],
                   'link_revision': target['link']['revision'], 'proof': ready['proof'],
                   'version': version, 'arch': arch, 'duration_s': duration, 'kill_budget_s': budget}
        _current(workspace, target)
    except (remote_actions.RemoteActionRefusal, ValueError, ConnectorError) as exc:
        _reraise_redacted(exc, known)
    with _LOCK:
        if registry['closed']:
            _refuse('The workspace is closing.', 'closed')
        tokens = registry['tokens']
        # Bound private plan storage by the same capacity and expiry as tokens.
        tokens._prune()
        for old in tuple(registry['plans']):
            if old not in tokens.entries:
                registry['plans'].pop(old)
        while len(registry['plans']) >= tokens.capacity:
            tokens.revoke(next(iter(registry['plans'])))
            registry['plans'].pop(next(iter(registry['plans'])))
        token = tokens.issue(OPERATION, target['identity'], details)
        # details keep the validated version for the token and the parser;
        # the audit row gets it redacted with every secret known here (the
        # SQL passwords too, which run() no longer has).
        registry['plans'][token] = {'target': target, 'details': details, 'program': program,
                                   'command': command, 'overhead': entry['overhead'],
                                   'audit_version': _redact_text(version, known)}
    plan_view = {'token': token, 'catalog_id': entry['id'], 'program': program, 'command': command,
                 'duration_s': duration, 'kill_budget_s': budget, 'overhead': entry['overhead'],
                 'expires_at': _iso(time.time() + tokens.ttl)}
    if env_note is not None:
        plan_view['note'] = env_note
    return plan_view


def _view(job):
    return copy.deepcopy(job['public'])


def _job(payload, workspace, operation):
    _check(payload, operation)
    key = payload['recording_id']
    if not isinstance(key, str) or re.fullmatch('[0-9a-f]{32}', key) is None:
        _refuse('No such recording.', 'not_found')
    registry = _registry(workspace)
    job = registry['jobs'].get(key) or _read_saved(workspace, key)
    if job is None:
        _refuse('No such recording.', 'not_found')
    return job


def run(payload, workspace):
    _check(payload, 'run')
    registry = _registry(workspace)
    token = payload['token']
    audit = dbops.AuditTrail(workspace.store, OPERATION, 'ui')
    job = None
    try:
        with _LOCK:
            pre = registry['plans'].get(token) if isinstance(token, str) and len(token) <= 128 else None
            if pre is None or registry['closed']:
                _refuse('This review expired or was already used. Review again; nothing was run.')
            target = pre['target']
            audit.connection = {k: v for k, v in target['ctx']['route'].items() if k != 'password'}
            audit.safety = target['ctx']['safety']
            registry['tokens'].check(token, OPERATION, target['identity'], pre['details'])
            if _busy_until(target['host_key'], target['trust']['fingerprint']) is not None or len(_BUSY) >= 2:
                _refuse('A recording is already active on this host, or two recordings are active.', 'busy')
            if len(registry['jobs']) >= MAX_RESULTS:
                _refuse('Delete an old recording before starting another.', 'capacity')
            _current(workspace, target)
            # Replay must fail even when the later identity check refuses.
            registry['tokens'].check(token, OPERATION, target['identity'], pre['details'], consume=True)
            registry['plans'].pop(token)
            key = secrets.token_hex(16)
            job = {'pre': pre, 'event': threading.Event(), 'spawned': False,
                   'public': {'recording_id': key, 'state': 'planned', 'catalog_id': pre['details']['catalog_id'],
                              'options': pre['details']['options'], 'created_at': _iso(), 'started_at': None,
                              'finished_at': None, 'result': None, 'context': None, 'message': None,
                              'saved': False, 'audit_id': None}}
            _BUSY[target['host_key']] = {
                'active': True, 'until': 0, 'wall_until': time.time(),
                'fingerprint': target['trust']['fingerprint'],
                'host_key_claims': remote_actions._host_key_claims(target['trust']['fingerprint']),
            }
            registry['jobs'][key] = job
        # Use the existing remote-action audit claim, including pending-command
        # exclusion. An audit failure refuses before launching the worker.
        audit.password = remote_service._secret(target['ssh'])
        remote_actions._claim_attempt(audit, target['profile_id'], target['ssh']['id'],
                                      pre['details']['proof']['unit'], workspace, pre['command'],
                                      dict(pre['details'], profile_id=target['profile_id'], ssh_id=target['ssh']['id'],
                                           unit=pre['details']['proof']['unit'], spawned_at=None,
                                           version=pre.get('audit_version', dbops.REDACTED)),
                                      {'proof': pre['details']['proof']})
        job['public']['audit_id'] = audit.id
        worker = threading.Thread(target=_execute, args=(workspace, job, audit), name='host-recording', daemon=True)
        job['worker'] = worker
        worker.start()
        return {'recording_id': key, 'state': 'planned'}
    except Exception as exc:
        # Release the reservation even when the audit store itself failed.
        if job is not None:
            with _LOCK:
                _BUSY.pop(job['pre']['target']['host_key'], None)
                registry['jobs'].pop(job['public']['recording_id'], None)
        if audit.id is None:
            audit.outcome([], 'refused', outcome=getattr(exc, 'code', 'error'),
                          message='Recording refused before spawn.', target={})
        else:
            audit.complete('refused', outcome='not_sent', message='Recording refused before spawn.')
        raise


def _context_sample(conn):
    from . import discover, waits
    reader = waits.Reader(conn, waits.WAITS_TAG)
    server = waits.preflight(reader)
    return {'top': discover.top_report(conn, limit=200, server_context=False, with_identity=True),
            'waits': waits._take(reader)(time.monotonic), 'server': server}


def _context_compare(first, second, duration):
    from . import waits
    a, b = first['top'], second['top']
    identity_a, identity_b = a.get('reading_server') or {}, b.get('reading_server') or {}
    valid = (identity_a.get('verified') and identity_b.get('verified') and
             identity_a.get('server_key') == identity_b.get('server_key'))
    a_uptime, b_uptime = (a.get('coverage') or {}).get('uptime_s'), (b.get('coverage') or {}).get('uptime_s')
    valid = bool(valid and a_uptime is not None and b_uptime is not None and b_uptime >= a_uptime)
    rows = []
    reset = False
    before = {(r.get('schema'), r.get('digest')): r for r in a.get('statements', [])}
    if valid:
        for item in b.get('statements', []):
            old = before.get((item.get('schema'), item.get('digest')))
            # Top-N is not the complete digest table: an absent baseline is
            # unknown, never zero. Do not mislabel lifetime totals as deltas.
            if old is None:
                continue
            counts = {name: item.get(name, 0) - old.get(name, 0) for name in ('count', 'total_ms')}
            if min(counts.values()) < 0:
                reset = True
            else:
                rows.append(dict(counts, digest=item.get('digest'), schema=item.get('schema')))
    return {'top': {'state': 'reset' if reset else 'partial' if valid else 'unknown',
                    'statements': [] if reset else rows,
                    'note': 'Deltas include only digests present in both top-200 samples.'},
            'waits': waits.compute_waits(second['server'], first['waits'], second['waits'], None, None,
                                          interval=duration) if valid else None}


def _safe_result(value, secret, depth=0):
    """Keep typed facts intact while redacting every free-text parser field."""
    return _redact_value(value, secret, depth=depth, strict=True, truncated_caps=_PARSER_TRUNCATED_CAPS)


def _execute(workspace, job, audit):
    from . import ebpf_catalog
    pre, event = job['pre'], job['event']
    target, details = pre['target'], pre['details']
    timer = None
    secret = None
    known = []
    session_pw = target['connection'].get('password')
    if isinstance(session_pw, str) and session_pw:
        known.append(session_pw)
    context_samples = {}
    confirmed_exit = False
    cancelled_at_exit = None
    spawn_claim = None

    def release_spawn_claim():
        nonlocal spawn_claim
        if spawn_claim is not None:
            if spawn_claim.in_transaction:
                spawn_claim.execute('ROLLBACK')
            spawn_claim.close()
            spawn_claim = None

    try:
        _current(workspace, target)
        secret = remote_service._secret(target['ssh'])
        if secret:
            known.append(secret)
        audit.password = secret
        # The run owns a fresh pinned SFTP connection. A cached Files session
        # may use a different SSH HostKeyAlias or global known_hosts policy.
        with read_cancel.scope(event), sftp.SftpSession(
                secret=secret, before_login=lambda: _current(workspace, target),
                host_key_alias=remote_service._host_key_alias(target['ssh']), pin_known_hosts=True,
                packet_timeout=2, **ssh_connections.session_spec(target['ssh'])) as remote, \
                _sql(workspace, target, secrets_out=known, extra_secrets=known) as conn:
            def check():
                if event.is_set():
                    _refuse('Cancelled before SSH started; nothing was run.', 'cancelled')
                _current(workspace, target)
                proof = _redacted_proof(_prove(workspace, target, remote, conn,
                                               _runner(workspace, target, secret, event), hide=known),
                                        known)
                if not _same_proof(details['proof'], proof):
                    _refuse('The PID or its start time changed. Review again; nothing was run.', 'pid_changed')
                if hashlib.sha256(pre['program'].encode('utf-8')).hexdigest() != details['program_sha256']:
                    _refuse('The reviewed program changed; nothing was run.')
                _current(workspace, target)

            check()

            def context_sample(which):
                try:
                    with read_cancel.scope(event):
                        if which == 'second' and 'threads' not in context_samples:
                            context_samples['threads'] = _thread_snapshot(conn, details['pid'])
                        context_samples[which] = _context_sample(conn)
                except (ValueError, ConnectorError, read_cancel.CancelledRead):
                    pass  # Missing optional context never changes trace authorization.

            def resolving():
                with _LOCK:
                    if job['public']['state'] == 'running':
                        job['public']['state'] = 'resolving'
                # Capture the SQL end sample at the recording duration, before
                # potentially slow exit-time symbol resolution finishes.
                context_sample('second')

            def before_spawn():
                nonlocal spawn_claim
                # Sample baseline SQL context before the final proof check and
                # spawn claim so on_spawn stays local before stdin delivery.
                context_sample('first')
                check()
                spawn_claim = remote_actions._trace_prepare_spawn(audit)

            def spawned():
                nonlocal timer, spawn_claim
                job['spawned'] = True
                budget = details['kill_budget_s']
                with _LOCK:
                    _BUSY[target['host_key']].update(until=time.monotonic() + budget,
                                                    wall_until=time.time() + budget)
                    job['public'].update(state='running', started_at=_iso())
                try:
                    remote_actions._trace_record_spawn(audit, spawn_claim)
                finally:
                    release_spawn_claim()
                timer = threading.Timer(details['duration_s'], resolving)
                timer.daemon = True
                timer.start()

            try:
                result = galera_host.run(details['argv'], target['ssh'], secret, details['kill_budget_s'],
                                         trace=True, parse_only=True,
                                         stdin_bytes=pre['program'].encode('utf-8'), cap=OUTPUT_CAP,
                                         cancel=event, host_key_alias=remote_service._host_key_alias(target['ssh']),
                                         before_login=before_spawn, on_spawn=spawned)
                # Freeze the transport result before waiting for optional SQL.
                # Stop during that wait must not discard a completed recording.
                cancelled_at_exit = event.is_set()
                outcome = result.get('outcome')
                truncated = bool(result.get('truncated'))
                reason = result.get('reason')
                display_output = result.get('output') or ''
                # A clean transport exit remains conclusive even if extracting
                # or parsing output, optional reads, or timer cleanup raises.
                confirmed_exit = (outcome == 'ok' or (outcome == 'error' and bool(display_output)))
                # Popen failure returns without on_spawn. Release its transaction
                # before audit completion opens another SQLite writer.
                release_spawn_claim()
                raw_output = galera_host.parse_text(result)
                confirmed_exit = confirmed_exit or (outcome == 'error' and bool(raw_output))
                truncated = (truncated or _utf8_exceeds(raw_output, OUTPUT_CAP)
                             or (bool(display_output) and display_output is not raw_output
                                 and _utf8_exceeds(display_output, OUTPUT_CAP)))
                del result
            finally:
                # The timer samples at the window's end, before symbol resolution.
                # Drain it while SQL is still open, including when run/parse_text
                # raises, so no callback can use a closed connection.
                if timer is not None:
                    try:
                        timer.cancel()
                    finally:
                        timer.join()
            # An early exit needs a fallback only when its output will be parsed.
            # Failed, truncated or unspawned runs need no optional SQL end sample.
            will_parse = (job['spawned'] and not cancelled_at_exit and not truncated
                          and (outcome == 'ok' or (outcome == 'error' and bool(raw_output))))
            if will_parse and 'threads' not in context_samples:
                context_sample('second')
            thread_snapshot = context_samples.get('threads') or {'threads': {}, 'note': None}
            if cancelled_at_exit:
                state, message, parsed = 'cancelled', (CANCEL_MESSAGE if job['spawned'] else
                                                       'Cancelled before SSH started; nothing was run.'), None
            elif truncated:
                state, message, parsed = 'failed', ('Recording output exceeded the %d MiB limit. Record for fewer '
                                                    'seconds.' % (OUTPUT_CAP >> 20)), None
            elif outcome != 'ok':
                state, message, parsed = 'failed', _redact_text(reason or 'Recording failed.', known), None
                if outcome == 'error' and raw_output:
                    # bpftrace exited non-zero: its own compile or attach
                    # error (stderr, merged by the transport) says why.
                    # Parse the unredacted transport text so JSON is decoded
                    # before secrets are redacted longest-first; _safe_result
                    # remains a second pass over every parsed field.
                    confirmed_exit = True
                    del display_output
                    detail = ebpf_catalog.parse(details['catalog_id'], raw_output,
                                                details['version'],
                                                threads=thread_snapshot['threads'],
                                                arch=details.get('arch'),
                                                hide=known)
                    del raw_output
                    detail = _safe_result(detail, known)
                    if isinstance(detail, dict) and isinstance(detail.get('error'), str) and detail['error']:
                        message = detail['error']
            else:
                del display_output
                parsed = ebpf_catalog.parse(details['catalog_id'], raw_output,
                                            details['version'],
                                            threads=thread_snapshot['threads'],
                                            arch=details.get('arch'),
                                            hide=known)
                del raw_output
                thread_note = thread_snapshot['note']
                if thread_snapshot['threads']:
                    reuse_note = ("Thread kinds come from one Performance Schema read at the end of the window; "
                                  "a thread that ended and whose ID was reused during the window can show "
                                  "the newer thread's kind.")
                    thread_note = (thread_note + ' ' if thread_note else '') + reuse_note
                parsed['thread_kinds_note'] = thread_note
                if thread_note:
                    parsed.setdefault('notes', []).append(thread_note)
                parsed = _safe_result(parsed, known)
                # No raw output or transport object survives parsing.
                state, message = ('failed', parsed.get('error')) if parsed.get('error') else ('done', None)
                if state == 'done':
                    confirmed_exit = True
            context = {'state': 'unavailable', 'reason': 'SQL context could not be sampled.'}
            if 'first' in context_samples and state == 'done':
                if 'second' not in context_samples:
                    context_sample('second')
                if 'second' in context_samples:
                    context = _context_compare(context_samples['first'], context_samples['second'], details['duration_s'])
            context = _redact_value(context, known)
            if message is not None:
                message = _redact_text(message, known)
            with _LOCK:
                job['public'].update(state=state, message=message, result=parsed, context=context)
            audit_status = ('refused' if not job['spawned'] else
                            'unknown' if not confirmed_exit else
                            'ok' if state == 'done' else 'error')
            audit.complete(audit_status, outcome=state, message=message)
    except (Exception, read_cancel.CancelledRead) as exc:
        release_spawn_claim()
        try:
            saved_pw = workspace.store.connection_with_saved_password(target['ctx']['route']).get('password')
            if isinstance(saved_pw, str) and saved_pw and saved_pw not in known:
                known.append(saved_pw)
        except Exception:
            pass
        try:
            ssh_secret = remote_service._secret(target['ssh'])
            if isinstance(ssh_secret, str) and ssh_secret and ssh_secret not in known:
                known.append(ssh_secret)
        except Exception:
            pass
        cancelled = event.is_set() if cancelled_at_exit is None else cancelled_at_exit
        state = 'cancelled' if cancelled else 'failed'
        message = (CANCEL_MESSAGE if job['spawned'] else 'Cancelled before SSH started; nothing was run.') \
            if cancelled else _redact_text(str(exc), known)
        with _LOCK:
            job['public'].update(state=state, message=message)
        audit.complete(('error' if confirmed_exit else 'unknown') if job['spawned'] else 'refused',
                       outcome=state, message=message)
    finally:
        release_spawn_claim()
        with _LOCK:
            job['public']['finished_at'] = _iso()
            claim = _BUSY.get(target['host_key'])
            if claim:
                claim['active'] = False
                if confirmed_exit or not job['spawned']:
                    claim['until'] = 0
                _busy_until(target['host_key'])
            # Credentials were needed only for this invocation, never results.
            target['connection'].pop('password', None)


def cancel(payload, workspace):
    job = _job(payload, workspace, 'cancel')
    with _LOCK:
        target = job['pre']['target']
        fp = (target.get('trust') or {}).get('fingerprint')
        if job['public']['state'] not in ('planned', 'running', 'resolving'):
            result = _view(job)
            busy = _busy_until(target['host_key'], fp) if job.get('spawned') else None
            result['busy_until'] = _iso(busy) if busy is not None else None
            return result
        job['event'].set()
    worker = job.get('worker')
    if worker is not None:
        worker.join(3)
    with _LOCK:
        target = job['pre']['target']
        fp = (target.get('trust') or {}).get('fingerprint')
        result = _view(job)
        busy = _busy_until(target['host_key'], fp) if job['spawned'] else None
        result['busy_until'] = _iso(busy) if busy is not None else None
        if worker is None or worker.is_alive():
            result['message'] = 'Stop requested; waiting for the local SSH process to end.'
        elif result.get('state') == 'cancelled':
            result['message'] = CANCEL_MESSAGE if job['spawned'] else 'Cancelled before SSH started; nothing was run.'
        # A recording that finished before Stop took effect keeps its own
        # state and message: Stop never claims a cancellation it did not make.
        return result


def list_recordings(payload, workspace):
    _check(payload, 'list')
    target = _target(workspace, payload['connection'])
    with _LOCK:
        jobs = _registry(workspace)['jobs']
        summaries = []
        def add(job):
            if job['pre']['target']['identity'] == target['identity']:
                summaries.append({k: copy.deepcopy(v) for k, v in job['public'].items()
                                  if k not in ('result', 'context')})
        for job in jobs.values():
            add(job)
        folder = workspace.store.path.parent / 'recordings'
        if folder.exists():
            secret_store._ensure_private_directory(folder)
            seen = 0
            for path in folder.iterdir():
                if re.fullmatch(r'[0-9a-f]{32}\.json', path.name) is None or path.stem in jobs:
                    continue
                seen += 1
                if seen > MAX_RESULTS:
                    break
                saved = _read_saved(workspace, path.stem)
                if saved is not None:
                    add(saved)
        return {'recordings': summaries}


def get(payload, workspace):
    with _LOCK:
        return _view(_job(payload, workspace, 'get'))


def _save_path(workspace, key):
    folder = workspace.store.path.parent / 'recordings'
    secret_store._ensure_private_directory(folder)
    return folder / (key + '.json')


def _read_saved(workspace, key):
    """Read only generated IDs under the private application data folder."""
    folder = workspace.store.path.parent / 'recordings'
    if not folder.exists():
        return None
    path = _save_path(workspace, key)
    try:
        fd, _ = secret_store._open_private_file(path, os.O_RDONLY)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as stream:
        data = stream.read(OUTPUT_CAP + 1)
    if len(data) > OUTPUT_CAP:
        raise ValueError('The saved recording exceeds the %d MiB limit.' % (OUTPUT_CAP >> 20))
    value = json.loads(data.decode('utf-8'))
    required = {'recording_id', 'catalog_id', 'created_at', 'result', 'profile_id',
                'connection_identity', 'host_key_fingerprint'}
    if (not isinstance(value, dict) or set(value) != required or value['recording_id'] != key
            or any(not isinstance(value[k], str) for k in required - {'result'})
            or not isinstance(value['result'], dict)):
        raise ValueError('The saved recording has an invalid format.')
    result = _safe_result(value['result'], None)
    return {'pre': {'target': {'identity': value['connection_identity']}},
            'public': {'recording_id': key, 'state': 'done', 'catalog_id': value['catalog_id'],
                       'options': None, 'created_at': value['created_at'], 'started_at': None,
                       'finished_at': None, 'result': result, 'context': None, 'message': None,
                       'saved': True, 'audit_id': None}}


def save(payload, workspace):
    with _LOCK:
        job = _job(payload, workspace, 'save')
        public = job['public']
        if public['state'] != 'done' or public['result'] is None:
            _refuse('Only a completed parsed recording can be saved.', 'not_finished')
        if public['saved']:
            return _view(job)
        # Neither program, raw transport output, credentials nor SQL text is
        # written to disk. The generated ID is the only path component.
        data = json.dumps({'recording_id': public['recording_id'], 'catalog_id': public['catalog_id'],
                           'created_at': public['created_at'], 'result': public['result'],
                           'profile_id': job['pre']['target']['profile_id'],
                           'connection_identity': job['pre']['target']['identity'],
                           'host_key_fingerprint': job['pre']['target']['trust']['fingerprint']},
                          allow_nan=False).encode('utf-8')
        if len(data) > OUTPUT_CAP:
            _refuse('The parsed recording exceeds the saved-result limit.', 'too_large')
        path = _save_path(workspace, public['recording_id'])
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException:
            path.unlink()  # Only the new, exclusive file created above.
            raise
        public['saved'] = True
        return _view(job)


def delete(payload, workspace):
    with _LOCK:
        job = _job(payload, workspace, 'delete')
        if job['public']['state'] in ('planned', 'running', 'resolving') or job.get('worker') and job['worker'].is_alive():
            _refuse('Stop this recording before deleting it.', 'busy')
        if job['public']['saved']:
            path = _save_path(workspace, job['public']['recording_id'])
            fd, _ = secret_store._open_private_file(path, os.O_RDONLY)
            os.close(fd)
            path.unlink()
        _registry(workspace)['jobs'].pop(job['public']['recording_id'], None)
        return {'deleted': True}


def shutdown(workspace):
    registry = getattr(workspace, 'remote_traces', None)
    if registry is None:
        return
    with _LOCK:
        registry['closed'] = True
        jobs = tuple(registry['jobs'].values())
        for job in jobs:
            job['event'].set()
    for job in jobs:
        worker = job.get('worker')
        if worker is not None:
            worker.join(3)


def response(path, payload, workspace):
    operation = path.rsplit('/', 1)[-1]
    handlers = {'host': host, 'readiness': readiness, 'plan': plan, 'run': run, 'cancel': cancel,
                'list': list_recordings, 'get': get, 'save': save, 'delete': delete}
    return handlers[operation](payload, workspace)
