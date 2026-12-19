# Copyright 2026 Vinicius Grippa / myflames contributors
# SPDX-License-Identifier: Apache-2.0
"""Workspace-only Galera recovery evidence and reviewed host commands.

The inventory, positions, commands and review bindings are built here, never
accepted from a report supplied by the renderer. Sessions retain no password,
expire after ten minutes and belong to one saved topology and consent
snapshot. A failed SQL read is not evidence that mysqld stopped. Peer evidence
is never saved as topology identity or used to select a database write route.

Host commands use the existing policy, one-use review token, audit and progress
registries. Every run reconstructs its command, rechecks consent and host proof,
records a pending audit, and consumes its token immediately before the runner.
No CLI or MCP entry point imports this module.
"""
import base64
import copy
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout

from . import connection_groups, dbops, galera_host, galera_peers
from . import galera_recovery as recovery
from . import read_cancel, request_secrets, secret_store, sftp, ssh_connections
from .connector import terminal_text
from .review_tokens import ExpiryWindow
from .workspace_store import (ENDPOINT_FIELDS, _GALERA_INSTALL_IDENTITY_FIELDS,
                              _galera_installation, _same_endpoint, endpoint_value)


SCHEMA = 'galera-recovery-1.0'
PREFIX = '/api/live/cluster/recovery/'
TTL = 600
ATTEMPT_TTL = 1800
RUN_TIMEOUT = 900
PENDING_MARGIN = 60
SHUTDOWN_JOIN_SECONDS = 2.5
# Stay comfortably inside the desktop supervisor's 5 s quit grace (alongside
# SHUTDOWN_JOIN_SECONDS) instead of waiting on SQLite's default 10 s busy timeout.
SHUTDOWN_SQLITE_TIMEOUT = 1.0
SHUTDOWN_UNKNOWN_MESSAGE = (
    'Outcome unknown: myflames quit while this host command was running over SSH. '
    'It may have run. Check this node before running another command.'
)
SHUTDOWN_NODE_LIMIT = (
    'Last host command outcome unknown: myflames quit while it was running over SSH. '
    'Check this node before running another command.'
)
TRUST_COMMAND_TIMEOUT = 10
MAX_TRUST_FILES = 32
# After claiming, three final guards each prepare trust: at most four 10 s
# sftp configuration reads, one 5 s Keychain capability read, and two ssh -G
# plus 32 files * two ssh-keygen lookups. Each bounded command also gets
# 1 s process cleanup and, on Windows, 1 s taskkill. Runner preparation can
# repeat a 10 s capability read and a 5 s Keychain read. Do not assume caches
# are warm. The last spawn guard enforces this ceiling even if local I/O stalls.
PRE_SPAWN_TIMEOUT = 3 * (4 * 10 + 5 + (2 + MAX_TRUST_FILES * 2) * (TRUST_COMMAND_TIMEOUT + 2)) + 10 + 5
MAX_SESSIONS = 64
MAX_SFTP = 15
# The whole SSH file phase shares one wait: each file read has its own
# deadline (sftp.READ_SMALL_DEADLINE), so a node that never answers is
# reported instead of stalling the collection.
SSH_COLLECT_TIMEOUT = 300
MAX_COMPONENT_MEMBERS = 16
OPERATION = 'galera_host_command'
ACCESS_OPERATION = 'galera_node_access'
NO_GROUP = 'This saved connection is outside the current topology.'
NO_DB = ('No database connection: myflames cannot read this node\'s state, position or flow control, '
         'and cannot desync, resync or bootstrap it.')
NO_SSH = ('No SSH connection: while this server is stopped, myflames cannot read its grastate.dat or '
          'gvwstate.dat, and cannot run recovery or start commands on it. You can paste their output instead.')
# The server answered but did not prove Galera membership. These typed states
# stay internal: the 1.0 response contract reports them as sql 'failed', while
# the session uses them to refuse a stopped attestation over a live answer.
_ANSWERED_UNPROVED = ('not_galera', 'unproved', 'mismatch')
TRUST = "Trust this host's key in Files > SSH connections first."
HOST_WARNING = 'Host identity not proved: grastate UUID only. Type the node name to continue.'
_INIT_LOCK = threading.Lock()
_RUN_LOCK = threading.Lock()
_RUNS = {}
_CONNECTION_FIELDS = set(ENDPOINT_FIELDS) | {'profile_id', 'group_name', 'database', 'type',
                                                   'read_only', 'name', 'password'}


class RunOutcomeUnknown(RuntimeError):
    """A host command crossed the send boundary before local handling failed."""

    def __init__(self, message, audit_id=None, progress_id=None):
        super(RunOutcomeUnknown, self).__init__(message)
        self.audit_id, self.progress_id = audit_id, progress_id


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')


def _spawn_stamp(attempted_at):
    """When SSH started, never earlier than the claim's own creation time.

    A backward wall-clock step between the claim and the spawn would store a
    start before the claim, which acknowledgement rejects as invalid; the row
    could then never be acknowledged and would block the host for good.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    try:
        created = datetime.datetime.fromisoformat(attempted_at.replace('Z', '+00:00'))
        if created.utcoffset() is not None and created > now:
            now = created
    except (AttributeError, TypeError, ValueError, OverflowError):
        pass
    return now.isoformat()


def _hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=True, allow_nan=False).encode('ascii')).hexdigest()


def _safe(value, *passwords):
    # Each producer owns its credentials. Never read the request-only registry
    # to construct a response, retained evidence or an audit record.
    for password in passwords:
        value = dbops.redact_value(value, password)
    return dbops.redact_value(value)


def _safe_peers(report, passwords):
    """Redact display text and paths without rewriting parsed control fields.

    These controls come from the peer reader's checked packet, not text the
    renderer supplied. In particular a password such as 'read' or 'Primary'
    must never alter the outcome or the recovery policy.
    """
    clean = _safe(report, *passwords)
    for raw, peer in zip(report['peers'], clean['peers']):
        for field in ('profile_id', 'node_uuid', 'outcome', 'last_committed'):
            if field in raw:
                peer[field] = raw[field]
        if raw.get('cluster_status') in ('Primary', 'non-Primary', 'Disconnected'):
            peer['cluster_status'] = raw['cluster_status']
        metrics = raw.get('metrics') or {}
        for field in ('local_state_uuid', 'cluster_conf_id'):
            if field in metrics:
                peer.setdefault('metrics', {})[field] = metrics[field]
        if metrics.get('local_state_comment') in ('Initialized', 'Joining', 'Joined', 'Synced', 'Donor/Desynced'):
            peer.setdefault('metrics', {})['local_state_comment'] = metrics['local_state_comment']
        facts = raw.get('recovery') or {}
        for field, values in (('engine', ('mysql', 'mariadb')), ('product', ('galera', 'pxc'))):
            if facts.get(field) in values:
                peer.setdefault('recovery', {})[field] = facts[field]
        for original, component in zip(facts.get('component_members') or [],
                                       (peer.get('recovery') or {}).get('component_members') or []):
            component['uuid'] = original.get('uuid')
    return clean


def _fields(payload, required, optional=()):
    if not isinstance(payload, dict) or set(payload) - set(required) - set(optional) or set(required) - set(payload):
        raise ValueError('Send only the required recovery fields: %s.' % ', '.join(sorted(required)))


def _id(value, label='node'):
    if not isinstance(value, str) or not 0 < len(value) <= 200 or any(ord(c) < 32 for c in value):
        raise ValueError('Invalid recovery %s.' % label)
    return value


class _Registry:
    def __init__(self):
        self.lock = threading.RLock()
        self.sessions = OrderedDict()
        self.closed = False

    def prune(self):
        for key, session in list(self.sessions.items()):
            if not session['window'].valid() and not session.get('busy'):
                del self.sessions[key]
        while len(self.sessions) >= MAX_SESSIONS:
            victim = next((key for key, value in self.sessions.items() if not value.get('busy')), None)
            if victim is None:
                raise ValueError('Too many recovery sessions are in use. Finish a command first.')
            del self.sessions[victim]


def _registry(workspace):
    with _INIT_LOCK:
        registry = getattr(workspace, '_cluster_recovery_sessions', None)
        if registry is None:
            registry = workspace._cluster_recovery_sessions = _Registry()
        return registry


def _connection(payload, workspace):
    from .editor_session import _connection_facts
    connection = payload.get('connection')
    if (not isinstance(connection, dict) or set(connection) - _CONNECTION_FIELDS
            or not isinstance(connection.get('group_name'), str) or not connection['group_name']):
        raise ValueError(NO_GROUP)
    _connection_facts(payload, workspace.store)
    _profiles, current = connection_groups.request_profiles(workspace.store, connection)
    if current is None:
        raise ValueError(NO_GROUP)
    _group, _profiles, members, _active = connection_groups.read_group_members(
        workspace.store, connection['group_name'], current['id'], current,
        current.get('group_generation'), read_name='Cluster')
    return connection, current, members


def _scope(members):
    return sorted((p['id'], p.get('group'), p.get('group_generation'),
                   tuple(endpoint_value(p, key) for key in ENDPOINT_FIELDS)) for p in members)


def _guard(session, workspace):
    read_cancel.check()
    if not session['window'].valid():
        raise ValueError('This recovery session expired. Collect again. Nothing was run.')
    connection, active, members = _connection({'connection': session['connection']}, workspace)
    if (not _same_endpoint(active, session['active'])
            or active.get('group_generation') != session['generation']
            or _scope(members) != session['scope']):
        raise ValueError('The recovery connection or topology changed. Collect again; nothing was run.')
    return members


def _login_guard(session, workspace):
    """Recheck the saved consent snapshot after all transport preparation."""
    try:
        _group, _profiles, members, _active = connection_groups.read_group_members(
            workspace.store, session['group'], session['active']['id'], session['active'],
            session['generation'], read_name='Cluster')
    except ValueError as exc:
        if str(exc) == NO_GROUP:
            raise connection_groups.ProfileReadError(NO_GROUP) from None
        raise
    if _scope(members) != session['scope']:
        raise connection_groups.ProfileReadError(NO_GROUP)
    read_cancel.check()


def _session(workspace, key, allow_running=False):
    _id(key, 'session')
    registry = _registry(workspace)
    with registry.lock:
        session = registry.sessions.get(key)
        if session is None or not session['window'].valid() and not (allow_running and session.get('busy')):
            raise ValueError('This recovery session expired or belongs to another workspace. Collect again.')
    if not (allow_running and session.get('busy')):
        _guard(session, workspace)
    return session


def _node(session, key):
    _id(key)
    node = session['nodes'].get(key)
    if node is None:
        raise ValueError('This node is not in the recovery inventory.')
    return node


def _record(workspace, profile_id):
    return workspace.store.galera_node_effective(profile_id) if profile_id is not None else None


def _ssh_stale(stored):
    """True while the stored node record was marked stale by an SSH host or port edit.

    Only the Node access form may clear that mark: Cluster keeps what it reads
    in the session and saves nothing over the record."""
    bound = (stored or {}).get('bound')
    return isinstance(bound, dict) and bound.get('stale_reason') == 'ssh_target_changed'


def _save_record(workspace, profile_id, value, guard, *, clear_stale=False):
    """Reuse the store writer with consent checked under its write lock.

    Only this private store copy replaces the transaction factory. The shared
    store is unchanged. BEGIN IMMEDIATE prevents a different connection from
    moving the requesting or target profile between this check and the save.
    No network operation or password lookup runs while this lock is held.
    """
    writer = copy.copy(workspace.store)

    def transaction():
        conn = workspace.store._transaction()
        try:
            guard()
            return conn
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            conn.close()
            raise

    writer._transaction = transaction
    # The store writes the shared Remote management SSH link in this same
    # transaction; Galera's sudo flag and review binding stay node-owned.
    return writer.galera_node_save(profile_id, value, clear_stale=clear_stale)


def _node_record(session, node, workspace):
    _guard(session, workspace)
    record = _record(workspace, node['profile_id'])
    if (record or {}).get('revision', 0) != node['revision']:
        raise ValueError('Node access or installation changed. Collect again; nothing was run.')
    return record


def _host_keys(record):
    """Read explicit local trust without an SSH probe or a new connection.

    The workspace trust writer stores exact or hashed known_hosts names. Other
    patterns and certificate authorities are not inferred as a specific host
    fingerprint. StrictHostKeyChecking still verifies the key on every login.
    Bind the complete file too, so replacing trust invalidates an older review.
    """
    path = record['_known_hosts']
    try:
        fd, _ = secret_store._open_private_file(path, os.O_RDONLY)
        with os.fdopen(fd, 'rb') as stream:
            raw = stream.read((1 << 20) + 1)
        if len(raw) > 1 << 20:
            raise ValueError(TRUST)
        text = raw.decode('ascii')
    except (OSError, UnicodeError):
        raise ValueError(TRUST) from None
    port = record.get('port') or 22
    # OpenSSH lowercases the host before it writes or looks up known_hosts:
    # plain names compare without case and hashed names hash the lowercase
    # host. _host_key_alias and the audit's ssh-keygen search use the same.
    host = record['host'].lower()
    names = {'[%s]:%d' % (host, port)} if port != 22 else {host, '[%s]:22' % host}

    def matches(name):
        if name.lower() in names:
            return True
        if name.startswith('|1|'):
            try:
                _, version, salt, digest = name.split('|')
                salt = base64.b64decode(salt, validate=True)
                expected = base64.b64decode(digest, validate=True)
                return any(hmac.compare_digest(hmac.new(salt, value.encode('ascii'), hashlib.sha1).digest(), expected)
                           for value in names)
            except (ValueError, UnicodeError):
                return False
        return False

    keys = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[0].startswith(('#', '@')):
            continue
        if any(matches(name) for name in fields[0].split(',')):
            try:
                blob = base64.b64decode(fields[2], validate=True)
                size = int.from_bytes(blob[:4], 'big')
                if not 0 < size < len(blob) - 4 or blob[4:4 + size].decode('ascii') != fields[1]:
                    continue
            except (ValueError, UnicodeError):
                continue
            fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode('ascii').rstrip('=')
            keys.append(fingerprint)
    if not keys:
        raise ValueError(TRUST)
    return {'fingerprint': ', '.join(sorted(set(keys))), 'file_hash': hashlib.sha256(raw).hexdigest(), 'path': path}


def _host_key_alias(record):
    # Lower case, as OpenSSH writes and prints it, so the reviewed alias, the
    # known_hosts names and the audit search all agree for any saved casing.
    port = record.get('port') or 22
    host = record['host'].lower()
    return '[%s]:%s' % (host, port) if port != 22 else host


def _transport_function(module, name, keywords):
    """Refuse older transports before they can omit a recovery protection."""
    import inspect
    function = getattr(module, name, None)
    try:
        parameters = inspect.signature(function).parameters
    except (TypeError, ValueError):
        parameters = {}
    accepts_keywords = any(value.kind == inspect.Parameter.VAR_KEYWORD for value in parameters.values())
    if not callable(function) or not (accepts_keywords or all(key in parameters for key in keywords)):
        raise ValueError('The SSH transport cannot enforce recovery protections. Update it before trying again. Nothing was run.')
    return function


def _transport_trust(record, explicit, argv):
    """Bind the actual SSH configuration and every accepted trust-file snapshot.

    This does not connect. It deliberately refuses unreviewed aliases, proxies, dynamic
    trust and certificate authorities that cannot be tied to the exact host
    fingerprints on this review. Both configuration reads carry the reviewed remote
    command, so Match sessiontype exec blocks apply to the check as to the run.
    SSH configuration is trusted local input: OpenSSH may evaluate Match exec
    even while printing configuration with -G.
    """
    command = galera_host._command(argv)
    import stat
    import subprocess
    from . import connector, ssh_tunnel

    def local(argv):
        try:
            result = connector._run_bounded(
                argv, TRUST_COMMAND_TIMEOUT, env=ssh_tunnel.ssh_environment(),
                stdout_limit=1 << 20, stderr_limit=65536, kill_tree=True)
        except (OSError, subprocess.SubprocessError, connector.ConnectorError):
            raise ValueError('The effective SSH configuration or trusted keys could not be checked. Nothing was run.') from None
        return result

    binary = sftp.find_ssh()
    override_check = getattr(sftp, 'session_overrides_ok', None)
    if not callable(override_check):
        raise ValueError('SSH session overrides could not be checked. Run over SSH is unavailable; show commands instead.')
    # sftp.session_overrides_ok(binary, record) -> (ok, reason).
    checked = override_check(binary, record)
    if not (isinstance(checked, tuple) and len(checked) == 2 and checked[0] is True):
        reason = checked[1] if isinstance(checked, tuple) and len(checked) == 2 else None
        raise ValueError(reason if isinstance(reason, str) and reason else
                         'SSH configuration forks or changes the session. Use a direct SSH session or show commands.')
    options_for = _transport_function(sftp, 'ssh_options', ('host_key_alias', 'pin_known_hosts'))
    alias = _host_key_alias(record)
    options = options_for(record, has_secret=bool(record.get('secret_ref')), binary=binary,
                          host_key_alias=alias, pin_known_hosts=False)
    result = local([binary, '-G', '-T'] + options + ['-o', 'RequestTTY=no', '--', record['host'], command])
    if result.returncode:
        raise ValueError('The effective SSH configuration could not be checked. Nothing was run.')
    try:
        lines = result.stdout.decode('utf-8').splitlines()
    except UnicodeError:
        raise ValueError('The effective SSH configuration is not valid text. Nothing was run.') from None
    config = {}
    # Repeated identity/certificate paths are valid. The full output, including
    # those repeated entries, remains part of the review fingerprint.
    for line in lines:
        key, separator, value = line.partition(' ')
        if not separator or not key:
            raise ValueError('The effective SSH configuration is incomplete. Nothing was run.')
        config.setdefault(key, []).append(value.strip())

    def one(key, default=None):
        values = config.get(key)
        if values is None:
            return default
        if len(values) != 1:
            raise ValueError('The effective SSH configuration repeats %s. Nothing was run.' % key)
        return values[0]

    def check_keywords(read_one, pinned=True):
        for key in ('proxycommand', 'proxyjump', 'knownhostscommand', 'remotecommand'):
            if read_one(key, 'none') not in ('none', ''):
                raise ValueError('Run over SSH does not support %s. Use a direct SSH connection or show commands.' % key)
        if not pinned:
            # The run pins the keywords below on its command line, which wins
            # over the user's files; only the pinned read decides them.
            return
        # NoHostAuthenticationForLocalhost and its ProxyCommand variant switch
        # the host-key check off; the other keywords can replace or widen the
        # reviewed key lookup. The run pins its own file and alias, so the
        # effective values must keep the explicit verification intact.
        for key in ('canonicalizehostname', 'verifyhostkeydns', 'checkhostip',
                    'nohostauthenticationforlocalhost', 'nohostauthenticationforproxycommand'):
            if read_one(key, 'no') not in ('no', 'false'):
                raise ValueError('Run over SSH requires %s=no so its reviewed host key stays explicit.' % key)

    reported_alias = one('hostkeyalias')
    # OpenSSH lowercases the alias it prints; a host saved with capitals is
    # still the same reviewed lookup name.
    if reported_alias is None or reported_alias.lower() != alias.lower():
        raise ValueError('SSH hostkeyalias must equal %s. Nothing was run.' % alias)
    check_keywords(one, pinned=False)
    host, port, user = one('hostname'), one('port'), one('user')
    if (not host or host.lower() != record['host'].lower()
            or port != str(record.get('port') or 22)
            or not user or (record.get('user') and user != record['user'])):
        raise ValueError('The effective SSH host, user or port differs from the saved connection. Nothing was run.')
    # ssh_options explicitly fixes these protections; checking the effective
    # output makes a changed or incompatible SSH implementation fail closed.
    expected = {'stricthostkeychecking': ('true', 'yes'), 'updatehostkeys': ('false', 'no'),
                'permitlocalcommand': ('false', 'no'), 'controlmaster': ('false', 'no'),
                'requesttty': ('false', 'no')}
    for key, values in expected.items():
        if one(key) not in values:
            raise ValueError('SSH did not retain its %s protection. Nothing was run.' % key)

    paths = []
    for key in ('userknownhostsfile', 'globalknownhostsfile'):
        value = one(key)
        if not value:
            raise ValueError('SSH did not report its trusted-key files. Nothing was run.')
        if value != 'none':
            paths.extend(sftp._paths_of(value))
    paths = sorted(set(paths))
    if len(paths) > MAX_TRUST_FILES or record['_known_hosts'] not in paths:
        raise ValueError('SSH did not retain the workspace trusted-key file. Nothing was run.')

    # Inspect the actual pinned command configuration too. The unpinned read
    # above retains every ambient trust file for the hashed review snapshot;
    # the pinned run reads only the workspace file, audited below.
    pinned_options = options_for(record, has_secret=bool(record.get('secret_ref')), binary=binary,
                                host_key_alias=alias, pin_known_hosts=True)
    pinned = local([binary, '-G', '-T'] + pinned_options + ['-o', 'RequestTTY=no', '--', record['host'], command])
    if pinned.returncode:
        raise ValueError('The pinned SSH configuration could not be checked. Nothing was run.')
    try:
        pinned_config = {}
        for line in pinned.stdout.decode('utf-8').splitlines():
            key, separator, value = line.partition(' ')
            if not separator or not key:
                raise ValueError('The pinned SSH configuration is incomplete. Nothing was run.')
            pinned_config.setdefault(key, []).append(value.strip())

        def pinned_one(key, default=None):
            values = pinned_config.get(key)
            if values is None:
                return default
            if len(values) != 1:
                raise ValueError('The pinned SSH configuration repeats %s. Nothing was run.' % key)
            return values[0]

        check_keywords(pinned_one)
        # sftp.ssh_options pins UserKnownHostsFile to the workspace file and
        # GlobalKnownHostsFile to the null device (no global trust at all).
        empty = ('NUL',) if os.name == 'nt' else ('/dev/null',)
        for key in ('userknownhostsfile', 'globalknownhostsfile'):
            values = pinned_config.get(key, [])
            pinned_paths = sftp._paths_of(values[0]) if len(values) == 1 else None
            pinned_ok = pinned_paths == [record['_known_hosts']] or (
                key == 'globalknownhostsfile' and pinned_paths is not None
                and len(pinned_paths) == 1 and pinned_paths[0] in empty)
            if not pinned_ok:
                raise ValueError('SSH did not pin its trusted-key files to the reviewed workspace file. Nothing was run.')
        for key in ('hostkeyalias', 'hostname', 'port', 'user'):
            if pinned_config.get(key) != config.get(key):
                raise ValueError('The pinned SSH target differs from the reviewed connection. Nothing was run.')
        for key, values in expected.items():
            if len(pinned_config.get(key, [])) != 1 or pinned_config[key][0] not in values:
                raise ValueError('SSH did not retain its %s protection. Nothing was run.' % key)
    except UnicodeError:
        raise ValueError('The pinned SSH configuration is not valid text. Nothing was run.') from None

    def contents(path):
        sftp.quoted_path(path)
        if path in ('/dev/null', 'NUL', os.devnull):
            # A null-device trust file holds no keys (the runner pins
            # GlobalKnownHostsFile to it); treat it like an absent file.
            return None
        try:
            with open(path, 'rb') as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_size > 1 << 20:
                    raise ValueError('An SSH trusted-key file is not a bounded regular file. Nothing was run.')
                raw = stream.read((1 << 20) + 1)
                final = os.fstat(stream.fileno())
                if len(raw) > 1 << 20 or (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns) != (
                        final.st_dev, final.st_ino, final.st_size, final.st_mtime_ns):
                    raise ValueError('An SSH trusted-key file changed while it was read. Nothing was run.')
                return raw
        except FileNotFoundError:
            return None
        except OSError:
            raise ValueError('An SSH trusted-key file could not be read. Nothing was run.') from None

    keygen = os.path.join(os.path.dirname(binary), 'ssh-keygen.exe' if os.name == 'nt' else 'ssh-keygen')
    permitted = set(explicit['fingerprint'].split(', '))
    trusted_files = []
    for path in paths:
        raw = contents(path)
        trusted_files.append({'path': path, 'sha256': hashlib.sha256(raw).hexdigest() if raw is not None else None})
    # The pinned run reads only the workspace trust file and looks up only the
    # reviewed alias, so only that file's alias entries are audited. Ambient
    # files above are hashed into the review but cannot widen what SSH accepts.
    raw = contents(record['_known_hosts'])
    if raw is not None:
        # The alias is lower case: ssh-keygen -F hashes the name exactly as
        # given, so a mixed-case search would miss a hashed entry ssh accepts.
        found = local([keygen, '-F', alias, '-f', record['_known_hosts']])
        if found.returncode not in (0, 1):
            raise ValueError('A configured SSH trusted-key file could not be searched. Nothing was run.')
        if contents(record['_known_hosts']) != raw:
            raise ValueError('A configured SSH trusted-key file changed during review. Nothing was run.')
        try:
            for line in found.stdout.decode('ascii').splitlines():
                if not line or line.startswith('#'):
                    continue
                fields = line.split()
                if len(fields) < 3 or fields[0].startswith('@'):
                    raise ValueError('Run over SSH requires explicit host keys without certificate authorities or revoked-key entries.')
                blob = base64.b64decode(fields[2], validate=True)
                fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode('ascii').rstrip('=')
                if fingerprint not in permitted:
                    raise ValueError('The workspace trusted-key file holds an unreviewed key for this host. '
                                     'Reconcile the host keys before running this command.')
        except (UnicodeError, TypeError):
            raise ValueError('A configured SSH trusted-key entry could not be checked. Nothing was run.') from None
    return {'configuration_hash': _hash([result.stdout.decode('utf-8'), pinned.stdout.decode('utf-8')]),
            'binary': os.path.realpath(binary), 'trust_files': trusted_files,
            'host': host, 'port': int(port), 'user': user, 'fingerprint': explicit['fingerprint']}


def _access(profile_id, name, workspace, record=None):
    limits = []
    result = {'node': profile_id, 'profile_id': profile_id, 'name': name, 'ssh_connection_id': None,
              'sftp_state_dir': None, 'sudo': False, 'revision': 0,
              'ssh': 'none', 'ssh_reason': NO_SSH, 'limits': limits}
    if profile_id is None:
        limits.append(NO_DB)
    if record is None and profile_id:
        record = _record(workspace, profile_id)
        stored = workspace.store.galera_node_get(profile_id) if record is None else None
        if stored is not None:
            if _ssh_stale(stored):
                limits.append("Link it again: the SSH connection's host or port changed, so this node access "
                              "no longer reaches the machine it was saved for.")
            else:
                limits.append('Link it again: this node access belongs to an earlier topology or endpoint.')
    if record:
        for key in ('ssh_connection_id', 'sftp_state_dir', 'sudo', 'revision'):
            result[key] = record[key]
        if record['ssh_connection_id']:
            try:
                ssh = ssh_connections.get(workspace.store, record['ssh_connection_id'])
                result.update(ssh='linked', ssh_reason=None)
                try:
                    _host_keys(ssh)
                except ValueError:
                    result['ssh_reason'] = TRUST
            except ValueError:
                result.update(ssh='failed', ssh_reason='SSH connection removed')
    if result['ssh_reason']:
        limits.append(result['ssh_reason'])
    return result


def _save_node(payload, workspace):
    _fields(payload, {'connection', 'profile_id', 'ssh_connection_id', 'sftp_state_dir', 'sudo'})
    connection, active, members = _connection(payload, workspace)
    profile_id = _id(payload['profile_id'], 'profile_id')
    profile = next((p for p in members if p['id'] == profile_id), None)
    if profile is None:
        raise ValueError(NO_GROUP)
    previous = _record(workspace, profile_id)
    value = dict(previous or {})
    value.update(ssh_connection_id=payload['ssh_connection_id'], sftp_state_dir=payload['sftp_state_dir'],
                 sudo=payload['sudo'], bound=workspace.store._galera_profile_bound(profile))
    # The compare-and-save binding prevents a group/endpoint change during save.
    snapshot = _scope(members)

    def consent():
        _group, _profiles, current_members, _current = connection_groups.read_group_members(
            workspace.store, connection['group_name'], active['id'], active,
            active.get('group_generation'), read_name='Cluster')
        if _scope(current_members) != snapshot:
            raise ValueError(NO_GROUP)

    route = {key: profile.get(key) for key in ENDPOINT_FIELDS}
    route.update(profile_id=profile_id, group_name=connection['group_name'])
    safety = dbops.connection_safety(profile, route, store=workspace.store)
    audit = dbops.AuditTrail(workspace.store, ACCESS_OPERATION, 'ui', connection=route, safety=safety)
    access_fields = ('ssh_connection_id', 'sftp_state_dir', 'sudo')
    before = {key: (previous or {}).get(key, False if key == 'sudo' else None) for key in access_fields}
    requested = {key: value[key] for key in access_fields}
    # Local access changes are audited even when database writes are Read-only.
    # The pending record must be durable before saving an SSH link or sudo opt-in.
    consent()
    audit.attempt([], target={'node': profile_id, 'scope': 'local_metadata'},
                  verified={'before': before, 'requested': requested})
    try:
        record = _save_record(workspace, profile_id, value, consent, clear_stale=True)
    except BaseException as exc:
        audit.complete('error', outcome='error', message=str(exc))
        raise
    audit.complete('ok', outcome='saved', after={key: record[key] for key in access_fields})
    _connection({'connection': connection}, workspace)
    return {'schema': SCHEMA, 'node': _access(profile_id, profile.get('name') or profile_id, workspace, record)}


def _empty_node(profile, session, workspace):
    profile_id = profile['id']
    access = _access(profile_id, profile.get('name') or profile_id, workspace)
    record = _record(workspace, profile_id)
    install = copy.deepcopy((record or {}).get('install')) or recovery._installation({'kind': 'unknown'})
    provenance = copy.deepcopy((record or {}).get('install_provenance') or {})
    # An old SQL observation cannot prove effective overrides on a stopped host.
    for key in ('pc.ignore_sb', 'pc.ignore_quorum'):
        if provenance.get('config.' + key) == 'sql' and isinstance(install.get('config'), dict):
            install['config'][key] = None
    access.update(sql='failed', sql_reason='The database connection has not been read.', running=None,
                  running_source=None, source=None, state_uuid=None, seqno=None, safe_to_bootstrap=None,
                  cluster_status=None, local_state=None, recv_queue=None, gcomm_uuid=provenance.get('gcomm_uuid'),
                  last_proved_gcomm_uuid=provenance.get('gcomm_uuid'),
                  install=install, provenance=provenance, engine=install.get('engine'), product=install.get('product'),
                  grastate=None, gvwstate=None, pc_recovery=(install.get('config') or {}).get('pc.recovery'), gtid=None,
                  read_on=None, collected_at=session['collected_at'], file_problems=[], provider_bootstrap=False,
                  access={'sql': True, 'ssh': access['ssh'] == 'linked'})
    return access


def _save_sql_install(session, node, facts, workspace):
    record = _record(workspace, node['profile_id'])
    install = copy.deepcopy((record or {}).get('install')) or {'kind': 'unknown', 'config': {}}
    config = install.get('config') or {}
    install['config'] = config
    provider = facts.get('provider_facts') or {}
    # Unusable SQL paths clear earlier values, rather than falling back to a
    # stale installation that could authorize commands for another directory.
    problems = []
    for field, value in (('datadir', facts.get('datadir')),
                         ('state_dir', provider.get('base_dir') or facts.get('wsrep_data_home_dir'))):
        try:
            install[field] = recovery._path(value, field)
        except ValueError:
            install[field] = None
            problems.append('The SQL %s is not a safe absolute path. Read the installation facts again.' % field)
    prior_install = (record or {}).get('install') or {}
    prior_uuid = ((record or {}).get('install_provenance') or {}).get('gcomm_uuid')
    if (record and (any(install.get(key) != prior_install.get(key) for key in ('datadir', 'state_dir'))
                   or any(key in prior_install and prior_install[key] != facts.get(key)
                          for key in ('engine', 'product'))
                   or prior_uuid and recovery._fixed_uuid(prior_uuid) != recovery._fixed_uuid(node['gcomm_uuid']))):
        install = {'kind': 'unknown', 'datadir': install['datadir'], 'state_dir': install['state_dir'], 'config': {}}
        config = install['config']
        problems.append('This node\'s installation changed. Record its service, operating-system user and startup facts again.')
    for key in _GALERA_INSTALL_IDENTITY_FIELDS:
        if facts.get(key) is not None:
            install[key] = facts[key]
        else:
            install.pop(key, None)
    for key in ('pc.ignore_sb', 'pc.ignore_quorum', 'pc.recovery'):
        config[key] = provider.get(key)
    install = _galera_installation(install)
    provenance = copy.deepcopy((record or {}).get('install_provenance') or {})
    provenance.update({'datadir': 'sql', 'state_dir': 'sql', 'config.pc.ignore_sb': 'sql',
                       'config.pc.ignore_quorum': 'sql', 'config.pc.recovery': 'sql',
                       'at': _now(), 'gcomm_uuid': node['gcomm_uuid']})
    provenance['sql_at'] = provenance['at']
    for key in _GALERA_INSTALL_IDENTITY_FIELDS:
        if key in install:
            provenance[key] = 'sql'
        else:
            provenance.pop(key, None)
    value = dict(record or {})
    value.update(install=install, install_provenance=provenance,
                 bound=workspace.store._galera_profile_bound(workspace.store.get('profile', node['profile_id'])))
    # Date the last SQL observation, including unchanged facts. A later read
    # replaces prior reviews through the same record revision as any edit.
    old_provenance = dict((record or {}).get('install_provenance') or {})
    changed = install != (record or {}).get('install') or provenance != old_provenance
    _guard(session, workspace)
    if changed and not _ssh_stale(workspace.store.galera_node_get(node['profile_id'])):
        record = _save_record(workspace, node['profile_id'], value, lambda: _guard(session, workspace))
    node.update(install=install, provenance=(record or {}).get('install_provenance', provenance),
                revision=(record or {}).get('revision', 0), pc_recovery=provider.get('pc.recovery'))
    node['limits'].extend(problems)


def _file_error(path, exc):
    reason = getattr(exc, 'reason', 'io')
    if reason == 'permission':
        return ('The SSH user cannot read %s (permission denied). Add it to the group that owns the data '
                'directory, often mysql, then read again.' % path)
    return '%s could not be read (%s).' % (path, reason if reason in
        ('missing', 'not_regular', 'too_large', 'changed', 'io') else 'io')


def _read_files(session, node, workspace, require=False, database_password=None):
    """One login reads both files; no sudo fallback and no host probes."""
    record = _node_record(session, node, workspace)
    if not record or not record.get('ssh_connection_id'):
        if require:
            raise ValueError(NO_SSH)
        return {'grastate': None, 'gvwstate': None, 'missing_view': False, 'problems': [NO_SSH]}
    path = recovery._path(record.get('sftp_state_dir') or (record.get('install') or {}).get('state_dir'),
                          'state_dir')
    if path is None:
        raise ValueError('Read this node\'s provider state directory before reading files over SSH.')
    ssh = ssh_connections.get(workspace.store, record['ssh_connection_id'])
    _host_keys(ssh)
    secret = _secret(ssh)
    try:
        _node_record(session, node, workspace)
        if _hash(ssh_connections.get(workspace.store, record['ssh_connection_id'])) != _hash(ssh):
            raise ValueError('The SSH connection changed before its file read. Collect again.')
        result = {'grastate': None, 'gvwstate': None, 'missing_view': False, 'problems': [], 'read_on': path,
                  'ssh_record_hash': _hash(ssh)}
        spec = ssh_connections.session_spec(ssh)
        # Check now and again inside SFTP after options and authentication
        # preparation, immediately before the login process is created.
        _login_guard(session, workspace)
        open_sftp = _transport_function(sftp, 'SftpSession', ('host_key_alias', 'pin_known_hosts'))
        with open_sftp(secret=secret, before_login=lambda: _login_guard(session, workspace),
                       host_key_alias=_host_key_alias(ssh), pin_known_hosts=True, **spec) as remote:
            _node_record(session, node, workspace)
            try:
                resolved = remote.realpath(path)
                if not isinstance(resolved, str) or not resolved.startswith('/') or len(resolved) > 4096:
                    raise ValueError('The SSH provider directory did not resolve to an absolute path.')
                result['read_on'] = terminal_text(resolved)
            except sftp.SftpError as exc:
                raise ValueError(_file_error(path, exc)) from None
            for filename, parser, key in (('grastate.dat', recovery.parse_grastate, 'grastate'),
                                          ('gvwstate.dat', recovery.parse_gvwstate, 'gvwstate')):
                _node_record(session, node, workspace)
                full = path.rstrip('/') + '/' + filename
                try:
                    data = remote.read_small(full, limit=65536)
                    parsed = parser(data.decode('utf-8'))
                    if parsed.get('problems'):
                        result['problems'].extend('%s: %s' % (filename, problem) for problem in parsed['problems'])
                    else:
                        result[key] = parsed
                except sftp.SftpError as exc:
                    if key == 'gvwstate' and getattr(exc, 'reason', None) == 'missing':
                        result['missing_view'] = True
                    else:
                        result['problems'].append(_file_error(full, exc))
                except UnicodeError:
                    result['problems'].append('%s is not valid UTF-8 text.' % filename)
        _node_record(session, node, workspace)
        # File parsers have already typed the UUIDs, positions and booleans.
        # Only paths and diagnostics are display text requiring redaction.
        result['problems'] = _safe(result['problems'], secret, database_password)
        result['read_on'] = _safe(result.get('read_on'), secret, database_password)
        return result
    except (ValueError, sftp.SftpError) as exc:
        from . import ui
        # Preserve refusal types and sanitize before a worker retains the error.
        try:
            ui._reraise_redacted(exc, secret)
        except (ValueError, sftp.SftpError) as redacted:
            ui._reraise_redacted(redacted, database_password)


def _apply_files(node, files, preserve_recovered=False):
    previous = node.get('grastate')
    same_ssh = node.get('file_ssh_hash') == files.get('ssh_record_hash')
    if (files.get('ssh_record_hash') is not None and not same_ssh
            and node.get('source') in ('recovered', 'pasted')):
        # An edited SSH route can point at a different stopped instance whose
        # saved history matches. Its files cannot inherit the old attestation.
        node.update(running=None, running_source=None)
    node.update(grastate=files['grastate'], gvwstate=files['gvwstate'], file_problems=files['problems'],
                read_on=files.get('read_on'), file_ssh_hash=files.get('ssh_record_hash'),
                missing_view=files.get('missing_view', False), view_source='sftp')
    saved = node['grastate']
    if saved and not (preserve_recovered and node.get('running') is False
                      and same_ssh and saved['seqno'] == -1 and previous == saved
                      and node.get('source') in ('recovered', 'pasted')):
        node.update(state_uuid=saved['uuid'], seqno=saved['seqno'], safe_to_bootstrap=saved['safe_to_bootstrap'],
                    source='grastate', gtid=None)
    if not saved:
        node.update(state_uuid=None, seqno=None, safe_to_bootstrap=None, source=None, gtid=None)


def _evidence_nodes(session):
    return [{key: copy.deepcopy(node.get(key)) for key in recovery._EVIDENCE_FIELDS}
            for node in session['nodes'].values()]


def _evidence_hash(session):
    return _hash({'nodes': _evidence_nodes(session), 'inventory_complete': session['inventory_complete']})


def _rank(session):
    plan = recovery.rank(_evidence_nodes(session))
    if not session['inventory_complete']:
        plan.update(decision='refuse', recommended=None)
        plan['reasons'].insert(0, 'Confirm that the inventory includes every node of this cluster.')
    session['plan'] = plan
    return plan


def _changed(session):
    session.pop('restart_continuation', None)
    session['ack'] = None
    session['attempts'].clear()
    session['reviews'].clear()
    _rank(session)


def _restart_node_evidence(node):
    """Evidence and routing metadata that must stay fixed for an unstarted node."""
    return {key: copy.deepcopy(node.get(key)) for key in recovery._EVIDENCE_FIELDS +
            ('profile_id', 'revision', 'last_proved_gcomm_uuid', 'engine', 'product')}


def _restart_fixed_facts(node):
    """Identity, installation and links stay fixed even after a normal start."""
    facts = {key: copy.deepcopy(node.get(key)) for key in (
        'name', 'profile_id', 'last_proved_gcomm_uuid', 'engine', 'product',
        'install', 'pc_recovery', 'ssh_connection_id', 'sftp_state_dir', 'sudo',
        'state_uuid', 'gcomm_uuid')}
    # A normal restart advances the communication UUID's incarnation bytes,
    # while its fixed member identity and complete history UUID stay bound.
    for field in ('gcomm_uuid', 'last_proved_gcomm_uuid'):
        uuid = recovery._uuid(facts[field])
        if uuid is not None:
            facts[field] = recovery._fixed_uuid(uuid)
    return facts


def _reviewed_install(workspace, node):
    """The saved galera_node revision and installation hash of one node."""
    record = _record(workspace, node['profile_id']) or {}
    return {'revision': record.get('revision', 0), 'install_hash': _hash(record.get('install'))}


def _restart_started(session, node, reviewed):
    """Keep only normal-start authority after an attempted restart_all step.

    Call before marking the started node unknown. The public inventory keeps
    its actual observations; this private snapshot only reconstructs normal
    starts for the as-yet unstarted nodes. Other evidence changes discard it.
    `reviewed` holds every node's saved revision and installation hash, read
    after the run's final check and before the command was sent.
    """
    continuation = session.get('restart_continuation')
    if continuation is None:
        plan = _rank(session)
        if (plan['decision'] != 'restart_all' or not session['inventory_complete']
                or not isinstance(reviewed, dict) or set(reviewed) != set(session['nodes'])):
            return False
        continuation = {
            'plan': copy.deepcopy(plan), 'evidence_hash': _evidence_hash(session),
            'ack': session['ack'], 'inventory': tuple(session['nodes']),
            'fixed': {key: _restart_fixed_facts(value)
                      for key, value in session['nodes'].items()},
            'remaining': {key: _restart_node_evidence(value)
                          for key, value in session['nodes'].items()},
            # The saved installation each node was reviewed with. A later
            # remaining start refuses when a started node's record differs.
            'reviewed': copy.deepcopy(reviewed),
        }
        session['restart_continuation'] = continuation
    if node['node'] not in continuation['remaining']:
        # A later report/progress exception can revisit the same attempted
        # node. It must not discard the other nodes' start-only authority.
        return node['node'] in continuation['inventory']
    del continuation['remaining'][node['node']]
    session['attempts'].pop(node['node'], None)
    for token, review in list(session['reviews'].items()):
        if review['node'] == node['node']:
            del session['reviews'][token]
    return True


def _restart_context(session, node, workspace):
    """Validate outstanding nodes before using the start-only snapshot.

    Every run still recollects before sending. That fresh collection may
    observe earlier started nodes differently, but must preserve all evidence
    for every remaining node. Started nodes may advance position and status,
    but may not change identity, installation or quorum safeguards. Current
    SSH credentials and trust are bound independently by _authority and the
    original one-use review token.
    """
    continuation = session.get('restart_continuation')
    if continuation is None or node['node'] not in continuation['remaining']:
        return None
    valid = session['inventory_complete'] and tuple(session['nodes']) == continuation['inventory']
    advanced = {}
    if valid:
        for key in continuation['inventory']:
            current = session['nodes'][key]
            record = _node_record(session, current, workspace)
            if key in continuation['remaining']:
                unchanged = _restart_node_evidence(current) == continuation['remaining'][key]
            else:
                fixed = _restart_fixed_facts(current)
                # A failed SQL read is expected while pc.recovery waits for
                # the other members. Missing positions do not become facts;
                # a fresh answering node must prove its original identities.
                if current.get('sql') != 'read':
                    # Without a fresh SQL read the started node offers no new
                    # installation or engine facts, so only the reviewed
                    # snapshot can supply them. _node_record only compares the
                    # saved record with this fresh collection; compare the
                    # saved record with the reviewed one, so a record changed
                    # since the review refuses the remaining starts.
                    saved = {'revision': (record or {}).get('revision', 0),
                             'install_hash': _hash((record or {}).get('install'))}
                    if saved != continuation['reviewed'][key]:
                        _changed(session)
                        raise ValueError("%s's installation changed since the review. Nothing was run."
                                         % current['name'])
                    for field in ('state_uuid', 'gcomm_uuid'):
                        if fixed[field] is None:
                            fixed[field] = continuation['fixed'][key][field]
                    for field in ('engine', 'product', 'install', 'pc_recovery'):
                        fixed[field] = continuation['fixed'][key][field]
                else:
                    # A fresh SQL read re-dates the saved record (a new
                    # revision). When its facts equal the reviewed ones, that
                    # record becomes the reviewed baseline for later starts.
                    advanced[key] = {'revision': (record or {}).get('revision', 0),
                                     'install_hash': _hash((record or {}).get('install'))}
                unchanged = fixed == continuation['fixed'][key]
            if not unchanged:
                valid = False
                break
    if not valid:
        _changed(session)
        raise ValueError('The remaining restart evidence changed. Collect and review again. Nothing was run.')
    continuation['reviewed'].update(advanced)
    return continuation


def _public(session, workspace):
    plan = _rank(session)
    verdicts = {row['name']: row for row in plan['nodes']}
    shutdown_unknowns = [row for row in workspace.store.audit_records(status='unknown')
                         if row.get('operation') == OPERATION and _is_unacknowledged_shutdown_unknown(row)]
    nodes = []
    for key, node in session['nodes'].items():
        verdict = verdicts[node['name']]
        row = {field: copy.deepcopy(node.get(field)) for field in
               ('profile_id', 'name', 'sql', 'sql_reason', 'ssh', 'ssh_reason', 'limits',
                'running', 'running_source', 'ssh_connection_id', 'sftp_state_dir', 'sudo', 'revision')}
        if row['sql'] in _ANSWERED_UNPROVED:
            # The typed answered states drive the stopped-attestation refusal
            # inside the session; the 1.0 contract reports them as 'failed'.
            row['sql'] = 'failed'
        view = copy.deepcopy(node.get('gvwstate'))
        if view:
            view['view_id']['seq'] = str(view['view_id']['seq'])
        evidence = {field: copy.deepcopy(node.get(field)) for field in
                    ('source', 'state_uuid', 'safe_to_bootstrap', 'cluster_status', 'local_state',
                     'gcomm_uuid', 'read_on', 'collected_at')}
        evidence.update(seqno=str(node['seqno']) if node.get('seqno') is not None else None,
                        view=view, conf_id=str(node['conf_id']) if node.get('conf_id') is not None else None)
        # The 1.0 response keeps its installation shape. Persisted identity
        # facts are described in limits, with their age and source explicit.
        install = {k: copy.deepcopy(v) for k, v in node['install'].items()
                   if k not in _GALERA_INSTALL_IDENTITY_FIELDS}
        provenance = {k: copy.deepcopy(v) for k, v in node['provenance'].items()
                      if k not in _GALERA_INSTALL_IDENTITY_FIELDS + ('sql_at',)}
        if node.get('engine') and node.get('product'):
            identity = '%s / %s%s' % (node['engine'], node['product'],
                ' ' + node['install']['version'] if node['install'].get('version') else '')
            if node['provenance'].get('engine') == 'sql':
                source = ('from this SQL read at ' if node['sql'] == 'read' else 'from the last read at ')
                source += node['provenance'].get('sql_at', node['provenance']['at'])
            else:
                source = 'from user-provided installation facts'
            row['limits'].append('Installation: %s, %s.' % (identity, source))
        if any(_node_matches_audit_row(node, workspace, record) for record in shutdown_unknowns):
            row['limits'].append(SHUTDOWN_NODE_LIMIT)
        row.update(node=key, evidence=evidence, install=dict(install,
                   provenance=provenance), verdict=verdict['verdict'],
                   why=verdict['why'], needs=verdict['needs'] + list(node.get('file_problems') or []))
        nodes.append(row)
    return {'schema': SCHEMA, 'session': session['id'], 'expires_in': max(0, int(TTL - (time.monotonic() - session['born']))),
            'group_name': session['group'], 'collected_at': session['collected_at'],
            'mode': workspace.store.ui_preferences()['galera_host_commands'],
            'inventory_complete': session['inventory_complete'],
            'acknowledged': session['ack'] == _evidence_hash(session), 'nodes': nodes,
            'plan': {key: value for key, value in plan.items() if key != 'nodes'}}


def _collect_into(session, workspace, connection=None, preserve=False):
    """Publish a complete node table, or retain prior observations without authority."""
    try:
        nodes, components = _collect_nodes(session, workspace, connection, preserve)
        candidate = dict(session, nodes=nodes, components=components)
        plan = _rank(candidate)
    except BaseException:
        session['inventory_complete'] = False
        _changed(session)
        raise
    session.update(nodes=nodes, components=components, plan=plan)


def _collect_nodes(session, workspace, connection=None, preserve=False):
    """Collect sequential SQL/SFTP phases with bounded per-phase login budgets."""
    from . import ui
    from .live import connection_options
    members = _guard(session, workspace)
    old_nodes = session['nodes']
    nodes = OrderedDict((p['id'], _empty_node(p, session, workspace)) for p in members)
    active_conn = None
    request = {'connection': connection or session['connection']}
    # A connector context does not log in: the peer sampler performs the one
    # framed read and owns failures, including the active node being down.
    filled = ui._with_saved_password(request, workspace)
    options = connection_options(filled['connection'])
    options.update(query_timeout=galera_peers.QUERY_SECONDS, connect_timeout=galera_peers.QUERY_SECONDS)
    # Capture only credentials this collection actually retrieves, at its
    # existing peer lookup. No extra vault reads and no request-registry read.
    # A private store copy keeps concurrent requests' lookups unchanged.
    passwords, password_lock = [options.get('password')], threading.Lock()
    peer_store = copy.copy(workspace.store)

    def peer_credentials(connection):
        filled = workspace.store.connection_with_saved_password(connection)
        with password_lock:
            passwords.append(filled.get('password'))
        return filled

    peer_store.connection_with_saved_password = peer_credentials
    try:
        with ui._group_guarded_connection(options, request['connection'], workspace.store) as active_conn:
            peers = galera_peers.read_peers(peer_store, session['group'], session['active']['id'],
                session['active'], session['generation'], None, lambda: _guard(session, workspace),
                active_conn, recovery=True)
            # Credentials can occur inside hostile server text. Sanitize once
            # before retaining any evidence, rather than just when presenting
            # this response: later requests no longer own those passwords.
            peers = _safe_peers(peers, passwords)
    except (ValueError, sftp.SftpError) as exc:
        ui._reraise_redacted(exc, options.get('password'))
    # Only this collection's live advertisements contribute unsaved members.
    # The user must confirm inventory completeness after every collection.
    components = []
    proved_addresses = set()
    proved_uuids = set()
    for peer in peers['peers']:
        node = nodes.get(peer['profile_id'])
        if node is None:
            continue
        facts = peer.get('recovery') or {}
        if peer.get('outcome') in ('read', 'skipped_active') and recovery._uuid(peer.get('node_uuid')):
            metrics = peer.get('metrics') or {}
            node.update(sql='read', sql_reason=None, running=True, running_source='sql', source='sql',
                        state_uuid=metrics.get('local_state_uuid'), seqno=peer.get('last_committed'),
                        cluster_status=peer.get('cluster_status'), local_state=metrics.get('local_state_comment'),
                        recv_queue=metrics.get('local_recv_queue'),
                        gcomm_uuid=peer['node_uuid'], last_proved_gcomm_uuid=peer['node_uuid'],
                        conf_id=metrics.get('cluster_conf_id'), engine=facts.get('engine'), product=facts.get('product'),
                        provider_bootstrap=facts.get('provider_bootstrap') is True)
            try:
                _save_sql_install(session, node, dict(facts, version=peer.get('version')), workspace)
            except ValueError:
                # A bad member's facts cannot hide the rest of the inventory.
                # Consent failures still abort instead of becoming node data.
                _guard(session, workspace)
                node.update(sql='invalid_identity',
                            sql_reason='This server answered, but its install facts could not be used.',
                            source=None, state_uuid=None, seqno=None, safe_to_bootstrap=None,
                            install=recovery._installation({'kind': 'unknown'}), provenance={},
                            engine=None, product=None, pc_recovery=None)
            proved_uuids.add(recovery._fixed_uuid(node['gcomm_uuid']))
            if facts.get('address'):
                proved_addresses.add(facts['address'])
            components.extend(facts.get('component_members') or [])
        else:
            if peer.get('outcome') in ('refused', 'invalid_identity'):
                node.update(sql=peer['outcome'], running=True, running_source='sql')
            elif peer.get('outcome') in _ANSWERED_UNPROVED:
                # The server answered, so a generic 'failed' would wrongly
                # allow a stopped attestation over it. Keep the typed state.
                node['sql'] = peer['outcome']
            node['sql_reason'] = peer.get('message') or 'The database connection could not be read.'
            if peer.get('outcome') not in ('unproved', 'mismatch', 'not_galera', 'invalid_identity', 'refused'):
                node['sql_reason'] += (' Its position is unknown until it answers, '
                                       'or until you read its files over SSH.')
        previous = old_nodes.get(node['node'])
        if (previous and previous['revision'] == node['revision']
                and peer.get('outcome') in ('failed', 'no_password')):
            # Preserve an explicit stop across collection, never infer it from
            # a failed login. Even an unproved SQL answer discards old authority.
            if previous.get('running') is False and previous.get('running_source') == 'attested':
                node.update(running=False, running_source='attested')
            recovered = (node['running'] is False and previous.get('source') in ('recovered', 'pasted')
                         and (previous.get('grastate') or {}).get('seqno') == -1)
            if preserve or recovered:
                for key in ('grastate', 'gvwstate', 'state_uuid', 'seqno', 'safe_to_bootstrap', 'source', 'gtid',
                            'file_ssh_hash'):
                    node[key] = copy.deepcopy(previous.get(key))
            if preserve:
                for key in ('pc.ignore_sb', 'pc.ignore_quorum'):
                    if previous.get('still_off') and isinstance(node['install'].get('config'), dict):
                        node['install']['config'][key] = False
                node['still_off'] = previous.get('still_off', False)
    # A live member may name an unsaved node. Such entries stay unread and
    # cannot acquire SSH or SQL routes through addresses from a server.
    seen, unresolved = set(), []
    names = {node['name'] for node in nodes.values()}
    component_limit = False
    for component in components:
        uuid = recovery._uuid(component.get('uuid'))
        address = component.get('address')
        if (component.get('local') or uuid and recovery._fixed_uuid(uuid) in proved_uuids
                or address and address in proved_addresses):
            continue
        identity = uuid or address or component.get('name')
        if not identity or identity in seen:
            continue
        seen.add(identity)
        if len(unresolved) >= MAX_COMPONENT_MEMBERS:
            component_limit = True
            break
        unresolved.append(copy.deepcopy(component))
        key = 'member:' + hashlib.sha256(identity.encode('utf-8')).hexdigest()[:24]
        name = terminal_text(str(component.get('name') or address or uuid))[:128]
        if name in names:
            name += ' (no saved connection)'
        names.add(name)
        node = _empty_node({'id': None, 'name': name}, session, workspace)
        node.update(node=key, profile_id=None, sql='none', sql_reason=NO_DB,
                    gcomm_uuid=uuid, last_proved_gcomm_uuid=None,
                    access={'sql': False, 'ssh': False}, limits=[NO_DB, NO_SSH])
        nodes[key] = node
    if component_limit:
        nodes[session['active']['id']]['limits'].append(
            'The unsaved component member limit of 16 was reached. Extra members were omitted; verify the complete inventory.')
    candidates = [node for node in nodes.values() if node['profile_id'] and node['sql'] != 'read'
                  and node['ssh'] == 'linked']
    cancel, consent, secrets_context = read_cancel.current(), read_cancel.current_guard(), request_secrets.current()

    def read_one(node):
        with read_cancel.scope(cancel, consent), request_secrets.scope(secrets_context):
            try:
                return _read_files(session, node, workspace, database_password=options.get('password'))
            except (ValueError, sftp.SftpError) as exc:
                if isinstance(exc, connection_groups.ProfileReadError):
                    raise
                _guard(session, workspace)
                return {'grastate': None, 'gvwstate': None, 'missing_view': False,
                        'problems': [str(exc) if isinstance(exc, ValueError) else 'The SSH files could not be read.']}

    if candidates:
        pool = ThreadPoolExecutor(max_workers=4)
        try:
            futures = [(node, pool.submit(read_one, node)) for node in candidates[:MAX_SFTP]]
            deadline = time.monotonic() + SSH_COLLECT_TIMEOUT
            for node, future in futures:
                try:
                    files = future.result(timeout=max(deadline - time.monotonic(), 0))
                except FutureTimeout:
                    # A slow node is evidence too; the abandoned worker still
                    # finishes on its own read deadlines and is discarded.
                    files = {'grastate': None, 'gvwstate': None, 'missing_view': False,
                             'problems': ['The node did not answer its SSH file read within %d seconds.'
                                          % SSH_COLLECT_TIMEOUT]}
                _apply_files(node, files, preserve_recovered=True)
                if files['problems']:
                    node.update(ssh='failed', ssh_reason=' '.join(files['problems']))
        finally:
            # Never wait on a stuck worker here: its own deadlines bound it.
            pool.shutdown(wait=False)
        for node in candidates[MAX_SFTP:]:
            node['limits'].append('The SSH read limit of 15 nodes was reached. Read this node in another collection.')
            if node.get('source') in ('recovered', 'pasted'):
                # No fresh file comparison can preserve a recovered position.
                node.update(state_uuid=None, seqno=None, safe_to_bootstrap=None, source=None, gtid=None)
    _guard(session, workspace)
    return nodes, unresolved


def _collect(payload, workspace):
    from . import ui
    _fields(payload, {'connection'}, {'session'})
    connection, active, members = _connection(payload, workspace)
    registry = _registry(workspace)
    existing = _session(workspace, payload['session']) if 'session' in payload else None
    if existing and (active['id'] != existing['active']['id'] or _scope(members) != existing['scope']
                     or dbops.identity_endpoint(dbops.connection_identity(connection)) !=
                     dbops.identity_endpoint(dbops.connection_identity(existing['connection']))):
        raise ValueError('This recovery session belongs to another connection or topology.')

    def work():
        # The snapshot precedes single-flight: a change while queued refuses.
        connection_groups.read_group_members(workspace.store, connection['group_name'], active['id'], active,
                                             active['group_generation'], read_name='Cluster')
        session = existing
        if session is None:
            session = {'id': secrets.token_urlsafe(24), 'lock': threading.RLock(), 'busy': False,
                       'connection': {k: copy.deepcopy(v) for k, v in connection.items() if k != 'password'},
                       'active': copy.deepcopy(active), 'group': connection['group_name'],
                       'generation': active['group_generation'], 'scope': _scope(members),
                       'nodes': OrderedDict(), 'inventory_complete': False, 'ack': None,
                       'attempts': {}, 'reviews': {}, 'components': []}
        with session['lock']:
            if session['busy']:
                raise ValueError('A command is running in this recovery session.')
            # A reused session belongs to this request's safety choice. Never
            # retain a prior read-write choice after a Read-only collection.
            session['connection'] = {k: copy.deepcopy(v) for k, v in connection.items() if k != 'password'}
            session.update(born=time.monotonic(), window=ExpiryWindow(TTL), collected_at=_now())
            _collect_into(session, workspace, connection=connection)
            session['inventory_complete'] = False
            _changed(session)
            result = _public(session, workspace)
        with registry.lock:
            registry.prune()
            registry.sessions[session['id']] = session
        return result
    return ui._single_flight_read(PREFIX + 'collect', payload, workspace, work)


def _install_evidence(session, node, facts, workspace):
    if not node['profile_id']:
        raise ValueError('Save a database connection in this topology before recording its installation.')
    if not isinstance(facts, dict):
        raise ValueError('Enter the installation facts for this node.')
    record = _node_record(session, node, workspace)
    ssh_stale = _ssh_stale(workspace.store.galera_node_get(node['profile_id']))
    if record is None and ssh_stale:
        previous = node.get('install') or {}
        previous_provenance = node.get('provenance') or {}
    else:
        previous = (record or {}).get('install') or {}
        previous_provenance = (record or {}).get('install_provenance') or {}
    if previous_provenance.get('engine') == 'sql':
        for key in _GALERA_INSTALL_IDENTITY_FIELDS:
            if key in facts and facts[key] != previous.get(key):
                raise ValueError('The installation identity differs from the last SQL read. Read this node again.')
    # Validate after merging so omitted fields keep their values, rather
    # than receiving the validator's defaults. Config facts merge per setting.
    merged = copy.deepcopy(previous)
    for key, value in facts.items():
        if key == 'config' and isinstance(value, dict):
            config = dict(merged.get('config') or {})
            config.update(copy.deepcopy(value))
            merged['config'] = config
        else:
            merged[key] = copy.deepcopy(value)
    install = _galera_installation(merged)
    value = dict(record or {})
    provenance = dict(previous_provenance)
    provenance.update({key: 'user' for key in facts if key != 'config'})
    if 'config' in facts:
        if facts['config'] is None:
            provenance = {key: source for key, source in provenance.items() if not key.startswith('config.')}
            provenance['config'] = 'user'
        else:
            provenance.update({'config.' + key: 'user' for key in facts['config']})
    for key in _GALERA_INSTALL_IDENTITY_FIELDS:
        if key in previous and install.get(key) == previous[key] and key in previous_provenance:
            provenance[key] = previous_provenance[key]
    if previous_provenance.get('engine') == 'sql':
        provenance['sql_at'] = previous_provenance.get('sql_at', previous_provenance['at'])
    provenance.update(at=_now(), gcomm_uuid=node.get('last_proved_gcomm_uuid'))
    value.update(install=install, install_provenance=provenance,
                 bound=workspace.store._galera_profile_bound(workspace.store.get('profile', node['profile_id'])))
    if ssh_stale or _ssh_stale(workspace.store.galera_node_get(node['profile_id'])):
        # The entered facts stay in this session: a save would replace the
        # stale record with a fresh binding and relink the edited SSH target.
        record = {'revision': node['revision']}
    else:
        record = _save_record(workspace, node['profile_id'], value, lambda: _guard(session, workspace))
    node.update(install=install, provenance=provenance, revision=record['revision'],
                engine=install.get('engine'), product=install.get('product'),
                pc_recovery=(install.get('config') or {}).get('pc.recovery'))
    # A position collected from a different installation is no longer usable.
    node.update(grastate=None, gvwstate=None, source=None, state_uuid=None, seqno=None,
                safe_to_bootstrap=None, gtid=None, still_off=False)


def _attempt(session, node, row, create=False):
    entry = session['attempts'].get(node['node'])
    binding = {'node': node['node'], 'install_hash': _hash(node['install']), 'argv': row['argv']}
    if entry and (not entry['window'].valid() or entry['binding'] != binding or entry.get('used')):
        entry = None
    if entry is None and create:
        nonce = secrets.token_urlsafe(16)
        entry = {'id': nonce, 'binding': copy.deepcopy(binding), 'window': ExpiryWindow(ATTEMPT_TTL), 'used': False}
        session['attempts'][node['node']] = entry
    if entry is None:
        raise ValueError('This recovery attempt is missing, expired or used. Show the command again.')
    return entry


def _evidence(payload, workspace):
    _fields(payload, {'session', 'node', 'kind'}, {'text', 'facts'})
    kind = payload['kind']
    pastes = {'grastate_paste', 'gvwstate_paste', 'recovery_paste'}
    kinds = pastes | {'stopped', 'install', 'still_off', 'inventory_complete', 'ack', 'outcome_unknown'}
    if not isinstance(kind, str) or kind not in kinds:
        raise ValueError('Unknown recovery evidence kind.')
    extra = {'text'} if kind in pastes else {'facts'} if kind == 'install' else set()
    if set(payload) != {'session', 'node', 'kind'} | extra:
        raise ValueError('Send only the text or installation facts required for this evidence kind.')
    session = _session(workspace, payload['session'])
    with session['lock']:
        if session['busy']:
            raise ValueError('A command is running in this recovery session.')
        node = _node(session, payload['node'])
        _node_record(session, node, workspace)
        if kind == 'outcome_unknown':
            _acknowledge_unknown(session, node, workspace)
            return _public(session, workspace)
        if kind == 'ack':
            if not session['inventory_complete'] or not _rank(session).get('requires_ack'):
                raise ValueError('Collect a complete recovery plan before acknowledging it.')
            session['ack'] = _evidence_hash(session)
            return _public(session, workspace)
        if kind in ('grastate_paste', 'gvwstate_paste'):
            parsed = (recovery.parse_grastate if kind == 'grastate_paste' else recovery.parse_gvwstate)(payload['text'])
            if parsed['problems']:
                raise ValueError(' '.join(parsed['problems']))
            if kind == 'grastate_paste':
                node.update(grastate=parsed, state_uuid=parsed['uuid'], seqno=parsed['seqno'],
                            safe_to_bootstrap=parsed['safe_to_bootstrap'], source='grastate', gtid=None, read_on=None)
            else:
                node['gvwstate'] = parsed
                node['view_source'] = 'pasted'
        elif kind == 'recovery_paste':
            row = _command_row(session, node, 'recover', workspace)
            attempt = _attempt(session, node, row)
            body, exit_code = recovery.parse_envelope(payload['text'], attempt['id'])
            attempt['used'] = True
            _discard_position(session, node)
            program = row['argv'][3] if row['argv'][0] == 'sudo' else row['argv'][0]
            parsed = recovery.parse_recovered_position(body, {'id': attempt['id'], 'program': program,
                                                             'complete': True, 'exit_code': exit_code})
            if parsed['uuid'] is None or parsed['seqno'] is None:
                raise ValueError('The completed recovery attempt did not prove a position. Show a new command and try again.')
            node.update(state_uuid=parsed['uuid'], seqno=parsed['seqno'], gtid=parsed['gtid'], source='pasted',
                        safe_to_bootstrap=(node.get('grastate') or {}).get('safe_to_bootstrap'))
        elif kind == 'stopped':
            if node['sql'] in ('read', 'refused', 'invalid_identity') + _ANSWERED_UNPROVED:
                raise ValueError('This node answered over SQL. Stop it and collect again before marking it stopped.')
            node.update(running=False, running_source='attested', cluster_status=None, local_state=None)
        elif kind == 'still_off':
            if node['running'] is not False:
                raise ValueError('Mark this node stopped before confirming its quorum overrides remain OFF.')
            node['install'].setdefault('config', {})
            if node['install']['config'] is None:
                node['install']['config'] = {}
            node['install']['config'].update({'pc.ignore_sb': False, 'pc.ignore_quorum': False})
            node['still_off'] = True
        elif kind == 'install':
            _install_evidence(session, node, payload['facts'], workspace)
        elif kind == 'inventory_complete':
            session['inventory_complete'] = True
        if kind in pastes:
            node['collected_at'] = _now()
        _changed(session)
        return _public(session, workspace)


def _command_rows(session, node, workspace):
    record = _node_record(session, node, workspace)
    plan = _rank(session)
    if (node.get('engine'), node.get('product')) not in (('mariadb', 'galera'), ('mysql', 'pxc')):
        reason = ('Recovery commands are not supported for Galera Cluster for MySQL: its packaging and systemd '
                  'bootstrap helpers have not been verified in a live recovery lab.'
                  if (node.get('engine'), node.get('product')) == ('mysql', 'galera') else
                  'Read this node over SQL or enter its engine and product in the installation facts.')
        return [{'id': 'need-engine', 'purpose': reason,
                 'command': None, 'argv': None, 'runnable': False,
                 'runnable_reason': reason,
                 'writes': False, 'privileged': False, 'sql': False, 'runs_on': node['name'],
                 'needs': reason}]
    ranked = next(row for row in plan['nodes'] if row['name'] == node['name'])
    # The pure planner reranks its snapshot, so withhold that snapshot while
    # the user's inventory statement is absent.
    target = ranked if session['inventory_complete'] else {key: node.get(key) for key in recovery._EVIDENCE_FIELDS}
    ssh_user = None
    if (record or {}).get('ssh_connection_id'):
        try:
            ssh_user = ssh_connections.get(workspace.store, record['ssh_connection_id']).get('user') or None
        except ValueError:
            pass  # A missing linked account cannot authorize unprivileged recovery.
    command_access = {'ssh_user': ssh_user, 'sudo': (record or {}).get('sudo', False),
                      'provider_bootstrap': node.get('provider_bootstrap') is True}
    rows = recovery.commands(target, node['engine'], node['product'], node['install'], **command_access)
    continuation = _restart_context(session, node, workspace)
    if continuation is not None:
        remaining = next(row for row in continuation['plan']['nodes'] if row['name'] == node['name'])
        start_rows = recovery.commands(remaining, node['engine'], node['product'], node['install'], **command_access)
        # Only a normal start may use the pre-start snapshot. Bootstrap and
        # recovery rows always use the current truthful inventory above.
        rows = [row for row in rows if row['id'] != 'start']
        rows.extend(row for row in start_rows if row['id'] == 'start')
    result = []
    for original in rows:
        row = copy.deepcopy(original)
        if row.get('requires_ack') and session['ack'] != _evidence_hash(session):
            # Do not hand out an executable bootstrap string before the ack.
            row.update(command=None, argv=None, runnable=False,
                       runnable_reason='Acknowledge the shared cluster history before showing this command.')
        if row.get('requires') or row.get('after'):
            row.update(runnable=False, runnable_reason='Verify this conditional transition manually before running it.')
        result.append(row)
    return result


def _command_row(session, node, row_id, workspace):
    _id(row_id, 'row_id')
    row = next((row for row in _command_rows(session, node, workspace) if row['id'] == row_id), None)
    if row is None:
        raise ValueError('This command is no longer in the recovery plan. Nothing was run.')
    return row


def _commands(payload, workspace):
    _fields(payload, {'session', 'node'})
    session = _session(workspace, payload['session'])
    with session['lock']:
        node = _node(session, payload['node'])
        rows = _command_rows(session, node, workspace)
        for row in rows:
            if row['id'] == 'recover' and row.get('argv'):
                attempt = _attempt(session, node, row, create=True)
                row.update(attempt_id=attempt['id'], paste_envelope=recovery.paste_envelope(attempt['id'], row['argv']))
        return {'schema': SCHEMA, 'session': session['id'], 'node': node['node'], 'commands': rows}


def _audit(session, node, workspace, ssh=None):
    profile = workspace.store.get('profile', node['profile_id']) if node['profile_id'] else None
    route = {key: profile.get(key) for key in ENDPOINT_FIELDS} if profile else {}
    route.update(profile_id=node['profile_id'], group_name=session['group'])
    if session['connection'].get('read_only') is True:
        route['read_only'] = True
    safety = dbops.connection_safety(profile, route, store=workspace.store)
    active = workspace.store.get('profile', session['active']['id'])
    active_safety = dbops.connection_safety(active, session['connection'], store=workspace.store,
                                           target_profile=profile)
    # The request cannot lower either saved member's policy. Group type is
    # already the strictest current member type through connection_safety.
    safety['type'] = connection_groups.strictest_type((safety['type'], active_safety['type']))
    safety['read_only'] = safety['read_only'] or active_safety['read_only']
    if ssh:
        route.update(ssh_host=ssh['host'], ssh_user=ssh.get('user'), ssh_port=ssh.get('port'))
    decision = dbops.decide('risky', safety['type'], safety['read_only'])
    audit = dbops.AuditTrail(workspace.store, OPERATION, 'ui', connection=route, safety=safety, policy=decision)
    audit.server(node.get('engine'), None)
    return audit, decision


def _authority(session, node, row_id, workspace):
    """Rebuild all authority from saved records; never accept reviewed argv."""
    record = _node_record(session, node, workspace)
    audit, policy = _audit(session, node, workspace)
    if policy['action'] == 'refuse':
        message = 'This database connection is Read-only. Nothing was run.'
        audit.outcome([], 'refused', outcome='read_only', message=message, target={'node': node['node']})
        raise ValueError(message)
    if workspace.store.ui_preferences()['galera_host_commands'] != 'ssh_after_review':
        raise ValueError('Host commands are set to Show commands. Nothing was run.')
    row = _command_row(session, node, row_id, workspace)
    if not row.get('runnable') or not row.get('writes') or recovery.argv_problem(row.get('argv')):
        raise ValueError((row.get('runnable_reason') or 'This command cannot run over SSH.') + ' Nothing was run.')
    if not record or not record.get('ssh_connection_id'):
        raise ValueError(NO_SSH)
    ssh = ssh_connections.get(workspace.store, record['ssh_connection_id'])
    trust = _host_keys(ssh)
    trust['transport'] = _transport_trust(ssh, trust, row['argv'])
    # Finish trust-file I/O before rereading mutable local authority.
    latest_keys = _host_keys(ssh)
    _login_guard(session, workspace)
    # Trust inspection can run local SSH tools. Everything that can revoke
    # authority must be read again after that potentially slow work.
    latest_record = _node_record(session, node, workspace)
    latest_ssh = ssh_connections.get(workspace.store, record['ssh_connection_id'])
    if (latest_record != record or _hash(latest_ssh) != _hash(ssh)
            or latest_keys != {key: value for key, value in trust.items() if key != 'transport'}):
        raise ValueError('The connection, node access or host trust changed. Review again. Nothing was run.')
    if workspace.store.ui_preferences()['galera_host_commands'] != 'ssh_after_review':
        raise ValueError('Host commands are set to Show commands. Nothing was run.')
    _login_guard(session, workspace)
    if not recovery._uuid(node.get('last_proved_gcomm_uuid')):
        raise ValueError('Read this node over SQL to prove its communication UUID before running commands. Nothing was run.')
    attempt_id = None
    if row_id == 'recover':
        attempt_id = _attempt(session, node, row, create=True)['id']
    audit, policy = _audit(session, node, workspace, ssh)
    if policy['action'] == 'refuse':
        message = 'This database connection is Read-only. Nothing was run.'
        audit.outcome([], 'refused', outcome='read_only', message=message, target={'node': node['node']})
        raise ValueError(message)
    profile = workspace.store.get('profile', node['profile_id'])
    route = {key: profile.get(key) for key in ENDPOINT_FIELDS}
    route.update(profile_id=profile['id'], group_name=session['group'])
    identity = {'profile_id': node['profile_id'], 'database': dbops.connection_identity(route, audit.safety),
                'ssh_fingerprint': ssh_connections._fingerprint(ssh), 'session': session['id'],
                'requesting_connection': dbops.identity_endpoint(dbops.connection_identity(session['connection']))}
    details = {'argv': row['argv'], 'sudo': record['sudo'], 'ssh_id': ssh['id'],
               'ssh_record_hash': _hash(ssh), 'host_key_fingerprint': trust['fingerprint'],
               'known_hosts_hash': trust['file_hash'], 'ssh_known_hosts_path': trust['path'],
               'transport': trust['transport'],
               'group': session['group'], 'group_generation': session['generation'],
               'galera_node_revision': record['revision'], 'install_hash': _hash(node['install']),
               'evidence_hash': _evidence_hash(session), 'plan_decision': session['plan']['decision'],
               'recommended': session['plan'].get('recommended'), 'ack': session['ack'],
               'node': node['node'], 'row_id': row_id, 'attempt_id': attempt_id}
    continuation = _restart_context(session, node, workspace) if row_id == 'start' else None
    if continuation is not None:
        details.update(evidence_hash=continuation['evidence_hash'], plan_decision='restart_all',
                       recommended=continuation['plan'].get('recommended'), ack=continuation['ack'])
    return row, ssh, trust, identity, details, audit


def _is_unacknowledged_shutdown_unknown(row):
    if row.get('status') != 'unknown':
        return False
    after = row.get('after')
    if not isinstance(after, dict):
        return False
    return (after.get('interrupted_by_shutdown') is True
            and after.get('acknowledged_outcome_unknown') is not True)


def _node_matches_audit_row(node, workspace, row):
    if row.get('operation') != OPERATION:
        return False
    target = row.get('target') or {}
    claim = _hash(_run_key(workspace, node))
    identity = recovery._uuid(node.get('last_proved_gcomm_uuid'))
    recorded = recovery._uuid(target.get('gcomm_uuid'))
    same_host = identity and recorded and recovery._fixed_uuid(identity) == recovery._fixed_uuid(recorded)
    return bool(target.get('node') == node['node'] or same_host or target.get('host_claim') == claim)


def _pending_rows(node, workspace, connection=None):
    if connection is None:
        rows = (list(workspace.store.audit_records(status='pending')) +
                list(workspace.store.audit_records(status='unknown')))
    else:
        rows = ({'id': key, 'attempted_at': attempted_at, 'finished_at': finished_at, 'status': status,
                 'operation': operation, 'target': json.loads(target or '{}'),
                 'after': json.loads(after) if after else None}
                for key, attempted_at, finished_at, status, operation, target, after in connection.execute(
                    'SELECT id, attempted_at, finished_at, status, operation, target, after FROM audit '
                    'WHERE status IN (?, ?) AND operation = ?',
                    ('pending', 'unknown', OPERATION)))
    for row in rows:
        if row.get('status') != 'pending' and not _is_unacknowledged_shutdown_unknown(row):
            continue
        if _node_matches_audit_row(node, workspace, row):
            yield row


def _remote_pending(node, workspace, connection=None):
    """A Remote management action still pending on this node (directly, as a
    member of a rolling restart or bootstrap, or by its communication UUID)
    blocks a recovery run too: one host command at a time per node. Only the
    check is shared; Recovery advisor acknowledgement never clears these rows."""
    from . import remote_actions
    ssh_id = node.get('ssh_id') or node.get('ssh_connection_id')
    if not ssh_id:
        link = (workspace.store.remote_access_get(node['node']) if connection is None else
                workspace.store._remote_access_read(connection, node['node'])) or {}
        ssh_id = link.get('ssh_connection_id')
    if not ssh_id:
        if connection is None:
            saved_node = workspace.store.galera_node_effective(node['node']) or {}
        else:
            from .workspace_store import _galera_key
            saved_node = workspace.store._galera_node_read(connection, _galera_key(node['node']), node['node']) or {}
        ssh_id = saved_node.get('ssh_connection_id')
    for row in remote_actions._pending_rows(
            node['node'], ssh_id, None, workspace, connection=connection,
            gcomm_uuid=node.get('last_proved_gcomm_uuid')):
        if row.get('operation') == remote_actions.TRACE_OPERATION:
            raise ValueError(
                'A recording still holds this host. Wait for its recording lease to end; '
                'no acknowledgement is needed. Nothing was run.')
        if (row.get('operation') in (remote_actions.OPERATION, remote_actions.CLUSTER_OPERATION)
                and row.get('status', 'pending') == 'pending'):
            raise ValueError(
                'A Remote management action on this node has an unacknowledged pending host-command audit. '
                'Check its outcome, or acknowledge it in Remote management after its timeout, before another '
                'run. Nothing was run.')


def _pending(node, workspace, connection=None):
    rows = list(_pending_rows(node, workspace, connection))
    if not rows:
        _remote_pending(node, workspace, connection)
        return
    if any(row.get('status') == 'pending' for row in rows):
        raise ValueError('This node has a pending host-command audit. Check its outcome before another run. Nothing was run.')
    raise ValueError(
        'This node\'s last host command has an unknown outcome because myflames quit while it was running. '
        'Check this node before another run. Nothing was run.'
    )


def _acknowledge_unknown(session, node, workspace):
    """Explicitly resolve abandoned or shutdown-interrupted claims without asserting remote success.

    A live in-process run can never be released. Across processes, a still-pending
    claim allows acknowledgement only after the recorded spawn plus the runner's
    ceiling and a margin, under the same SQLite write lock used by claims. Without
    a spawn record, wait from creation plus the enforced preparation ceiling as well.
    A run already marked unknown by a clean workspace quit needs no wait, but still
    blocks new commands until the operator explicitly confirms checking the node.
    Preserve the command audit with an unknown outcome.
    """
    with _RUN_LOCK:
        if _run_key(workspace, node) in _RUNS:
            raise ValueError('A command is still running on this node. Cancel it and wait for its outcome.')
        connection = workspace.store._transaction()
        try:
            _guard(session, workspace)
            _node_record(session, node, workspace)
            rows = list(_pending_rows(node, workspace, connection))
            if not rows:
                raise ValueError('This node has no pending host-command audit to acknowledge.')
            now = datetime.datetime.now(datetime.timezone.utc)
            for row in rows:
                if row.get('status') == 'pending':
                    spawned_at = row['target'].get('spawned_at')
                    wait = RUN_TIMEOUT + PENDING_MARGIN
                    if spawned_at is None:
                        wait += PRE_SPAWN_TIMEOUT
                    try:
                        created = datetime.datetime.fromisoformat(row['attempted_at'].replace('Z', '+00:00'))
                        started = (created if spawned_at is None else
                                   datetime.datetime.fromisoformat(spawned_at.replace('Z', '+00:00')))
                        old_enough = (created.utcoffset() is not None and started.utcoffset() is not None
                                      and created <= started
                                      and (now - started).total_seconds() > wait)
                    except (TypeError, ValueError, AttributeError, OverflowError):
                        old_enough = False
                    if not old_enough:
                        origin = 'claim was created' if spawned_at is None else 'command started'
                        raise ValueError('Wait at least %s seconds after the %s before acknowledging an unknown outcome.'
                                         % (wait, origin))
                elif not _is_unacknowledged_shutdown_unknown(row):
                    raise ValueError('This node has no pending host-command audit to acknowledge.')
            pending_fields = dbops._finish_fields('unknown', outcome='unknown',
                message='The operator acknowledged that this abandoned host command has an unknown outcome. It may have run.',
                after={'acknowledged_outcome_unknown': True, 'session': session['id'], 'node': node['node']})
            for row in rows:
                if row.get('status') == 'pending':
                    connection.execute('UPDATE audit SET %s WHERE id = ? AND status = ?' %
                        ', '.join('%s = ?' % key for key in pending_fields),
                        list(pending_fields.values()) + [row['id'], 'pending'])
                else:
                    merged_after = dict(row.get('after') or {})
                    merged_after.update(acknowledged_outcome_unknown=True, acknowledged_at=_now(),
                                        session=session['id'], node=node['node'])
                    shutdown_fields = dbops._finish_fields('unknown', outcome='unknown',
                        message=('The operator acknowledged that this host command interrupted when '
                                 'myflames quit has an unknown outcome. It may have run.'),
                        after=merged_after)
                    connection.execute('UPDATE audit SET %s WHERE id = ? AND status = ?' %
                        ', '.join('%s = ?' % key for key in shutdown_fields),
                        list(shutdown_fields.values()) + [row['id'], 'unknown'])
            connection.execute('COMMIT')
        except BaseException:
            if connection.in_transaction:
                connection.execute('ROLLBACK')
            raise
        finally:
            connection.close()
    # Resolving the local claim supplies no position or stopped evidence.
    node.update(running=None, running_source=None, cluster_status=None, local_state=None,
                grastate=None, gvwstate=None, still_off=False)
    session['inventory_complete'] = False
    _discard_position(session, node)


def _claim_attempt(audit, session, node, workspace, statement, target, verified,
                   run_state=None, registry=None):
    """Claim the node and insert its pending audit under one SQLite write lock."""
    store = audit.store
    writer = copy.copy(store)

    def transaction():
        connection = store._transaction()  # BEGIN IMMEDIATE spans processes.
        try:
            _pending(node, workspace, connection)
            return connection
        except BaseException:
            if connection.in_transaction:
                connection.execute('ROLLBACK')
            connection.close()
            raise

    def insert(row):
        # The claim is an opaque server-derived identity, not display text.
        # Password redaction must not change it or permit a second claimant.
        # The node, SSH and gcomm ids the Remote management rules read keep
        # their stored form for the same reason.
        from . import remote_actions
        row = dict(row)
        clean_target = remote_actions._restore_claim_ids(json.loads(row['target']), target)
        clean_target['host_claim'] = _hash(_run_key(workspace, node))
        row['target'] = json.dumps(clean_target)
        if run_state is None:
            return type(store).audit_insert(writer, row)
        with run_state['lock']:
            if (registry is not None and registry.closed) or run_state['shutdown'].is_set():
                raise ValueError('The workspace is closing. Nothing was run.')
            row_id = type(store).audit_insert(writer, row)
            audit.id = row_id
            return row_id

    writer._transaction, writer.audit_insert = transaction, insert
    audit.store = writer
    try:
        return audit.attempt([statement], target=target, verified=verified)
    finally:
        # Refusals and completion are ordinary audit writes, not new claims.
        audit.store = store


def _record_spawn(audit):
    """Durably date the send boundary without replacing the claim identity.

    A backend can die during preparation or between spawn and this write.
    Without this timestamp acknowledgement must also allow the preparation
    ceiling from claim creation. The callback runs after Popen, so dating it
    here can only extend the minimum wait, never shorten the runner's ceiling.
    """
    connection = audit.store._transaction()
    try:
        row = connection.execute('SELECT target, attempted_at FROM audit WHERE id = ? AND status = ? AND operation = ?',
                                 (audit.id, 'pending', OPERATION)).fetchone()
        if row is None:
            raise ValueError('The pending host-command audit could not record when SSH started.')
        target = json.loads(row[0])
        target['spawned_at'] = _spawn_stamp(row[1])
        connection.execute('UPDATE audit SET target = ? WHERE id = ?', (json.dumps(target), audit.id))
        connection.execute('COMMIT')
    except BaseException:
        if connection.in_transaction:
            connection.execute('ROLLBACK')
        raise
    finally:
        connection.close()


def _review(payload, workspace):
    from . import ui
    _fields(payload, {'session', 'node', 'row_id'})
    session = _session(workspace, payload['session'])
    with session['lock']:
        if session['busy']:
            raise ValueError('A command is already running in this recovery session.')
        node = _node(session, payload['node'])
        _pending(node, workspace)
        row, ssh, trust, identity, details, audit = _authority(session, node, payload['row_id'], workspace)
        token = ui._review_tokens(workspace).issue(OPERATION, identity, details)
        progress_id = secrets.token_hex(16)
        session['reviews'][token] = {'node': node['node'], 'row_id': row['id'], 'progress_id': progress_id}
        if len(session['reviews']) > 256:
            oldest = next(iter(session['reviews']))
            del session['reviews'][oldest]
            ui._review_tokens(workspace).revoke(oldest)
        warnings = []
        warnings.append('If gvwstate.dat is missing at execution: ' + HOST_WARNING)
        if node.get('sftp_state_dir') and node['sftp_state_dir'] != node['install'].get('state_dir'):
            warnings.append('Read over SSH at %s (this node\'s files are at %s).' %
                            (node['sftp_state_dir'], node['install'].get('state_dir') or 'an unknown directory'))
        if (details['sudo'] and row['id'] == 'start' and len(row['argv']) == 7
                and row['argv'][:6] == ['sudo', '-n', '--', 'systemctl', 'start', '--no-block']):
            from . import remote_service
            sudoers = remote_service._sudoers_line(trust['transport']['user'], row['argv'][6])
            if sudoers:
                warnings.append('Requires passwordless sudo for systemctl start --no-block %s '
                                '(suggested sudoers: %s).' % (row['argv'][6], sudoers))
        return {'schema': SCHEMA, 'session': session['id'], 'node': node['node'], 'row_id': row['id'],
                'token': token, 'command': row['command'], 'argv': row['argv'],
                'ssh_target': '%s@%s:%s' % (trust['transport']['user'], ssh['host'], ssh.get('port') or 22),
                'host_key_fingerprint': trust['fingerprint'],
                'runs_as': 'as root through sudo -n' if details['sudo'] else 'Runs as %s' % trust['transport']['user'],
                'typed': node['name'], 'warnings': warnings, 'progress_id': progress_id}


def _secret(record):
    value = None
    if record.get('secret_ref'):
        if not ssh_connections._bound(record):
            raise ValueError('The saved SSH secret belongs to different connection details.')
        try:
            value = secret_store.get_secret(record['secret_ref'], record.get('secret_backend'))
        except Exception:
            raise ValueError('The saved SSH secret could not be read from the credential store.') from None
        if value is None:
            raise ValueError('The saved SSH secret is missing. Save it again or forget the saved secret.')
    request_secrets.capture(value)
    return value


def _discard_position(session, node):
    """An unsuccessful new recovery attempt cannot leave older authority."""
    node.update(state_uuid=None, seqno=None, safe_to_bootstrap=None, source=None, gtid=None)
    _changed(session)


def _check_stopped(session, node, workspace):
    """One consented SQL login checks an attested stop before recovery runs."""
    from .connector import ConnectorError, PartialReadError
    from .group_members import open_group_member
    if node.get('running') is not False or node.get('running_source') != 'attested':
        raise ValueError('Mark this node stopped before recovery. Nothing was run.')
    members = _guard(session, workspace)
    profile = next(member for member in members if member['id'] == node['profile_id'])
    if not profile.get('remember_password'):
        raise ValueError('Save this node\'s database password before checking that it is stopped. Nothing was run.')
    answered = False
    try:
        with open_group_member(workspace.store, session['group'], profile,
                lambda: _login_guard(session, workspace),
                {'query_timeout': galera_peers.QUERY_SECONDS, 'connect_timeout': galera_peers.QUERY_SECONDS},
                client_selection_hint={'engine': node.get('engine'), 'version': node['install'].get('version')}) as opened:
            conn, options = opened
            if options.get('password') is None:
                raise ValueError('Save this node\'s database password before checking that it is stopped. Nothing was run.')
            # A literal, read-only query also works outside a Primary component.
            try:
                conn.run('/*myflames:cluster*/ SELECT 1', extra_flags=['--skip-reconnect'],
                         retain_partial_stdout=True)
                answered = True
            except PartialReadError:
                # Interpret the typed refusal before a display redactor can
                # wrap it. A server refusal proves a responding server too.
                answered = True
            except ConnectorError as exc:
                # Classify before the group context redacts credential text;
                # a password can itself be the digits of an error number.
                answered = galera_peers._server_answered(exc)
    except ConnectorError as exc:
        # A server error proves a live mysqld even when it refuses the login.
        answered = galera_peers._server_answered(exc)
    _guard(session, workspace)
    if answered:
        node.update(running=True, running_source='sql', sql='read', sql_reason=None,
                    cluster_status=None, local_state=None)
        _discard_position(session, node)
        raise ValueError('%s is running now. Nothing was run.' % node['name'])


def _host_proof(session, node, workspace, row_id, database_password=None):
    files = _read_files(session, node, workspace, require=True, database_password=database_password)
    if files['problems'] or not files['grastate']:
        raise ValueError(' '.join(files['problems']) + ' Nothing was run.')
    saved = files['grastate']
    old = node.get('grastate')
    if old is None or any(saved.get(k) != old.get(k) for k in ('uuid', 'seqno', 'safe_to_bootstrap')):
        raise ValueError('grastate.dat changed since review. Collect again. Nothing was run.')
    proved = recovery._uuid(node.get('last_proved_gcomm_uuid'))
    view = files['gvwstate']
    if row_id != 'recover' and view != node.get('gvwstate'):
        raise ValueError('The saved Primary view changed after collection. Collect and review again. Nothing was run.')
    if view:
        if not proved or recovery._fixed_uuid(view['my_uuid']) != recovery._fixed_uuid(proved):
            raise ValueError('The SSH host does not match this node\'s last proved communication UUID: '
                             'either this is another host, or the node restarted without a saved view since that read. '
                             'Nothing was run.')
        return {'gcomm_uuid': proved, 'my_uuid': view['my_uuid'], 'read_on': files['read_on'], 'warning': None}
    if not files['missing_view']:
        raise ValueError('The SSH host identity could not be checked. Nothing was run.')
    if not proved or not node.get('grastate') or saved['uuid'] != node['grastate']['uuid']:
        raise ValueError('The saved history does not match the reviewed node. Nothing was run.')
    return {'gcomm_uuid': proved, 'my_uuid': None, 'read_on': files['read_on'], 'warning': HOST_WARNING}


def _run_key(workspace, node):
    uuid = recovery._uuid(node.get('last_proved_gcomm_uuid'))
    return os.path.abspath(str(workspace.store.path)), recovery._fixed_uuid(uuid) if uuid else node['node']


class _SpawnGuard:
    """Use the runner's final cancellation check as its pre-spawn guard.

    galera_host.run calls is_set once before authentication setup and again
    after building SSH options, immediately before Popen. Later calls only
    read the cancel event: a changed connection cannot redirect an in-flight
    command and must not interrupt its audit completion.
    """
    def __init__(self, event, check):
        self.event, self.check = event, check
        self.calls = 0
        self.failed_before_spawn = False

    def is_set(self):
        self.calls += 1
        if self.calls <= 2:
            try:
                self.check()
            except BaseException:
                self.failed_before_spawn = True
                raise
        return self.event.is_set()


def _run(payload, workspace):
    _fields(payload, {'session', 'node', 'row_id', 'token', 'typed'})
    session = _session(workspace, payload['session'])
    if session.get('busy'):
        raise ValueError('A command is already running in this recovery session. Nothing was run.')
    # Node lookup and claim use the inventory protected by this lock. A
    # concurrent collect must finish before either object is selected.
    with session['lock']:
        return _run_locked(payload, workspace, session)


def _run_locked(payload, workspace, session):
    from . import ui
    node = _node(session, payload['node'])
    key = _run_key(workspace, node)
    event = threading.Event()
    shutdown_event = threading.Event()
    registry = _registry(workspace)
    run_state = {
        'session': session['id'],
        'event': event,
        'shutdown': shutdown_event,
        'workspace': workspace,
        'thread': threading.current_thread(),
        'lock': threading.Lock(),
        'audit': None,
        'command': None,
        'may_spawn': False,
        'spawned': False,
        'ssh_exited': False,
        'shutdown_outcome': None,
        'node': node['node'],
    }
    with _RUN_LOCK:
        if registry.closed:
            raise ValueError('The workspace is closing. Nothing was run.')
        if key in _RUNS:
            raise ValueError('A command is already running on this node. Nothing was run.')
        _RUNS[key] = run_state
    audit, progress, spawned, boundary = None, None, False, None
    secret, database_password, reviewed_before = None, None, None
    try:
        if session['busy']:
            raise ValueError('A command is already running in this recovery session. Nothing was run.')
        session['busy'] = True
        try:
            _pending(node, workspace)
            row, ssh, trust, identity, details, audit = _authority(session, node, payload['row_id'], workspace)
            if not isinstance(payload['typed'], str) or payload['typed'] != node['name']:
                raise ValueError('Type the node name exactly before running this command. Nothing was run.')
            token = payload['token']
            consume = ui._review_tokens(workspace).consumer(token, OPERATION, identity, details)
            review = session['reviews'].get(token)
            if review is None or review['node'] != node['node'] or review['row_id'] != row['id']:
                raise ValueError('This review is no longer available. Nothing was run.')
            if row['id'] != 'recover':
                # Recollect before any bootstrap or start. Preserve only
                # explicit attestations and recovered positions whose
                # original saved-state files are unchanged.
                old_binding = copy.deepcopy(details)
                _collect_into(session, workspace, preserve=True)
                node = _node(session, payload['node'])
                # Nodes this continuation started are expected to answer now;
                # a failed or refused SQL login there must not block the
                # remaining starts. Every other node keeps the refusal.
                continuation = session.get('restart_continuation')
                started = set()
                if row['id'] == 'start' and continuation is not None and node['node'] in continuation['remaining']:
                    started = set(continuation['inventory']) - set(continuation['remaining'])
                answered = next((value for key, value in session['nodes'].items()
                                 if key not in started and value['sql'] in ('refused', 'invalid_identity')), None)
                if answered is not None:
                    _changed(session)
                    raise ValueError('%s is running now. Nothing was run.' % answered['name'])
                row, ssh, trust, identity, details, audit = _authority(session, node, payload['row_id'], workspace)
                if details != old_binding:
                    _changed(session)
                    raise ValueError('The recovery evidence, decision or command changed. Collect and review again. Nothing was run.')
                consume = ui._review_tokens(workspace).consumer(token, OPERATION, identity, details)
            else:
                _check_stopped(session, node, workspace)
            database_password = ui._with_saved_password(
                {'connection': session['connection']}, workspace)['connection'].get('password')
            proof = _host_proof(session, node, workspace, row['id'], database_password)
            secret = _secret(ssh)
            if secret and any(secret in part for part in row['argv']):
                raise ValueError('A saved secret cannot be part of a host command. Nothing was run.')
            audit.password = secret
            # Vault reads and file reads precede this final reconstruction.
            checked = _authority(session, node, row['id'], workspace)
            if checked[3] != identity or checked[4] != details:
                raise ValueError('The connection, policy or host trust changed. Review again. Nothing was run.')
            if registry.closed or shutdown_event.is_set():
                raise ValueError('The workspace is closing. Nothing was run.')
            if event.is_set():
                raise ValueError('Cancelled before SSH started. Nothing was run.')
            progress = ui._action_progress(workspace).start(review['progress_id'], 1, timeout=RUN_TIMEOUT)
            if progress is None:
                raise ValueError('This command progress ID was already used. Review again. Nothing was run.')
            progress.cancel = event
            progress.set('checking')
            target = {
                'node': node['node'],
                'gcomm_uuid': node.get('last_proved_gcomm_uuid'),
                'ssh_id': ssh['id'],
                'host_key_fingerprint': trust['fingerprint'],
            }
            with run_state['lock']:
                if registry.closed or shutdown_event.is_set():
                    raise ValueError('The workspace is closing. Nothing was run.')
                run_state['audit'] = audit
                run_state['command'] = row['command']
            preparation_started = time.monotonic()
            _claim_attempt(audit, session, node, workspace, row['command'], target,
                           {'host_proof': proof, 'evidence_hash': details['evidence_hash']},
                           run_state=run_state, registry=registry)
            def final_check():
                if registry.closed or shutdown_event.is_set():
                    raise ValueError('The workspace is closing. Nothing was run.')
                checked = _authority(session, node, row['id'], workspace)
                if checked[3] != identity or checked[4] != details:
                    raise ValueError('The connection, policy or host trust changed. Review again. Nothing was run.')
                # _authority prepares SSH options and inspects local trust.
                # Revalidate consent after that work, not only before it.
                _login_guard(session, workspace)
                _guard(session, workspace)
                if time.monotonic() - preparation_started > PRE_SPAWN_TIMEOUT:
                    raise ValueError('Host-command preparation timed out. Review again. Nothing was run.')

            final_check()
            if row['id'] == 'start' and session.get('restart_continuation') is None:
                # The saved records this checked review runs with. A restart
                # continuation binds them, not records read after the run.
                reviewed_before = {key: _reviewed_install(workspace, value)
                                   for key, value in session['nodes'].items()}
            run_host = _transport_function(galera_host, 'run', ('host_key_alias', 'on_spawn'))
            if registry.closed or shutdown_event.is_set():
                raise ValueError('The workspace is closing. Nothing was run.')
            # The only remote-command sink. The pending audit and one-use
            # token consumption must both succeed before this call.
            consume()
            progress.set('sending', ['sent'])
            boundary = _SpawnGuard(event, final_check)
            _login_guard(session, workspace)
            def on_spawn():
                nonlocal spawned
                with run_state['lock']:
                    spawned = True
                    run_state['spawned'] = True
                _record_spawn(audit)

            with run_state['lock']:
                if registry.closed or shutdown_event.is_set() or event.is_set() or audit.finished:
                    raise ValueError('The workspace is closing. Nothing was run.'
                                     if (registry.closed or shutdown_event.is_set())
                                     else 'Cancelled before SSH started. Nothing was run.')
                run_state['may_spawn'] = True
            result = run_host(row['argv'], ssh, secret, RUN_TIMEOUT, cancel=boundary, cap=1 << 20,
                              host_key_alias=_host_key_alias(ssh), on_spawn=on_spawn)
            ssh_cleanup_unconfirmed = (
                result.get('outcome') == 'unknown' and
                'cleanup could not be confirmed' in (result.get('reason') or '').lower()
            )
            with run_state['lock']:
                run_state['ssh_exited'] = not ssh_cleanup_unconfirmed
            if not spawned:
                raise ValueError(result.get('reason') or 'SSH did not start. Nothing was run.')
            if row['id'] == 'recover':
                session['attempts'][node['node']]['used'] = True
                _discard_position(session, node)
            # Interpret typed transport fields before redacting display
            # text. A password equal to an outcome cannot change control.
            outcome = result['outcome'] if result['outcome'] in ('ok', 'error', 'unknown') else 'unknown'
            parsed = None
            if (row['id'] == 'recover' and outcome == 'ok' and result['exit_code'] == 0
                    and not result.get('truncated')):
                program = row['argv'][3] if row['argv'][0] == 'sudo' else row['argv'][0]
                parsed = recovery.parse_recovered_position(galera_host.parse_text(result), {
                    'id': details['attempt_id'], 'program': program, 'complete': True, 'exit_code': 0})
                if parsed['uuid'] is not None and parsed['seqno'] is not None:
                    node.update(state_uuid=parsed['uuid'], seqno=parsed['seqno'], gtid=parsed['gtid'],
                                source='recovered', collected_at=_now(),
                                safe_to_bootstrap=(node.get('grastate') or {}).get('safe_to_bootstrap'))
                    _changed(session)
            if row['id'] != 'recover' or outcome == 'unknown':
                keep_starts = row['id'] == 'start' and _restart_started(session, node, reviewed_before)
                node.update(running=None, running_source=None, cluster_status=None, local_state=None)
                if not keep_starts:
                    _changed(session)
            # Sanitize before slicing so a secret split by the preview cap
            # cannot escape either the audit or the HTTP response.
            output = terminal_text(_safe(result.get('output') or '', secret, database_password))
            encoded_output = output.encode('utf-8')
            shutdown_interrupted = (
                outcome == 'unknown' and shutdown_event.is_set() and not ssh_cleanup_unconfirmed
            )
            reason = (SHUTDOWN_UNKNOWN_MESSAGE if shutdown_interrupted
                      else _safe(result.get('reason'), secret, database_password))
            result = dict(result, outcome=outcome, reason=reason,
                          output=encoded_output[:1 << 20].decode('utf-8', 'ignore'),
                          truncated=bool(result.get('truncated') or len(encoded_output) > 1 << 20))
            after = {'exit_code': result['exit_code'], 'output_sha256': hashlib.sha256(output.encode('utf-8')).hexdigest(),
                     'output_preview': output.encode('utf-8')[:4096].decode('utf-8', 'ignore'),
                     'parsed_position': dict(parsed, seqno=str(parsed['seqno']) if parsed['seqno'] is not None else None)
                     if parsed else None}
            if shutdown_interrupted:
                after.update(interrupted_by_shutdown=True, acknowledged_outcome_unknown=False,
                             shutdown_at=_now(), node=node['node'])
                # Persist immediately during quit so a restart reads the unknown state
                # even if local report building is interrupted.
                with run_state['lock']:
                    if not audit.finished:
                        audit.complete(outcome, outcome=outcome, message=reason, after=after)
            # Build the report before finishing the audit. If any local
            # result processing fails, the pending attempt is unknown.
            response = {'schema': SCHEMA, 'session': session['id'], 'node': node['node'], 'row_id': row['id'],
                        'status': outcome, 'outcome': outcome, 'message': result.get('reason'),
                        'audit_id': audit.id, 'progress_id': review['progress_id'],
                        'result': result, 'report': _public(session, workspace)}
            progress.set('finished', [{'ok': 'done', 'error': 'failed', 'unknown': 'unknown'}[outcome]], outcome)
            with run_state['lock']:
                if run_state.get('shutdown_outcome') == 'unknown':
                    # Shutdown already finalized this run as unknown while the
                    # report was being built. Never return HTTP 200 ok/error
                    # that disagrees with the persisted unknown audit.
                    raise RuntimeError(SHUTDOWN_UNKNOWN_MESSAGE)
                if not audit.finished and not (shutdown_event.is_set() and ssh_cleanup_unconfirmed):
                    audit.complete(outcome, outcome=outcome, message=result.get('reason'), after=after)
            return response
        except BaseException:
            if spawned:
                # Invalidate before releasing the session lock. Otherwise
                # a different-node request could use stale recovery
                # authority between this failure and the HTTP handler.
                if row['id'] == 'recover':
                    _discard_position(session, node)
                keep_starts = row['id'] == 'start' and _restart_started(session, node, reviewed_before)
                node.update(running=None, running_source=None, cluster_status=None, local_state=None)
                if not keep_starts:
                    _changed(session)
            raise
        finally:
            session['busy'] = False
    except BaseException as exc:
        with run_state['lock']:
            shutdown_unknown = run_state.get('shutdown_outcome') == 'unknown'
        uncertain = spawned or shutdown_unknown
        message = _safe(str(exc), secret, database_password)
        if uncertain:
            message = 'The host command outcome is unknown. It may have run. ' + message
        if audit is not None:
            with run_state['lock']:
                if not audit.finished:
                    if uncertain:
                        if shutdown_event.is_set() and run_state.get('ssh_exited'):
                            audit.complete('unknown', outcome='unknown', message=SHUTDOWN_UNKNOWN_MESSAGE,
                                           after={'interrupted_by_shutdown': True,
                                                  'acknowledged_outcome_unknown': False,
                                                  'shutdown_at': _now(), 'node': node['node']})
                        elif not shutdown_event.is_set():
                            audit.complete('unknown', outcome='unknown', message=message)
                    elif audit.pending:
                        audit.complete_unsent('refused', [row['command']], outcome='refused', message=message)
                    else:
                        audit.outcome([], 'refused', outcome='refused', message=message, target={'node': node['node']})
        if progress is not None:
            try:
                if uncertain:
                    progress.set('finished', ['unknown'], 'unknown')
                else:
                    progress.fail()
            except Exception:
                pass  # Progress failure must not replace the audited outcome.
        if isinstance(exc, Exception):
            if uncertain:
                raise RunOutcomeUnknown(message, audit.id if audit else None, review['progress_id']) from None
            raise ValueError(message) from None
        raise
    finally:
        with _RUN_LOCK:
            _RUNS.pop(key, None)


def shutdown(workspace=None, join_wait=SHUTDOWN_JOIN_SECONDS):
    """Stop running SSH recovery commands on clean quit and mark spawned runs unknown.

    Refuses new runs on *workspace*, cancels every active recovery runner, waits
    boundedly for SSH process cleanup and audit completion, and falls back to
    completing any still-pending spawned audit as unknown with
    ``interrupted_by_shutdown=True`` so a restart sees it immediately while
    still blocking another command on that node until the operator checks.
    """
    # Remote management actions share _RUNS (remote_actions, remote_cluster_actions) with
    # entries that hold only owner, profile_id, progress_id, event and kind. Quit marks them
    # 'quitting' and cancels them too; each run then finishes its own audit claim when
    # nothing was sent (refused) or the command is known finished. A command that already
    # started keeps its claim pending (C2): the app stopped watching, the host job may go on,
    # and only the time-limit wait or the operator's acknowledge ends it, as for a crash or
    # a recovery run whose SSH exit is unconfirmed.
    if workspace is not None:
        registry = _registry(workspace)
        store_path = os.path.abspath(str(workspace.store.path))
        with _RUN_LOCK:
            registry.closed = True
            runs = [run for run in _RUNS.values() if run.get('workspace') is workspace]
            shared = [(key, run) for key, run in _RUNS.items()
                      if 'shutdown' not in run and isinstance(key, tuple) and key and key[0] == store_path]
    else:
        with _RUN_LOCK:
            runs = [run for run in _RUNS.values() if 'shutdown' in run]
            shared = [(key, run) for key, run in _RUNS.items() if 'shutdown' not in run]
    for run in runs:
        run['shutdown'].set()
        run['event'].set()
    for _key, run in shared:
        event = run.get('event')
        if event is not None:
            # Mark before cancelling, so a run that sees its event set also sees why.
            run['quitting'] = True
            event.set()
    deadline = time.monotonic() + max(0.0, float(join_wait))
    current = threading.current_thread()
    for run in runs:
        thread = run.get('thread')
        if thread is not None and thread is not current and thread.is_alive():
            thread.join(max(0.0, deadline - time.monotonic()))
    while shared:
        with _RUN_LOCK:
            shared = [(key, run) for key, run in shared if _RUNS.get(key) is run]
        if not shared or time.monotonic() >= deadline:
            break
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
    for run in runs:
        with run['lock']:
            audit = run.get('audit')
            if audit is None or audit.id is None or audit.finished:
                continue
            thread = run.get('thread')
            if thread is current and not run.get('spawned'):
                continue
            may_have_run = bool(run.get('spawned') or run.get('may_spawn'))
            if may_have_run and not run.get('ssh_exited'):
                # The SSH client runs in its own session (sftp._ssh_process_options)
                # and may still be alive if its exit has not been confirmed. Leave
                # the audit row pending so a restart keeps the time-limit wait.
                continue
            connection = None
            try:
                if may_have_run:
                    target_status = 'unknown'
                    fields = dbops._finish_fields(
                        'unknown', outcome='unknown', message=SHUTDOWN_UNKNOWN_MESSAGE,
                        after={'interrupted_by_shutdown': True, 'acknowledged_outcome_unknown': False,
                               'shutdown_at': _now(), 'node': run.get('node')})
                else:
                    target_status = 'refused'
                    fields = dbops._finish_fields(
                        'refused', outcome='refused',
                        message='The workspace is closing. Nothing was run.',
                        password=audit.password)
                    if run.get('command'):
                        fields['statements'] = dbops._row(
                            audit.operation, [run['command']], audit.surface,
                            'pending', password=audit.password)['statements']
                try:
                    connection = audit.store._transaction(timeout=SHUTDOWN_SQLITE_TIMEOUT)
                except TypeError:
                    connection = audit.store._transaction()
                connection.execute(
                    'UPDATE audit SET %s WHERE id = ? AND status = ? AND operation = ?' %
                    ', '.join('%s = ?' % key for key in fields),
                    list(fields.values()) + [audit.id, 'pending', OPERATION])
                connection.execute('COMMIT')
                audit.finished = True
                run['shutdown_outcome'] = target_status
            except Exception:
                if connection is not None:
                    try:
                        if connection.in_transaction:
                            connection.execute('ROLLBACK')
                    except Exception:
                        pass
            finally:
                if connection is not None:
                    try:
                        connection.close()
                    except Exception:
                        pass


def _cancel(payload, workspace):
    _fields(payload, {'session', 'node'})
    session = _session(workspace, payload['session'], allow_running=True)
    node = _node(session, payload['node'])
    with _RUN_LOCK:
        run = _RUNS.get(_run_key(workspace, node))
        if run is None:
            return {'schema': SCHEMA, 'session': session['id'], 'node': node['node'], 'cancelled': False}
        if 'session' not in run:
            raise ValueError('A Remote management action is running on this node. '
                             'Cancel it from its action sheet in Remote management.')
        if run['session'] != session['id']:
            raise ValueError('This run belongs to another recovery session.')
        run['event'].set()
    return {'schema': SCHEMA, 'session': session['id'], 'node': node['node'], 'cancelled': True}


@request_secrets.scoped
def response(path, payload, workspace):
    """Authenticated ui.py dispatch. IDs and typed evidence are the only input."""
    if workspace is None or not path.startswith(PREFIX):
        raise ValueError('This operation requires a running workspace.')
    handlers = {'node': _save_node, 'collect': _collect, 'evidence': _evidence,
                'commands': _commands, 'review': _review, 'run': _run, 'cancel': _cancel}
    operation = path[len(PREFIX):]
    if operation not in handlers:
        raise ValueError('Unknown recovery operation.')
    # Transport producers redact with the specific credentials they used
    # before retaining evidence. This boundary only handles syntax redaction.
    return _safe(handlers[operation](payload, workspace))
