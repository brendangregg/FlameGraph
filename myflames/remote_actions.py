# Copyright 2026 Vinicius Grippa / myflames contributors
# SPDX-License-Identifier: Apache-2.0
"""Reviewed Linux systemd service actions (restart, stop, start) over SSH.

Every action is classified risky, refused on Read-only connections, gated by
live or persisted same-machine proof, exact per-verb passwordless sudo,
cluster quorum guards (Galera and Group Replication on every surface), local
SSH transport trust, and single-use review tokens bound to server-built argv.

Execution machinery (spawn guard, transport trust, pinned host-key reading,
in-process run lock and unknown-outcome exception) is imported directly from
cluster_recovery rather than copied.
"""
import copy
import datetime
import hashlib
import ipaddress
import json
import math
import os
import re
import secrets
import threading
import time

from . import (
    cluster_recovery,
    connection_groups,
    dbops,
    galera_host,
    galera_peers,
    galera_recovery,
    group_members,
    read_cancel,
    remote_service,
    request_secrets,
    reviewed_writes,
    sftp,
    ssh_connections,
)
from .connector import ConnectorError, PartialReadError, terminal_text
from .workspace_store import ENDPOINT_FIELDS, _endpoint_fingerprint, _remote_key, _same_endpoint, remote_unit

PLAN_SCHEMA = 'remote-action-plan-1.0'
RESULT_SCHEMA = 'remote-action-result-1.0'
OPERATION = 'remote_service_action'
CLUSTER_OPERATION = 'remote_cluster_action'
TRACE_OPERATION = 'remote_trace'
HOST_CLAIM_OPERATIONS = (OPERATION, CLUSTER_OPERATION, cluster_recovery.OPERATION, TRACE_OPERATION)
_MAX_TRACE_KILL_BUDGET_S = 600
TRACE_PRE_SPAWN_TIMEOUT = 120

ACTIONS = {
    'service_restart': {'verb': 'restart', 'label': 'Restart service', 'stopped': False},
    'service_stop': {'verb': 'stop', 'label': 'Stop service', 'stopped': False},
    'service_start': {'verb': 'start', 'label': 'Start service', 'stopped': True},
}

PLAN_FIELDS = frozenset({'connection', 'profile_id', 'action', 'options'})
RUN_FIELDS = frozenset({'connection', 'profile_id', 'action', 'options', 'review_token', 'typed', 'progress_id'})
CANCEL_FIELDS = frozenset({'connection', 'profile_id', 'progress_id'})
ACK_FIELDS = frozenset({'connection', 'profile_id'})

SQL_TIMEOUT = 20
SSH_READ_TIMEOUT = 20
VERIFY_POLL_S = 2.0
VERIFY_TIMEOUT_S = 120
VERIFY_GALERA_TIMEOUT_S = 300
MIN_RUN_TIMEOUT = 120
MAX_RUN_TIMEOUT = cluster_recovery.RUN_TIMEOUT
OUTPUT_CAP = 1 << 20
PREVIEW_CAP = 4096

SQL_PING = 'SELECT 1'
SQL_GALERA_VARS = (
    "SHOW GLOBAL VARIABLES WHERE Variable_name IN "
    "('wsrep_on','wsrep_cluster_address','wsrep_provider_options',"
    "'wsrep_data_home_dir','datadir','wsrep_desync','wsrep_node_name')"
)
SQL_GALERA_STATUS = (
    "SHOW GLOBAL STATUS WHERE Variable_name IN "
    "('wsrep_cluster_status','wsrep_cluster_size','wsrep_cluster_state_uuid',"
    "'wsrep_local_state','wsrep_local_state_comment','wsrep_local_state_uuid',"
    "'wsrep_last_committed','wsrep_ready','wsrep_connected','wsrep_gcomm_uuid',"
    "'wsrep_local_recv_queue','wsrep_cluster_weight')"
)
# Engine ground truth: ../mysql-server/plugin/group_replication/src/plugin.cc:4414-4422,4471-4479,5367
# defines group_replication_group_name and group_replication_bootstrap_group
# (PLUGIN_VAR_PERSIST_AS_READ_ONLY); ../mysql-server/sql/persisted_variable.cc:318-321,353-363,523-533
# stores persisted bootstrap_group in mysqld-auto.cnf static variables;
# ../mysql-server/storage/perfschema/pfs_variable.cc:505-597 and table_persisted_variables.cc:58-85
# expose dynamic and static entries through perpetual world-readable
# performance_schema.persisted_variables (MySQL 8.0+); ps_information.cc:46-78,97-105 emits a single
# local OFFLINE row both when unconfigured and when a configured member is OFFLINE.
SQL_GR_VARS = (
    'SELECT @@server_uuid, @@global.group_replication_start_on_boot, '
    '@@global.group_replication_bootstrap_group, '
    '@@global.group_replication_single_primary_mode, @@global.super_read_only, '
    '@@global.group_replication_group_name, '
    "(SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables "
    "WHERE VARIABLE_NAME = 'group_replication_bootstrap_group')"
)
SQL_GR_VARS_FALLBACK = (
    "SHOW GLOBAL VARIABLES WHERE Variable_name IN "
    "('server_uuid','group_replication_group_name','group_replication_start_on_boot',"
    "'group_replication_bootstrap_group','group_replication_single_primary_mode','super_read_only')"
)
SQL_GR_MEMBERS = (
    'SELECT MEMBER_ID, MEMBER_HOST, MEMBER_PORT, MEMBER_STATE, MEMBER_ROLE '
    'FROM performance_schema.replication_group_members'
)
SQL_GR_MEMBERS_57 = (
    'SELECT MEMBER_ID, MEMBER_HOST, MEMBER_PORT, MEMBER_STATE, NULL '
    'FROM performance_schema.replication_group_members'
)
# The local member's group view, "<fixed_part>:<monotonic_part>"
# (../mysql-server/plugin/group_replication/libmysqlgcs/src/bindings/xcom/gcs_xcom_view_identifier.cc:33-41).
# A member that rejoins a running group adopts the members' view and keeps its
# fixed part; a member that boots a group picks a new time-based fixed part
# (gcs_xcom_state_exchange.cc:481-512 and 1068-1096). Every row of
# replication_group_member_stats reports the local view (plugin/group_replication/
# src/ps_information.cc:211-219); MySQL 5.7 has only the local row, with the same
# VIEW_ID and MEMBER_ID columns.
SQL_GR_VIEW_ID = (
    'SELECT VIEW_ID FROM performance_schema.replication_group_member_stats '
    'WHERE MEMBER_ID = @@server_uuid'
)
_VIEW_ID_RE = re.compile(r'([0-9]{1,20}):([0-9]{1,10})')

_C_SPACE = ' \t\n\v\f\r'
_WEIGHT_INT = re.compile(r'[0-9]{1,10}')
_PEER_HOST_RE = re.compile(r'(?:\[([0-9a-fA-F:.]+)\]|([A-Za-z0-9_.-]+))(?::([0-9]{1,5}))?')
# Engine ground truth: ../mysql-server/plugin/group_replication/src/member_info.cc:835-851.
_GR_KNOWN_STATES = frozenset({'ONLINE', 'OFFLINE', 'RECOVERING', 'ERROR', 'UNREACHABLE'})
IDENTITY_UNREADABLE = 'The server identity read returned no usable row.'
# C2: a quit stops watching a command that already started; it does not end the
# command. Its pending claim stays until the wait passes and someone acknowledges it.
QUIT_PENDING_MESSAGE = (
    'Outcome unknown: myflames quit while this host command was running over SSH, and it may still be '
    'running. Its claim on this node and its cluster stays: check the node, then acknowledge the unknown '
    'outcome after the wait.'
)


class RemoteActionRefusal(ValueError):
    """Structured refusal carrying HTTP 400 error fields without issuing a token."""

    def __init__(self, message, code='refused', fix=None, sudoers_line=None):
        super().__init__(message)
        self.code = code
        self.fix = fix
        self.sudoers_line = sudoers_line

    def to_error_dict(self):
        return {
            'error': str(self),
            'code': self.code,
            'fix': self.fix,
            'sudoers_line': self.sudoers_line,
        }


def _now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _check_fields(payload, expected):
    if not isinstance(payload, dict) or set(payload) != expected:
        raise RemoteActionRefusal(
            'Send exactly these remote action fields: %s.' % ', '.join(sorted(expected)),
            code='invalid_request',
        )


def _check_workspace(workspace):
    if workspace is None or getattr(workspace, 'store', None) is None:
        raise RemoteActionRefusal('This operation requires a running workspace.', code='no_workspace')


def _check_connection_dict(connection):
    if not isinstance(connection, dict) or set(connection) - cluster_recovery._CONNECTION_FIELDS:
        raise RemoteActionRefusal('Send valid connection fields only.', code='invalid_request')
    return connection


def _check_action(action):
    if not isinstance(action, str) or action not in ACTIONS:
        raise RemoteActionRefusal('Unknown remote service action.', code='invalid_action')
    return ACTIONS[action]


def _check_options(options, action):
    if not isinstance(options, dict) or set(options):
        raise RemoteActionRefusal(
            'Options for %s must be an empty object.' % action,
            code='invalid_request',
        )
    return {}


def _check_profile_id(profile_id):
    try:
        _remote_key(profile_id)
    except ValueError as exc:
        raise RemoteActionRefusal(str(exc), code='invalid_request') from None
    return profile_id


def _secret_forms(secrets_to_hide):
    """Every literal and terminal-safe spelling of *secrets_to_hide*, longest first.

    galera_host.run escapes control characters (terminal_text) after it
    redacts only the SSH secret, so a database or peer password with CR, ESC,
    BEL or a C1 character reaches this module already escaped. Build
    dbops.secret_variants first (including CRLF forms) and include
    terminal_text(variant) for every variant so every literal spelling is
    replaced longest-first before generic SQL patterns run.
    """
    variants = set()
    seen_forms = set()
    for secret in secrets_to_hide:
        if not isinstance(secret, str) or not secret:
            continue
        for form in (secret, terminal_text(secret)):
            if not form or form in seen_forms:
                continue
            seen_forms.add(form)
            for variant in dbops.secret_variants(form):
                if not variant:
                    continue
                variants.add(variant)
                escaped = terminal_text(variant)
                if escaped:
                    variants.add(escaped)
    return tuple(sorted(variants, key=len, reverse=True))


_REPLACE_ROUNDS = 8


def _inside_marker(value, start, end):
    """True when value[start:end] lies wholly inside one [redacted] marker
    (the marker cannot overlap itself, so a bounded find decides it)."""
    size = len(dbops.REDACTED)
    return end - start <= size and value.find(dbops.REDACTED, max(0, end - size), start + size) != -1


def _replace_round(pattern, value, keep_inside):
    """One replacement round: (new value, whether anything changed)."""
    marker = dbops.REDACTED
    if not keep_inside:
        replaced = pattern.sub(marker, value)
        return replaced, replaced != value
    pieces = []
    copied = 0
    at = 0
    while True:
        match = pattern.search(value, at)
        if match is None:
            break
        start, end = match.span()
        if _inside_marker(value, start, end):
            # Kept, and the scan resumes one character later, so a longer
            # secret that starts inside the marker and runs past it is found.
            at = start + 1
            continue
        pieces.append(value[copied:start])
        pieces.append(marker)
        copied = at = end
    if not pieces:
        return value, False
    pieces.append(value[copied:])
    return ''.join(pieces), True


def _replace_outside_markers(variants, value):
    """Replace every spelling of a secret with [redacted], all at once.

    *variants* are longest first, so one alternation takes the longest
    spelling at each position and never rescans its own replacement. A match
    that lies wholly inside an existing [redacted] marker is kept (only a
    spelling that is part of the marker, such as e or act, can be): it must
    not rewrite the marker, and redacting shown text again must not make it
    grow. A marker next to host text can spell a secret (d]x before x), so
    the round repeats until nothing changes; past the bound the whole value
    is hidden.
    """
    if not variants or not value:
        return value
    for _ in range(_REPLACE_ROUNDS):
        present = [variant for variant in variants if variant in value]
        if not present:
            return value
        pattern = re.compile('|'.join(re.escape(variant) for variant in present))
        keep_inside = dbops.REDACTED in value and any(variant in dbops.REDACTED for variant in present)
        value, changed = _replace_round(pattern, value, keep_inside)
        if not changed:
            return value
    return dbops.REDACTED


def _redact_with_variants(text, variants, truncated=False):
    value = '' if text is None else str(text)
    if truncated and variants:
        raw = value.encode('utf-8', 'replace')
        best = 0
        for secret in variants:
            encoded_sec = secret.encode('utf-8')
            limit = min(len(raw), len(encoded_sec) - 1)
            for length in range(limit, best, -1):
                if raw.endswith(encoded_sec[:length]):
                    best = length
                    break
        if best:
            raw = raw[:-best] + b'[redacted]'
            value = raw.decode('utf-8', 'replace')
    # Hide all literal variants before generic SQL patterns can rewrite a
    # shorter secret containing credential syntax.
    value = _replace_outside_markers(variants, value)
    value = terminal_text(dbops.redact(value))
    # Escaping a control character (U+0001 becomes the six characters
    # \u0001) or a generic replacement can spell a secret that the raw text
    # did not hold, so the literal pass runs once more on the shown text.
    return _replace_outside_markers(variants, value)


def _compile_redactor(*secrets_to_hide):
    """Precompute secret variants once for callers redacting many values."""
    variants = _secret_forms(secrets_to_hide)
    return lambda text, truncated=False: _redact_with_variants(text, variants, truncated=truncated)


def _redact_text(text, *secrets_to_hide, truncated=False):
    return _redact_with_variants(text, _secret_forms(secrets_to_hide), truncated=truncated)


def _bool_var(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0 if value in (0, 1) else None
    text = str(value).strip().upper()
    if text in ('ON', '1', 'TRUE', 'YES'):
        return True
    if text in ('OFF', '0', 'FALSE', 'NO'):
        return False
    return None


def _int_val(value):
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and re.fullmatch(r'[0-9]{1,20}', value.strip()):
        return int(value.strip())
    return None


def _parse_pc_weight(provider_options):
    """Parse pc.weight from wsrep_provider_options using strict gu::Config::print order."""
    if not isinstance(provider_options, str) or not provider_options or len(provider_options) > 65536 or '\x00' in provider_options:
        return None
    segments = provider_options.split(';')
    terminated = len(segments) - 1
    found = []
    previous = None
    for index, segment in enumerate(segments):
        key, sep, val = segment.partition('=')
        key = key.strip(_C_SPACE)
        if index < terminated:
            if not sep:
                if segment.strip(_C_SPACE):
                    return None
                continue
            ordered = key.encode('utf-8', 'surrogatepass')
            if previous is not None and ordered <= previous:
                return None
            previous = ordered
        if key != 'pc.weight':
            continue
        if index >= terminated or '=' in val or '\\' in segment:
            return None
        found.append(val.strip(_C_SPACE))
    if len(found) != 1 or not _WEIGHT_INT.fullmatch(found[0]):
        return None
    return int(found[0])


def _bootstrap_cluster_address_problem(address):
    """Return a refusal sentence if wsrep_cluster_address is empty or wildcard gcomm://."""
    if not isinstance(address, str):
        return None
    stripped = address.strip()
    if not stripped:
        return None
    if not stripped.startswith('gcomm://'):
        return None
    authority = stripped[len('gcomm://'):].partition('?')[0].strip()
    if not authority:
        return 'wsrep_cluster_address is set to an empty bootstrap address (gcomm://). Configure peer addresses before restarting.'
    for peer in authority.split(','):
        peer = peer.strip()
        match = _PEER_HOST_RE.fullmatch(peer)
        if match is None:
            continue
        host = match.group(1) or match.group(2)
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_unspecified:
                return 'wsrep_cluster_address uses a wildcard bootstrap address (%s). Configure explicit peer addresses first.' % ip
        except ValueError:
            pass
    return None


def _ssh_timeout_seconds(service):
    stop_s = service.get('timeout_stop_s') if isinstance(service, dict) else None
    start_s = service.get('timeout_start_s') if isinstance(service, dict) else None
    total = (stop_s or 90) + (start_s or 90) + 60
    return max(MIN_RUN_TIMEOUT, min(MAX_RUN_TIMEOUT, int(math.ceil(total))))


def _run_key(workspace, profile_id):
    return (os.path.abspath(str(workspace.store.path)), 'remote_service', profile_id)


def _cluster_scope_id(galera_cluster_uuid=None, gr_group_name=None):
    """Return canonical ('galera', uuid) or ('group_replication', uuid), or None."""
    guuid = galera_recovery._uuid(galera_cluster_uuid)
    if guuid:
        return ('galera', guuid)
    gruuid = galera_recovery._uuid(gr_group_name)
    if gruuid:
        return ('group_replication', gruuid)
    return None


def _cluster_run_key(workspace, galera_cluster_uuid=None, gr_group_name=None):
    scope = _cluster_scope_id(galera_cluster_uuid=galera_cluster_uuid, gr_group_name=gr_group_name)
    if scope is None:
        return None
    return (os.path.abspath(str(workspace.store.path)), 'remote_cluster_scope', scope[0], scope[1])


def _cluster_claim_id(workspace, galera_cluster_uuid=None, gr_group_name=None):
    scope = _cluster_scope_id(galera_cluster_uuid=galera_cluster_uuid, gr_group_name=gr_group_name)
    if scope is None:
        return None
    return cluster_recovery._hash([
        os.path.abspath(str(workspace.store.path)), 'remote_cluster_scope', scope[0], scope[1],
    ])


def _host_claim_id(workspace, profile_id, ssh_id, unit):
    return cluster_recovery._hash([os.path.abspath(str(workspace.store.path)), profile_id, ssh_id, unit])


_HOST_KEY_FP_RE = re.compile(r'SHA256:[A-Za-z0-9+/]{43}')
_CLAIM_HASH_RE = re.compile(r'[0-9a-f]{64}')


def _valid_claim_hashes(values):
    """Return sorted unique 64-hex claim digests, ignoring malformed or redacted entries."""
    if not isinstance(values, (list, tuple, set, frozenset)):
        return []
    return sorted({v for v in values if isinstance(v, str) and _CLAIM_HASH_RE.fullmatch(v)})


def _host_key_claims(fingerprint):
    """Sorted per-key opaque identities, independent of credentials and audit redaction."""
    if not isinstance(fingerprint, str) or not fingerprint:
        return []
    claims = set()
    for part in fingerprint.split(','):
        item = part.strip()
        if _HOST_KEY_FP_RE.fullmatch(item):
            claims.add(cluster_recovery._hash(['remote_host_key', item]))
    return sorted(claims)


def _combined_host_key_claim(fingerprint):
    """Legacy single-digest identity for a sorted comma-separated fingerprint string."""
    if not isinstance(fingerprint, str) or not fingerprint:
        return None
    parts = [part.strip() for part in fingerprint.split(',')]
    if not parts or not all(_HOST_KEY_FP_RE.fullmatch(part) for part in parts):
        return None
    combined = ', '.join(sorted(set(parts)))
    return cluster_recovery._hash(['remote_host_key', combined])


def _match_host_key_claims(fingerprint):
    """Per-key claim digests plus the legacy combined digest for matching."""
    claims = set(_host_key_claims(fingerprint))
    combined = _combined_host_key_claim(fingerprint)
    if combined:
        claims.add(combined)
    return claims


def _saved_host_key_fingerprint(workspace, ssh_id, connection=None):
    """Read local pinned trust only; never sign in or fetch a saved secret."""
    if not ssh_id:
        return None
    try:
        if connection is None:
            ssh = ssh_connections.get(workspace.store, ssh_id)
        else:
            # Reuse the claim snapshot. Opening another store connection here
            # can run migration/scrubbing writers against our own write lock.
            row = connection.execute('SELECT payload FROM records WHERE id = ? AND kind = ?',
                                     (ssh_id, ssh_connections.KIND)).fetchone()
            if row is None:
                return None
            ssh = json.loads(row[0])
            ssh['_known_hosts'] = os.path.join(os.path.dirname(os.path.abspath(str(workspace.store.path))),
                                               'ssh_known_hosts')
        return cluster_recovery._host_keys(ssh)['fingerprint']
    except (ValueError, OSError, KeyError):
        # Older/incomplete links still participate by profile, SSH/unit and
        # host_claim. Their existing service/recovery behavior is unchanged.
        return None


def _saved_host_key_claims(workspace, ssh_id, connection=None):
    """Read local pinned trust only; never sign in or fetch a saved secret."""
    return _host_key_claims(_saved_host_key_fingerprint(workspace, ssh_id, connection))


def _saved_match_host_key_claims(workspace, ssh_id, connection=None):
    """Read local pinned trust as per-key digests plus the legacy combined digest."""
    return _match_host_key_claims(_saved_host_key_fingerprint(workspace, ssh_id, connection))


def _row_durable_host_key_claims(workspace, target, connection=None, include_members=False):
    """Return host-key claim digests bound to the audit row itself (no unverified SSH fallback)."""
    if not isinstance(target, dict):
        return set()
    claims = set(_valid_claim_hashes(target.get('host_key_claims')))
    if not claims:
        # Older rows lack host_key_claims. Their own durable identity comes
        # first: an earlier single digest and any unredacted fingerprint keys
        # stored at claim time. When the saved SSH record's combined
        # fingerprint still hashes to host_key_claim, it has not been
        # retargeted, so expand its per-key claims safely.
        legacy_claims = _valid_claim_hashes([target.get('host_key_claim')])
        claims.update(legacy_claims)
        claims.update(_host_key_claims(target.get('host_key_fingerprint')))
        if legacy_claims:
            saved_fp = _saved_host_key_fingerprint(workspace, target.get('ssh_id'), connection)
            saved_combined = _combined_host_key_claim(saved_fp)
            if saved_combined and saved_combined in legacy_claims:
                claims.update(_host_key_claims(saved_fp))
    if include_members:
        claims.update(_valid_claim_hashes(target.get('member_host_key_claims')))
    return claims


def _row_member_host_key_claims(workspace, target, connection=None):
    """Return host-key claim digests for topology members recorded on an audit row."""
    if not isinstance(target, dict):
        return set()
    member_claims = _valid_claim_hashes(target.get('member_host_key_claims'))
    if member_claims:
        return set(member_claims)
    claims = set()
    if isinstance(target.get('member_ssh_units'), list):
        for pair in target['member_ssh_units']:
            if isinstance(pair, (list, tuple)) and len(pair) == 2 and pair[0]:
                claims.update(_saved_host_key_claims(workspace, pair[0], connection))
    return claims


def _row_member_units(target):
    """Return the set of systemd units recorded for topology members on an audit row."""
    if not isinstance(target, dict):
        return set()
    units = set()
    if isinstance(target.get('member_ssh_units'), list):
        for pair in target['member_ssh_units']:
            if isinstance(pair, (list, tuple)) and len(pair) == 2 and isinstance(pair[1], str) and pair[1]:
                units.add(pair[1])
    if not units and isinstance(target.get('unit'), str) and target['unit']:
        units.add(target['unit'])
    return units


def _row_host_key_claims(workspace, target, connection=None, include_members=False):
    """Return the set of per-key claim digests for an audit row target."""
    if not isinstance(target, dict):
        return set()
    claims = _row_durable_host_key_claims(workspace, target, connection=connection, include_members=False)
    if not claims:
        claims.update(_saved_host_key_claims(workspace, target.get('ssh_id'), connection))
    if include_members:
        claims.update(_row_member_host_key_claims(workspace, target, connection))
    return claims


def _owner_key(connection, profile_id, group_name):
    if group_name:
        return ('group', group_name, dbops.identity_endpoint(dbops.connection_identity(connection)))
    return ('profile', profile_id, dbops.identity_endpoint(dbops.connection_identity(connection)))


def _resolve_target(store, connection, profile_id):
    """Validate saved profile, topology consent, endpoint match and effective write safety."""
    profile = store.get('profile', profile_id)
    if not isinstance(profile, dict):
        raise RemoteActionRefusal(
            'Save this database connection before running service actions.',
            code='unsaved_profile',
            fix='Save the connection and link an SSH connection in Remote management.',
        )
    group_name = connection.get('group_name')
    if isinstance(group_name, str) and group_name.strip():
        try:
            group_name = connection_groups.validate_group(group_name)
        except ValueError as exc:
            raise RemoteActionRefusal(str(exc), code='outside_topology') from None
        _profiles, active = connection_groups.request_profiles(store, connection, strict=True)
        if active is None:
            raise RemoteActionRefusal(
                'This saved connection is outside the current topology.',
                code='outside_topology',
            )
        try:
            group_name, _profiles, members, active = connection_groups.read_group_members(
                store, group_name, active['id'], active, active.get('group_generation'),
                read_name='Remote management',
            )
        except ValueError as exc:
            raise RemoteActionRefusal(str(exc), code='outside_topology') from None
        target_profile = next((m for m in members if m['id'] == profile_id), None)
        if target_profile is None:
            raise RemoteActionRefusal(
                'This saved connection is outside the current topology.',
                code='outside_topology',
            )
        route = {k: target_profile[k] for k in ENDPOINT_FIELDS + ('database',) if k in target_profile and target_profile[k] not in (None, '')}
        route['profile_id'] = profile_id
        route['group_name'] = group_name
        if connection.get('read_only') is True:
            route['read_only'] = True
        safety = dbops.connection_safety(target_profile, route, store=store)
        active_safety = dbops.connection_safety(active, connection, store=store, target_profile=target_profile)
        safety['type'] = connection_groups.strictest_type((safety['type'], active_safety['type'])) or dbops.DEFAULT_CONNECTION_TYPE
        safety['read_only'] = bool(safety['read_only'] or active_safety['read_only'])
        scope_snapshot = sorted((m['id'], m.get('group'), m.get('group_generation'),
                                 tuple(m.get(k) for k in ENDPOINT_FIELDS)) for m in members)
        return {
            'profile': target_profile,
            'active': active,
            'members': members,
            'group_name': group_name,
            'group_generation': active.get('group_generation') or '',
            'scope': scope_snapshot,
            'route': route,
            'safety': safety,
            'consented_topology': True,
        }

    if connection.get('profile_id') not in (None, '', profile_id):
        raise RemoteActionRefusal(
            'The target profile does not match the connection in use.',
            code='endpoint_mismatch',
        )
    if not _same_endpoint(profile, connection):
        raise RemoteActionRefusal(
            'The connection in use differs from the saved endpoint. Save the connection and SSH link again.',
            code='invalid_link',
            fix='Save the connection settings and re-link Remote management.',
        )
    route = {k: profile[k] for k in ENDPOINT_FIELDS + ('database',) if k in profile and profile[k] not in (None, '')}
    route['profile_id'] = profile_id
    if connection.get('read_only') is True:
        route['read_only'] = True
    safety = dbops.connection_safety(profile, route, store=store)
    saved_group = (profile.get('group') or '').strip() if isinstance(profile.get('group'), str) else ''
    if saved_group:
        # Local metadata only (no network login): enforce strictest topology policy
        # and bind group_generation even when invoked from standalone views.
        all_profiles = store.list('profile')
        group_type = connection_groups.group_effective_safety(all_profiles, saved_group)
        safety['type'] = connection_groups.strictest_type((safety['type'], group_type)) or dbops.DEFAULT_CONNECTION_TYPE
        safety['group_name'] = saved_group
        safety['group_generation'] = profile.get('group_generation') or ''
    return {
        'profile': profile,
        'active': profile,
        'members': [profile],
        'group_name': None,
        'group_generation': profile.get('group_generation') or '',
        'scope': None,
        'route': route,
        'safety': safety,
        'consented_topology': False,
    }


def _recheck_consent(store, connection, profile_id, expected_ctx):
    """Recheck saved endpoint, topology membership, generation and policy."""
    current = _resolve_target(store, connection, profile_id)
    if not _same_endpoint(current['profile'], expected_ctx['profile']):
        raise RemoteActionRefusal('The saved database endpoint changed. Review again; nothing was run.', code='endpoint_changed')
    if current['group_name'] != expected_ctx['group_name']:
        raise RemoteActionRefusal('The topology changed. Review again; nothing was run.', code='topology_changed')
    if current['group_generation'] != expected_ctx['group_generation']:
        raise RemoteActionRefusal('The topology was recreated or changed. Review again; nothing was run.', code='topology_changed')
    if expected_ctx['scope'] is not None and current['scope'] != expected_ctx['scope']:
        raise RemoteActionRefusal('The topology membership changed. Review again; nothing was run.', code='topology_changed')
    if current['safety']['type'] != expected_ctx['safety']['type'] or current['safety']['read_only'] != expected_ctx['safety']['read_only']:
        raise RemoteActionRefusal('The connection write policy changed. Review again; nothing was run.', code='policy_changed')
    return current


def _policy_decision(ctx):
    safety = ctx['safety']
    profile = ctx['profile']
    decision = dbops.decide('risky', safety['type'], safety['read_only'], profile.get('name') or profile['id'])
    if decision['action'] == 'refuse':
        raise RemoteActionRefusal(
            decision['text'],
            code='read_only',
            fix='Turn off Read-only in this connection\'s settings.',
        )
    typed_guard = (profile.get('name') or profile['id']) if decision['connection_type'] == 'production' else None
    return decision, typed_guard


def _trace_claim_wait(row):
    """The bounded preparation lease, or runtime plus margin after SSH starts."""
    target = row.get('target') if isinstance(row.get('target'), dict) else {}
    if target.get('spawned_at') is None:
        return TRACE_PRE_SPAWN_TIMEOUT
    budget = target.get('kill_budget_s')
    if (type(budget) not in (int, float) or isinstance(budget, bool)
            or not math.isfinite(budget) or not 0 < budget <= _MAX_TRACE_KILL_BUDGET_S):
        budget = _MAX_TRACE_KILL_BUDGET_S
    return budget + cluster_recovery.PENDING_MARGIN


def _trace_claim_expired(row, now=None):
    """Recording claims expire automatically, including uncertain completed runs."""
    if row.get('operation') != TRACE_OPERATION:
        return False
    target = row.get('target') if isinstance(row.get('target'), dict) else {}
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    try:
        created = datetime.datetime.fromisoformat(row['attempted_at'].replace('Z', '+00:00'))
        spawned_at = target.get('spawned_at')
        started = (created if spawned_at is None else
                   datetime.datetime.fromisoformat(spawned_at.replace('Z', '+00:00')))
        if created.utcoffset() is None or started.utcoffset() is None:
            return False
        anchor = max(created, started)
        return (now - anchor).total_seconds() >= _trace_claim_wait(row)
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        return False  # Malformed timestamps must not silently release a claim.


def _host_claim_rows(workspace, connection=None, recovery_unknown=True):
    """One lease predicate for all readers, inside and outside claim transactions."""
    if connection is None:
        rows = (list(workspace.store.audit_records(status='pending'))
                + list(workspace.store.audit_records(status='unknown')))
    else:
        placeholders = ','.join('?' for _ in HOST_CLAIM_OPERATIONS)
        rows = []
        query = ('SELECT id, attempted_at, operation, target, status, after FROM audit '
                 "WHERE status IN ('pending', 'unknown') AND operation IN (%s)" % placeholders)
        for key, attempted_at, operation, target, status, after in connection.execute(query, HOST_CLAIM_OPERATIONS):
            row = {'id': key, 'attempted_at': attempted_at, 'operation': operation,
                   'target': json.loads(target or '{}'), 'status': status}
            if status == 'unknown' and operation == cluster_recovery.OPERATION:
                try:
                    row['after'] = json.loads(after or '{}')
                except ValueError:
                    continue
            rows.append(row)
    now = datetime.datetime.now(datetime.timezone.utc)
    for row in rows:
        operation = row.get('operation')
        if operation not in HOST_CLAIM_OPERATIONS:
            continue
        if operation == TRACE_OPERATION:
            if not _trace_claim_expired(row, now=now):
                yield row
        elif row.get('status', 'pending') == 'pending':
            yield row
        elif (recovery_unknown and operation == cluster_recovery.OPERATION
              and cluster_recovery._is_unacknowledged_shutdown_unknown(row)):
            yield row


def _row_matches_cluster_scope(target, workspace, galera_cluster_uuid=None, gr_group_name=None):
    """Return True when target matches the given Galera cluster UUID or GR group name."""
    if not isinstance(target, dict):
        return False
    norm_galera_uuid = galera_recovery._uuid(galera_cluster_uuid)
    norm_gr_group = galera_recovery._uuid(gr_group_name)
    cluster_claim = _cluster_claim_id(
        workspace, galera_cluster_uuid=norm_galera_uuid, gr_group_name=norm_gr_group,
    )
    if cluster_claim is not None and target.get('cluster_claim') == cluster_claim:
        return True
    if norm_galera_uuid and any(
        galera_recovery._uuid(target.get(field)) == norm_galera_uuid
        for field in ('galera_cluster_uuid', 'cluster_state_uuid')
    ):
        return True
    if norm_gr_group and any(
        galera_recovery._uuid(target.get(field)) == norm_gr_group
        for field in ('gr_group_name', 'group_replication_group_name')
    ):
        return True
    return False


def _pending_rows(profile_id, ssh_id, unit, workspace, connection=None, gcomm_uuid=None,
                  galera_cluster_uuid=None, gr_group_name=None, host_key_claims=None, recording=False,
                  host_key_fingerprint=None):
    """Yield live claims matching a host, cluster scope or topology member."""
    rows = _host_claim_rows(workspace, connection)
    claimant_keys = set(_valid_claim_hashes(host_key_claims))
    if host_key_fingerprint:
        claimant_keys.update(_match_host_key_claims(host_key_fingerprint))
    if not claimant_keys:
        claimant_keys = _saved_match_host_key_claims(workspace, ssh_id, connection)
    elif not host_key_fingerprint and ssh_id:
        saved_fp = _saved_host_key_fingerprint(workspace, ssh_id, connection)
        if saved_fp and set(_host_key_claims(saved_fp)) == claimant_keys:
            combined = _combined_host_key_claim(saved_fp)
            if combined:
                claimant_keys.add(combined)
    claim = _host_claim_id(workspace, profile_id, ssh_id, unit) if ssh_id and unit else None
    fixed_gcomm = galera_recovery._fixed_uuid(gcomm_uuid) if galera_recovery._uuid(gcomm_uuid) else None
    norm_galera_uuid = galera_recovery._uuid(galera_cluster_uuid)
    norm_gr_group = galera_recovery._uuid(gr_group_name)
    cluster_claim = _cluster_claim_id(
        workspace, galera_cluster_uuid=norm_galera_uuid, gr_group_name=norm_gr_group,
    )
    for row in rows:
        target = row.get('target') or {}
        if not isinstance(target, dict):
            continue
        if claimant_keys:
            if recording or row.get('operation') == TRACE_OPERATION:
                if claimant_keys.intersection(
                        _row_host_key_claims(workspace, target, connection, include_members=recording)):
                    yield row
                    continue
            else:
                row_keys = _row_host_key_claims(workspace, target, connection, include_members=False)
                row_unit = target.get('unit')
                if (claimant_keys.intersection(row_keys)
                        and (not unit or not row_unit or row_unit == unit)):
                    yield row
                    continue
                member_keys = _row_member_host_key_claims(workspace, target, connection)
                member_units = _row_member_units(target)
                if (claimant_keys.intersection(member_keys)
                        and (not unit or not member_units or unit in member_units)):
                    yield row
                    continue
        if profile_id and (target.get('profile_id') == profile_id or target.get('node') == profile_id):
            yield row
            continue
        recorded_members = target.get('member_profile_ids')
        if profile_id and isinstance(recorded_members, list) and profile_id in recorded_members:
            yield row
            continue
        if claim is not None and target.get('host_claim') == claim:
            yield row
            continue
        if cluster_claim is not None and target.get('cluster_claim') == cluster_claim:
            yield row
            continue
        if norm_galera_uuid:
            if any(galera_recovery._uuid(target.get(field)) == norm_galera_uuid
                   for field in ('galera_cluster_uuid', 'cluster_state_uuid')):
                yield row
                continue
        if norm_gr_group:
            if any(galera_recovery._uuid(target.get(field)) == norm_gr_group
                   for field in ('gr_group_name', 'group_replication_group_name')):
                yield row
                continue
        if ssh_id and unit and target.get('ssh_id') == ssh_id and target.get('unit') == unit:
            yield row
            continue
        recorded_ssh_units = target.get('member_ssh_units')
        if ssh_id and unit and isinstance(recorded_ssh_units, list):
            if any(isinstance(pair, (list, tuple)) and len(pair) == 2 and pair[0] == ssh_id and pair[1] == unit
                   for pair in recorded_ssh_units):
                yield row
                continue
        if fixed_gcomm:
            matched_gcomm = False
            for field in ('gcomm_uuid', 'member_uuid'):
                recorded = target.get(field)
                if galera_recovery._uuid(recorded) and galera_recovery._fixed_uuid(recorded) == fixed_gcomm:
                    matched_gcomm = True
                    break
            if not matched_gcomm and isinstance(target.get('member_gcomm_uuids'), list):
                for recorded in target['member_gcomm_uuids']:
                    if galera_recovery._uuid(recorded) and galera_recovery._fixed_uuid(recorded) == fixed_gcomm:
                        matched_gcomm = True
                        break
            if matched_gcomm:
                yield row
                continue


def _recovery_unknown_refusal(tail):
    """The refusal for a Recovery advisor run a quit interrupted: only the Recovery advisor confirms it."""
    return RemoteActionRefusal(
        'A Recovery advisor command on this node was interrupted when myflames quit, and its outcome is '
        'unknown. Check the node and confirm the outcome in Topology > Cluster actions (Recovery advisor) ' + tail,
        code='pending_audit',
        fix='Open Recovery advisor in Topology > Cluster actions for this topology, check the node, and confirm the outcome.',
    )


def _check_no_pending(profile_id, ssh_id, unit, workspace, connection=None, gcomm_uuid=None,
                      galera_cluster_uuid=None, gr_group_name=None, host_key_claims=None, recording=False,
                      host_key_fingerprint=None):
    for row in _pending_rows(
        profile_id, ssh_id, unit, workspace, connection=connection, gcomm_uuid=gcomm_uuid,
        galera_cluster_uuid=galera_cluster_uuid, gr_group_name=gr_group_name,
        host_key_claims=host_key_claims, recording=recording,
        host_key_fingerprint=host_key_fingerprint,
    ):
        if row.get('operation') == TRACE_OPERATION:
            raise RemoteActionRefusal(
                'A recording still holds this host. Wait for its recording lease to end; nothing was run.',
                code='busy' if recording else 'pending_audit',
                fix='Wait for the recording lease to end. No acknowledgement is needed.',
            )
        if row.get('status') == 'unknown':
            raise _recovery_unknown_refusal('before running another action. Nothing was run.')
        where = _pending_row_label(workspace, row)
        raise RemoteActionRefusal(
            'This node or cluster has an unacknowledged pending host-command audit (%s). '
            'Check its outcome, or acknowledge it after timeout from this member or from %s, '
            'before running another action. Nothing was run.' % (where['text'], where['member']),
            code='pending_audit',
            fix='Wait for the running command to finish or acknowledge an abandoned claim after timeout.',
        )


def _pending_row_label(workspace, row):
    """Name the audit id and the member (or topology) of a pending claim, for refusals."""
    target = row.get('target') if isinstance(row.get('target'), dict) else {}
    member_id = target.get('profile_id') or target.get('node')
    member = None
    if isinstance(member_id, str) and member_id:
        try:
            profile = workspace.store.get('profile', member_id)
        except Exception:
            profile = None
        name = profile.get('name') if isinstance(profile, dict) else None
        member = name if isinstance(name, str) and name.strip() else member_id
    elif isinstance(target.get('group_name'), str) and target.get('group_name'):
        member = 'topology %s' % target['group_name']
    member = terminal_text(str(member or 'the member that ran it'))[:200]
    action = target.get('action') if isinstance(target.get('action'), str) else None
    action = ACTIONS.get(action, {}).get('label') or (action if action and re.fullmatch(r'[a-z_]{1,40}', action) else None)
    text = 'audit %s' % terminal_text(str(row.get('id')))[:64]
    if action:
        text += ', %s' % action
    text += ' on %s' % member
    return {'text': text, 'member': member}


#: Target fields the claim rules read (_pending_rows,
#: remote_cluster_actions._topology_pending_rows and
#: cluster_recovery._node_matches_audit_row), with the shape each must have.
_CLAIM_ID_FIELDS = (
    ('profile_id', 'id'), ('node', 'id'), ('ssh_id', 'id'), ('unit', 'unit'),
    ('member_uuid', 'uuid'), ('gcomm_uuid', 'uuid'),
)


def _restore_claim_ids(clean_target, target):
    """Put the claim identifiers back into a target the audit trail redacted.

    The audit trail stores the target through dbops.redact_value with the SSH
    secret, a literal replace: a short secret made of hex digits ("9e") or one
    character rewrites a profile id, an SSH connection id or a UUID, and the
    claim rules would then miss this pending command on the same node. These
    are ids the workspace made (the audit row's profile_id column stores the
    same id as given), a unit that is part of the command (refused when it
    holds the secret) and server UUIDs, so they are stored as given, like
    host_claim. A value of any other shape keeps its redaction.
    """
    if not isinstance(target, dict) or not isinstance(clean_target, dict):
        return clean_target
    for field, shape in _CLAIM_ID_FIELDS:
        value = target.get(field)
        if not isinstance(value, str) or not value:
            continue
        if shape == 'uuid' and not galera_recovery._uuid(value, allow_nil=True):
            continue
        if shape == 'unit':
            try:
                remote_unit(value)
            except ValueError:
                continue
        if shape == 'id' and (len(value) > 200 or terminal_text(value) != value):
            continue
        clean_target[field] = value
    # Cluster and recovery claim writers also use this helper. Derive from the
    # original public fingerprint, never from the redacted display field or a secret.
    key_claims = (_host_key_claims(target.get('host_key_fingerprint'))
                  or _valid_claim_hashes(target.get('host_key_claims')))
    if key_claims:
        clean_target['host_key_claims'] = key_claims
    else:
        clean_target.pop('host_key_claims', None)
    member_key_claims = _valid_claim_hashes(target.get('member_host_key_claims'))
    if member_key_claims:
        clean_target['member_host_key_claims'] = member_key_claims
    else:
        clean_target.pop('member_host_key_claims', None)
    return clean_target


def _claim_attempt(audit, profile_id, ssh_id, unit, workspace, command, target, verified,
                   gcomm_uuid=None, galera_cluster_uuid=None, gr_group_name=None):
    """Write cross-process BEGIN IMMEDIATE pending host-command claim under SQLite write lock."""
    store = audit.store
    writer = copy.copy(store)
    target = dict(target)
    initial_key_claims = (_host_key_claims(target.get('host_key_fingerprint'))
                          or _valid_claim_hashes(target.get('host_key_claims')))
    if initial_key_claims:
        target['host_key_claims'] = initial_key_claims
    claim = _host_claim_id(workspace, profile_id, ssh_id, unit)
    norm_galera_uuid = galera_recovery._uuid(galera_cluster_uuid)
    norm_gr_group = galera_recovery._uuid(gr_group_name)
    cluster_claim = _cluster_claim_id(
        workspace, galera_cluster_uuid=norm_galera_uuid, gr_group_name=norm_gr_group,
    )

    def insert(row):
        row = dict(row)
        clean_target = _restore_claim_ids(json.loads(row['target']), target)
        clean_target['host_claim'] = claim
        if norm_galera_uuid:
            clean_target['galera_cluster_uuid'] = norm_galera_uuid
        if norm_gr_group:
            clean_target['gr_group_name'] = norm_gr_group
        if cluster_claim is not None:
            clean_target['cluster_claim'] = cluster_claim
        row['target'] = json.dumps(clean_target)

        # audit_insert opens this transaction before it reads row, so the
        # host-key claims read under BEGIN IMMEDIATE are the ones stored.
        def transaction():
            conn = store._transaction()
            try:
                key_claims = initial_key_claims or _saved_host_key_claims(workspace, ssh_id, conn)
                if key_claims:
                    clean_target['host_key_claims'] = key_claims
                    row['target'] = json.dumps(clean_target)
                _check_no_pending(
                    profile_id, ssh_id, unit, workspace, connection=conn, gcomm_uuid=gcomm_uuid,
                    galera_cluster_uuid=norm_galera_uuid, gr_group_name=norm_gr_group,
                    host_key_claims=key_claims, recording=audit.operation == TRACE_OPERATION,
                    host_key_fingerprint=target.get('host_key_fingerprint'),
                )
                return conn
            except BaseException:
                if conn.in_transaction:
                    conn.execute('ROLLBACK')
                conn.close()
                raise

        writer._transaction = transaction
        return type(store).audit_insert(writer, row)

    writer.audit_insert = insert
    audit.store = writer
    try:
        return audit.attempt([command], target=target, verified=verified)
    finally:
        audit.store = store


def _trace_prepare_spawn(audit):
    """Hold the claim lock from the final lease check through the SSH spawn.

    This closes the expiry/reclaim gap between before_login and on_spawn.
    No network read or context sampling belongs inside this transaction.
    """
    conn = audit.store._transaction()
    try:
        raw = conn.execute(
            'SELECT attempted_at, target FROM audit WHERE id = ? AND status = ? AND operation = ?',
            (audit.id, 'pending', TRACE_OPERATION),
        ).fetchone()
        row = ({'operation': TRACE_OPERATION, 'attempted_at': raw[0], 'target': json.loads(raw[1])}
               if raw else None)
        if row is None or _trace_claim_expired(row) or row['target'].get('spawned_at') is not None:
            raise RemoteActionRefusal('The recording preparation lease expired. Review again; nothing was run.',
                                      code='review')
        return conn
    except BaseException:
        if conn.in_transaction:
            conn.execute('ROLLBACK')
        conn.close()
        raise


def _trace_record_spawn(audit, conn):
    """Commit the actual spawn timestamp before any bpftrace stdin is sent."""
    attempted_at, raw_target = conn.execute(
        'SELECT attempted_at, target FROM audit WHERE id = ?', (audit.id,)
    ).fetchone()
    target = json.loads(raw_target)
    target['spawned_at'] = cluster_recovery._spawn_stamp(attempted_at)
    conn.execute('UPDATE audit SET target = ? WHERE id = ?', (json.dumps(target), audit.id))
    conn.execute('COMMIT')


def _run_quitting(keys):
    """True when a workspace quit marked any run entry these keys hold (cluster_recovery.shutdown)."""
    with cluster_recovery._RUN_LOCK:
        return any(isinstance(cluster_recovery._RUNS.get(key), dict)
                   and cluster_recovery._RUNS[key].get('quitting') is True for key in keys)


def _record_spawn(audit, operation=OPERATION):
    """Durably stamp spawned_at on the pending audit row right after Popen succeeds."""
    conn = audit.store._transaction()
    try:
        row = conn.execute(
            'SELECT target, attempted_at FROM audit WHERE id = ? AND status = ? AND operation = ?',
            (audit.id, 'pending', operation),
        ).fetchone()
        if row is None:
            raise ValueError('The pending host-command audit could not record when SSH started.')
        target = json.loads(row[0])
        target['spawned_at'] = cluster_recovery._spawn_stamp(row[1])
        conn.execute('UPDATE audit SET target = ? WHERE id = ?', (json.dumps(target), audit.id))
        conn.execute('COMMIT')
    except BaseException:
        if conn.in_transaction:
            conn.execute('ROLLBACK')
        raise
    finally:
        conn.close()


def _open_sql(workspace, route, guard=None, session_password=None):
    """Open a guarded single-profile SQL connection, returning (conn_cm, password)."""
    from . import ui
    from .live import connection_options
    conn_dict = dict(route)
    if session_password is not None and not conn_dict.get('password'):
        conn_dict['password'] = session_password
    filled = ui._with_saved_password({'connection': conn_dict}, workspace)
    options = connection_options(filled['connection'])
    options.update(query_timeout=SQL_TIMEOUT, connect_timeout=SQL_TIMEOUT)
    password = options.get('password')
    if password:
        request_secrets.capture(password)
    conn = ui._group_guarded_connection(options, filled['connection'], workspace.store)
    if guard is not None:
        existing_guard = getattr(conn, '_login_guard', None)

        def combined_guard():
            guard()
            if existing_guard is not None:
                existing_guard()

        conn._login_guard = combined_guard
    return conn, password


def _read_sql_state(workspace, route, guard=None, read_cluster=True, session_password=None):
    """Read target SQL identity, uptime, main PID and (optionally) Galera/GR state."""
    sql = {'answered': False, 'version': None, 'hostname': None, 'pid_file': None, 'now': None, 'uptime': None}
    pid, pid_source = None, None
    galera_vars, galera_status = {}, {}
    gr_vars, gr_members = {}, None
    gr_members_error = None
    galera_errors, galera_failed = [], []
    password = session_password
    try:
        conn, password = _open_sql(workspace, route, guard=guard, session_password=session_password)
        with conn:
            try:
                rows = conn.query_rows(remote_service.SQL_IDENTITY)
                if rows and len(rows[0]) == 4:
                    sql.update(pid_file=rows[0][0], hostname=rows[0][1], now=rows[0][2],
                               version=rows[0][3], answered=True)
            except PartialReadError:
                sql['answered'] = True
            except ConnectorError as exc:
                if galera_peers._server_answered(exc):
                    sql['answered'] = True
                # C1: the cluster reads never ran, so the guards see a failed
                # read, never an answer without Galera variables.
                return {
                    'sql': sql, 'pid': None, 'pid_source': None,
                    'galera_vars': galera_vars, 'galera_status': galera_status,
                    'gr_vars': gr_vars, 'gr_members': gr_members, 'gr_members_error': None,
                    'password': password,
                    'galera_read_errors': [exc],
                    'galera_read_failed': ('identity',),
                }
            if not sql['answered']:
                return {
                    'sql': sql, 'pid': None, 'pid_source': None,
                    'galera_vars': galera_vars, 'galera_status': galera_status,
                    'gr_vars': gr_vars, 'gr_members': gr_members, 'gr_members_error': None,
                    'password': password,
                    'galera_read_errors': [ConnectorError(IDENTITY_UNREADABLE)],
                    'galera_read_failed': ('identity',),
                }
            try:
                rows = conn.query_rows(remote_service.SQL_UPTIME)
                if rows and len(rows[0]) >= 2 and str(rows[0][0]).casefold() == 'uptime':
                    sql['uptime'] = rows[0][1]
            except ConnectorError:
                pass
            try:
                rows = conn.query_rows(remote_service.SQL_MAIN_PID)
                if len(rows) == 1 and len(rows[0]) == 1:
                    found = remote_service._positive_pid(rows[0][0])
                    if found is not None:
                        pid, pid_source = found, 'performance_schema'
            except ConnectorError:
                pass
            if read_cluster:
                # A failed read is never a negative: keep the errors so the
                # guards can tell "not a cluster member" from "not readable".
                try:
                    for row in conn.query_rows(SQL_GALERA_VARS):
                        if len(row) >= 2:
                            galera_vars[str(row[0]).lower()] = row[1]
                except ConnectorError as exc:
                    galera_errors.append(exc)
                    galera_failed.append('vars')
                try:
                    for row in conn.query_rows(SQL_GALERA_STATUS):
                        if len(row) >= 2:
                            galera_status[str(row[0]).lower()] = row[1]
                except ConnectorError as exc:
                    galera_errors.append(exc)
                    galera_failed.append('status')
                gr_vars_read = False
                gr_vars_error = None
                try:
                    rows = conn.query_rows(SQL_GR_VARS)
                    if rows and len(rows[0]) in (5, 6, 7):
                        gr_vars = {
                            'server_uuid': rows[0][0],
                            'group_replication_start_on_boot': rows[0][1],
                            'group_replication_bootstrap_group': rows[0][2],
                            'group_replication_single_primary_mode': rows[0][3],
                            'super_read_only': rows[0][4],
                        }
                        if len(rows[0]) >= 6:
                            gr_vars['group_replication_group_name'] = rows[0][5]
                        if len(rows[0]) == 7:
                            gr_vars['persisted_group_replication_bootstrap_group'] = rows[0][6]
                            gr_vars['persisted_bootstrap_group_status'] = 'checked'
                        gr_vars_read = True
                except ConnectorError as exc:
                    gr_vars_error = str(exc)
                if not gr_vars_read:
                    fallback_read = False
                    try:
                        for row in conn.query_rows(SQL_GR_VARS_FALLBACK):
                            if len(row) >= 2:
                                gr_vars[str(row[0]).lower()] = row[1]
                        fallback_read = True
                    except ConnectorError:
                        pass
                    # Clean negative only from a server answer: 1193
                    # (ER_UNKNOWN_SYSTEM_VARIABLE, ../mysql-server/share/
                    # messages_to_clients.txt:4189) on the plugin's variables, or a
                    # variable listing without them. Neither read answering is unknown.
                    if not fallback_read and dbops.error_code(gr_vars_error or '') != 1193:
                        gr_vars['gr_variables_status'] = 'unreadable'
                    # Fail closed: the persisted check counts as done only when
                    # SQL_GR_VARS answered. A missing table (MySQL 5.7 has no
                    # performance_schema.persisted_variables) is 'unsupported';
                    # every other failure, privilege errors included, is
                    # 'unreadable' and refuses an active member's stop or restart.
                    err_lower = (gr_vars_error or '').lower()
                    version_text = str(sql.get('version') or '')
                    major = re.match(r'\s*(\d+)\.', version_text)
                    before_80 = bool(major) and int(major.group(1)) < 8
                    if '1146' in err_lower or '42s02' in err_lower or "doesn't exist" in err_lower:
                        gr_vars['persisted_bootstrap_group_status'] = 'unsupported'
                    elif before_80 and '1142' in err_lower and 'persisted_variables' in err_lower:
                        # MySQL 5.7 has no persisted_variables and answers 1142 instead
                        # of 1146 to an account without SELECT on performance_schema
                        # (mysql-5.7.44 storage/perfschema/pfs_engine_table.cc:1058-1077).
                        gr_vars['persisted_bootstrap_group_status'] = 'unsupported'
                    else:
                        gr_vars['persisted_bootstrap_group_status'] = 'unreadable'
                try:
                    rows = conn.query_rows(SQL_GR_MEMBERS)
                    gr_members = [
                        {
                            'member_id': row[0],
                            'member_host': row[1],
                            'member_port': _int_val(row[2]),
                            'state': str(row[3]).upper() if row[3] is not None else '',
                            'role': str(row[4]).upper() if len(row) > 4 and row[4] is not None else '',
                        }
                        for row in rows if len(row) >= 4
                    ]
                except ConnectorError as exc:
                    if 'member_role' in str(exc).lower():
                        try:
                            rows = conn.query_rows(SQL_GR_MEMBERS_57)
                            gr_members = [
                                {
                                    'member_id': row[0],
                                    'member_host': row[1],
                                    'member_port': _int_val(row[2]),
                                    'state': str(row[3]).upper() if row[3] is not None else '',
                                    'role': '',
                                }
                                for row in rows if len(row) >= 4
                            ]
                        except ConnectorError as exc57:
                            gr_members_error = str(exc57)
                    else:
                        gr_members_error = str(exc)
    except ConnectorError as exc:
        if galera_peers._server_answered(exc):
            sql['answered'] = True
        # A login the server refused (1040 Too many connections, 1045) is a
        # failed read too, never a member without Galera variables (C1).
        galera_errors.append(exc)
        galera_failed.append('connect')
    return {
        'sql': sql, 'pid': pid, 'pid_source': pid_source,
        'galera_vars': galera_vars, 'galera_status': galera_status,
        'gr_vars': gr_vars, 'gr_members': gr_members, 'gr_members_error': gr_members_error,
        'password': password,
        'galera_read_errors': galera_errors,
        'galera_read_failed': tuple(galera_failed),
    }


def _is_non_galera_statement_error(exc, conn=None):
    """True only when a reachable non-Galera server (ProxySQL Admin, Readyset) rejected a SQL probe.

    Network/transport errors (2000-2999), auth failures (Access denied,
    ClientAuthPluginError), and WSREP errors (e.g. 1047) always return False
    so unreachable or degraded peers still refuse.
    """
    from .connector import ClientAuthPluginError
    if isinstance(exc, ClientAuthPluginError) or not galera_peers._server_answered(exc):
        return False
    text = str(exc)
    lower = text.lower()
    if 'access denied' in lower or 'wsrep' in lower:
        return False
    code = getattr(exc, 'server_error_code', None)
    if type(code) is not int or code <= 0:
        code = dbops.error_code(text)
    if code == 1045 and 'proxysql admin error:' in lower:
        return True
    if code in (1064, 1193, 1235):
        return True
    if code == 1146 and 'performance_schema' not in lower:
        # A MySQL 5.7-based node (PXC 5.7) reads SHOW GLOBAL VARIABLES/STATUS from
        # performance_schema and answers 1146 when those tables are missing
        # after an upgrade without mysql_upgrade: that is a real peer, not a proxy.
        return True
    if code == 1105 and conn is not None:
        from . import proxysql, readyset
        for identify in (readyset.identify, proxysql.identify):
            try:
                matched, _ver = identify(conn)
                if matched:
                    return True
            except Exception:
                pass
    return False


_GALERA_CLUSTER_STATUSES = ('Primary', 'non-Primary', 'Disconnected')


def _on_off_text(value):
    flag = _bool_var(value)
    return 'ON' if flag is True else ('OFF' if flag is False else 'unknown')


def _galera_state_text(galera_status):
    """A known wsrep_local_state_comment, else the numeric state: never raw server text (SEC N4)."""
    from . import remote_cluster_actions
    comment = galera_status.get('wsrep_local_state_comment')
    known = (remote_cluster_actions._GALERA_STATE_COMMENTS.get(comment.strip().casefold())
             if isinstance(comment, str) else None)
    if known is not None:
        return known
    state = _int_val(galera_status.get('wsrep_local_state'))
    return str(state) if state is not None else 'unknown'


def _refuse_saved_galera_peer(store, member):
    if (isinstance(store.galera_node_effective(member['id']), dict)
            or _identity_is_galera(_saved_identity(member))):
        raise RemoteActionRefusal(
            'Topology member %s is saved as a Galera node but does not report wsrep_on=ON, so its Galera state '
            'cannot be confirmed. Nothing was run.' % (member.get('name') or member['id']),
            code='galera_peer_unhealthy',
            fix='Check that this saved connection still reaches that Galera node and that wsrep is ON there, '
                'or remove the member from the topology if it left the cluster.',
        )


def _read_galera_topology_peers(workspace, ctx, target_profile_id, consent_guard, cluster_state_uuid=None):
    """Read consenting saved topology members and keep the Galera peers of this cluster.

    Peers are members that report wsrep_on=ON (or this cluster's
    wsrep_cluster_state_uuid) and do not report another cluster's UUID; a
    member reporting wsrep_on=ON with no cluster UUID yet stays a peer and
    fails the health check. Async replicas, ProxySQL admin, Readyset and
    members of another Galera cluster are not peers. A member that cannot be
    reached still refuses. Members without a saved password are returned as
    unverified for the caller to judge.
    """
    peers = []
    unverified = []
    passwords = []
    if not ctx['consented_topology'] or not ctx['group_name']:
        return peers, unverified, passwords
    target_uuid = galera_recovery._uuid(cluster_state_uuid)
    other_members = [m for m in ctx['members'] if m['id'] != target_profile_id]
    for member in other_members:
        consent_guard()
        if not member.get('remember_password'):
            unverified.append(member)
            continue
        try:
            with group_members.open_group_member(
                workspace.store, ctx['group_name'], member, consent_guard,
                options_override={'query_timeout': SQL_TIMEOUT, 'connect_timeout': SQL_TIMEOUT},
            ) as (conn, opts):
                if opts.get('password'):
                    passwords.append(opts['password'])
                pvars, pstatus = {}, {}
                try:
                    for row in conn.query_rows(SQL_GALERA_VARS):
                        if len(row) >= 2:
                            pvars[str(row[0]).lower()] = row[1]
                    for row in conn.query_rows(SQL_GALERA_STATUS):
                        if len(row) >= 2:
                            pstatus[str(row[0]).lower()] = row[1]
                except ConnectorError as exc:
                    if _is_non_galera_statement_error(exc, conn=conn):
                        _refuse_saved_galera_peer(workspace.store, member)
                        continue
                    raise
                p_uuid = galera_recovery._uuid(pstatus.get('wsrep_cluster_state_uuid'))
                same_cluster = bool(target_uuid and p_uuid == target_uuid)
                if _bool_var(pvars.get('wsrep_on')) is not True and not same_cluster:
                    # Not a Galera node: an async replica, a plain server or a proxy
                    # that answered. A node that reports this cluster's UUID with
                    # wsrep_on=OFF stays a peer and fails the health check. Saved
                    # Galera evidence makes that answer a refusal, as in rolling restart.
                    _refuse_saved_galera_peer(workspace.store, member)
                    continue
                if target_uuid and p_uuid is not None and not same_cluster:
                    # Another Galera cluster (other history UUID): not a peer.
                    continue
                peers.append({
                    'profile_id': member['id'],
                    'name': member.get('name') or member['id'],
                    'vars': pvars,
                    'status': pstatus,
                })
        except ConnectorError:
            raise RemoteActionRefusal(
                'Galera topology peer %s could not be reached to confirm Primary and Synced state.'
                % (member.get('name') or member['id']),
                code='galera_peer_unhealthy',
                fix='Ensure every Galera peer is running, Primary and Synced before stopping or restarting this node.',
            ) from None
    return peers, unverified, passwords


def _check_galera_quorum(action, verb, workspace, ctx, target_profile_id, galera_vars, galera_status, galera_node,
                         consent_guard, read_failed=()):
    """Enforce Galera/PXC quorum and startup config guards across all surfaces.

    ``read_failed`` names the reads that raised ('vars', 'status'). A failed
    read is never "not a Galera node": only a server answer is a clean
    negative (wsrep_on OFF, or no wsrep_on variable at all as on MySQL).
    Plain MariaDB reports wsrep_on=OFF, wsrep_cluster_status=Disconnected and
    an empty wsrep_cluster_address (../mariadb-server/sql/wsrep_mysqld.cc:287,
    sql/sys_vars.cc:6406-6413), which is not Galera; a global wsrep_on=OFF on a
    node still in a component keeps reporting Primary or non-Primary
    (sql/wsrep_var.cc:112-152 leaves the provider connected).
    """
    warnings = []
    extra_passwords = []
    read_failed = tuple(read_failed or ())
    wsrep_on = _bool_var(galera_vars.get('wsrep_on'))
    raw_cluster_status = galera_status.get('wsrep_cluster_status')
    cluster_status = raw_cluster_status if raw_cluster_status in _GALERA_CLUSTER_STATUSES else None
    cluster_size = _int_val(galera_status.get('wsrep_cluster_size'))
    address = galera_vars.get('wsrep_cluster_address')
    address_set = isinstance(address, str) and bool(address.strip())
    if 'vars' in read_failed or ('status' in read_failed and 'wsrep_on' in galera_vars):
        raise RemoteActionRefusal(
            'The Galera state of this server could not be read (SHOW GLOBAL VARIABLES or SHOW GLOBAL STATUS '
            'failed), so it is not known whether this is a Galera node. Refusing to %s; nothing was run.' % verb,
            code='cluster_state_unreadable',
            fix='Make sure this account can run SHOW GLOBAL VARIABLES and SHOW GLOBAL STATUS on this server, '
                'then review again.',
        )
    is_galera = bool(
        wsrep_on is True
        or cluster_status in ('Primary', 'non-Primary')
        or (cluster_status == 'Disconnected' and (wsrep_on is not False or address_set))
        or (raw_cluster_status not in (None, '') and cluster_status is None)
    )
    if not is_galera:
        identity = _saved_identity(ctx.get('profile'))
        if isinstance(galera_node, dict) or _identity_is_galera(identity):
            evidence = ('saved Galera node access' if isinstance(galera_node, dict) else
                        'saved cluster kind %s' % identity['cluster_kind']
                        if identity.get('cluster_kind') in _GALERA_KINDS else 'saved Galera UUID')
            raise RemoteActionRefusal(
                'This server is saved as a Galera node (%s), but it reports no Galera membership (wsrep_on is '
                'not ON). Refusing to %s: the saved details may be out of date, or this connection may reach '
                'another server. Nothing was run.' % (evidence, verb),
                code='cluster_state_unreadable',
                fix='Check that this connection still reaches that Galera node. If the server left its Galera '
                    'cluster, take this connection out of its Galera topology in Connections (its saved node '
                    'access then no longer applies) and open Topology on it again so its saved details are updated.',
            )
        return None, warnings, extra_passwords

    if cluster_status != 'Primary':
        raise RemoteActionRefusal(
            'This Galera node is not in a Primary component (wsrep_cluster_status=%s). Refusing to %s.'
            % (cluster_status or 'unknown', verb),
            code='galera_non_primary',
            fix='Restore Primary quorum before stopping or restarting this node.',
        )
    if cluster_size is None or cluster_size <= 1:
        raise RemoteActionRefusal(
            'This is the only node in the Galera Primary component (wsrep_cluster_size=%s). '
            'Refusing to %s the sole Primary node.' % (cluster_size if cluster_size is not None else 'unknown', verb),
            code='galera_sole_primary',
            fix='Ensure at least two other Primary Synced peers are online before stopping or restarting this node.',
        )

    local_state = _int_val(galera_status.get('wsrep_local_state'))
    ready = _bool_var(galera_status.get('wsrep_ready'))
    if local_state != 4 or ready is not True:
        raise RemoteActionRefusal(
            'This Galera node is not Synced and ready (wsrep_local_state=%s, wsrep_ready=%s).'
            % (_galera_state_text(galera_status), _on_off_text(galera_status.get('wsrep_ready'))),
            code='galera_not_synced',
            fix='Wait until this node is Synced and wsrep_ready=ON before stopping or restarting it.',
        )

    # Refuse persistent bootstrap config or empty gcomm:// cluster address.
    addr_problem = _bootstrap_cluster_address_problem(galera_vars.get('wsrep_cluster_address'))
    if addr_problem:
        raise RemoteActionRefusal(
            addr_problem,
            code='galera_bootstrap_config',
            fix='Configure wsrep_cluster_address with peer addresses and remove any persistent bootstrap flag.',
        )
    saved_cfg = ((galera_node or {}).get('install') or {}).get('config') or {}
    if saved_cfg.get('wsrep_new_cluster') is True or saved_cfg.get('bootstrap_address') is True:
        raise RemoteActionRefusal(
            'Persistent --wsrep-new-cluster or bootstrap address is recorded for this Galera node.',
            code='galera_bootstrap_config',
            fix='Remove the persistent bootstrap option before restarting this node.',
        )

    cluster_weight = _int_val(galera_status.get('wsrep_cluster_weight'))
    parsed_weight = _parse_pc_weight(galera_vars.get('wsrep_provider_options'))
    if cluster_weight is not None and cluster_weight != cluster_size:
        if parsed_weight is None:
            raise RemoteActionRefusal(
                'Galera node weights differ (wsrep_cluster_weight=%d for %d nodes), and this node\'s pc.weight '
                'could not be read from wsrep_provider_options.' % (cluster_weight, cluster_size),
                code='galera_weight_unknown',
                fix='Verify pc.weight on every node before stopping or restarting this node.',
            )
        local_weight = parsed_weight
        total_pc_weight = cluster_weight
    else:
        local_weight = parsed_weight if parsed_weight is not None else 1
        total_pc_weight = cluster_weight if cluster_weight is not None else cluster_size

    # Only normalized UUIDs leave this function (refusals, impact, snapshot, audit).
    target_cluster_uuid = galera_recovery._uuid(galera_status.get('wsrep_cluster_state_uuid'))
    cluster_state_uuid = target_cluster_uuid
    gcomm_uuid = galera_recovery._uuid(galera_status.get('wsrep_gcomm_uuid'))
    target_fixed_gcomm = galera_recovery._fixed_uuid(gcomm_uuid) if gcomm_uuid else None

    peers, unverified_members, extra_passwords = _read_galera_topology_peers(
        workspace, ctx, target_profile_id, consent_guard, cluster_state_uuid=target_cluster_uuid,
    )
    peer_snapshot = []
    seen_gcomms = {target_fixed_gcomm} if target_fixed_gcomm else set()
    distinct_peers = 0
    if peers:
        peer_weight_sum = 0
        for peer in peers:
            pstatus = peer['status']
            pvars = peer['vars']
            p_wsrep_on = _bool_var(pvars.get('wsrep_on'))
            p_comp = pstatus.get('wsrep_cluster_status')
            p_state = _int_val(pstatus.get('wsrep_local_state'))
            p_ready = _bool_var(pstatus.get('wsrep_ready'))
            p_desync = _bool_var(pvars.get('wsrep_desync'))
            p_uuid = galera_recovery._uuid(pstatus.get('wsrep_cluster_state_uuid'))
            if (p_wsrep_on is not True or p_comp != 'Primary' or p_state != 4 or p_ready is not True
                    or p_desync is True or (target_cluster_uuid and p_uuid != target_cluster_uuid)):
                raise RemoteActionRefusal(
                    'Galera peer %s is not a healthy Synced Primary member (status=%s, state=%s, ready=%s, desync=%s).'
                    % (peer['name'], p_comp if p_comp in _GALERA_CLUSTER_STATUSES else 'unknown',
                       _galera_state_text(pstatus), _on_off_text(pstatus.get('wsrep_ready')),
                       _on_off_text(pvars.get('wsrep_desync'))),
                    code='galera_peer_unhealthy',
                    fix='Wait until every Galera peer is Primary, Synced, wsrep_ready=ON and wsrep_desync=OFF.',
                )
            # SEC N3: a peer is trusted only inside the target's own view.
            p_size = _int_val(pstatus.get('wsrep_cluster_size'))
            p_cluster_weight = _int_val(pstatus.get('wsrep_cluster_weight'))
            if p_size != cluster_size or (cluster_weight is not None and p_cluster_weight is not None
                                          and p_cluster_weight != cluster_weight):
                raise RemoteActionRefusal(
                    'Galera peer %s reports a different cluster view (wsrep_cluster_size=%s, wsrep_cluster_weight=%s) '
                    'than this node (wsrep_cluster_size=%d, wsrep_cluster_weight=%s). Refusing to %s.'
                    % (peer['name'], p_size if p_size is not None else 'unknown',
                       p_cluster_weight if p_cluster_weight is not None else 'unknown', cluster_size,
                       cluster_weight if cluster_weight is not None else 'unknown', verb),
                    code='galera_view_mismatch',
                    fix='Wait until every member agrees on wsrep_cluster_size and wsrep_cluster_weight, and check that '
                        'each saved topology member reaches the node it names.',
                )
            pw = _parse_pc_weight(pvars.get('wsrep_provider_options'))
            if pw is None:
                if cluster_weight is not None and cluster_weight != cluster_size:
                    raise RemoteActionRefusal(
                        'Galera peer %s pc.weight could not be read while cluster weights differ.' % peer['name'],
                        code='galera_weight_unknown',
                        fix='Verify pc.weight on every node before stopping or restarting this node.',
                    )
                pw = 1
            p_gcomm = galera_recovery._uuid(pstatus.get('wsrep_gcomm_uuid'))
            p_fixed = galera_recovery._fixed_uuid(p_gcomm) if p_gcomm else None
            if p_fixed is not None and p_fixed in seen_gcomms:
                # Duplicate alias or proxy forwarding to target or an already-counted peer:
                # never double-count its quorum weight.
                continue
            if p_fixed is not None:
                seen_gcomms.add(p_fixed)
            distinct_peers += 1
            peer_weight_sum += pw
            peer_snapshot.append([peer['profile_id'], p_gcomm, pw])

    for member in unverified_members:
        # Saved evidence is a restriction only: it can make a member count as a
        # peer that must be verified, never exempt one.
        known_galera = (isinstance(workspace.store.galera_node_effective(member['id']), dict)
                        or _identity_is_galera(_saved_identity(member)))
        if known_galera or distinct_peers < cluster_size - 1:
            raise RemoteActionRefusal(
                'Cannot verify Galera peer %s because its database password is not saved.'
                % (member.get('name') or member['id']),
                code='galera_peer_unverified',
                fix='Save passwords for all topology members so peer Synced state can be verified.',
            )

    if distinct_peers > cluster_size - 1:
        raise RemoteActionRefusal(
            '%d topology members report themselves as Synced Primary peers of this Galera node, but its own '
            'view counts %d other node(s) (wsrep_cluster_size=%d). Refusing to %s.'
            % (distinct_peers, cluster_size - 1, cluster_size, verb),
            code='galera_view_mismatch',
            fix='Check that each saved topology member reaches the node it names, and wait until the cluster view '
                'settles before stopping or restarting this node.',
        )
    max_remaining = max(0, total_pc_weight - local_weight)
    if distinct_peers > 0:
        if distinct_peers >= cluster_size - 1:
            # Peer answers never add weight beyond this node's own view.
            remaining_weight = min(peer_weight_sum, max_remaining)
        else:
            remaining_weight = max_remaining
            warnings.append(
                'Only %d of the %d other Galera nodes in this cluster were verified in this topology; the state of '
                'the other %d was inferred from wsrep_cluster_size (%d) and wsrep_cluster_weight (%d).'
                % (distinct_peers, cluster_size - 1, cluster_size - 1 - distinct_peers, cluster_size, total_pc_weight)
            )
    else:
        remaining_weight = max(0, total_pc_weight - local_weight)
        warnings.append(
            ('This connection is not opened as a topology, so peer Synced and wsrep_desync states were inferred from '
             'wsrep_cluster_size (%d) and wsrep_cluster_weight (%d).' % (cluster_size, total_pc_weight))
            if not ctx['consented_topology'] else
            ('No other Galera peers in this cluster were verified in this topology, so peer Synced and wsrep_desync '
             'states were inferred from wsrep_cluster_size (%d) and wsrep_cluster_weight (%d).' % (cluster_size, total_pc_weight))
        )

    # Quorum-loss guard (galera/gcomm/src/pc_proto.cpp:548-555): an ungraceful
    # stop/crash yields left=0, so require remaining_synced_weight * 2 > total_pc_weight.
    if remaining_weight * 2 <= total_pc_weight:
        raise RemoteActionRefusal(
            'Refusing to %s this Galera node: remaining Synced weight (%d of %d) would not retain a strict majority '
            'if the node stops ungracefully.' % (verb, remaining_weight, total_pc_weight),
            code='galera_quorum_loss',
            fix='Add or restore another Primary Synced Galera node (or arbitrator) so remaining weight exceeds half of total weight.',
        )

    recv_q = _int_val(galera_status.get('wsrep_local_recv_queue'))
    if recv_q and recv_q > 0:
        warnings.append('This node currently has %d write sets in wsrep_local_recv_queue.' % recv_q)

    impact = {
        'kind': 'galera',
        'cluster_size': cluster_size,
        'cluster_state_uuid': cluster_state_uuid,
        'member_uuid': gcomm_uuid,
        'local_weight': local_weight,
        'weight_before': total_pc_weight,
        'weight_after': remaining_weight,
        'quorum_before': True,
        'quorum_after': remaining_weight * 2 > total_pc_weight,
        'peers_checked': distinct_peers,
        'primary_failover': False,
        '_snapshot': {
            'kind': 'galera',
            'cluster_state_uuid': cluster_state_uuid,
            'cluster_size': cluster_size,
            'cluster_weight': total_pc_weight,
            'local_weight': local_weight,
            'gcomm_uuid': gcomm_uuid,
            'peers': sorted(peer_snapshot),
        },
    }
    return impact, warnings, extra_passwords


def _check_gr_quorum(action, verb, label, gr_vars, gr_members, gr_members_error, saved_member=False):
    """Enforce Group Replication / InnoDB Cluster quorum and boot-rejoin guards across all surfaces.

    A failed read is never "not a member": when neither GR variable read
    answered (``gr_variables_status`` 'unreadable' from _read_sql_state) this
    refuses cluster_state_unreadable. Only a server answer is a clean negative:
    1193 for the plugin's variables (MySQL without the plugin) or a variable
    listing without them. ``saved_member`` (this server's saved identity names a
    group) turns a live "no membership" answer into a refusal.
    """
    warnings = []
    if gr_vars.get('gr_variables_status') == 'unreadable':
        raise RemoteActionRefusal(
            'The Group Replication state of this server could not be read (neither SQL read of the '
            'group_replication variables answered), so it is not known whether this is a group member. '
            'Refusing to %s; nothing was run.' % verb,
            code='cluster_state_unreadable',
            fix='Make sure this account can read @@group_replication_* variables and '
                'performance_schema.replication_group_members on this server, then review again.',
        )
    server_uuid = gr_vars.get('server_uuid')
    bootstrap = _bool_var(gr_vars.get('group_replication_bootstrap_group'))
    persisted_status = gr_vars.get('persisted_bootstrap_group_status')
    raw_persisted_bootstrap = gr_vars.get('persisted_group_replication_bootstrap_group')
    persisted_present = (
        raw_persisted_bootstrap is not None
        and str(raw_persisted_bootstrap).strip().upper() not in ('', 'NULL')
    )
    persisted_bootstrap = _bool_var(raw_persisted_bootstrap) if persisted_present else None
    persisted_bootstrap_unsafe = bool(persisted_present and persisted_bootstrap is not False)
    start_on_boot = _bool_var(gr_vars.get('group_replication_start_on_boot'))
    single_primary = _bool_var(gr_vars.get('group_replication_single_primary_mode'))
    group_name_known = 'group_replication_group_name' in gr_vars
    raw_group_name = gr_vars.get('group_replication_group_name')
    group_name = ('' if raw_group_name is None or str(raw_group_name).strip() in ('', 'NULL')
                  else str(raw_group_name).strip())
    has_gr_vars = any(key in gr_vars for key in (
        'group_replication_group_name',
        'group_replication_start_on_boot',
        'group_replication_bootstrap_group',
        'group_replication_single_primary_mode',
    ))
    if has_gr_vars and persisted_status is None:
        # OPUS N9: a real server answers SQL_GR_VARS with 7 columns; an answer
        # without the persisted column did not check the persisted bootstrap flag.
        persisted_status = 'unreadable'

    def _not_a_member():
        if saved_member:
            raise RemoteActionRefusal(
                'This server is saved as a Group Replication member (saved group name), but it reports no '
                'Group Replication membership. Refusing to %s: the saved details may be out of date, or this '
                'connection may reach another server. Nothing was run.' % verb,
                code='cluster_state_unreadable',
                fix='Check that this connection still reaches that group member. If the server left its group, '
                    'open Topology on this connection again so its saved details are updated.',
            )
        return None, warnings

    def _raise_if_bootstrap_on(stop_or_restart=True):
        when = 'stopping or restarting' if stop_or_restart else 'restarting'
        if bootstrap is True and persisted_bootstrap_unsafe:
            raise RemoteActionRefusal(
                'group_replication_bootstrap_group is ON at runtime and persisted in '
                'performance_schema.persisted_variables. Restarting this server would create a split group.',
                code='gr_bootstrap_on',
                fix='Run SET GLOBAL group_replication_bootstrap_group = OFF and '
                    'RESET PERSIST IF EXISTS group_replication_bootstrap_group '
                    '(and check my.cnf, which cannot be read over SQL) before %s.' % when,
            )
        if persisted_bootstrap_unsafe:
            raise RemoteActionRefusal(
                'group_replication_bootstrap_group is persisted ON (or not OFF) in '
                'performance_schema.persisted_variables. The next start with group_replication_start_on_boot ON '
                'would bootstrap a new single-member split group even though the runtime value is OFF.',
                code='gr_bootstrap_on',
                fix='Run RESET PERSIST IF EXISTS group_replication_bootstrap_group '
                    '(and check my.cnf, which cannot be read over SQL) before %s.' % when,
            )
        if bootstrap is True:
            raise RemoteActionRefusal(
                'group_replication_bootstrap_group is ON. Restarting this server would create a split group.',
                code='gr_bootstrap_on',
                fix='Set GLOBAL group_replication_bootstrap_group = OFF '
                    '(and run RESET PERSIST IF EXISTS group_replication_bootstrap_group and check my.cnf '
                    'if set there) before %s.' % when,
            )

    if gr_members is None:
        _raise_if_bootstrap_on(stop_or_restart=False)
        if has_gr_vars:
            raise RemoteActionRefusal(
                'Group Replication is installed on this server, but performance_schema.replication_group_members '
                'could not be read to verify majority quorum.',
                code='gr_unreadable',
                fix='Enable performance_schema and grant SELECT on performance_schema.replication_group_members.',
            )
        return _not_a_member()

    if not gr_members:
        _raise_if_bootstrap_on(stop_or_restart=False)
        if not group_name:
            if has_gr_vars and persisted_status == 'unreadable':
                raise RemoteActionRefusal(
                    'Could not read performance_schema.persisted_variables to check whether '
                    'group_replication_bootstrap_group is persisted ON.',
                    code='gr_unreadable',
                    fix=('Make sure SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables answers on this '
                         'server (MySQL 8.0 and later need no privilege for it) before %s this server.')
                        % ('stopping' if action == 'service_stop' else 'restarting'),
                )
            return _not_a_member()

    local = next((m for m in gr_members if server_uuid and m.get('member_id') == server_uuid), None)
    if (len(gr_members) == 1 and local is not None and local.get('state') == 'OFFLINE'
            and group_name_known and not group_name
            and bootstrap is not True and not persisted_bootstrap_unsafe):
        # An unconfigured plugin (one OFFLINE row, no group name) is not a
        # member, unless SET PERSIST_ONLY left a group name and bootstrap ON
        # for the next boot: without the persisted read, refuse.
        if persisted_status == 'unreadable':
            raise RemoteActionRefusal(
                'Could not read performance_schema.persisted_variables to check whether '
                'group_replication_bootstrap_group is persisted ON.',
                code='gr_unreadable',
                fix=('Make sure SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables answers on this '
                         'server (MySQL 8.0 and later need no privilege for it) before %s this server.')
                    % ('stopping' if action == 'service_stop' else 'restarting'),
            )
        return _not_a_member()

    # Active or configured Group Replication member: enforce every guard (fail closed).
    _raise_if_bootstrap_on(stop_or_restart=True)
    total = len(gr_members)
    reachable = [m for m in gr_members if m.get('state') not in ('UNREACHABLE', 'OFFLINE', 'ERROR', '')]
    online = [m for m in gr_members if m.get('state') == 'ONLINE']
    if total == 0 or len(reachable) <= total // 2:
        raise RemoteActionRefusal(
            'This Group Replication group currently lacks majority quorum (%d of %d reachable).'
            % (len(reachable), total),
            code='gr_no_quorum',
            fix='Restore Group Replication quorum before stopping or restarting members.',
        )
    if local is None or local.get('state') != 'ONLINE':
        raw_state = local.get('state') if local else ''
        safe_state = raw_state if raw_state in _GR_KNOWN_STATES else 'unknown'
        raise RemoteActionRefusal(
            'This Group Replication member is not ONLINE (state=%s).' % safe_state,
            code='gr_member_not_online',
            fix='Ensure this member is ONLINE before stopping or restarting it.',
        )
    unhealthy = [m for m in gr_members if m.get('state') != 'ONLINE']
    if unhealthy:
        states = ', '.join(sorted({
            m.get('state') if m.get('state') in _GR_KNOWN_STATES else 'UNKNOWN'
            for m in unhealthy
        }))
        raise RemoteActionRefusal(
            'Another Group Replication member is not ONLINE (%s). Refusing to %s while the group is degraded.'
            % (states, verb),
            code='gr_unhealthy_member',
            fix='Wait until every group member is ONLINE before stopping or restarting this member.',
        )
    if len(online) <= 1:
        raise RemoteActionRefusal(
            'This is the only ONLINE member in the Group Replication group. Refusing to %s.' % verb,
            code='gr_sole_member',
            fix='Add ONLINE secondary members before stopping or restarting this member.',
        )
    if (len(online) - 1) <= (total // 2):
        raise RemoteActionRefusal(
            'Refusing to %s this Group Replication member: %d of %d members would remain ONLINE, '
            'risking loss of majority quorum.' % (verb, len(online) - 1, total),
            code='gr_quorum_loss',
            fix='Ensure enough ONLINE members exist so at least a strict majority remains while this member is down.',
        )

    # Checked after the group's own state so a quorum or health problem is
    # reported first; any failed read of the persisted value refuses.
    if persisted_status == 'unreadable':
        raise RemoteActionRefusal(
            'Could not read performance_schema.persisted_variables to check whether '
            'group_replication_bootstrap_group is persisted ON.',
            code='gr_unreadable',
            fix=('Make sure SELECT VARIABLE_VALUE FROM performance_schema.persisted_variables answers on this '
                 'server (MySQL 8.0 and later need no privilege for it) before %s this Group Replication member.')
                % ('stopping' if action == 'service_stop' else 'restarting'),
        )

    if action in ('service_restart', 'ic_restart_member') and start_on_boot is not True:
        raise RemoteActionRefusal(
            'group_replication_start_on_boot is OFF (or unknown). Restarting the service would boot this server '
            'with Group Replication OFFLINE.',
            code='gr_start_on_boot_off',
            fix='Persist group_replication_start_on_boot = ON (SET PERSIST group_replication_start_on_boot = ON) '
                'or use Stop/Start Group Replication in Topology.',
        )
    if action == 'service_stop' and start_on_boot is False:
        warnings.append(
            'group_replication_start_on_boot is OFF: when this service is started again, Group Replication will remain OFFLINE until started manually.'
        )

    # Multi-primary GR reports every ONLINE member as PRIMARY (member_info.cc:626-628)
    # and skips leader election when !in_primary_mode() (gcs_event_handlers.cc:1000-1002).
    member_role = local.get('role') or ''
    primary_failover = False
    if member_role == 'PRIMARY' and single_primary is not False:
        other_online = [m for m in online if m.get('member_id') != server_uuid]
        if not other_online:
            raise RemoteActionRefusal(
                'This is the only ONLINE PRIMARY member with no secondary available for election.',
                code='gr_sole_member',
                fix='Ensure at least one ONLINE secondary member is present before stopping or restarting the primary.',
            )
        primary_failover = True
        warnings.append(
            'This member is the current Group Replication PRIMARY. %s will trigger a primary failover; '
            'consider running Make primary in Topology first.' % label
        )

    # Engine ground truth: ../mysql-server/storage/perfschema/table_variables_info.cc:49-68 and
    # ../mysql-server/sql/set_var.cc:1851-1856 record only the current runtime variable source
    # (overwritten to DYNAMIC by SET GLOBAL); MySQL exposes no SQL view of option files (my.cnf) on disk.
    if persisted_status == 'checked':
        bootstrap_check = 'runtime_and_persisted'
        if persisted_bootstrap is False:
            my_cnf_note = (
                'group_replication_bootstrap_group is OFF at runtime and persisted OFF in '
                'performance_schema.persisted_variables, which overrides option files at startup '
                'unless persisted_globals_load is OFF.'
            )
        else:
            my_cnf_note = (
                'group_replication_bootstrap_group is OFF at runtime and not set in '
                'performance_schema.persisted_variables; an option-file (my.cnf) setting cannot be '
                'read over SQL, so confirm my.cnf does not set group_replication_bootstrap_group = ON '
                'before restarting.'
            )
    elif persisted_status == 'unsupported':
        bootstrap_check = 'runtime_only'
        my_cnf_note = (
            'group_replication_bootstrap_group is OFF at runtime; this server has no '
            'performance_schema.persisted_variables and an option-file (my.cnf) setting cannot be '
            'read over SQL, so confirm my.cnf does not set group_replication_bootstrap_group = ON '
            'before restarting.'
        )
    else:
        bootstrap_check = 'runtime_only'
        my_cnf_note = (
            'group_replication_bootstrap_group is OFF at runtime; persisted variables were not '
            'checked and an option-file (my.cnf) setting cannot be read over SQL, so confirm '
            'my.cnf does not set group_replication_bootstrap_group = ON before restarting.'
        )
    if action in ('service_restart', 'ic_restart_member') and persisted_status in ('checked', 'unsupported'):
        warnings.append(my_cnf_note)

    impact = {
        'kind': 'group_replication',
        'total_members': total,
        'online_before': len(online),
        'online_after': len(online) - 1,
        'quorum_before': len(reachable) > total // 2,
        'quorum_after': (len(online) - 1) > total // 2,
        'member_uuid': server_uuid,
        'member_role': member_role or None,
        'single_primary_mode': single_primary,
        'primary_failover': primary_failover,
        'start_on_boot': start_on_boot,
        'bootstrap_group_persisted': persisted_bootstrap,
        'bootstrap_group_check': bootstrap_check,
        'bootstrap_group_my_cnf_note': my_cnf_note,
        '_snapshot': {
            'kind': 'group_replication',
            'group_name': group_name or None,
            'member_uuid': server_uuid,
            'single_primary_mode': single_primary,
            'start_on_boot': start_on_boot,
            'bootstrap_group_persisted': persisted_bootstrap,
            'persisted_bootstrap_group_status': persisted_status,
            'members': sorted([m.get('member_id'), m.get('state'), m.get('role')] for m in gr_members),
        },
    }
    return impact, warnings


def _read_systemd_units(run_ro, units):
    result = remote_service.read_systemd_show(run_ro, units)
    output = result.get('output', '')
    lower = output.lower()
    if (result['exit_code'] == 127 or 'system has not been booted with systemd' in lower
            or ('failed to connect to bus' in lower and 'host is down' in lower)
            or re.search(r'systemctl: (?:command )?not found', lower)):
        raise RemoteActionRefusal(
            'This SSH host does not run Linux with systemd.',
            code='not_systemd',
            fix='Manage this service directly on the host.',
        )
    # Typed facts come from the text before the SSH secret is replaced; the
    # one free-text fact, FragmentPath, is redacted where it is shown.
    return remote_service.parse_show(galera_host.parse_text(result), units, hide=getattr(run_ro, 'hide', ()))


_GALERA_KINDS = ('galera', 'pxc')
_GR_KINDS = ('group_replication', 'innodb_cluster')


def _galera_use_rejoin(reason):
    return RemoteActionRefusal(
        'This stopped server is a Galera member (%s). Service Start skips the Galera rejoin and bootstrap '
        'checks, and a Galera node started this way can bootstrap a second Primary component; use Start / Rejoin '
        'instead. Nothing was run.' % reason,
        code='galera_use_rejoin',
        fix='Open the node through its saved topology and use Start / Rejoin (it checks a Primary Synced peer '
            'first), or Bootstrap Primary when every Galera node is stopped.',
    )


def _saved_identity(profile):
    identity = profile.get('topology_identity') if isinstance(profile, dict) else None
    return identity if isinstance(identity, dict) else {}


def _identity_is_galera(identity):
    return (identity.get('cluster_kind') in _GALERA_KINDS
            or bool(galera_recovery._uuid(identity.get('wsrep_cluster_uuid')))
            or bool(galera_recovery._uuid(identity.get('wsrep_node_uuid'))))


def _identity_is_group_replication(identity):
    """This server's saved identity names a Group Replication group (a read replica has no group name)."""
    return (bool(galera_recovery._uuid(identity.get('gr_group_name')))
            or identity.get('cluster_kind') == 'group_replication')


def _identity_is_not_galera(identity):
    """True only when this server's own saved evidence names it a Group Replication member.

    An async replica is no exemption: a Galera node can also replicate from
    another source (OPUS N1). A Cluster read that found no cluster leaves no
    saved marker (workspace_store.record_topology_identity drops an empty
    cluster_kind), so it cannot exempt either.
    """
    if _identity_is_galera(identity):
        return False
    return _identity_is_group_replication(identity)


def _service_start_membership(store, ctx, profile_id, link, galera_node):
    """Decide from saved local records only whether service_start targets a Galera member.

    A rebuilt Galera node (empty datadir) has no grastate.dat, so Galera
    defaults safe_to_bootstrap to true (../galera/galera/src/saved_state.cpp:28)
    and an empty gcomm:// address then bootstraps a new Primary component
    (../galera/galera/src/replicator_smm.cpp:337-346). Service Start therefore
    refuses every server known as a Galera member: a saved Galera record for
    this endpoint, this server's saved cluster identity, or saved Galera
    evidence on another member of its topology (unless this server's own saved
    identity names a Group Replication group; an async replica is no
    exemption, since a Galera node can also replicate from a source). No
    network read happens here; the live sibling probe in _preflight runs on
    every consented topology, exempted or not.
    """
    profile = ctx['profile']
    identity = _saved_identity(profile)
    endpoint_fp = link['bound']['endpoint_fingerprint']
    raw_node = store.galera_node_get(profile_id)
    if isinstance(galera_node, dict) or (
            isinstance(raw_node, dict)
            and (raw_node.get('bound') or {}).get('endpoint_fingerprint') == endpoint_fp):
        raise _galera_use_rejoin('saved Galera node record')
    if _identity_is_galera(identity):
        raise _galera_use_rejoin('saved cluster kind %s' % (identity.get('cluster_kind') or 'galera'))

    saved_group = (profile.get('group') or '').strip() if isinstance(profile.get('group'), str) else ''
    if ctx['consented_topology']:
        members = [m for m in ctx['members'] if m['id'] != profile_id]
        topology_group, topology_generation = ctx['group_name'], ctx['group_generation']
    elif saved_group:
        # Saved metadata only: no login to members of a topology that was not opened.
        saved_gen = profile.get('group_generation') or ''
        members = [
            m for m in store.list('profile')
            if m['id'] != profile_id and (m.get('group') or '') == saved_group
            and (m.get('group_generation') or '') == saved_gen
        ]
        topology_group, topology_generation = saved_group, saved_gen
    else:
        members, topology_group, topology_generation = [], None, None

    own_not_galera = _identity_is_not_galera(identity)
    for member in members:
        if not (isinstance(store.galera_node_effective(member['id']), dict)
                or _identity_is_galera(_saved_identity(member))):
            continue
        member_name = member.get('name') or member['id']
        if not own_not_galera:
            raise _galera_use_rejoin('saved Galera evidence on topology member %s' % member_name)
        if not ctx['consented_topology']:
            # H4: a saved claim is never a permission. The saved Group Replication
            # identity may exempt this server only when the topology is opened and
            # every member is read live (the sibling probe in _preflight).
            raise RemoteActionRefusal(
                'Topology member %s is saved as a Galera node, and this server was opened without its topology, '
                'so its saved Group Replication identity cannot be checked against live reads. A Galera node '
                'started with Service Start can bootstrap a second Primary component. Nothing was run.'
                % member_name,
                code='galera_use_rejoin',
                fix='Open this server through its saved topology, so Service Start reads every member live; if '
                    'it is a Galera node, use Start / Rejoin in Topology > Cluster actions instead.',
            )
    gr_group = galera_recovery._uuid(identity.get('gr_group_name'))
    return {
        'status': 'not_galera' if own_not_galera else 'unknown',
        'gr_member': own_not_galera,
        'evidence': {
            'cluster_kind': identity.get('cluster_kind') if isinstance(identity.get('cluster_kind'), str) else None,
            'gr_group_name': gr_group,
            'async_replica': bool(isinstance(identity.get('source_uuids'), list) and identity.get('source_uuids')),
        },
        'gr_group_name': gr_group,
        'topology_group': topology_group,
        'topology_generation': topology_generation,
        'topology_members': members,
    }


def _preflight(workspace, connection, profile_id, action, cancel_event=None, check_read_cancel=False):
    """Run all preflight reads, refusals, transport trust and token-binding construction."""
    store = workspace.store
    spec = _check_action(action)
    verb = spec['verb']
    is_stopped_action = spec['stopped']

    ctx = _resolve_target(store, connection, profile_id)
    decision, typed_guard = _policy_decision(ctx)

    raw_link = store.remote_access_get(profile_id)
    if raw_link is None or not raw_link.get('ssh_connection_id'):
        raise RemoteActionRefusal(
            'No SSH connection is linked to this server.',
            code='no_link',
            fix='Link an SSH connection in Remote management.',
        )
    link = store.remote_access_effective(profile_id)
    if link is None:
        raise RemoteActionRefusal(
            'The saved database endpoint changed after this SSH link was saved.',
            code='invalid_link',
            fix='Save the SSH link again in Remote management.',
        )
    link_core = remote_service._link_core(link)

    try:
        ssh = ssh_connections.get(store, link['ssh_connection_id'])
    except ValueError:
        raise RemoteActionRefusal(
            'The linked SSH connection no longer exists.',
            code='ssh_missing',
            fix='Link an existing SSH connection in Remote management.',
        ) from None

    if remote_service._is_all_user(ssh.get('user')):
        raise RemoteActionRefusal(
            'A user named ALL conflicts with the sudoers ALL keyword. Use another SSH user name.',
            code='sudo_unknown',
            fix='Configure an SSH user name other than ALL.',
            sudoers_line=None,
        )

    try:
        trust = cluster_recovery._host_keys(ssh)
    except ValueError as exc:
        raise RemoteActionRefusal(
            str(exc),
            code='host_key_unknown',
            fix="Trust this host's key in Files > SSH connections first.",
        ) from None

    galera_node = store.galera_node_effective(profile_id)
    galera_node_revision = galera_node['revision'] if isinstance(galera_node, dict) else None
    gcomm_from_store = ((galera_node or {}).get('install_provenance') or {}).get('gcomm_uuid')

    _check_no_pending(profile_id, ssh['id'], link.get('unit'), workspace, gcomm_uuid=gcomm_from_store)
    start_membership = None
    if action == 'service_start':
        start_membership = _service_start_membership(store, ctx, profile_id, link, galera_node)

    def current():
        if check_read_cancel:
            read_cancel.check()
        if cancel_event is not None and cancel_event.is_set():
            raise RemoteActionRefusal('Cancelled before SSH started. Nothing was run.', code='cancelled')
        _recheck_consent(store, connection, profile_id, ctx)
        if remote_service._link_core(store.remote_access_effective(profile_id)) != link_core:
            raise RemoteActionRefusal('Remote management changed. Review again; nothing was run.', code='link_changed')
        try:
            latest_ssh = ssh_connections.get(store, ssh['id'])
        except ValueError:
            raise RemoteActionRefusal('The linked SSH connection was removed. Nothing was run.', code='ssh_missing') from None
        if cluster_recovery._hash(latest_ssh) != cluster_recovery._hash(ssh):
            raise RemoteActionRefusal('The SSH connection changed. Review again; nothing was run.', code='ssh_changed')

    current()
    ssh_secret = None
    session_password = (connection.get('password')
                        if isinstance(connection.get('password'), str) and connection.get('password')
                        and ctx['active']['id'] == profile_id else None)
    if session_password:
        request_secrets.capture(session_password)
    db_password = session_password
    peer_passwords = []
    try:
        try:
            ssh_secret = cluster_recovery._secret(ssh)
        except ValueError as exc:
            raise RemoteActionRefusal(str(exc), code='ssh_auth') from None

        sql_data = _read_sql_state(workspace, ctx['route'], guard=current,
                                   read_cluster=not is_stopped_action,
                                   session_password=session_password)
        sql = sql_data['sql']
        pid = sql_data['pid']
        pid_source = sql_data['pid_source']
        db_password = sql_data['password']

        if is_stopped_action and sql.get('answered'):
            raise RemoteActionRefusal(
                'The database server answered over SQL. Stop it before running Start.',
                code='already_running',
                fix='Use Restart or Stop while the server is running.',
            )

        current()
        active_cancel = cancel_event if cancel_event is not None else (read_cancel.current() if check_read_cancel else None)
        alias = cluster_recovery._host_key_alias(ssh)

        def run_ro(argv, allow_truncated=False):
            current()
            result = galera_host.run(
                argv, ssh, ssh_secret, SSH_READ_TIMEOUT,
                cancel=active_cancel, cap=remote_service.OUTPUT_CAP,
                host_key_alias=alias, read_only=True, before_login=current,
            )
            if check_read_cancel:
                read_cancel.check()
            if cancel_event is not None and cancel_event.is_set():
                raise RemoteActionRefusal('Cancelled before SSH started. Nothing was run.', code='cancelled')
            if result.get('truncated') and allow_truncated:
                return result
            if result.get('exit_code') in (None, 255) or result.get('outcome') == 'unknown' or result.get('truncated'):
                err = remote_service._ssh_failure(result, ssh)
                raise RemoteActionRefusal(
                    _redact_text(str(err), ssh_secret, db_password),
                    code=getattr(err, 'reason', None) or 'ssh_error',
                )
            return result

        run_ro.hide = (ssh_secret,)
        units = (link['unit'],) if link['unit'] else galera_host.SERVICE_CANDIDATES
        services = _read_systemd_units(run_ro, units)

        # SFTP reads: /etc/hostname and optional @@pid_file.
        host_hostname = None
        sftp_notes = []
        open_sftp = cluster_recovery._transport_function(sftp, 'SftpSession', ('host_key_alias', 'pin_known_hosts'))
        try:
            with open_sftp(secret=ssh_secret, before_login=current, host_key_alias=alias,
                           pin_known_hosts=True, packet_timeout=SSH_READ_TIMEOUT,
                           **ssh_connections.session_spec(ssh)) as remote:
                current()
                if (not is_stopped_action and pid is None
                        and isinstance(sql.get('pid_file'), str) and sql['pid_file'] not in ('', 'NULL')):
                    raw = remote_service._file(remote, sql['pid_file'], 64, sftp_notes)
                    found = remote_service.parse_pid(raw)
                    if found is not None:
                        pid, pid_source = found, 'pid_file'
                current()
                raw_host = remote_service._file(remote, '/etc/hostname', 255, sftp_notes)
                if raw_host is not None:
                    try:
                        host_hostname = raw_host.decode('utf-8').strip()
                    except UnicodeError:
                        host_hostname = None
        except sftp.SftpError as exc:
            raise RemoteActionRefusal(
                _redact_text(str(exc), ssh_secret, db_password),
                code=getattr(exc, 'reason', None) or 'ssh_error',
            ) from None

        chosen = remote_service.choose_unit(link['unit'], services, pid)
        if chosen is None and is_stopped_action:
            saved_lp = link.get('last_proved')
            if isinstance(saved_lp, dict) and isinstance(saved_lp.get('unit'), str):
                ok_lp, _r = remote_service.validate_last_proved(
                    saved_lp, link['bound']['endpoint_fingerprint'], link['ssh_connection_id'], unit=saved_lp['unit'])
                if ok_lp:
                    candidate = remote_service.choose_unit(saved_lp['unit'], services, None)
                    if candidate is not None:
                        chosen = candidate

        if chosen is None:
            raise RemoteActionRefusal(
                'No single service unit could be selected.',
                code='no_unit',
                fix='Save the service unit in Remote management.',
            )
        unit = chosen['unit']
        remote_unit(unit)
        if chosen.get('load_state') in ('not-found', 'masked', 'error', None):
            raise RemoteActionRefusal(
                'The service unit %s is %s.' % (unit, chosen.get('load_state') or 'unavailable'),
                code='invalid_unit',
                fix='Save the installed service unit in Remote management.',
            )
        if unit == galera_host.BOOTSTRAP_UNIT:
            raise RemoteActionRefusal(
                'mysql@bootstrap.service is a bootstrap unit and cannot be managed with normal service actions.',
                code='bootstrap_unit',
                fix='Save the normal database service unit in Remote management.',
            )

        _check_no_pending(profile_id, ssh['id'], unit, workspace, gcomm_uuid=gcomm_from_store)

        # Build argv strictly on the server (no `--` after the verb; unit is validated by remote_unit).
        argv = ['sudo', '-n', '--', 'systemctl', verb, unit]
        try:
            command = galera_host._command(argv, remote_action=True)
        except ValueError as exc:
            raise RemoteActionRefusal(str(exc), code='invalid_command') from None

        # Local SSH transport trust audit (no remote login).
        try:
            transport = cluster_recovery._transport_trust(ssh, trust, argv)
        except ValueError as exc:
            raise RemoteActionRefusal(str(exc), code='transport_untrusted') from None

        # Exact per-verb passwordless sudo verification.
        verb_sudo, sudo_matched = remote_service.check_sudo_verb(run_ro, ssh['user'], unit, verb=verb)
        if verb_sudo['status'] != 'ok':
            raise RemoteActionRefusal(
                verb_sudo['detail'],
                code='sudo_' + verb_sudo['status'],
                fix=('Install sudo and grant passwordless sudo for systemctl %s %s.' % (verb, unit)
                     if verb_sudo['status'] == 'missing' else
                     'Grant passwordless sudo for systemctl %s %s on this host.' % (verb, unit)),
                sudoers_line=verb_sudo.get('sudoers_line'),
            )

        warnings = []
        cluster_impact = None
        verify_kind = None
        cluster_snapshot = {'kind': 'none'}
        member_uuid = None
        galera_cluster_uuid = None
        gr_group_name = None
        gr_view_fixed = None
        gr_member_ids_before = None

        safe_fragment = (_redact_text(chosen['fragment_path'], ssh_secret, db_password)
                         if chosen.get('fragment_path') else None)

        if not is_stopped_action:
            if chosen.get('active_state') != 'active':
                raise RemoteActionRefusal(
                    'The service %s is not active (%s).' % (unit, chosen.get('active_state') or 'unknown'),
                    code='not_active',
                    fix='Start the service instead.' if chosen.get('active_state') in ('inactive', 'failed')
                    else 'Wait for the service state to settle and refresh.',
                )
            proof = remote_service.prove(sql, chosen, pid, host_hostname, pid_source=pid_source, ssh_user=ssh['user'])
            if proof['status'] != 'proved':
                raise RemoteActionRefusal(
                    'Same-machine proof is %s: %s' % (proof['status'], proof['detail']),
                    code='proof_' + proof['status'],
                    fix='Establish full same-machine proof (matching PID, start time and hostname) before running service actions.',
                )
            proof_out = dict(
                proof,
                mode='live',
                main_pid=chosen.get('main_pid'),
                started_at=chosen.get('started_at'),
                fragment_path=safe_fragment,
                timeout_stop_s=chosen.get('timeout_stop_s'),
                timeout_start_s=chosen.get('timeout_start_s'),
            )
            safe_sql_host = (_redact_text(remote_service._hostname_label(sql.get('hostname')), ssh_secret, db_password)
                             if remote_service._hostname_label(sql.get('hostname')) else None)
            safe_ssh_host = (_redact_text(remote_service._hostname_label(host_hostname), ssh_secret, db_password)
                             if remote_service._hostname_label(host_hostname) else None)
            proof_facts = {
                'mode': 'live',
                'status': 'proved',
                'main_pid': chosen.get('main_pid'),
                'started_at': chosen.get('started_at'),
                'fragment_path': safe_fragment,
                'sql_hostname': safe_sql_host,
                'host_hostname': safe_ssh_host,
                'pid_source': pid_source,
            }

            # Cluster quorum guards on EVERY surface (Galera and Group Replication).
            galera_impact, g_warn, peer_passwords = _check_galera_quorum(
                action, verb, workspace, ctx, profile_id,
                sql_data['galera_vars'], sql_data['galera_status'], galera_node, current,
                read_failed=sql_data.get('galera_read_failed', ()),
            )
            if galera_impact is not None:
                cluster_snapshot = galera_impact.pop('_snapshot')
                cluster_impact = galera_impact
                member_uuid = galera_impact.get('member_uuid')
                galera_cluster_uuid = galera_recovery._uuid(galera_impact.get('cluster_state_uuid'))
                warnings.extend(g_warn)
                if member_uuid or galera_cluster_uuid:
                    _check_no_pending(
                        profile_id, ssh['id'], unit, workspace,
                        gcomm_uuid=member_uuid, galera_cluster_uuid=galera_cluster_uuid,
                    )
            else:
                gr_impact, gr_warn = _check_gr_quorum(
                    action, verb, spec['label'],
                    sql_data['gr_vars'], sql_data['gr_members'], sql_data['gr_members_error'],
                    saved_member=_identity_is_group_replication(_saved_identity(ctx['profile'])),
                )
                if gr_impact is not None:
                    cluster_snapshot = gr_impact.pop('_snapshot')
                    cluster_impact = gr_impact
                    member_uuid = gr_impact.get('member_uuid')
                    gr_group_name = galera_recovery._uuid(cluster_snapshot.get('group_name'))
                    warnings.extend(gr_warn)
                    if gr_group_name:
                        _check_no_pending(
                            profile_id, ssh['id'], unit, workspace,
                            gr_group_name=gr_group_name,
                        )
                    if action == 'service_restart':
                        # Exact rejoin: verification compares this fixed part (bound in the
                        # token through the snapshot) and the reviewed member IDs.
                        gr_view_fixed = _read_gr_view_fixed(workspace, ctx['route'], guard=current,
                                                            session_password=session_password)
                        cluster_snapshot['view_id_fixed'] = gr_view_fixed
                        gr_member_ids_before = sorted(
                            m[0] for m in cluster_snapshot.get('members') or [] if isinstance(m[0], str) and m[0])
                        if gr_view_fixed is None:
                            warnings.append(_gr_view_unreadable_warning())
        else:
            if chosen.get('active_state') not in ('inactive', 'failed') or chosen.get('main_pid') != 0:
                raise RemoteActionRefusal(
                    'The service %s is not cleanly stopped (state=%s, MainPID=%s).'
                    % (unit, chosen.get('active_state') or 'unknown', chosen.get('main_pid')),
                    code='not_stopped',
                    fix='Wait for the service to stop completely before starting it.',
                )
            saved_lp = link.get('last_proved')
            ok_lp, lp_reason = remote_service.validate_last_proved(
                saved_lp, link['bound']['endpoint_fingerprint'], link['ssh_connection_id'],
                unit=unit, host_key_fingerprint=trust['fingerprint'],
                host_hostname=host_hostname, require_hostname=True,
            )
            if not ok_lp:
                raise RemoteActionRefusal(
                    lp_reason or 'Saved same-machine proof is missing or does not match.',
                    code='proof_missing' if not isinstance(saved_lp, dict) else 'proof_mismatch',
                    fix='Start the service on the host and refresh Service status to save current same-machine proof.',
                )
            # R2, SEC N5, OPUS N1: a live probe of every consenting topology
            # member, whatever this server's saved identity says (local checks
            # ran before any network read, in _service_start_membership). A
            # sibling that reports wsrep_on=ON refuses; a sibling that cannot
            # be read refuses when membership is unknown (a failed read is never
            # a negative) and is named in the bound warning otherwise.
            topology_peers_checked = []
            unchecked_names = []
            if ctx['consented_topology'] and start_membership['topology_members']:
                for sibling in start_membership['topology_members']:
                    current()
                    sibling_name = sibling.get('name') or sibling['id']
                    if not sibling.get('remember_password'):
                        topology_peers_checked.append([sibling['id'], 'no_saved_password'])
                        unchecked_names.append(sibling_name)
                        continue
                    try:
                        with group_members.open_group_member(
                            store, ctx['group_name'], sibling, current,
                            options_override={'query_timeout': SQL_TIMEOUT, 'connect_timeout': SQL_TIMEOUT},
                        ) as (pconn, popts):
                            if popts.get('password'):
                                peer_passwords.append(popts['password'])
                            pvars = {}
                            try:
                                for row in pconn.query_rows(SQL_GALERA_VARS):
                                    if len(row) >= 2:
                                        pvars[str(row[0]).lower()] = row[1]
                            except ConnectorError as exc:
                                if _is_non_galera_statement_error(exc, conn=pconn):
                                    topology_peers_checked.append([sibling['id'], 'non_galera'])
                                    continue
                                raise
                            if _bool_var(pvars.get('wsrep_on')) is True:
                                raise _galera_use_rejoin('a member of its topology reports wsrep_on=ON')
                            topology_peers_checked.append([sibling['id'], 'non_galera'])
                    except ConnectorError:
                        if start_membership['status'] == 'unknown':
                            raise RemoteActionRefusal(
                                'Topology member %s could not be read, so it is not known whether this stopped '
                                'server belongs to a Galera cluster. Refusing to start it; nothing was run.'
                                % sibling_name,
                                code='cluster_state_unreadable',
                                fix='Make every member of this topology reachable over SQL first, or use Start / '
                                    'Rejoin in Topology > Cluster actions if this server is a Galera node.',
                            ) from None
                        topology_peers_checked.append([sibling['id'], 'unreachable'])
                        unchecked_names.append(sibling_name)

            if start_membership['status'] == 'unknown':
                membership_text = ('Galera membership of this stopped server could not be confirmed: it has no '
                                   'saved Galera record and no saved cluster kind')
                if ctx['consented_topology'] and start_membership['topology_members']:
                    membership_text += ', and the topology members that were read do not report wsrep_on=ON.'
                elif start_membership['topology_members']:
                    membership_text += ('; its topology was not opened, so the other members were checked from '
                                        'saved details only.')
                else:
                    membership_text += '.'
            else:
                membership_text = ('This server\'s saved identity names it a Group Replication member. That is a '
                                   'saved claim, not a live read, so its Galera membership was not confirmed.')
            if unchecked_names:
                membership_text += ' Not checked: %s.' % ', '.join(sorted(unchecked_names))
            warnings.append(
                membership_text + ' If it belongs to a Galera cluster, cancel and use Start / Rejoin in Topology > Cluster actions '
                'instead: a Galera node started this way can bootstrap a second Primary component.'
            )
            if start_membership.get('gr_member'):
                # OPUS N2 and hardening (e): verify as a group member, so a
                # one-member split group is never reported as verified.
                verify_kind = 'group_replication'
                warnings.append(
                    'This server is saved as a Group Replication member, so verification waits for it to be ONLINE '
                    'in its group with at least one other member; a member that starts alone in a new group is not '
                    'reported as verified. The persisted group_replication_bootstrap_group value cannot be read '
                    'while the server is stopped: confirm that neither mysqld-auto.cnf (SET PERSIST) nor my.cnf '
                    'sets it ON, or this start bootstraps a new group.'
                )
            stopped_membership = {
                'membership_status': start_membership['status'],
                'evidence': start_membership['evidence'],
                'topology_group': start_membership['topology_group'],
                'topology_generation': start_membership['topology_generation'],
                'topology_members': sorted(m['id'] for m in start_membership['topology_members']),
                'topology_peers_checked': sorted(topology_peers_checked),
                'verify_kind': verify_kind,
            }
            gr_group_name = start_membership['gr_group_name']
            if gr_group_name:
                _check_no_pending(profile_id, ssh['id'], unit, workspace, gr_group_name=gr_group_name)
            cluster_snapshot = dict(stopped_membership, kind='stopped_service_start')

            lp_summary = remote_service.last_proved_summary(
                saved_lp, link['bound']['endpoint_fingerprint'], link['ssh_connection_id'],
                unit=unit, host_key_fingerprint=trust['fingerprint'],
                host_hostname=host_hostname, require_hostname=True,
            )
            proof_out = {
                'mode': 'last_proved',
                'status': 'proved',
                'detail': 'Matched saved same-machine proof from %s and live /etc/hostname.'
                          % (lp_summary.get('proved_at') or 'earlier read'),
                'last_proved': lp_summary,
                'fragment_path': safe_fragment,
                'timeout_stop_s': chosen.get('timeout_stop_s'),
                'timeout_start_s': chosen.get('timeout_start_s'),
            }
            safe_ssh_host = (_redact_text(remote_service._hostname_label(host_hostname), ssh_secret, db_password)
                             if remote_service._hostname_label(host_hostname) else None)
            proof_facts = {
                'mode': 'last_proved',
                'proved_at': saved_lp.get('proved_at'),
                'endpoint_fingerprint': saved_lp.get('endpoint_fingerprint'),
                'ssh_connection_id': saved_lp.get('ssh_connection_id'),
                'unit': saved_lp.get('unit'),
                'host_key_fingerprint': saved_lp.get('host_key_fingerprint'),
                'hostname': safe_ssh_host,
                'fragment_path': safe_fragment,
                'grastate_uuid': None,
                'gvwstate_my_uuid': None,
                'cluster_membership': stopped_membership,
            }

        # Re-read local authority and host keys after network/local-tool work.
        current()
        latest_keys = cluster_recovery._host_keys(ssh)
        if latest_keys != trust:
            raise RemoteActionRefusal(
                'The SSH trusted-key file changed during preflight. Review again; nothing was run.',
                code='host_key_changed',
            )

        identity = {
            'database': dbops.connection_identity(ctx['route'], ctx['safety']),
            'ssh_fingerprint': ssh_connections._fingerprint(ssh),
            'requesting_endpoint': dbops.identity_endpoint(dbops.connection_identity(connection)),
        }
        cluster_snapshot_hash = cluster_recovery._hash(cluster_snapshot)
        details = {
            'action': action,
            'argv': list(argv),
            'unit': unit,
            'ssh_id': ssh['id'],
            'ssh_record_hash': cluster_recovery._hash(ssh),
            'host_key_fingerprint': trust['fingerprint'],
            'known_hosts_hash': trust['file_hash'],
            'ssh_known_hosts_path': trust['path'],
            'transport': transport,
            'remote_access_revision': link['revision'],
            'galera_node_revision': galera_node_revision,
            'proof_facts': proof_facts,
            'sudo_matched_command': sudo_matched,
            'cluster_snapshot_hash': cluster_snapshot_hash,
            'order': None,
            'ack': None,
        }
        profile_name = ctx['profile'].get('name') or profile_id
        ssh_target = '%s@%s:%s' % (transport['user'], ssh['host'], ssh.get('port') or 22)
        return {
            'ctx': ctx,
            'decision': decision,
            'typed_guard': typed_guard,
            'profile_name': profile_name,
            'link': link,
            'link_core': link_core,
            'ssh': ssh,
            'ssh_secret': ssh_secret,
            'session_password': session_password,
            'db_password': db_password,
            'peer_passwords': peer_passwords,
            'trust': trust,
            'transport': transport,
            'ssh_target': ssh_target,
            'service': chosen,
            'unit': unit,
            'verb': verb,
            'label': spec['label'],
            'argv': argv,
            'command': command,
            'proof': proof_out,
            'proof_facts': proof_facts,
            'sudo': dict(verb_sudo, verb=verb, matched_command=sudo_matched),
            'sudo_matched': sudo_matched,
            'cluster_impact': cluster_impact,
            'cluster_kind': cluster_impact['kind'] if cluster_impact else verify_kind,
            'member_uuid': member_uuid,
            'galera_cluster_uuid': galera_cluster_uuid,
            'gr_group_name': gr_group_name,
            'warnings': warnings,
            'identity': identity,
            'details': details,
            'sql_version': sql.get('version'),
            'host_hostname': host_hostname,
            'gr_view_fixed': gr_view_fixed,
            'gr_member_ids_before': gr_member_ids_before,
        }
    except RemoteActionRefusal:
        raise
    except read_cancel.CancelledRead:
        raise
    except Exception as exc:
        raise RemoteActionRefusal(
            _redact_text(str(exc), ssh_secret, db_password, *peer_passwords),
            code='preflight_error',
        ) from None


@request_secrets.scoped
def plan(payload, workspace):
    """Plan one reviewed Phase 2 service action and issue a bound one-use review token."""
    from . import ui
    _check_workspace(workspace)
    _check_fields(payload, PLAN_FIELDS)
    connection = _check_connection_dict(payload['connection'])
    profile_id = _check_profile_id(payload['profile_id'])
    action = payload['action']
    _check_action(action)
    _check_options(payload['options'], action)

    read_cancel.check()
    pre = _preflight(workspace, connection, profile_id, action, check_read_cancel=True)
    tokens = ui._review_tokens(workspace)
    review_token = tokens.issue(OPERATION, pre['identity'], pre['details'])
    progress_id = secrets.token_hex(16)
    policy_out = {
        key: pre['decision'].get(key)
        for key in ('action', 'kind', 'category', 'connection_type', 'read_only', 'tone', 'title', 'text')
    }
    return {
        'schema': PLAN_SCHEMA,
        'action': action,
        'label': pre['label'],
        'danger': True,
        'profile_id': profile_id,
        'profile_name': pre['profile_name'],
        'unit': pre['unit'],
        'ssh_target': pre['ssh_target'],
        'host_key_fingerprint': pre['trust']['fingerprint'],
        'runs_as': 'root via sudo -n',
        'commands': [{
            'profile_id': profile_id,
            'profile_name': pre['profile_name'],
            'unit': pre['unit'],
            'argv': list(pre['argv']),
            'command': pre['command'],
        }],
        'proof': pre['proof'],
        'sudo': pre['sudo'],
        'cluster_impact': pre['cluster_impact'],
        'warnings': pre['warnings'],
        'typed_guard': pre['typed_guard'],
        'progress_id': progress_id,
        'review_token': review_token,
        'expires_in': tokens.ttl,
        'policy': policy_out,
    }


def _view_id_fixed_part(value):
    """The fixed part of a Group Replication VIEW_ID, or None when the value is not one."""
    if not isinstance(value, str):
        return None
    match = _VIEW_ID_RE.fullmatch(value)
    return match.group(1) if match else None


def _read_gr_view_fixed(workspace, route, guard=None, session_password=None):
    """Read the local member's VIEW_ID fixed part over one guarded connection.

    Returns None when it could not be read. A failed read is never evidence:
    callers never treat None as a match.
    """
    try:
        conn, _pw = _open_sql(workspace, route, guard=guard, session_password=session_password)
        with conn:
            rows = conn.query_rows(SQL_GR_VIEW_ID)
    except RemoteActionRefusal:
        raise
    except Exception:
        return None
    if len(rows) != 1 or len(rows[0]) != 1:
        return None
    return _view_id_fixed_part(rows[0][0])


def _gr_view_unreadable_warning():
    return ('The Group Replication VIEW_ID of this member could not be read, so verification compares '
            'member IDs only: it checks that a member of the reviewed group is ONLINE beside it, not that '
            'it rejoined the same group view.')


def _gr_rejoin_problem(sql_state, before_view_fixed, before_member_ids, read_view):
    """Return (state, detail) when a GR restart did not rejoin the reviewed group, else None.

    *read_view* reads the VIEW_ID fixed part now (None when unreadable).
    A member that boots its own group can come back ONLINE with peers that
    joined it; the fixed part of VIEW_ID then differs from the reviewed one.
    """
    if before_member_ids:
        suuid = (sql_state.get('gr_vars') or {}).get('server_uuid')
        peers_back = [m for m in (sql_state.get('gr_members') or [])
                      if m.get('state') == 'ONLINE' and m.get('member_id') != suuid
                      and m.get('member_id') in before_member_ids]
        if not peers_back:
            return 'pending', None
    if before_view_fixed:
        now_fixed = read_view()
        if now_fixed is None:
            return 'pending', None
        if now_fixed != before_view_fixed:
            return 'failed', ('The member is ONLINE in another group view (VIEW_ID fixed part %s, reviewed %s): '
                              'it booted a new group instead of rejoining the reviewed one.'
                              % (now_fixed, before_view_fixed))
    return None


def _start_became_galera_detail(galera_status, wsrep_on=True):
    """The failed verification of a Service Start that came up as a Galera node (C3): allowlisted words only."""
    size = _int_val(galera_status.get('wsrep_cluster_size'))
    status = galera_status.get('wsrep_cluster_status')
    status = status if status in _GALERA_CLUSTER_STATUSES else 'unknown'
    if size is not None and size > 0:
        component = 'a %s component of %d node%s' % (status, size, '' if size == 1 else 's')
    else:
        component = 'a %s component of unknown size' % status
    evidence = ('wsrep_on=ON' if wsrep_on is True else
                'its wsrep_cluster_status names a component, and SHOW GLOBAL VARIABLES failed')
    detail = ('The server started as a Galera node (%s) in %s. Service Start was not planned as a '
              'Galera start, so it did not check for a Primary Synced peer first.' % (evidence, component))
    if size == 1:
        detail += ' A one-node component can be a new cluster that bootstrapped alone.'
    return detail + (' Check this node and its cluster before running another action; for a Galera node, use '
                     'Start / Rejoin in Topology > Cluster actions.')


def _verify_poll_calls():
    """Every bounded call one verification poll can make, with its own bound in seconds.

    A poll (``_verify_after``, ``_verify_cluster_node``) reads systemd twice
    at most (the second form without --timestamp), runs SELECT 1, the
    ``_read_sql_state`` statements one client call each, the Group
    Replication VIEW_ID, then one SFTP session for the pid file and
    /etc/hostname. A client call is bounded by its query timeout plus process
    cleanup; an SSH read by its timeout plus galera_host cleanup; an SFTP
    request by a send wait and a reply wait (packet timeout each); a small
    file read by LSTAT, OPEN, FSTAT and CLOSE requests plus its READ loop
    deadline and the request in flight at that deadline.
    """
    from . import connector
    ssh_call = SSH_READ_TIMEOUT + galera_host._CLEANUP_SECONDS
    sql_call = SQL_TIMEOUT + connector.PROCESS_CLEANUP_TIMEOUT
    request = 2 * SSH_READ_TIMEOUT
    sftp_sign_in = 2 * SSH_READ_TIMEOUT + request
    sftp_small_read = 4 * request + sftp.READ_SMALL_DEADLINE + request
    sftp_close = 2 + 3 * 2
    return (
        ('systemctl show, then the form without --timestamp', 2, ssh_call),
        ('SELECT 1', 1, sql_call),
        ('_read_sql_state statements (identity, uptime, main PID, Galera variables and status, '
         'GR variables and fallback, GR members and the 5.7 form)', 9, sql_call),
        ('Group Replication VIEW_ID', 1, sql_call),
        ('SFTP sign-in (INIT, VERSION, limits@openssh.com)', 1, sftp_sign_in),
        ('SFTP small reads (pid file, /etc/hostname)', 2, sftp_small_read),
        ('SFTP close (process wait and three reader joins)', 1, sftp_close),
    )


def _verify_poll_bound_s():
    """Seconds one verification poll can take: the sum of its bounded calls."""
    return int(math.ceil(sum(count * seconds for _name, count, seconds in _verify_poll_calls())))


def _verify_after(workspace, pre, cancel_event):
    """Bounded cancellable post-action verification poll (Design section 2.3)."""
    action = pre['details']['action']
    unit = pre['unit']
    ssh = pre['ssh']
    ssh_secret = pre['ssh_secret']
    alias = cluster_recovery._host_key_alias(ssh)
    before_pid = pre['service'].get('main_pid')
    before_started = pre['service'].get('started_at')
    cluster_kind = pre['cluster_kind']
    before_gr_role = (pre['cluster_impact'] or {}).get('member_role')
    before_gr_total = _int_val((pre['cluster_impact'] or {}).get('total_members'))
    before_galera_uuid = (pre['cluster_impact'] or {}).get('cluster_state_uuid')
    verify_timeout = VERIFY_GALERA_TIMEOUT_S if cluster_kind == 'galera' else VERIFY_TIMEOUT_S
    deadline = time.monotonic() + verify_timeout
    last_galera_joining = False
    last_snapshot = {}
    recorded_proof = None
    cluster_mod = None

    profile_id = pre['ctx']['profile']['id']
    expected_link_core = dict(pre['link_core'])

    def poll_guard():
        if cancel_event.is_set():
            raise RemoteActionRefusal('Verification cancelled.', code='cancelled')
        latest_profile = workspace.store.get('profile', profile_id)
        if not isinstance(latest_profile, dict) or not _same_endpoint(latest_profile, pre['ctx']['profile']):
            raise RemoteActionRefusal('The saved endpoint changed during verification.', code='endpoint_changed')
        latest_link = workspace.store.remote_access_effective(profile_id)
        if remote_service._link_core(latest_link) != expected_link_core:
            raise RemoteActionRefusal('Remote management changed during verification.', code='link_changed')
        try:
            latest_ssh = ssh_connections.get(workspace.store, pre['ssh']['id'])
        except ValueError:
            raise RemoteActionRefusal('The SSH connection was removed during verification.', code='ssh_missing') from None
        if cluster_recovery._hash(latest_ssh) != pre['details']['ssh_record_hash']:
            raise RemoteActionRefusal('The SSH connection changed during verification.', code='ssh_changed')
        try:
            latest_trust = cluster_recovery._host_keys(latest_ssh)
        except ValueError as exc:
            raise RemoteActionRefusal(str(exc), code='host_key_unknown') from None
        if latest_trust != pre['trust']:
            raise RemoteActionRefusal('The SSH trusted-key file changed during verification.', code='host_key_changed')

    def refusal_verification(exc):
        if exc.code == 'cancelled' or cancel_event.is_set():
            return {
                'state': 'cancelled',
                'detail': 'Verification was cancelled after the command exited 0.',
            }, None
        return dict(last_snapshot, state='failed', detail=str(exc)), None

    def value_error_verification(exc):
        try:
            poll_guard()
        except RemoteActionRefusal as refusal:
            return refusal_verification(refusal)
        return dict(last_snapshot, state='failed',
                    detail=_redact_text(str(exc), ssh_secret, pre['db_password'])), None

    while True:
        try:
            poll_guard()
        except RemoteActionRefusal as exc:
            return refusal_verification(exc)

        # 1. Read systemd state for the single canonical unit.
        svc = None
        try:
            res = remote_service.read_systemd_show(
                lambda argv: galera_host.run(
                    argv, ssh, ssh_secret, SSH_READ_TIMEOUT,
                    cancel=cancel_event, cap=remote_service.OUTPUT_CAP,
                    host_key_alias=alias, read_only=True, before_login=poll_guard,
                ), (unit,),
            )
            if res.get('outcome') != 'unknown' and res.get('exit_code') not in (None, 255):
                parsed = remote_service.parse_show(galera_host.parse_text(res), (unit,), hide=(ssh_secret,))
                svc = remote_service.choose_unit(unit, parsed, None)
        except RemoteActionRefusal as exc:
            return refusal_verification(exc)
        except Exception:
            svc = None

        if cancel_event.is_set():
            return {
                'state': 'cancelled',
                'detail': 'Verification was cancelled after the command exited 0.',
            }, None

        # 2. Check SQL.
        sql_ping_ok = False
        sql_answered = False
        sql_state = None
        if action == 'service_stop':
            try:
                poll_guard()
                conn, _pw = _open_sql(workspace, pre['ctx']['route'], guard=poll_guard,
                                      session_password=pre.get('session_password'))
                with conn:
                    conn.query_rows(SQL_PING)
                    sql_answered = True
            except RemoteActionRefusal as exc:
                return refusal_verification(exc)
            except PartialReadError:
                sql_answered = True
            except ConnectorError as exc:
                sql_answered = galera_peers._server_answered(exc)
            except ValueError as exc:
                return value_error_verification(exc)
            except Exception:
                sql_answered = False
            last_snapshot = {
                'active_state': svc.get('active_state') if svc else None,
                'sub_state': svc.get('sub_state') if svc else None,
                'main_pid': svc.get('main_pid') if svc else None,
                'sql_answered': sql_answered,
            }
            if svc and svc.get('active_state') in ('inactive', 'failed') and svc.get('main_pid') == 0 and not sql_answered:
                try:
                    poll_guard()
                except RemoteActionRefusal as exc:
                    return refusal_verification(exc)
                return dict(last_snapshot, state='verified', detail='The service is stopped and SQL is not answering.'), None
        else:
            # service_start or service_restart
            pid = None
            pid_source = None
            host_hostname = None
            try:
                poll_guard()
                conn, _pw = _open_sql(workspace, pre['ctx']['route'], guard=poll_guard,
                                      session_password=pre.get('session_password'))
                with conn:
                    conn.query_rows(SQL_PING)
                    sql_ping_ok = True
                    sql_answered = True
            except RemoteActionRefusal as exc:
                return refusal_verification(exc)
            except PartialReadError:
                sql_answered = True
            except ConnectorError as exc:
                sql_answered = galera_peers._server_answered(exc)
            except ValueError as exc:
                return value_error_verification(exc)
            except Exception:
                sql_ping_ok = False
            if sql_ping_ok or cluster_kind == 'galera' or sql_answered:
                try:
                    poll_guard()
                    sql_state = _read_sql_state(workspace, pre['ctx']['route'], guard=poll_guard,
                                                read_cluster=True, session_password=pre.get('session_password'))
                except RemoteActionRefusal as exc:
                    return refusal_verification(exc)
                except ValueError as exc:
                    return value_error_verification(exc)
                except Exception:
                    sql_state = None
            if sql_ping_ok and sql_state is not None and sql_state['sql'].get('answered'):
                pid = sql_state['pid']
                pid_source = sql_state['pid_source']
                open_sftp = cluster_recovery._transport_function(sftp, 'SftpSession', ('host_key_alias', 'pin_known_hosts'))
                try:
                    with open_sftp(secret=ssh_secret, before_login=poll_guard, host_key_alias=alias,
                                   pin_known_hosts=True, packet_timeout=SSH_READ_TIMEOUT,
                                   **ssh_connections.session_spec(ssh)) as remote:
                        notes = []
                        if pid is None and isinstance(sql_state['sql'].get('pid_file'), str) and sql_state['sql']['pid_file'] not in ('', 'NULL'):
                            raw = remote_service._file(remote, sql_state['sql']['pid_file'], 64, notes)
                            found = remote_service.parse_pid(raw)
                            if found is not None:
                                pid, pid_source = found, 'pid_file'
                        raw_host = remote_service._file(remote, '/etc/hostname', 255, notes)
                        if raw_host is not None:
                            try:
                                host_hostname = raw_host.decode('utf-8').strip()
                            except UnicodeError:
                                host_hostname = None
                except RemoteActionRefusal as exc:
                    return refusal_verification(exc)
                except Exception:
                    pass

            svc_active = svc.get('active_state') if svc else None
            g_status_now = (sql_state.get('galera_status') or {}) if sql_state is not None else {}
            g_vars_now = (sql_state.get('galera_vars') or {}) if sql_state is not None else {}
            g_comment_now = str(g_status_now.get('wsrep_local_state_comment') or '').strip()
            # Engine ground truth: ../mariadb-server/sql/wsrep_mysqld.cc:287 and mysqld.cc:8074
            # expose wsrep_cluster_status='Disconnected' on standalone MariaDB with wsrep_on='OFF'.
            wsrep_on_now = _bool_var(g_vars_now.get('wsrep_on'))
            is_galera_now = (
                cluster_kind == 'galera'
                or wsrep_on_now is True
                or (wsrep_on_now is not False
                    and g_status_now.get('wsrep_cluster_status') in ('Primary', 'non-Primary', 'Disconnected'))
            )
            if is_galera_now and cluster_mod is None:
                from . import remote_cluster_actions as cluster_mod
            # Recompute active Galera joining state on every poll; never keep stale joining across a failed/stopped unit.
            last_galera_joining = bool(
                is_galera_now
                and svc_active in ('active', 'activating')
                and sql_state is not None
                and cluster_mod._is_galera_joining_state(g_status_now)
            )

            active_ok = bool(
                svc and svc_active == 'active' and svc.get('sub_state') == 'running'
                and svc.get('main_pid') is not None and svc.get('main_pid') > 0
            )
            restarted_ok = True
            if action == 'service_restart' and svc is not None:
                restarted_ok = (svc.get('main_pid') != before_pid) or (svc.get('started_at') != before_started)
            proof = (remote_service.prove(sql_state['sql'], svc, pid, host_hostname, pid_source=pid_source, ssh_user=ssh['user'])
                     if sql_ping_ok and sql_state is not None and svc is not None else {'status': 'unknown'})
            proof_ok = proof.get('status') == 'proved'
            last_snapshot = {
                'active_state': svc_active,
                'sub_state': svc.get('sub_state') if svc else None,
                'main_pid': svc.get('main_pid') if svc else None,
                'started_at': svc.get('started_at') if svc else None,
                'sql_answered': sql_ping_ok,
                'proof_status': proof.get('status'),
            }

            # A failed variables read is never "not Galera" (C1): a component status
            # with wsrep_on unread counts as a Galera answer here.
            started_in_component = (
                wsrep_on_now is True
                or (wsrep_on_now is None
                    and g_status_now.get('wsrep_cluster_status') in ('Primary', 'non-Primary'))
            )
            if action == 'service_start' and cluster_kind != 'galera' and started_in_component:
                # C3: Service Start of a server not planned as a Galera node checked no
                # Primary Synced peer, so a wsrep_on=ON answer is never verified: a
                # one-node Primary may be a new cluster that bootstrapped alone (an empty
                # gcomm:// address, ../galera/galera/src/replicator_smm.cpp:337-346).
                return dict(
                    last_snapshot,
                    state='failed',
                    cluster_status=(g_status_now.get('wsrep_cluster_status')
                                    if g_status_now.get('wsrep_cluster_status') in _GALERA_CLUSTER_STATUSES
                                    else None),
                    cluster_size=_int_val(g_status_now.get('wsrep_cluster_size')),
                    detail=_start_became_galera_detail(g_status_now, wsrep_on=wsrep_on_now),
                ), None

            if is_galera_now:
                if 'failed' in g_comment_now.lower():
                    known_comment = cluster_mod._GALERA_STATE_COMMENTS.get(g_comment_now.casefold())
                    detail = (
                        'Galera state transfer failed (%s).' % known_comment
                        if known_comment is not None
                        else 'Galera state transfer failed (unrecognized server state comment).'
                    )
                    return dict(
                        last_snapshot,
                        state='failed',
                        local_state=_int_val(g_status_now.get('wsrep_local_state')),
                        detail=detail,
                    ), None
            # systemctl restart and start block until the start job finishes, so after
            # exit 0 a failed unit is a new failure on every kind, not a stale state.
            if svc is not None and svc_active == 'failed':
                return dict(
                    last_snapshot,
                    state='failed',
                    detail='The service %s entered failed state during verification.' % unit,
                ), None

            if active_ok and restarted_ok and sql_ping_ok and proof_ok:
                try:
                    poll_guard()
                except RemoteActionRefusal as exc:
                    return refusal_verification(exc)
                # Update persisted last_proved once per verify on live proof.
                proved_record = recorded_proof
                if recorded_proof is None:
                    safe_host = (_redact_text(host_hostname, ssh_secret, pre['db_password'])[:255]
                                 if isinstance(host_hostname, str) and host_hostname.strip() else None)
                    if safe_host is not None and not any(ch.isspace() for ch in safe_host):
                        candidate_proof = {
                            'proved_at': _now_iso(),
                            'endpoint_fingerprint': pre['link']['bound']['endpoint_fingerprint'],
                            'ssh_connection_id': pre['link']['ssh_connection_id'],
                            'unit': unit,
                            'host_key_fingerprint': pre['trust']['fingerprint'],
                            'hostname': safe_host,
                        }
                        try:
                            updated = remote_service.record_last_proved(
                                workspace.store, profile_id, candidate_proof,
                                expect_revision=expected_link_core['revision'],
                            )
                            if isinstance(updated, dict) and isinstance(updated.get('revision'), int):
                                expected_link_core['revision'] = updated['revision']
                                pre['verified_link_core'] = dict(expected_link_core)
                            recorded_proof = candidate_proof
                            proved_record = candidate_proof
                        except ValueError:
                            try:
                                poll_guard()
                            except RemoteActionRefusal as exc:
                                return refusal_verification(exc)

                # Cluster-specific post-verification when applicable (using preflight classification for GR).
                if is_galera_now:
                    g_status = sql_state['galera_status']
                    comp = g_status.get('wsrep_cluster_status')
                    lstate = _int_val(g_status.get('wsrep_local_state'))
                    ready = _bool_var(g_status.get('wsrep_ready'))
                    cuuid = g_status.get('wsrep_cluster_state_uuid')
                    uuid_ok = not before_galera_uuid or not cuuid or cuuid == before_galera_uuid
                    if comp == 'Primary' and ready is True and lstate == 4 and uuid_ok:
                        return dict(
                            last_snapshot,
                            state='verified',
                            cluster_status=comp,
                            local_state=lstate,
                            detail='The service is running, proved, and Synced in the Primary Galera component.',
                        ), proved_record
                elif cluster_kind == 'group_replication':
                    members = sql_state['gr_members'] or []
                    suuid = sql_state['gr_vars'].get('server_uuid')
                    local_m = next((m for m in members if suuid and m.get('member_id') == suuid), None)
                    online = [m for m in members if m.get('state') == 'ONLINE']
                    before_total = before_gr_total if before_gr_total is not None and before_gr_total > 0 else 0
                    min_members = max(2, before_total // 2 + 1)
                    quorum_base = max(len(members), before_total)
                    quorum_ok = bool(local_m and local_m.get('state') == 'ONLINE'
                                     and len(members) >= min_members and len(online) > quorum_base // 2)
                    rejoin = None
                    if quorum_ok:
                        try:
                            rejoin = _gr_rejoin_problem(
                                sql_state, pre.get('gr_view_fixed'), pre.get('gr_member_ids_before'),
                                lambda: _read_gr_view_fixed(workspace, pre['ctx']['route'], guard=poll_guard,
                                                            session_password=pre.get('session_password')),
                            )
                        except RemoteActionRefusal as exc:
                            return refusal_verification(exc)
                        if rejoin is not None and rejoin[0] == 'failed':
                            return dict(last_snapshot, state='failed', member_state='ONLINE', detail=rejoin[1]), None
                    if quorum_ok and rejoin is None:
                        new_role = local_m.get('role') or None
                        switched = bool(before_gr_role == 'PRIMARY' and new_role and new_role != 'PRIMARY')
                        detail = 'The service is running, proved, and ONLINE in Group Replication (%s).' % (new_role or 'ONLINE')
                        if switched:
                            detail += ' Primary role moved to another member.'
                        return dict(
                            last_snapshot,
                            state='verified',
                            member_state='ONLINE',
                            member_role=new_role,
                            primary_switched=switched,
                            detail=detail,
                        ), proved_record
                else:
                    return dict(
                        last_snapshot,
                        state='verified',
                        detail='The service is active, SQL answers, and same-machine proof succeeded.',
                    ), proved_record

        if cancel_event.is_set():
            return {
                'state': 'cancelled',
                'detail': 'Verification was cancelled after the command exited 0.',
            }, None
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if last_galera_joining:
                return dict(
                    last_snapshot,
                    state='joining',
                    detail='The service started and is still syncing (Joining/Joined) with the Galera cluster.',
                ), None
            return dict(
                last_snapshot,
                state='timeout',
                detail='The command exited 0, but verification did not confirm the expected state within %d seconds.'
                       % verify_timeout,
            ), None
        cancel_event.wait(min(VERIFY_POLL_S, remaining))


def _read_after_report(workspace, pre):
    """Best-effort post-action remote-service-1.1 report; never fails a completed run."""
    try:
        profile = pre['ctx']['profile']
        profile_id = profile['id']
        expected_link_core = pre.get('verified_link_core') or pre.get('link_core')
        expected_ssh = pre.get('ssh')
        expected_ssh_hash = (
            pre.get('ssh_record_hash')
            or (pre.get('details') or {}).get('ssh_record_hash')
            or (cluster_recovery._hash(expected_ssh) if isinstance(expected_ssh, dict) else None)
        )
        expected_trust = pre.get('trust')
        if (not isinstance(expected_link_core, dict)
                or not isinstance(expected_ssh, dict)
                or not expected_ssh.get('id')
                or not isinstance(expected_ssh_hash, str)
                or not isinstance(expected_trust, dict)):
            return None

        def report_guard():
            latest = workspace.store.get('profile', profile_id)
            if not isinstance(latest, dict) or not _same_endpoint(latest, profile):
                raise ValueError('The saved endpoint changed.')
            latest_link = workspace.store.remote_access_effective(profile_id)
            if remote_service._link_core(latest_link) != expected_link_core:
                raise ValueError('Remote management changed.')
            latest_ssh = ssh_connections.get(workspace.store, expected_ssh['id'])
            if cluster_recovery._hash(latest_ssh) != expected_ssh_hash:
                raise ValueError('The SSH connection changed.')
            latest_trust = cluster_recovery._host_keys(latest_ssh)
            if latest_trust != expected_trust:
                raise ValueError('The SSH trusted-key file changed.')

        report_guard()
        conn, db_pw = _open_sql(workspace, pre['ctx']['route'], guard=report_guard,
                                session_password=pre.get('session_password'))
        with conn:
            return remote_service.read_service(
                workspace.store, profile_id, conn,
                guard=report_guard,
                database_password=db_pw,
                read_only=pre['ctx']['safety']['read_only'],
            )
    except Exception:
        return None


def _refused_result(action, profile_id, unit, command, message, outcome, audit_id, progress_id):
    return {
        'schema': RESULT_SCHEMA,
        'action': action,
        'status': 'refused',
        'outcome': outcome,
        'message': message,
        'audit_id': audit_id,
        'progress_id': progress_id,
        'steps': [{
            'profile_id': profile_id,
            'unit': unit,
            'command': command,
            'exit_code': None,
            'outcome': 'not_sent',
            'output': '',
            'truncated': False,
            'reason': message,
            'verification': None,
        }],
        'after_report': None,
    }


@request_secrets.scoped
def run(payload, workspace):
    """Execute one reviewed Phase 2 service action with spawn-guard re-checks, audit and verification."""
    from . import ui
    _check_workspace(workspace)
    _check_fields(payload, RUN_FIELDS)
    connection = _check_connection_dict(payload['connection'])
    profile_id = _check_profile_id(payload['profile_id'])
    action = payload['action']
    _check_action(action)
    _check_options(payload['options'], action)

    review_token = payload['review_token']
    if not isinstance(review_token, str):
        raise RemoteActionRefusal('Send the review_token string from plan.', code='invalid_request')
    typed = payload['typed']
    if typed is not None and (not isinstance(typed, str) or len(typed) > 512):
        raise RemoteActionRefusal('typed must be a string or null.', code='invalid_request')
    progress_id = payload['progress_id']
    if not isinstance(progress_id, str) or not reviewed_writes._PROGRESS_ID.fullmatch(progress_id):
        raise RemoteActionRefusal('Send a valid progress_id.', code='invalid_request')

    store = workspace.store
    # Build initial audit trail before authorization checks so every refusal is audited.
    initial_profile = store.get('profile', profile_id)
    initial_route = ({k: initial_profile[k] for k in ENDPOINT_FIELDS if k in initial_profile}
                     if isinstance(initial_profile, dict) else {k: connection[k] for k in ENDPOINT_FIELDS if k in connection})
    initial_route['profile_id'] = profile_id
    if connection.get('group_name'):
        initial_route['group_name'] = connection['group_name']
    initial_safety = dbops.connection_safety(initial_profile, connection, store=store)
    initial_policy = dbops.decide('risky', initial_safety['type'], initial_safety['read_only'],
                                  (initial_profile or {}).get('name') or profile_id)
    audit = dbops.AuditTrail(store, OPERATION, 'ui', connection=initial_route,
                             safety=initial_safety, policy=initial_policy)

    run_key = _run_key(workspace, profile_id)
    gcomm_run_key = None
    cluster_run_key = None
    event = threading.Event()
    owner = _owner_key(connection, profile_id, connection.get('group_name'))
    with cluster_recovery._RUN_LOCK:
        if run_key in cluster_recovery._RUNS:
            msg = 'A service action is already running on this node. Nothing was run.'
            audit.outcome([], 'refused', outcome='busy', message=msg,
                          target={'action': action, 'profile_id': profile_id})
            return _refused_result(action, profile_id, None, None, msg, 'busy', audit.id, progress_id)
        run_entry = {
            'owner': owner,
            'profile_id': profile_id,
            'progress_id': progress_id,
            'event': event,
            'kind': OPERATION,
        }
        cluster_recovery._RUNS[run_key] = run_entry

    progress = None
    spawned = False
    ssh_finished = False
    pre = None
    command = None
    unit = None
    ssh_secret = None
    db_password = None
    peer_passwords = []
    try:
        # Step 1: resolve context, policy and typed guard before SSH preflight.
        ctx = _resolve_target(store, connection, profile_id)
        audit.connection = dict(ctx['route'])
        audit.safety = ctx['safety']
        decision, typed_guard = _policy_decision(ctx)
        audit.policy = decision

        if typed_guard is not None and (not isinstance(typed, str) or typed != typed_guard):
            raise RemoteActionRefusal(
                'Type the connection name "%s" exactly before running this action. Nothing was run.' % typed_guard,
                code='typed_guard',
            )

        # Step 2: full preflight re-run + non-consuming token verification.
        pre = _preflight(workspace, connection, profile_id, action, cancel_event=event, check_read_cancel=False)
        unit = pre['unit']
        command = pre['command']
        ssh_secret = pre['ssh_secret']
        db_password = pre['db_password']
        peer_passwords = list(pre['peer_passwords'])

        extra_lock_keys = []
        cand_gcomm_key = None
        if pre['member_uuid'] and galera_recovery._uuid(pre['member_uuid']):
            cand_gcomm_key = cluster_recovery._run_key(
                workspace, {'node': profile_id, 'last_proved_gcomm_uuid': pre['member_uuid']})
            extra_lock_keys.append(cand_gcomm_key)
        cand_cluster_key = _cluster_run_key(
            workspace,
            galera_cluster_uuid=pre.get('galera_cluster_uuid'),
            gr_group_name=pre.get('gr_group_name'),
        )
        if cand_cluster_key is not None:
            extra_lock_keys.append(cand_cluster_key)
        if extra_lock_keys:
            with cluster_recovery._RUN_LOCK:
                if any(k in cluster_recovery._RUNS for k in extra_lock_keys):
                    raise RemoteActionRefusal(
                        'A host command is already running on this node or cluster. Nothing was run.',
                        code='busy',
                    )
                for k in extra_lock_keys:
                    cluster_recovery._RUNS[k] = cluster_recovery._RUNS[run_key]
                gcomm_run_key = cand_gcomm_key
                cluster_run_key = cand_cluster_key

        audit.connection = dict(
            ctx['route'],
            ssh_host=pre['ssh']['host'],
            ssh_user=pre['ssh'].get('user'),
            ssh_port=pre['ssh'].get('port'),
        )
        audit.password = ssh_secret
        audit.server(pre['cluster_kind'], pre['sql_version'])

        try:
            consume = ui._review_tokens(workspace).consumer(review_token, OPERATION, pre['identity'], pre['details'])
        except ValueError as exc:
            raise RemoteActionRefusal(str(exc), code='review') from None

        # Step 3: secret safety assertion, progress start, cross-process pending claim.
        if ssh_secret and any(ssh_secret in part for part in pre['argv']):
            raise RemoteActionRefusal('A saved secret cannot be part of a host command. Nothing was run.', code='secret_in_argv')
        if event.is_set():
            raise RemoteActionRefusal('Cancelled before SSH started. Nothing was run.', code='cancelled')

        ssh_timeout = _ssh_timeout_seconds(pre['service'])
        progress = ui._action_progress(workspace).start(progress_id, 1, timeout=ssh_timeout)
        if progress is None:
            raise RemoteActionRefusal(
                'This action progress ID was already used. Review again; nothing was run.',
                code='progress_reused',
            )
        progress.cancel = event
        progress.set('checking')

        audit_target = {
            'action': action,
            'profile_id': profile_id,
            'unit': unit,
            'ssh_id': pre['ssh']['id'],
            'host_key_fingerprint': pre['trust']['fingerprint'],
            'remote_access_revision': pre['link']['revision'],
            'spawned_at': None,
            'cluster_kind': pre['cluster_kind'],
            'member_uuid': pre['member_uuid'],
            'galera_cluster_uuid': pre.get('galera_cluster_uuid'),
            'gr_group_name': pre.get('gr_group_name'),
        }
        audit_verified = {
            'proof': pre['proof_facts'],
            'sudo': {
                'status': pre['sudo']['status'],
                'verb': pre['verb'],
                'matched_command': pre['sudo_matched'],
            },
            'quorum_before': pre['cluster_impact'],
        }
        preparation_started = time.monotonic()
        _claim_attempt(
            audit, profile_id, pre['ssh']['id'], unit, workspace,
            command, audit_target, audit_verified,
            gcomm_uuid=pre['member_uuid'],
            galera_cluster_uuid=pre.get('galera_cluster_uuid'),
            gr_group_name=pre.get('gr_group_name'),
        )

        # Step 4: final_check() inside cluster_recovery._SpawnGuard right before Popen.
        def final_check():
            latest_ctx = _recheck_consent(store, connection, profile_id, ctx)
            _policy_decision(latest_ctx)
            latest_link = store.remote_access_effective(profile_id)
            if remote_service._link_core(latest_link) != pre['link_core']:
                raise RemoteActionRefusal('Remote management changed before spawn. Review again; nothing was run.', code='link_changed')
            latest_gnode = store.galera_node_effective(profile_id)
            latest_gnode_rev = latest_gnode['revision'] if isinstance(latest_gnode, dict) else None
            if latest_gnode_rev != pre['details']['galera_node_revision']:
                raise RemoteActionRefusal('Galera node configuration changed before spawn. Review again; nothing was run.', code='galera_node_changed')
            try:
                latest_ssh = ssh_connections.get(store, pre['ssh']['id'])
            except ValueError:
                raise RemoteActionRefusal('The SSH connection was removed before spawn. Nothing was run.', code='ssh_missing') from None
            if cluster_recovery._hash(latest_ssh) != pre['details']['ssh_record_hash']:
                raise RemoteActionRefusal('The SSH connection changed before spawn. Review again; nothing was run.', code='ssh_changed')
            try:
                latest_trust = cluster_recovery._host_keys(latest_ssh)
            except ValueError as exc:
                raise RemoteActionRefusal(str(exc), code='host_key_unknown') from None
            if latest_trust != pre['trust']:
                raise RemoteActionRefusal('The SSH trusted-key file changed before spawn. Review again; nothing was run.', code='host_key_changed')
            try:
                latest_transport = cluster_recovery._transport_trust(latest_ssh, latest_trust, pre['argv'])
            except ValueError as exc:
                raise RemoteActionRefusal(str(exc), code='transport_untrusted') from None
            if latest_transport != pre['transport']:
                raise RemoteActionRefusal('The effective SSH configuration changed before spawn. Review again; nothing was run.', code='transport_changed')
            latest_identity = {
                'database': dbops.connection_identity(latest_ctx['route'], latest_ctx['safety']),
                'ssh_fingerprint': ssh_connections._fingerprint(latest_ssh),
                'requesting_endpoint': dbops.identity_endpoint(dbops.connection_identity(connection)),
            }
            if latest_identity != pre['identity']:
                raise RemoteActionRefusal('The connection identity or policy changed before spawn. Nothing was run.', code='identity_changed')
            if time.monotonic() - preparation_started > cluster_recovery.PRE_SPAWN_TIMEOUT:
                raise RemoteActionRefusal('Host-command preparation timed out. Review again; nothing was run.', code='timeout')

        final_check()
        if event.is_set():
            raise RemoteActionRefusal('Cancelled before SSH started. Nothing was run.', code='cancelled')

        run_host = cluster_recovery._transport_function(
            galera_host, 'run', ('host_key_alias', 'on_spawn', 'remote_action'))

        # Step 5: consume single-use token atomically and invoke runner with _SpawnGuard.
        consume()
        progress.set('sending', ['sent'])
        boundary = cluster_recovery._SpawnGuard(event, final_check)

        def on_spawn():
            nonlocal spawned
            spawned = True
            _record_spawn(audit, OPERATION)

        ssh_result = run_host(
            pre['argv'], pre['ssh'], ssh_secret, ssh_timeout,
            cancel=boundary, cap=OUTPUT_CAP,
            host_key_alias=cluster_recovery._host_key_alias(pre['ssh']),
            on_spawn=on_spawn,
            remote_action=True,
        )

        if not spawned:
            was_cancelled = event.is_set()
            outcome = 'cancelled' if was_cancelled else 'refused'
            msg = ('Cancelled before SSH started. Nothing was run.' if was_cancelled
                   else _redact_text(ssh_result.get('reason') or 'SSH did not start. Nothing was run.',
                                     ssh_secret, db_password, *peer_passwords))
            audit.complete_unsent('refused', [command], outcome=outcome, message=msg)
            progress.set('finished', ['not_sent'], 'refused')
            return _refused_result(action, profile_id, unit, command, msg, outcome, audit.id, progress_id)

        # Post-spawn: redact SSH secret AND DB passwords BEFORE slicing output or preview.
        raw_truncated = bool(ssh_result.get('truncated'))
        ssh_outcome = ssh_result.get('outcome') if ssh_result.get('outcome') in ('ok', 'error', 'unknown') else 'unknown'
        all_secrets = (ssh_secret, db_password) + tuple(peer_passwords)
        clean_output = _redact_text(ssh_result.get('output') or '', *all_secrets,
                                    truncated=(raw_truncated or ssh_outcome == 'unknown'))
        encoded_output = clean_output.encode('utf-8')
        capped_output = encoded_output[:OUTPUT_CAP].decode('utf-8', 'ignore')
        truncated = bool(raw_truncated or len(encoded_output) > OUTPUT_CAP)
        output_sha256 = hashlib.sha256(encoded_output).hexdigest()
        output_preview = encoded_output[:PREVIEW_CAP].decode('utf-8', 'ignore')
        clean_reason = (_redact_text(ssh_result.get('reason'), *all_secrets)
                        if ssh_result.get('reason') else None)
        exit_code = ssh_result.get('exit_code')
        ssh_finished = ssh_outcome != 'unknown'

        if ssh_outcome == 'unknown':
            msg = clean_reason or 'The SSH command outcome is unknown. It may have run.'
            after = {
                'exit_code': exit_code,
                'output_sha256': output_sha256,
                'output_preview': output_preview,
                'verification': None,
            }
            if run_entry.get('quitting') is True:
                # C2: leave the claim pending; a restart keeps the time-limit wait.
                msg = QUIT_PENDING_MESSAGE
            else:
                audit.complete('unknown', outcome='unknown', message=msg, after=after)
            progress.set('finished', ['unknown'], 'unknown')
            return {
                'schema': RESULT_SCHEMA,
                'action': action,
                'status': 'unknown',
                'outcome': 'unknown',
                'message': msg,
                'audit_id': audit.id,
                'progress_id': progress_id,
                'steps': [{
                    'profile_id': profile_id,
                    'unit': unit,
                    'command': command,
                    'exit_code': exit_code,
                    'outcome': 'unknown',
                    'output': capped_output,
                    'truncated': truncated,
                    'reason': clean_reason,
                    'verification': None,
                }],
                'after_report': None,
            }

        if ssh_outcome == 'error' or exit_code != 0:
            msg = clean_reason or ('The host command exited with status %s.' % exit_code)
            after = {
                'exit_code': exit_code,
                'output_sha256': output_sha256,
                'output_preview': output_preview,
                'verification': None,
            }
            audit.complete('error', outcome='error', message=msg, after=after)
            progress.set('finished', ['failed'], 'failed')
            return {
                'schema': RESULT_SCHEMA,
                'action': action,
                'status': 'failed',
                'outcome': 'error',
                'message': msg,
                'audit_id': audit.id,
                'progress_id': progress_id,
                'steps': [{
                    'profile_id': profile_id,
                    'unit': unit,
                    'command': command,
                    'exit_code': exit_code,
                    'outcome': 'error',
                    'output': capped_output,
                    'truncated': truncated,
                    'reason': clean_reason,
                    'verification': None,
                }],
                'after_report': None,
            }

        # Command exited 0: run bounded cancellable verification.
        progress.set('reading', ['done'])
        verification, _proved = _verify_after(workspace, pre, event)
        vstate = verification.get('state')
        after_report = _read_after_report(workspace, pre) if vstate == 'verified' else None
        msg = verification.get('detail') or ('%s completed.' % pre['label'])
        after = {
            'exit_code': exit_code,
            'output_sha256': output_sha256,
            'output_preview': output_preview,
            'verification': verification,
        }
        audit_outcome = vstate if vstate in ('failed', 'timeout', 'cancelled', 'joining') else 'ok'
        prog_states = ['failed'] if vstate == 'failed' else ['done']
        prog_status = 'failed' if vstate == 'failed' else 'done'
        # The command exited 0 (the step outcome stays ok), but a failed verification
        # fails the action: status and outcome say so, like the progress and audit.
        response = {
            'schema': RESULT_SCHEMA,
            'action': action,
            'status': 'failed' if vstate == 'failed' else 'done',
            'outcome': 'failed' if vstate == 'failed' else 'ok',
            'message': msg,
            'audit_id': audit.id,
            'progress_id': progress_id,
            'steps': [{
                'profile_id': profile_id,
                'unit': unit,
                'command': command,
                'exit_code': exit_code,
                'outcome': 'ok',
                'output': capped_output,
                'truncated': truncated,
                'reason': clean_reason,
                'verification': verification,
            }],
            'after_report': after_report,
        }
        progress.set('finished', prog_states, prog_status)
        audit.complete('ok', outcome=audit_outcome, message=msg, after=after)
        return response

    except BaseException as exc:
        all_secrets = (ssh_secret, db_password) + tuple(peer_passwords)
        clean_err = _redact_text(str(exc), *all_secrets)
        if spawned:
            msg = 'The host command outcome is unknown. It may have run. ' + clean_err
            if run_entry.get('quitting') is True and not ssh_finished:
                msg = QUIT_PENDING_MESSAGE
            else:
                audit.complete('unknown', outcome='unknown', message=msg)
            if progress is not None:
                try:
                    progress.set('finished', ['unknown'], 'unknown')
                except Exception:
                    pass
            if isinstance(exc, Exception):
                raise cluster_recovery.RunOutcomeUnknown(msg, audit_id=audit.id, progress_id=progress_id) from None
            raise
        outcome = getattr(exc, 'code', None) if isinstance(exc, RemoteActionRefusal) else 'refused'
        if audit.pending:
            audit.complete_unsent('refused', [command] if command else [], outcome=outcome, message=clean_err)
        elif not audit.finished:
            audit.outcome([], 'refused', outcome=outcome, message=clean_err,
                          target={'action': action, 'profile_id': profile_id, 'unit': unit})
        if progress is not None:
            try:
                progress.fail()
            except Exception:
                pass
        if isinstance(exc, Exception):
            return _refused_result(action, profile_id, unit, command, clean_err, outcome, audit.id, progress_id)
        raise
    finally:
        with cluster_recovery._RUN_LOCK:
            cluster_recovery._RUNS.pop(run_key, None)
            if gcomm_run_key is not None:
                cluster_recovery._RUNS.pop(gcomm_run_key, None)
            if cluster_run_key is not None:
                cluster_recovery._RUNS.pop(cluster_run_key, None)


def cancel(payload, workspace):
    """Cancel an in-flight Phase 2 service action, enforcing endpoint/topology ownership."""
    _check_workspace(workspace)
    _check_fields(payload, CANCEL_FIELDS)
    connection = _check_connection_dict(payload['connection'])
    profile_id = _check_profile_id(payload['profile_id'])
    progress_id = payload['progress_id']
    if not isinstance(progress_id, str) or not reviewed_writes._PROGRESS_ID.fullmatch(progress_id):
        raise RemoteActionRefusal('Send a valid progress_id.', code='invalid_request')

    caller_owner = _owner_key(connection, profile_id, connection.get('group_name'))
    run_key = _run_key(workspace, profile_id)
    with cluster_recovery._RUN_LOCK:
        active = cluster_recovery._RUNS.get(run_key)
        if active is None or active.get('kind') not in (OPERATION, CLUSTER_OPERATION):
            return {'cancelled': False}
        if active.get('progress_id') != progress_id or active.get('owner') != caller_owner:
            raise RemoteActionRefusal(
                'This service action belongs to another connection or request.',
                code='not_owner',
            )
        active['event'].set()
    return {'cancelled': True}


def _acknowledge_cluster_scope(workspace, connection, profile_id, ctx):
    """The Galera cluster UUID or Group Replication group of this member, read live.

    The same reads plan uses: wsrep_cluster_state_uuid of a Galera member and
    group_replication_group_name, plus the group this server's own saved
    identity names (Service Start uses it for a stopped member). A failed read
    is not a negative: ``readable`` is False and only node-scoped claims match.
    """
    scope = {'galera_cluster_uuid': None, 'gr_group_name': None, 'readable': False}
    saved_group = galera_recovery._uuid(_saved_identity(ctx['profile']).get('gr_group_name'))
    session_password = (connection.get('password')
                        if isinstance(connection.get('password'), str) and connection.get('password')
                        and ctx['active']['id'] == profile_id else None)

    def guard():
        _recheck_consent(workspace.store, connection, profile_id, ctx)

    try:
        state = _read_sql_state(workspace, ctx['route'], guard=guard, read_cluster=True,
                                session_password=session_password)
    except RemoteActionRefusal:
        raise
    except Exception:
        state = None
    if state is not None and state['sql'].get('answered'):
        scope['readable'] = True
        g_vars = state.get('galera_vars') or {}
        g_status = state.get('galera_status') or {}
        wsrep_on = _bool_var(g_vars.get('wsrep_on'))
        if wsrep_on is True or (wsrep_on is not False
                                and g_status.get('wsrep_cluster_status') in ('Primary', 'non-Primary')):
            scope['galera_cluster_uuid'] = galera_recovery._uuid(g_status.get('wsrep_cluster_state_uuid'))
        scope['gr_group_name'] = galera_recovery._uuid((state.get('gr_vars') or {}).get('group_replication_group_name'))
    if scope['gr_group_name'] is None:
        scope['gr_group_name'] = saved_group
    return scope


def _acknowledge_host_key_mismatch(workspace, target, profile_id, ssh_id, ack_keys, scope, connection):
    """True when the row has durable host keys disjoint from the acknowledging target."""
    if not ack_keys or not isinstance(target, dict):
        return False
    if _row_matches_cluster_scope(
            target, workspace,
            galera_cluster_uuid=scope['galera_cluster_uuid'],
            gr_group_name=scope['gr_group_name'],
    ):
        return False
    own_durable = _row_durable_host_key_claims(workspace, target, connection=connection, include_members=False)
    member_durable = set(_valid_claim_hashes(target.get('member_host_key_claims')))
    if member_durable:
        return ack_keys.isdisjoint(own_durable | member_durable)
    is_legacy_topology = bool(
        target.get('topology_claim')
        or target.get('member_profile_ids')
        or target.get('member_ssh_units')
    )
    if (is_legacy_topology
            and profile_id not in (target.get('profile_id'), target.get('node'))
            and (not ssh_id or target.get('ssh_id') != ssh_id)):
        return False
    return bool(own_durable) and ack_keys.isdisjoint(own_durable)


def acknowledge(payload, workspace):
    """Resolve abandoned pending host-command audits after SSH, verification and after-report wait."""
    _check_workspace(workspace)
    _check_fields(payload, ACK_FIELDS)
    connection = _check_connection_dict(payload['connection'])
    profile_id = _check_profile_id(payload['profile_id'])

    ctx = _resolve_target(workspace.store, connection, profile_id)
    link = workspace.store.remote_access_get(profile_id)
    ssh_id = link.get('ssh_connection_id') if isinstance(link, dict) else None
    unit = (link.get('unit') or (link.get('last_proved') or {}).get('unit')) if isinstance(link, dict) else None
    galera_node = workspace.store.galera_node_effective(profile_id)
    gcomm_uuid = ((galera_node or {}).get('install_provenance') or {}).get('gcomm_uuid')
    scope = _acknowledge_cluster_scope(workspace, connection, profile_id, ctx)

    store_path = os.path.abspath(str(workspace.store.path))
    busy_keys = [_run_key(workspace, profile_id)]
    if gcomm_uuid and galera_recovery._uuid(gcomm_uuid):
        busy_keys.append(cluster_recovery._run_key(
            workspace, {'node': profile_id, 'last_proved_gcomm_uuid': gcomm_uuid}))
    if ctx.get('group_name'):
        busy_keys.append((store_path, 'remote_cluster_topology', ctx['group_name']))
    with cluster_recovery._RUN_LOCK:
        if any(key in cluster_recovery._RUNS for key in busy_keys):
            raise RemoteActionRefusal(
                'A service action is still running on this node. Cancel it and wait for its outcome.',
                code='busy',
            )
        conn = workspace.store._transaction()
        try:
            _recheck_consent(workspace.store, connection, profile_id, ctx)
            # A cluster-scoped claim blocks every member of its cluster (plan refuses
            # pending_audit), so the member it blocks may acknowledge it too, under
            # the same wait rule.
            rows = list(_pending_rows(
                profile_id, ssh_id, unit, workspace, connection=conn, gcomm_uuid=gcomm_uuid,
                galera_cluster_uuid=scope['galera_cluster_uuid'], gr_group_name=scope['gr_group_name'],
            ))
            if not rows:
                message = 'This node has no pending host-command audit to acknowledge.'
                if not scope['readable']:
                    message += (' Its cluster could not be read, so claims on other members of its cluster '
                                'were not checked: acknowledge such a claim from the member the refusal names.')
                raise RemoteActionRefusal(message, code='no_pending')
            ack_keys = _saved_match_host_key_claims(workspace, ssh_id, conn)
            if ack_keys:
                for row in rows:
                    if _acknowledge_host_key_mismatch(
                            workspace, row.get('target'), profile_id, ssh_id, ack_keys, scope, conn,
                    ):
                        where = _pending_row_label(workspace, row)
                        raise RemoteActionRefusal(
                            'This pending host-command audit belongs to a different SSH host key (%s). '
                            'Acknowledge it from %s with its original host key instead; nothing was acknowledged.'
                            % (where['text'], where['member']),
                            code='host_key_mismatch',
                            fix='Use a connection linked to the host whose SSH key matches the pending audit.',
                        )
            if any(row.get('operation') == TRACE_OPERATION for row in rows):
                raise RemoteActionRefusal(
                    'A recording still holds this host. Wait for its lease to end; no acknowledgement is needed.',
                    code='too_soon',
                )
            if any(row.get('status') == 'unknown' for row in rows):
                # H2: a Recovery advisor row a quit interrupted is confirmed only in the
                # Recovery advisor; never report it acknowledged here.
                raise _recovery_unknown_refusal('first. Nothing was acknowledged.')
            for row in rows:
                target = row.get('target') or {}
                if not isinstance(target, dict):
                    continue
                row_pid = target.get('profile_id')
                row_group = target.get('group_name')
                if ((row_pid and _run_key(workspace, row_pid) in cluster_recovery._RUNS)
                        or (row_group and (store_path, 'remote_cluster_topology', row_group) in cluster_recovery._RUNS)):
                    raise RemoteActionRefusal(
                        'A service action is still running on this node or topology. Cancel it and wait for its outcome.',
                        code='busy',
                    )
            now = datetime.datetime.now(datetime.timezone.utc)
            for row in rows:
                row_target = row.get('target') or {}
                spawned_at = row_target.get('spawned_at') if isinstance(row_target, dict) else None
                wait = cluster_recovery.RUN_TIMEOUT + cluster_recovery.PENDING_MARGIN
                if row.get('operation') in (OPERATION, CLUSTER_OPERATION):
                    action_name = row_target.get('action') if isinstance(row_target, dict) else None
                    ckind = row_target.get('cluster_kind') if isinstance(row_target, dict) else None
                    is_galera = (ckind == 'galera'
                                 or (isinstance(action_name, str) and action_name.startswith('galera_')))
                    verify_wait = VERIFY_GALERA_TIMEOUT_S if is_galera else VERIFY_TIMEOUT_S
                    # The last poll can start just before the verification deadline and
                    # then make every bounded call of a poll (SEC N6).
                    verify_poll_grace = _verify_poll_bound_s()
                    after_report_wait = SQL_TIMEOUT + 11 * remote_service.TIMEOUT
                    wait += verify_wait + verify_poll_grace + after_report_wait
                if spawned_at is None:
                    wait += cluster_recovery.PRE_SPAWN_TIMEOUT
                try:
                    created = datetime.datetime.fromisoformat(row['attempted_at'].replace('Z', '+00:00'))
                    started = (created if spawned_at is None
                               else datetime.datetime.fromisoformat(spawned_at.replace('Z', '+00:00')))
                    old_enough = (created.utcoffset() is not None and started.utcoffset() is not None
                                  and created <= started
                                  and (now - started).total_seconds() > wait)
                except (TypeError, ValueError, AttributeError, OverflowError):
                    old_enough = False
                if not old_enough:
                    origin = 'claim was created' if spawned_at is None else 'command started'
                    raise RemoteActionRefusal(
                        'Wait at least %s seconds after the %s before acknowledging an unknown outcome.'
                        % (wait, origin),
                        code='too_soon',
                    )
            fields = dbops._finish_fields(
                'unknown',
                outcome='unknown',
                message='The operator acknowledged that this abandoned host command has an unknown outcome. It may have run.',
                after={'acknowledged_outcome_unknown': True, 'profile_id': profile_id},
            )
            placeholders = ', '.join('%s = ?' % key for key in fields)
            for row in rows:
                conn.execute(
                    'UPDATE audit SET %s WHERE id = ? AND status = ?' % placeholders,
                    list(fields.values()) + [row['id'], 'pending'],
                )
            conn.execute('COMMIT')
            acknowledged_id = rows[-1]['id']
        except BaseException:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()
    return {'acknowledged': True, 'audit_id': acknowledged_id}
