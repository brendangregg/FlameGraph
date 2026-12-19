# Copyright 2026 Vinicius Grippa / myflames contributors
# SPDX-License-Identifier: Apache-2.0
"""Reviewed cluster host actions (Galera bootstrap, rejoin, rolling restart; InnoDB Cluster member restart).

Every action is classified risky, refused on Read-only connections, gated by
live or persisted same-machine proof, exact per-action passwordless sudo,
cluster quorum and safety guards, local SSH transport trust, single-use review
tokens bound to server-built argv, cross-process pending host claims, and
pre-spawn re-checks inside cluster_recovery._SpawnGuard.

Execution, transport trust, proof, sudo, and Galera recovery ranking machinery
are reused directly by import from remote_actions, remote_service,
galera_recovery, galera_host and cluster_recovery.
"""
import copy
import hashlib
import json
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
    remote_actions,
    remote_service,
    request_secrets,
    reviewed_writes,
    sftp,
    ssh_connections,
)
from .connector import ConnectorError, PartialReadError
from .remote_actions import (
    ACK_FIELDS,
    QUIT_PENDING_MESSAGE,
    CANCEL_FIELDS,
    CLUSTER_OPERATION,
    HOST_CLAIM_OPERATIONS,
    OUTPUT_CAP,
    PLAN_FIELDS,
    PLAN_SCHEMA,
    PREVIEW_CAP,
    RESULT_SCHEMA,
    RUN_FIELDS,
    SQL_GALERA_STATUS,
    SQL_GALERA_VARS,
    SQL_PING,
    SQL_TIMEOUT,
    SSH_READ_TIMEOUT,
    VERIFY_GALERA_TIMEOUT_S,
    VERIFY_POLL_S,
    VERIFY_TIMEOUT_S,
    RemoteActionRefusal,
    _bool_var,
    _bootstrap_cluster_address_problem,
    _check_connection_dict,
    _check_fields,
    _check_gr_quorum,
    _check_no_pending,
    _check_profile_id,
    _check_workspace,
    _claim_attempt,
    _host_claim_id,
    _int_val,
    _now_iso,
    _open_sql,
    _owner_key,
    _parse_pc_weight,
    _policy_decision,
    _read_after_report,
    _read_sql_state,
    _read_systemd_units,
    _recheck_consent,
    _record_spawn,
    _redact_text,
    _refused_result,
    _resolve_target,
    _run_key,
    _run_quitting,
    _ssh_timeout_seconds,
)
from .workspace_store import ENDPOINT_FIELDS, _remote_key, _same_endpoint, remote_unit

OPERATION = CLUSTER_OPERATION
BOOTSTRAP_ACK_ID = 'no_separate_bootstrap'

ACTIONS = {
    'galera_bootstrap': {'label': 'Bootstrap Galera Primary', 'stopped': True},
    'galera_rejoin': {'label': 'Rejoin Galera cluster', 'stopped': True},
    'galera_rolling_restart': {'label': 'Rolling restart Galera cluster', 'stopped': False},
    'ic_restart_member': {'label': 'Restart InnoDB Cluster member', 'stopped': False},
}


def _check_cluster_action(action):
    if not isinstance(action, str) or action not in ACTIONS:
        raise RemoteActionRefusal('Unknown remote cluster action.', code='invalid_action')
    return ACTIONS[action]


def _require_bootstrap_ack():
    """Refuse Galera bootstrap unless the explicit operator acknowledgement was sent."""
    raise RemoteActionRefusal(
        'Operator acknowledgement is required before bootstrapping a Galera Primary component. '
        + galera_recovery._ACKNOWLEDGEMENT,
        code='missing_ack',
        fix=galera_recovery._ACKNOWLEDGEMENT,
    )


def _check_cluster_options(options, action, require_ack=True):
    """Validate strict options allowlist per cluster action before any store or SSH call."""
    if not isinstance(options, dict):
        raise RemoteActionRefusal('options must be a JSON object.', code='invalid_request')
    if action == 'galera_bootstrap':
        if set(options) - {'ack'}:
            raise RemoteActionRefusal(
                'Options for galera_bootstrap may contain only ack.',
                code='invalid_request',
            )
        raw_ack = options.get('ack')
        if raw_ack is True or raw_ack == BOOTSTRAP_ACK_ID:
            return {'ack': BOOTSTRAP_ACK_ID}
        if raw_ack is None or raw_ack is False:
            if require_ack:
                _require_bootstrap_ack()
            return {'ack': None}
        raise RemoteActionRefusal(
            'ack must be true or "no_separate_bootstrap".',
            code='invalid_request',
        )
    if action == 'galera_rolling_restart':
        if set(options) - {'order'}:
            raise RemoteActionRefusal(
                'Options for galera_rolling_restart may contain only order.',
                code='invalid_request',
            )
        raw_order = options.get('order')
        if raw_order is None:
            return {'order': None}
        if not isinstance(raw_order, list) or not raw_order:
            raise RemoteActionRefusal(
                'order must be a non-empty list of topology profile IDs.',
                code='invalid_request',
            )
        seen = set()
        cleaned = []
        for item in raw_order:
            pid = _check_profile_id(item)
            if pid in seen:
                raise RemoteActionRefusal(
                    'order must not contain duplicate profile IDs.',
                    code='invalid_request',
                )
            seen.add(pid)
            cleaned.append(pid)
        return {'order': cleaned}
    if set(options):
        raise RemoteActionRefusal(
            'Options for %s must be an empty object.' % action,
            code='invalid_request',
        )
    return {}


def _require_topology(ctx, action_label):
    if not ctx['consented_topology'] or not ctx['group_name']:
        raise RemoteActionRefusal(
            '%s requires an active saved topology so every member can be verified.' % action_label,
            code='topology_required',
            fix='Open this cluster through its saved topology in Connections or Topology.',
        )


def _topology_run_key(workspace, group_name):
    return (os.path.abspath(str(workspace.store.path)), 'remote_cluster_topology', group_name)


def _topology_claim_id(workspace, group_name):
    return cluster_recovery._hash([os.path.abspath(str(workspace.store.path)), 'remote_cluster_topology', group_name])


def _gvwstate_snapshot(gvwstate):
    if not isinstance(gvwstate, dict):
        return None
    view_id = gvwstate.get('view_id')
    return {
        'my_uuid': gvwstate.get('my_uuid'),
        'view_id': ({'uuid': view_id.get('uuid'), 'seq': view_id.get('seq')}
                    if isinstance(view_id, dict) else None),
        'bootstrap': gvwstate.get('bootstrap'),
        'members': sorted(
            [m.get('uuid'), m.get('segment')]
            for m in (gvwstate.get('members') or [])
            if isinstance(m, dict)
        ),
    }


def _is_pxc_node(galera_node):
    install = (galera_node or {}).get('install') or {}
    cfg = install.get('config') or {}
    return (
        (install.get('engine') == 'mysql' and install.get('product') == 'pxc')
        or install.get('product') == 'pxc'
        or cfg.get('bootstrap_unit') == galera_host.BOOTSTRAP_UNIT
    )


def _topology_pending_rows(workspace, group_name, member_specs=(), connection=None):
    """Yield pending host-command audits conflicting with this topology or any listed member."""
    # Preserve topology handling of Recovery advisor rows; share recording
    # cooldown and expiry with the per-host reader, including BEGIN IMMEDIATE.
    rows = remote_actions._host_claim_rows(workspace, connection, recovery_unknown=False)
    topo_claim = _topology_claim_id(workspace, group_name) if group_name else None
    member_pids = set()
    member_claims = set()
    member_ssh_units = set()
    member_fixed_gcomms = set()
    member_host_keys = set()
    member_key_units = []
    for pid, ssh_id, unit, gcomm_uuid in member_specs:
        m_keys = remote_actions._saved_match_host_key_claims(workspace, ssh_id, connection)
        if m_keys:
            member_host_keys.update(m_keys)
            member_key_units.append((m_keys, unit))
        if pid:
            member_pids.add(pid)
        if ssh_id and unit:
            member_ssh_units.add((ssh_id, unit))
            if pid:
                member_claims.add(_host_claim_id(workspace, pid, ssh_id, unit))
        if gcomm_uuid and galera_recovery._uuid(gcomm_uuid):
            member_fixed_gcomms.add(galera_recovery._fixed_uuid(gcomm_uuid))
    for row in rows:
        target = row.get('target') or {}
        if not isinstance(target, dict):
            continue
        if row.get('operation') == remote_actions.TRACE_OPERATION:
            if (member_host_keys
                    and member_host_keys.intersection(
                        remote_actions._row_host_key_claims(workspace, target, connection))):
                yield row
                continue
        elif member_key_units:
            row_keys = remote_actions._row_host_key_claims(workspace, target, connection, include_members=False)
            row_unit = target.get('unit')
            if row_keys and any(
                m_keys.intersection(row_keys) and (not m_unit or not row_unit or m_unit == row_unit)
                for m_keys, m_unit in member_key_units
            ):
                yield row
                continue
            row_member_keys = remote_actions._row_member_host_key_claims(workspace, target, connection)
            row_member_units = remote_actions._row_member_units(target)
            if row_member_keys and any(
                m_keys.intersection(row_member_keys)
                and (not m_unit or not row_member_units or m_unit in row_member_units)
                for m_keys, m_unit in member_key_units
            ):
                yield row
                continue
        if topo_claim is not None and target.get('topology_claim') == topo_claim:
            yield row
            continue
        if group_name and target.get('topology_claim') and target.get('group_name') == group_name:
            yield row
            continue
        if target.get('profile_id') in member_pids or target.get('node') in member_pids:
            yield row
            continue
        recorded_members = target.get('member_profile_ids')
        if isinstance(recorded_members, list) and any(pid in member_pids for pid in recorded_members):
            yield row
            continue
        if target.get('host_claim') in member_claims:
            yield row
            continue
        t_ssh, t_unit = target.get('ssh_id'), target.get('unit')
        if t_ssh and t_unit and (t_ssh, t_unit) in member_ssh_units:
            yield row
            continue
        recorded_ssh_units = target.get('member_ssh_units')
        if isinstance(recorded_ssh_units, list):
            matched_su = False
            for pair in recorded_ssh_units:
                if isinstance(pair, (list, tuple)) and len(pair) == 2 and (pair[0], pair[1]) in member_ssh_units:
                    matched_su = True
                    break
            if matched_su:
                yield row
                continue
        if member_fixed_gcomms:
            matched_gcomm = False
            for field in ('gcomm_uuid', 'member_uuid'):
                recorded = target.get(field)
                if galera_recovery._uuid(recorded) and galera_recovery._fixed_uuid(recorded) in member_fixed_gcomms:
                    matched_gcomm = True
                    break
            if not matched_gcomm and isinstance(target.get('member_gcomm_uuids'), list):
                for recorded in target['member_gcomm_uuids']:
                    if galera_recovery._uuid(recorded) and galera_recovery._fixed_uuid(recorded) in member_fixed_gcomms:
                        matched_gcomm = True
                        break
            if matched_gcomm:
                yield row
                continue


def _check_no_topology_pending(workspace, group_name, member_specs=(), connection=None):
    for _row in _topology_pending_rows(workspace, group_name, member_specs=member_specs, connection=connection):
        raise RemoteActionRefusal(
            'This topology or one of its members has an unacknowledged pending host-command audit. '
            'Check its outcome or acknowledge it after timeout before running another action. Nothing was run.',
            code='pending_audit',
            fix='Wait for the running command to finish or acknowledge an abandoned claim after timeout.',
        )


def _claim_cluster_attempt(audit, profile_id, ssh_id, unit, workspace, command, target, verified,
                           gcomm_uuid=None, group_name=None, member_specs=(), topology_claim=False,
                           galera_cluster_uuid=None, gr_group_name=None):
    """Write cross-process BEGIN IMMEDIATE pending host or topology claim under SQLite write lock.

    The claim also carries the Galera cluster UUID or the Group Replication
    group name, so a pending claim on any member of the same cluster blocks
    this one, and this one blocks the others (R5).
    """
    store = audit.store
    writer = copy.copy(store)
    claim = _host_claim_id(workspace, profile_id, ssh_id, unit)
    topo_claim = _topology_claim_id(workspace, group_name) if (topology_claim and group_name) else None
    norm_galera_uuid = galera_recovery._uuid(galera_cluster_uuid)
    norm_gr_group = galera_recovery._uuid(gr_group_name)
    cluster_claim = remote_actions._cluster_claim_id(
        workspace, galera_cluster_uuid=norm_galera_uuid, gr_group_name=norm_gr_group)
    initial_key_claims = (remote_actions._host_key_claims(target.get('host_key_fingerprint'))
                          or remote_actions._valid_claim_hashes(target.get('host_key_claims')))

    def insert(row):
        row = dict(row)
        clean_target = remote_actions._restore_claim_ids(json.loads(row['target']), target)
        clean_target['host_claim'] = claim
        if norm_galera_uuid:
            clean_target['galera_cluster_uuid'] = norm_galera_uuid
        if norm_gr_group:
            clean_target['gr_group_name'] = norm_gr_group
        if cluster_claim is not None:
            clean_target['cluster_claim'] = cluster_claim
        if topo_claim is not None:
            clean_target['topology_claim'] = topo_claim
            clean_target['group_name'] = group_name
            clean_target['member_profile_ids'] = sorted({m[0] for m in member_specs if m[0]})
            clean_target['member_ssh_units'] = [
                [s, u] for s, u in sorted({(m[1], m[2]) for m in member_specs if m[1] and m[2]})
            ]
            clean_target['member_gcomm_uuids'] = sorted({
                galera_recovery._uuid(m[3])
                for m in member_specs
                if m[3] and galera_recovery._uuid(m[3])
            })
        row['target'] = json.dumps(clean_target)

        # audit_insert opens this transaction before it reads row, so the
        # host-key claims read under BEGIN IMMEDIATE are the ones stored.
        def transaction():
            conn = store._transaction()
            try:
                key_claims = initial_key_claims or remote_actions._saved_host_key_claims(workspace, ssh_id, conn)
                if key_claims:
                    clean_target['host_key_claims'] = key_claims
                _check_no_pending(
                    profile_id, ssh_id, unit, workspace, connection=conn, gcomm_uuid=gcomm_uuid,
                    galera_cluster_uuid=norm_galera_uuid, gr_group_name=norm_gr_group,
                    host_key_claims=key_claims,
                    host_key_fingerprint=target.get('host_key_fingerprint'),
                )
                _check_no_topology_pending(workspace, group_name, member_specs=member_specs, connection=conn)
                if topo_claim is not None:
                    member_keys = set(key_claims)
                    for _pid, m_ssh_id, _m_unit, _m_gcomm in member_specs:
                        member_keys.update(remote_actions._saved_host_key_claims(workspace, m_ssh_id, conn))
                    if member_keys:
                        clean_target['member_host_key_claims'] = sorted(member_keys)
                row['target'] = json.dumps(clean_target)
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


def _member_route(member, group_name, request_read_only=False):
    route = {k: member[k] for k in ENDPOINT_FIELDS + ('database',)
             if k in member and member[k] not in (None, '')}
    route['profile_id'] = member['id']
    if group_name:
        route['group_name'] = group_name
    if request_read_only:
        route['read_only'] = True
    return route


def _rolling_policy_decision(store, connection, ctx):
    """Enforce strictest topology policy and reject if any member is Read-only."""
    if connection.get('read_only') is True:
        decision = dbops.decide('risky', ctx['safety']['type'], True, ctx['group_name'])
        raise RemoteActionRefusal(
            decision['text'],
            code='read_only',
            fix="Turn off Read-only in this connection's settings.",
        )
    types = [ctx['safety']['type']]
    for member in ctx['members']:
        m_route = _member_route(member, ctx['group_name'])
        m_safety = dbops.connection_safety(member, m_route, store=store)
        if m_safety['read_only']:
            raise RemoteActionRefusal(
                'Member %s is Read-only in myflames, so rolling restart was refused.'
                % (member.get('name') or member['id']),
                code='read_only',
                fix='Turn off Read-only on every member of this topology before running a rolling restart.',
            )
        types.append(m_safety['type'])
    effective_type = connection_groups.strictest_type(types) or dbops.DEFAULT_CONNECTION_TYPE
    effective_safety = dict(ctx['safety'], type=effective_type, read_only=False)
    decision = dbops.decide('risky', effective_type, False, ctx['group_name'])
    if decision['action'] == 'refuse':
        raise RemoteActionRefusal(
            decision['text'],
            code='read_only',
            fix="Turn off Read-only in this topology's member settings.",
        )
    typed_guard = ctx['group_name'] if decision['connection_type'] == 'production' else None
    return effective_safety, decision, typed_guard


def _make_run_ro(ssh, ssh_secret, cancel_event, check_read_cancel, guard, redact_secrets):
    alias = cluster_recovery._host_key_alias(ssh)
    active_cancel = cancel_event if cancel_event is not None else (read_cancel.current() if check_read_cancel else None)

    def run_ro(argv, allow_truncated=False):
        guard()
        result = galera_host.run(
            argv, ssh, ssh_secret, SSH_READ_TIMEOUT,
            cancel=active_cancel, cap=remote_service.OUTPUT_CAP,
            host_key_alias=alias, read_only=True, before_login=guard,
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
                _redact_text(str(err), *redact_secrets()),
                code=getattr(err, 'reason', None) or 'ssh_error',
            )
        return result

    run_ro.hide = (ssh_secret,)
    return run_ro


def _load_member_ssh(store, profile, require_link_code='no_link'):
    """Load effective remote_access link, SSH connection, and pinned host keys for one member."""
    pid = profile['id']
    pname = profile.get('name') or pid
    raw_link = store.remote_access_get(pid)
    if raw_link is None or not raw_link.get('ssh_connection_id'):
        raise RemoteActionRefusal(
            'No SSH connection is linked to %s.' % pname,
            code=require_link_code,
            fix='Link an SSH connection for %s in Remote management.' % pname,
        )
    link = store.remote_access_effective(pid)
    if link is None:
        raise RemoteActionRefusal(
            'The saved database endpoint for %s changed after its SSH link was saved.' % pname,
            code='invalid_link',
            fix='Save the SSH link again for %s in Remote management.' % pname,
        )
    try:
        ssh = ssh_connections.get(store, link['ssh_connection_id'])
    except ValueError:
        raise RemoteActionRefusal(
            'The linked SSH connection for %s no longer exists.' % pname,
            code='ssh_missing',
            fix='Link an existing SSH connection for %s in Remote management.' % pname,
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
    return link, remote_service._link_core(link), ssh, trust


def _select_unit_for_member(link, services, pid, is_stopped, allow_bootstrap=False):
    chosen = remote_service.choose_unit(link['unit'], services, pid)
    if chosen is None and is_stopped:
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
    try:
        remote_unit(unit)
    except ValueError as exc:
        raise RemoteActionRefusal(str(exc), code='invalid_unit') from None
    if chosen.get('load_state') in ('not-found', 'masked', 'error', None):
        raise RemoteActionRefusal(
            'The service unit %s is %s.' % (unit, chosen.get('load_state') or 'unavailable'),
            code='invalid_unit',
            fix='Save the installed service unit in Remote management.',
        )
    if not allow_bootstrap and unit == galera_host.BOOTSTRAP_UNIT:
        raise RemoteActionRefusal(
            'mysql@bootstrap.service is a bootstrap unit and cannot be managed as a normal service unit.',
            code='bootstrap_unit',
            fix='Save the normal database service unit in Remote management.',
        )
    return chosen, unit


def _read_sftp_host_and_galera(ssh, ssh_secret, guard, pid_file=None, state_dir=None,
                               require_grastate=False, redact_secrets=()):
    """Read /etc/hostname, optional pid_file, and optional Galera state files via bounded SFTP."""
    host_hostname = None
    pid = None
    pid_source = None
    grastate_parsed = None
    gvwstate_parsed = None
    sftp_notes = []
    alias = cluster_recovery._host_key_alias(ssh)
    open_sftp = cluster_recovery._transport_function(sftp, 'SftpSession', ('host_key_alias', 'pin_known_hosts'))
    try:
        with open_sftp(secret=ssh_secret, before_login=guard, host_key_alias=alias,
                       pin_known_hosts=True, packet_timeout=SSH_READ_TIMEOUT,
                       **ssh_connections.session_spec(ssh)) as remote:
            guard()
            if isinstance(pid_file, str) and pid_file not in ('', 'NULL'):
                raw = remote_service._file(remote, pid_file, 64, sftp_notes)
                found = remote_service.parse_pid(raw)
                if found is not None:
                    pid, pid_source = found, 'pid_file'
            guard()
            raw_host = remote_service._file(remote, '/etc/hostname', 255, sftp_notes)
            if raw_host is not None:
                try:
                    host_hostname = raw_host.decode('utf-8').strip()
                except UnicodeError:
                    host_hostname = None
            if state_dir:
                try:
                    clean_dir = galera_recovery._path(state_dir, 'state_dir')
                except ValueError:
                    raise RemoteActionRefusal(
                        "This Galera node's saved state directory is invalid.",
                        code='galera_state_unreadable',
                    ) from None
                guard()
                try:
                    raw_gra = remote.read_small(clean_dir.rstrip('/') + '/grastate.dat', limit=65536)
                    grastate_parsed = galera_recovery.parse_grastate(raw_gra.decode('utf-8'))
                except (sftp.SftpError, UnicodeError) as exc:
                    if require_grastate:
                        raise RemoteActionRefusal(
                            'Could not read Galera grastate.dat over SFTP: %s'
                            % _redact_text(str(exc), *redact_secrets),
                            code='galera_state_unreadable',
                        ) from None
                if grastate_parsed is not None and grastate_parsed.get('problems'):
                    raise RemoteActionRefusal(
                        'grastate.dat could not be parsed: ' + ' '.join(grastate_parsed['problems']),
                        code='galera_state_unreadable',
                    )
                guard()
                try:
                    raw_gvw = remote.read_small(clean_dir.rstrip('/') + '/gvwstate.dat', limit=65536)
                    gvwstate_parsed = galera_recovery.parse_gvwstate(raw_gvw.decode('utf-8'))
                    if gvwstate_parsed.get('problems'):
                        raise RemoteActionRefusal(
                            'gvwstate.dat could not be parsed: ' + ' '.join(gvwstate_parsed['problems']),
                            code='galera_state_unreadable',
                        )
                except sftp.SftpError as exc:
                    if getattr(exc, 'reason', None) != 'missing':
                        raise RemoteActionRefusal(
                            'Could not read Galera gvwstate.dat over SFTP: %s'
                            % _redact_text(str(exc), *redact_secrets),
                            code='galera_state_unreadable',
                        ) from None
                except UnicodeError:
                    raise RemoteActionRefusal(
                        'gvwstate.dat is not valid UTF-8 text.',
                        code='galera_state_unreadable',
                    ) from None
    except sftp.SftpError as exc:
        raise RemoteActionRefusal(
            _redact_text(str(exc), *redact_secrets),
            code=getattr(exc, 'reason', None) or 'ssh_error',
        ) from None
    return host_hostname, pid, pid_source, grastate_parsed, gvwstate_parsed


def _read_member_sql(workspace, ctx, member, guard, read_cluster=True, session_password=None,
                     require_saved_password=False):
    """Read SQL state on one consenting topology member (active or peer)."""
    pid = member['id']
    if pid == ctx['active']['id']:
        route = _member_route(member, ctx['group_name'], request_read_only=ctx['safety']['read_only'])
        return _read_sql_state(workspace, route, guard=guard, read_cluster=read_cluster,
                               session_password=session_password)
    if require_saved_password and not member.get('remember_password'):
        raise RemoteActionRefusal(
            'Cannot verify member %s over SQL because its database password is not saved.'
            % (member.get('name') or pid),
            code='galera_peer_unverified',
            fix='Save passwords for all topology members so every member state can be verified.',
        )
    sql = {'answered': False, 'version': None, 'hostname': None, 'pid_file': None, 'now': None, 'uptime': None}
    main_pid, pid_source = None, None
    galera_vars, galera_status = {}, {}
    galera_errors = []
    password = None
    try:
        with group_members.open_group_member(
            workspace.store, ctx['group_name'], member, guard,
            options_override={'query_timeout': SQL_TIMEOUT, 'connect_timeout': SQL_TIMEOUT},
        ) as (conn, opts):
            password = opts.get('password')
            if password:
                request_secrets.capture(password)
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
                return {
                    'sql': sql, 'pid': None, 'pid_source': None,
                    'galera_vars': galera_vars, 'galera_status': galera_status,
                    'gr_vars': {}, 'gr_members': None, 'gr_members_error': None,
                    'password': password,
                    'galera_read_errors': [exc],
                }
            if not sql['answered']:
                return {
                    'sql': sql, 'pid': None, 'pid_source': None,
                    'galera_vars': galera_vars, 'galera_status': galera_status,
                    'gr_vars': {}, 'gr_members': None, 'gr_members_error': None,
                    'password': password,
                    'galera_read_errors': [ConnectorError(remote_actions.IDENTITY_UNREADABLE)],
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
                        main_pid, pid_source = found, 'performance_schema'
            except ConnectorError:
                pass
            if read_cluster:
                try:
                    for row in conn.query_rows(SQL_GALERA_VARS):
                        if len(row) >= 2:
                            galera_vars[str(row[0]).lower()] = row[1]
                except ConnectorError as exc:
                    galera_errors.append(exc)
                try:
                    for row in conn.query_rows(SQL_GALERA_STATUS):
                        if len(row) >= 2:
                            galera_status[str(row[0]).lower()] = row[1]
                except ConnectorError as exc:
                    galera_errors.append(exc)
    except ConnectorError as exc:
        if galera_peers._server_answered(exc):
            sql['answered'] = True
        galera_errors.append(exc)
    return {
        'sql': sql, 'pid': main_pid, 'pid_source': pid_source,
        'galera_vars': galera_vars, 'galera_status': galera_status,
        'gr_vars': {}, 'gr_members': None, 'gr_members_error': None,
        'password': password,
        'galera_read_errors': galera_errors,
    }


def _make_member_guard(store, connection, profile_id, ctx, tracked_links, tracked_sshes,
                       cancel_event, check_read_cancel):
    def current():
        if check_read_cancel:
            read_cancel.check()
        if cancel_event is not None and cancel_event.is_set():
            raise RemoteActionRefusal('Cancelled before SSH started. Nothing was run.', code='cancelled')
        _recheck_consent(store, connection, profile_id, ctx)
        for pid, expected_core in tracked_links.items():
            if remote_service._link_core(store.remote_access_effective(pid)) != expected_core:
                raise RemoteActionRefusal('Remote management changed. Review again; nothing was run.', code='link_changed')
        for ssh_id, expected_hash in tracked_sshes.items():
            try:
                latest_ssh = ssh_connections.get(store, ssh_id)
            except ValueError:
                raise RemoteActionRefusal('A linked SSH connection was removed. Nothing was run.', code='ssh_missing') from None
            if cluster_recovery._hash(latest_ssh) != expected_hash:
                raise RemoteActionRefusal('A linked SSH connection changed. Review again; nothing was run.', code='ssh_changed')

    return current


def _check_galera_startup_config(galera_node, galera_vars=None):
    """Refuse persistent --wsrep-new-cluster or empty/wildcard gcomm:// address."""
    if isinstance(galera_vars, dict):
        prob = _bootstrap_cluster_address_problem(galera_vars.get('wsrep_cluster_address'))
        if prob:
            raise RemoteActionRefusal(
                prob,
                code='galera_bootstrap_config',
                fix='Configure wsrep_cluster_address with explicit peer addresses and remove any persistent bootstrap flag.',
            )
    saved_cfg = ((galera_node or {}).get('install') or {}).get('config') or {}
    if saved_cfg.get('wsrep_new_cluster') is True or saved_cfg.get('bootstrap_address') is True:
        raise RemoteActionRefusal(
            'Persistent --wsrep-new-cluster or bootstrap address is recorded for this Galera node.',
            code='galera_bootstrap_config',
            fix='Remove the persistent bootstrap option before starting or restarting this node.',
        )
    prob = _bootstrap_cluster_address_problem(saved_cfg.get('wsrep_cluster_address'))
    if prob:
        raise RemoteActionRefusal(
            prob,
            code='galera_bootstrap_config',
            fix='Configure wsrep_cluster_address with explicit peer addresses before starting or restarting this node.',
        )


def _preflight_ic_restart_member(workspace, connection, profile_id, cancel_event=None, check_read_cancel=False):
    """Preflight InnoDB Cluster / Group Replication member restart."""
    store = workspace.store
    ctx = _resolve_target(store, connection, profile_id)
    decision, typed_guard = _policy_decision(ctx)
    link, link_core, ssh, trust = _load_member_ssh(store, ctx['profile'])
    galera_node = store.galera_node_effective(profile_id)
    galera_node_revision = galera_node['revision'] if isinstance(galera_node, dict) else None
    _check_no_pending(profile_id, ssh['id'], link.get('unit'), workspace)

    tracked_links = {profile_id: link_core}
    tracked_sshes = {ssh['id']: cluster_recovery._hash(ssh)}
    current = _make_member_guard(store, connection, profile_id, ctx, tracked_links, tracked_sshes,
                                 cancel_event, check_read_cancel)
    current()

    ssh_secret = None
    session_password = (connection.get('password')
                        if isinstance(connection.get('password'), str) and connection.get('password')
                        and ctx['active']['id'] == profile_id else None)
    if session_password:
        request_secrets.capture(session_password)
    db_password = session_password

    def all_secrets():
        return (ssh_secret, db_password)

    try:
        try:
            ssh_secret = cluster_recovery._secret(ssh)
        except ValueError as exc:
            raise RemoteActionRefusal(str(exc), code='ssh_auth') from None

        sql_data = _read_sql_state(workspace, ctx['route'], guard=current,
                                   read_cluster=True, session_password=session_password)
        sql = sql_data['sql']
        pid = sql_data['pid']
        pid_source = sql_data['pid_source']
        db_password = sql_data['password']

        current()
        run_ro = _make_run_ro(ssh, ssh_secret, cancel_event, check_read_cancel, current, all_secrets)
        units = (link['unit'],) if link['unit'] else galera_host.SERVICE_CANDIDATES
        services = _read_systemd_units(run_ro, units)
        host_hostname, sftp_pid, sftp_pid_source, _gra, _gvw = _read_sftp_host_and_galera(
            ssh, ssh_secret, current,
            pid_file=sql.get('pid_file') if pid is None else None,
            redact_secrets=all_secrets(),
        )
        if pid is None and sftp_pid is not None:
            pid, pid_source = sftp_pid, sftp_pid_source

        chosen, unit = _select_unit_for_member(link, services, pid, is_stopped=False)
        _check_no_pending(profile_id, ssh['id'], unit, workspace)

        argv = ['sudo', '-n', '--', 'systemctl', 'restart', unit]
        try:
            command = galera_host._command(argv, remote_action=True)
        except ValueError as exc:
            raise RemoteActionRefusal(str(exc), code='invalid_command') from None

        try:
            transport = cluster_recovery._transport_trust(ssh, trust, argv)
        except ValueError as exc:
            raise RemoteActionRefusal(str(exc), code='transport_untrusted') from None

        verb_sudo, sudo_matched = remote_service.check_sudo_verb(run_ro, ssh['user'], unit, verb='restart')
        if verb_sudo['status'] != 'ok':
            raise RemoteActionRefusal(
                verb_sudo['detail'],
                code='sudo_' + verb_sudo['status'],
                fix=('Install sudo and grant passwordless sudo for systemctl restart %s.' % unit
                     if verb_sudo['status'] == 'missing' else
                     'Grant passwordless sudo for systemctl restart %s on this host.' % unit),
                sudoers_line=verb_sudo.get('sudoers_line'),
            )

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
                fix='Establish full same-machine proof (matching PID, start time and hostname) before restarting this member.',
            )

        gr_impact, gr_warnings = _check_gr_quorum(
            'ic_restart_member', 'restart', ACTIONS['ic_restart_member']['label'],
            sql_data['gr_vars'], sql_data['gr_members'], sql_data['gr_members_error'],
        )
        if gr_impact is None:
            raise RemoteActionRefusal(
                'This server is not an active Group Replication / InnoDB Cluster member.',
                code='not_group_replication',
                fix='Use Service restart for standalone servers, or start Group Replication first.',
            )
        cluster_snapshot = gr_impact.pop('_snapshot')
        member_uuid = gr_impact.get('member_uuid')
        # Exact rejoin: verification compares this VIEW_ID fixed part (bound through
        # the snapshot hash) and the reviewed member IDs.
        gr_view_fixed = remote_actions._read_gr_view_fixed(workspace, ctx['route'], guard=current,
                                                          session_password=session_password)
        cluster_snapshot['view_id_fixed'] = gr_view_fixed
        gr_member_ids_before = sorted(
            m[0] for m in cluster_snapshot.get('members') or [] if isinstance(m[0], str) and m[0])
        if gr_view_fixed is None:
            gr_warnings = list(gr_warnings) + [remote_actions._gr_view_unreadable_warning()]

        current()
        latest_keys = cluster_recovery._host_keys(ssh)
        if latest_keys != trust:
            raise RemoteActionRefusal(
                'The SSH trusted-key file changed during preflight. Review again; nothing was run.',
                code='host_key_changed',
            )

        safe_fragment = (_redact_text(chosen['fragment_path'], *all_secrets())
                         if chosen.get('fragment_path') else None)
        safe_sql_host = (_redact_text(remote_service._hostname_label(sql.get('hostname')), *all_secrets())
                         if remote_service._hostname_label(sql.get('hostname')) else None)
        safe_ssh_host = (_redact_text(remote_service._hostname_label(host_hostname), *all_secrets())
                         if remote_service._hostname_label(host_hostname) else None)
        proof_out = dict(
            proof, mode='live',
            main_pid=chosen.get('main_pid'), started_at=chosen.get('started_at'),
            fragment_path=safe_fragment,
            timeout_stop_s=chosen.get('timeout_stop_s'), timeout_start_s=chosen.get('timeout_start_s'),
        )
        proof_facts = {
            'mode': 'live', 'status': 'proved',
            'main_pid': chosen.get('main_pid'), 'started_at': chosen.get('started_at'),
            'fragment_path': safe_fragment, 'sql_hostname': safe_sql_host,
            'host_hostname': safe_ssh_host, 'pid_source': pid_source,
        }
        identity = {
            'database': dbops.connection_identity(ctx['route'], ctx['safety']),
            'ssh_fingerprint': ssh_connections._fingerprint(ssh),
            'requesting_endpoint': dbops.identity_endpoint(dbops.connection_identity(connection)),
        }
        details = {
            'action': 'ic_restart_member',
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
            'cluster_snapshot_hash': cluster_recovery._hash(cluster_snapshot),
            'order': None,
            'ack': None,
        }
        profile_name = ctx['profile'].get('name') or profile_id
        ssh_target = '%s@%s:%s' % (transport['user'], ssh['host'], ssh.get('port') or 22)
        return {
            'action': 'ic_restart_member',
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
            'peer_passwords': [],
            'trust': trust,
            'transport': transport,
            'ssh_target': ssh_target,
            'service': chosen,
            'unit': unit,
            'verify_unit': unit,
            'verb': 'restart',
            'label': ACTIONS['ic_restart_member']['label'],
            'argv': argv,
            'command': command,
            'proof': proof_out,
            'proof_facts': proof_facts,
            'sudo': dict(verb_sudo, verb='restart', matched_command=sudo_matched),
            'sudo_matched': sudo_matched,
            'cluster_impact': gr_impact,
            'cluster_kind': 'group_replication',
            'member_uuid': member_uuid,
            'gr_group_name': galera_recovery._uuid(cluster_snapshot.get('group_name')),
            'warnings': gr_warnings,
            'identity': identity,
            'details': details,
            'sql_version': sql.get('version'),
            'host_hostname': host_hostname,
            'verify_timeout': VERIFY_TIMEOUT_S,
            'require_pid_change': True,
            'expected_galera_uuid': None,
            'expected_min_cluster_size': None,
            'gr_view_fixed': gr_view_fixed,
            'gr_member_ids_before': gr_member_ids_before,
        }
    except (RemoteActionRefusal, read_cancel.CancelledRead):
        raise
    except Exception as exc:
        raise RemoteActionRefusal(_redact_text(str(exc), *all_secrets()), code='preflight_error') from None


def _preflight_galera_rejoin(workspace, connection, profile_id, cancel_event=None, check_read_cancel=False):
    """Preflight Galera/PXC rejoin (systemctl start <unit>) on a stopped node when a Primary Synced peer exists."""
    store = workspace.store
    ctx = _resolve_target(store, connection, profile_id)
    _require_topology(ctx, ACTIONS['galera_rejoin']['label'])
    decision, typed_guard = _policy_decision(ctx)

    link, link_core, ssh, trust = _load_member_ssh(store, ctx['profile'])
    pname = ctx['profile'].get('name') or profile_id
    galera_node = store.galera_node_effective(profile_id)
    if not isinstance(galera_node, dict):
        raise RemoteActionRefusal(
            'Galera installation and state directory facts are missing for %s. '
            'Collect Galera node facts before rejoining.' % pname,
            code='incomplete_inventory',
            fix='Collect Galera node facts including state_dir before rejoining this node.',
        )
    galera_node_revision = galera_node['revision']
    state_dir = galera_node.get('sftp_state_dir') or (galera_node.get('install') or {}).get('state_dir')
    if not state_dir:
        raise RemoteActionRefusal(
            'The provider state directory (state_dir) is missing for %s.' % pname,
            code='incomplete_inventory',
            fix='Record the provider state directory (state_dir) before rejoining this node.',
        )
    gcomm_from_store = ((galera_node.get('install_provenance') or {}).get('gcomm_uuid'))
    _check_no_pending(profile_id, ssh['id'], link.get('unit'), workspace, gcomm_uuid=gcomm_from_store)
    _check_no_topology_pending(workspace, ctx['group_name'], [(profile_id, ssh['id'], link.get('unit'), gcomm_from_store)])

    tracked_links = {profile_id: link_core}
    tracked_sshes = {ssh['id']: cluster_recovery._hash(ssh)}
    current = _make_member_guard(store, connection, profile_id, ctx, tracked_links, tracked_sshes,
                                 cancel_event, check_read_cancel)
    current()

    ssh_secret = None
    session_password = (connection.get('password')
                        if isinstance(connection.get('password'), str) and connection.get('password')
                        and ctx['active']['id'] == profile_id else None)
    if session_password:
        request_secrets.capture(session_password)
    db_password = session_password
    peer_passwords = []

    def all_secrets():
        return (ssh_secret, db_password) + tuple(peer_passwords)

    try:
        try:
            ssh_secret = cluster_recovery._secret(ssh)
        except ValueError as exc:
            raise RemoteActionRefusal(str(exc), code='ssh_auth') from None

        # 1. Confirm target is stopped over SQL.
        sql_data = _read_member_sql(workspace, ctx, ctx['profile'], current, read_cluster=False,
                                    session_password=session_password, require_saved_password=False)
        db_password = sql_data['password']
        if sql_data['sql'].get('answered'):
            raise RemoteActionRefusal(
                'This Galera node answered over SQL. Rejoin applies only to a stopped node.',
                code='already_running',
                fix='Use Restart or Stop while the server is running.',
            )

        # 2. Check target systemd state, SFTP /etc/hostname and required grastate/optional gvwstate.
        current()
        run_ro = _make_run_ro(ssh, ssh_secret, cancel_event, check_read_cancel, current, all_secrets)
        units = (link['unit'],) if link['unit'] else galera_host.SERVICE_CANDIDATES
        services = _read_systemd_units(run_ro, units)
        host_hostname, _p, _ps, grastate_parsed, gvwstate_parsed = _read_sftp_host_and_galera(
            ssh, ssh_secret, current,
            state_dir=state_dir,
            require_grastate=True,
            redact_secrets=all_secrets(),
        )
        chosen, unit = _select_unit_for_member(link, services, None, is_stopped=True)
        _check_no_pending(profile_id, ssh['id'], unit, workspace, gcomm_uuid=gcomm_from_store)
        _check_no_topology_pending(workspace, ctx['group_name'], [(profile_id, ssh['id'], unit, gcomm_from_store)])

        if chosen.get('active_state') not in ('inactive', 'failed') or chosen.get('main_pid') != 0:
            raise RemoteActionRefusal(
                'The service %s is not cleanly stopped (state=%s, MainPID=%s).'
                % (unit, chosen.get('active_state') or 'unknown', chosen.get('main_pid')),
                code='not_stopped',
                fix='Wait for the service to stop completely before rejoining it.',
            )

        # 3. Validate persisted last_proved and live /etc/hostname.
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
                fix='Establish same-machine proof while the server is running before starting it remotely.',
            )

        # 4. Refuse persistent bootstrap config and verify gvwstate UUID whenever present.
        _check_galera_startup_config(galera_node)
        gvwstate_my_uuid = gvwstate_parsed['my_uuid'] if gvwstate_parsed is not None else None
        if gvwstate_parsed is not None:
            if not galera_recovery._uuid(gcomm_from_store):
                raise RemoteActionRefusal(
                    "The SSH host has a gvwstate.dat saved view, but this Galera node has no last proved communication UUID to verify it against.",
                    code='galera_uuid_mismatch',
                    fix='Verify that the linked SSH host is the same Galera node and record its communication UUID.',
                )
            if galera_recovery._fixed_uuid(gvwstate_parsed['my_uuid']) != galera_recovery._fixed_uuid(gcomm_from_store):
                raise RemoteActionRefusal(
                    "The SSH host gvwstate.dat UUID does not match this Galera node's last proved communication UUID.",
                    code='galera_uuid_mismatch',
                    fix='Verify that the linked SSH host is the same Galera node.',
                )

        # 5. Build argv, check transport trust, verify exact sudo for start --no-block.
        # Engine: mariadb-server/sql/wsrep_sst.cc:162-178 extends systemd startup timeout
        # during joiner SST and mysqld.cc:6656-6657 sends READY=1 only after SST completes,
        # so a blocking `systemctl start` stalls past the 900 s SSH cap on long SSTs.
        argv = ['sudo', '-n', '--', 'systemctl', 'start', '--no-block', unit]
        try:
            command = galera_host._command(argv, remote_action=True)
        except ValueError as exc:
            raise RemoteActionRefusal(str(exc), code='invalid_command') from None
        try:
            transport = cluster_recovery._transport_trust(ssh, trust, argv)
        except ValueError as exc:
            raise RemoteActionRefusal(str(exc), code='transport_untrusted') from None
        verb_sudo, sudo_matched = remote_service.check_sudo_verb(run_ro, ssh['user'], unit, verb='restart_all')
        if verb_sudo['status'] != 'ok':
            raise RemoteActionRefusal(
                verb_sudo['detail'],
                code='sudo_' + verb_sudo['status'],
                fix=('Install sudo and grant passwordless sudo for systemctl start --no-block %s.' % unit
                     if verb_sudo['status'] == 'missing' else
                     'Grant passwordless sudo for systemctl start --no-block %s on this host.' % unit),
                sudoers_line=verb_sudo.get('sudoers_line'),
            )

        # 6. Inspect consenting topology peers to require at least one Primary Synced peer.
        # Peers are tied to this node's own cluster (OPUS N8): its grastate.dat UUID names the
        # cluster history it belongs to, so a member reporting another wsrep_cluster_state_uuid
        # (for example an async DR cluster in the same topology) is skipped, not a split brain.
        # With a nil grastate.dat UUID the node's cluster cannot be told apart, so every Primary
        # peer counts and two cluster UUIDs still refuse.
        gra_uuid = galera_recovery._uuid(grastate_parsed.get('uuid'))
        other_members = [m for m in ctx['members'] if m['id'] != profile_id]
        primary_synced_peers = []
        primary_uuids = set()
        own_primary_sizes = []
        skipped_members = []
        max_cluster_size = 0
        for member in other_members:
            current()
            peer_session_pw = (connection.get('password')
                               if isinstance(connection.get('password'), str) and connection.get('password')
                               and ctx['active']['id'] == member['id'] else None)
            pdata = _read_member_sql(workspace, ctx, member, current, read_cluster=True,
                                     session_password=peer_session_pw, require_saved_password=False)
            if pdata['password']:
                peer_passwords.append(pdata['password'])
            if not pdata['sql'].get('answered'):
                continue
            pstatus = pdata['galera_status']
            p_comp = pstatus.get('wsrep_cluster_status')
            p_state = _int_val(pstatus.get('wsrep_local_state'))
            p_ready = _bool_var(pstatus.get('wsrep_ready'))
            p_uuid = galera_recovery._uuid(pstatus.get('wsrep_cluster_state_uuid'))
            p_size_read = _int_val(pstatus.get('wsrep_cluster_size'))
            p_size = p_size_read or 0
            if p_comp == 'Primary' and p_uuid:
                primary_uuids.add(p_uuid)
            if gra_uuid is not None and p_uuid is not None and p_uuid != gra_uuid:
                skipped_members.append([member['id'], 'other_galera_cluster'])
                continue
            if p_comp == 'Primary' and p_uuid:
                own_primary_sizes.append(p_size_read)
            if p_comp == 'Primary' and p_state == 4 and p_ready is True and p_uuid is not None:
                max_cluster_size = max(max_cluster_size, p_size)
                primary_synced_peers.append({
                    'profile_id': member['id'],
                    'name': member.get('name') or member['id'],
                    'cluster_state_uuid': p_uuid,
                    'cluster_size': p_size,
                    'gcomm_uuid': galera_recovery._uuid(pstatus.get('wsrep_gcomm_uuid')),
                })

        if gra_uuid is not None:
            if primary_uuids and gra_uuid not in primary_uuids:
                raise RemoteActionRefusal(
                    'This stopped node has a grastate.dat UUID (%s) that no running Primary member of this '
                    'topology reports (%s).' % (gra_uuid, ', '.join(sorted(primary_uuids))),
                    code='galera_uuid_mismatch',
                    fix='Verify that this SSH host belongs to the same Galera cluster before rejoining it.',
                )
            expected_uuid = gra_uuid if gra_uuid in primary_uuids else None
        else:
            if len(primary_uuids) > 1:
                raise RemoteActionRefusal(
                    'Topology peers report more than one Primary cluster UUID, and this node has no grastate.dat '
                    'cluster UUID that tells which one it belongs to. Refusing to rejoin automatically.',
                    code='galera_split_brain',
                    fix='Reconcile the split Primary components, or remove the other cluster from this topology, '
                        'before starting stopped nodes.',
                )
            expected_uuid = next(iter(primary_uuids), None)
        # One Primary component holds every Primary member of this cluster: they report one
        # wsrep_cluster_size, and no more of them answer than that size counts.
        if own_primary_sizes and (None in own_primary_sizes or len(set(own_primary_sizes)) > 1
                                  or len(own_primary_sizes) > min(own_primary_sizes)):
            raise RemoteActionRefusal(
                'Primary members of cluster %s do not form one component (wsrep_cluster_size %s across %d members). '
                'Refusing to rejoin automatically while the cluster may be split.'
                % (expected_uuid or 'unknown',
                   ', '.join(str(size) if size is not None else 'unknown' for size in own_primary_sizes),
                   len(own_primary_sizes)),
                code='galera_split_brain',
                fix='Reconcile the split Primary components before starting stopped nodes.',
            )
        if not primary_synced_peers or expected_uuid is None:
            raise RemoteActionRefusal(
                'No Primary Synced Galera peer with a valid wsrep_cluster_state_uuid was found in this topology. '
                'Cannot rejoin a cluster without a verified Primary component.',
                code='galera_no_primary_peer',
                fix='Bootstrap a Primary component or restore an existing Primary Synced peer before rejoining this node.',
            )

        # Require grastate/gvwstate UUID proof tying this stopped host to the Primary cluster.
        if gvwstate_parsed is None and gra_uuid is None:
            raise RemoteActionRefusal(
                'Neither gvwstate.dat nor grastate.dat provides a cluster UUID proving this SSH host belongs to this Primary cluster.',
                code='galera_uuid_mismatch',
                fix='Verify that this SSH host is the right Galera node or recover its position before rejoining.',
            )

        expected_min_size = max(2, max_cluster_size + 1)
        warnings = []
        if gra_uuid is None:
            warnings.append(
                'This stopped node has a nil grastate.dat UUID, so rejoining may require a full State Snapshot Transfer (SST).'
            )
        elif grastate_parsed.get('seqno') == -1:
            warnings.append(
                'grastate.dat has seqno: -1, so rejoining may require a State Snapshot Transfer (SST).'
            )

        current()
        latest_keys = cluster_recovery._host_keys(ssh)
        if latest_keys != trust:
            raise RemoteActionRefusal(
                'The SSH trusted-key file changed during preflight. Review again; nothing was run.',
                code='host_key_changed',
            )

        safe_fragment = (_redact_text(chosen['fragment_path'], *all_secrets())
                         if chosen.get('fragment_path') else None)
        safe_ssh_host = (_redact_text(remote_service._hostname_label(host_hostname), *all_secrets())
                         if remote_service._hostname_label(host_hostname) else None)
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
        gvwstate_view = _gvwstate_snapshot(gvwstate_parsed)
        active_state = chosen.get('active_state')
        proof_facts = {
            'mode': 'last_proved',
            'proved_at': saved_lp.get('proved_at'),
            'endpoint_fingerprint': saved_lp.get('endpoint_fingerprint'),
            'ssh_connection_id': saved_lp.get('ssh_connection_id'),
            'unit': saved_lp.get('unit'),
            'host_key_fingerprint': saved_lp.get('host_key_fingerprint'),
            'hostname': safe_ssh_host,
            'fragment_path': safe_fragment,
            'active_state': active_state,
            'grastate_uuid': grastate_parsed['uuid'],
            'grastate_seqno': grastate_parsed['seqno'],
            'safe_to_bootstrap': grastate_parsed['safe_to_bootstrap'],
            'gvwstate_my_uuid': gvwstate_my_uuid,
            'gvwstate_view': gvwstate_view,
        }
        cluster_impact = {
            'kind': 'galera',
            'action': 'galera_rejoin',
            'cluster_state_uuid': expected_uuid,
            'cluster_size_before': max_cluster_size,
            'expected_cluster_size': expected_min_size,
            'primary_synced_peers': len(primary_synced_peers),
            'skipped_members': sorted(skipped_members),
            'member_uuid': gcomm_from_store,
            'grastate': {
                'uuid': grastate_parsed['uuid'],
                'seqno': grastate_parsed['seqno'],
                'safe_to_bootstrap': grastate_parsed['safe_to_bootstrap'],
            },
            'quorum_before': True,
            'quorum_after': True,
            'primary_failover': False,
        }
        cluster_snapshot = {
            'kind': 'galera_rejoin',
            'cluster_state_uuid': expected_uuid,
            'active_state': active_state,
            'peers': sorted([p['profile_id'], p['gcomm_uuid'], p['cluster_size']] for p in primary_synced_peers),
            'skipped': sorted(skipped_members),
            'grastate': proof_facts['grastate_uuid'],
            'grastate_seqno': proof_facts['grastate_seqno'],
            'safe_to_bootstrap': proof_facts['safe_to_bootstrap'],
            'gvwstate_my_uuid': gvwstate_my_uuid,
            'gvwstate_view': gvwstate_view,
        }
        identity = {
            'database': dbops.connection_identity(ctx['route'], ctx['safety']),
            'ssh_fingerprint': ssh_connections._fingerprint(ssh),
            'requesting_endpoint': dbops.identity_endpoint(dbops.connection_identity(connection)),
        }
        details = {
            'action': 'galera_rejoin',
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
            'cluster_snapshot_hash': cluster_recovery._hash(cluster_snapshot),
            'order': None,
            'ack': None,
        }
        profile_name = ctx['profile'].get('name') or profile_id
        ssh_target = '%s@%s:%s' % (transport['user'], ssh['host'], ssh.get('port') or 22)
        return {
            'action': 'galera_rejoin',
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
            'verify_unit': unit,
            'verb': 'restart_all',
            'label': ACTIONS['galera_rejoin']['label'],
            'argv': argv,
            'command': command,
            'proof': proof_out,
            'proof_facts': proof_facts,
            'sudo': dict(verb_sudo, verb='restart_all', matched_command=sudo_matched),
            'sudo_matched': sudo_matched,
            'cluster_impact': cluster_impact,
            'cluster_kind': 'galera',
            'member_uuid': gcomm_from_store,
            'warnings': warnings,
            'identity': identity,
            'details': details,
            'sql_version': None,
            'host_hostname': host_hostname,
            'verify_timeout': VERIFY_GALERA_TIMEOUT_S,
            'require_pid_change': False,
            'expected_galera_uuid': expected_uuid,
            'expected_min_cluster_size': expected_min_size,
            'member_specs': [(profile_id, ssh['id'], unit, gcomm_from_store)],
        }
    except (RemoteActionRefusal, read_cancel.CancelledRead):
        raise
    except Exception as exc:
        raise RemoteActionRefusal(_redact_text(str(exc), *all_secrets()), code='preflight_error') from None


def _resolve_bootstrap_engine(galera_node, unit):
    """Determine MariaDB vs PXC bootstrap path conservatively (never guess)."""
    install = (galera_node or {}).get('install') or {}
    engine = install.get('engine')
    product = install.get('product')
    if engine == 'mysql' and product == 'pxc':
        return 'pxc'
    if engine == 'mariadb' and product in ('galera', 'mariadb', None):
        return 'mariadb'
    if engine is None and product is None and unit == 'mariadb.service':
        return 'mariadb'
    raise RemoteActionRefusal(
        'Could not confirm whether this Galera node runs MariaDB or Percona XtraDB Cluster.',
        code='galera_engine_unknown',
        fix='Record this node\'s Galera installation facts (MariaDB or PXC) before bootstrapping.',
    )


def _classify_rank_refusal(reasons, evidence_nodes):
    joined = ' '.join(reasons).lower()
    if 'different histories' in joined:
        return 'galera_divergent_history'
    if any((n.get('grastate') or {}).get('seqno') == -1 for n in evidence_nodes):
        return 'galera_seqno_unreconciled'
    if 'pc.ignore_sb' in joined or 'pc.ignore_quorum' in joined:
        return 'galera_quorum_override'
    if 'cannot be mapped' in joined or 'duplicate communication identity' in joined:
        return 'incomplete_inventory'
    return 'galera_bootstrap_refused'


def _preflight_galera_bootstrap(workspace, connection, profile_id, opts, cancel_event=None, check_read_cancel=False,
                                require_ack=False):
    """Preflight Galera/PXC bootstrap across the complete stopped topology inventory."""
    store = workspace.store
    ctx = _resolve_target(store, connection, profile_id)
    _require_topology(ctx, ACTIONS['galera_bootstrap']['label'])
    decision, typed_guard = _policy_decision(ctx)
    if require_ack and opts.get('ack') != BOOTSTRAP_ACK_ID:
        _require_bootstrap_ack()

    # Step 1: Verify complete SSH links and Galera node records across EVERY topology member.
    member_meta = {}
    tracked_links = {}
    tracked_sshes = {}
    seen_saved_targets = set()
    step1_member_specs = []
    for member in ctx['members']:
        pid = member['id']
        pname = member.get('name') or pid
        link, link_core, ssh, trust = _load_member_ssh(
            store, member,
            require_link_code='no_link' if pid == profile_id else 'unlinked_member',
        )
        if link.get('unit'):
            saved_target = (ssh['id'], link['unit'])
            if saved_target in seen_saved_targets:
                raise RemoteActionRefusal(
                    'Two topology members map to the same SSH host and systemd unit (%s).' % link['unit'],
                    code='duplicate_host_target',
                    fix='Check Remote management links so each member points to its own host and unit.',
                )
            seen_saved_targets.add(saved_target)
        gnode = store.galera_node_effective(pid)
        if not isinstance(gnode, dict):
            raise RemoteActionRefusal(
                'Galera installation and state directory facts are missing for %s. '
                'Complete inventory is required before bootstrapping.' % pname,
                code='incomplete_inventory',
                fix='Collect Galera recovery facts for every topology member before bootstrapping.',
            )
        state_dir = gnode.get('sftp_state_dir') or (gnode.get('install') or {}).get('state_dir')
        if not state_dir:
            raise RemoteActionRefusal(
                'The provider state directory (state_dir) is missing for %s.' % pname,
                code='incomplete_inventory',
                fix='Record the provider state directory for every topology member before bootstrapping.',
            )
        gcomm_from_store = ((gnode.get('install_provenance') or {}).get('gcomm_uuid'))
        _check_no_pending(pid, ssh['id'], link.get('unit'), workspace, gcomm_uuid=gcomm_from_store)
        step1_member_specs.append((pid, ssh['id'], link.get('unit'), gcomm_from_store))
        tracked_links[pid] = link_core
        tracked_sshes[ssh['id']] = cluster_recovery._hash(ssh)
        member_meta[pid] = {
            'member': member,
            'name': pname,
            'link': link,
            'link_core': link_core,
            'ssh': ssh,
            'trust': trust,
            'galera_node': gnode,
            'state_dir': state_dir,
            'gcomm_from_store': gcomm_from_store,
        }
    _check_no_topology_pending(workspace, ctx['group_name'], step1_member_specs)
    check_pxc_bootstrap = any(_is_pxc_node(m['galera_node']) for m in member_meta.values())

    current = _make_member_guard(store, connection, profile_id, ctx, tracked_links, tracked_sshes,
                                 cancel_event, check_read_cancel)
    current()

    session_password = (connection.get('password')
                        if isinstance(connection.get('password'), str) and connection.get('password') else None)
    if session_password:
        request_secrets.capture(session_password)
    collected_secrets = []
    if session_password:
        collected_secrets.append(session_password)

    def all_secrets():
        return tuple(collected_secrets)

    try:
        evidence_nodes = []
        member_results = {}
        name_counts = {}
        for m in ctx['members']:
            label = m.get('name') or m['id']
            name_counts[label] = name_counts.get(label, 0) + 1

        # Step 2: Inspect EVERY member: SQL must NOT answer, systemd must be stopped, SFTP grastate/gvwstate.
        seen_resolved_targets = set()
        seen_resolved_endpoints = set()
        for member in ctx['members']:
            pid = member['id']
            meta = member_meta[pid]
            pname = meta['name']
            rank_name = pname if name_counts[pname] == 1 else '%s (%s)' % (pname, pid)
            ssh = meta['ssh']
            trust = meta['trust']
            link = meta['link']
            gnode = meta['galera_node']
            gcomm_from_store = meta['gcomm_from_store']

            current()
            try:
                m_ssh_secret = cluster_recovery._secret(ssh)
            except ValueError as exc:
                raise RemoteActionRefusal(str(exc), code='ssh_auth') from None
            if m_ssh_secret:
                collected_secrets.append(m_ssh_secret)

            # Check SQL does not answer; if it does, distinguish Primary alive vs running.
            sql_pw = session_password if ctx['active']['id'] == pid else None
            sdata = _read_member_sql(workspace, ctx, member, current, read_cluster=True,
                                     session_password=sql_pw, require_saved_password=False)
            if sdata['password']:
                collected_secrets.append(sdata['password'])
            if sdata['sql'].get('answered'):
                comp = sdata['galera_status'].get('wsrep_cluster_status')
                if comp == 'Primary':
                    raise RemoteActionRefusal(
                        '%s still reports a Primary component. Do not bootstrap while a Primary component exists.' % pname,
                        code='galera_primary_alive',
                        fix='Use Galera rejoin on stopped nodes instead of bootstrapping.',
                    )
                raise RemoteActionRefusal(
                    '%s is still running over SQL (wsrep_cluster_status=%s). Stop every node before bootstrapping.'
                    % (pname, _safe_cluster_status(comp)),
                    code='galera_node_running',
                    fix='Stop all Galera nodes or use Recovery advisor in Topology > Cluster actions for a running non-Primary node.',
                )

            current()
            run_ro = _make_run_ro(ssh, m_ssh_secret, cancel_event, check_read_cancel, current, all_secrets)
            units = (link['unit'],) if link['unit'] else galera_host.SERVICE_CANDIDATES
            services = _read_systemd_units(run_ro, units)
            host_hostname, _p, _ps, grastate, gvwstate = _read_sftp_host_and_galera(
                ssh, m_ssh_secret, current,
                state_dir=meta['state_dir'],
                require_grastate=True,
                redact_secrets=all_secrets(),
            )
            chosen, unit = _select_unit_for_member(link, services, None, is_stopped=True)
            resolved_target = (ssh['id'], unit)
            resolved_endpoint = (ssh['host'].strip().casefold(), int(ssh.get('port') or 22), unit)
            if resolved_target in seen_resolved_targets or resolved_endpoint in seen_resolved_endpoints:
                raise RemoteActionRefusal(
                    'Two topology members map to the same SSH host and systemd unit (%s).' % unit,
                    code='duplicate_host_target',
                    fix='Check Remote management links so each member points to its own host and unit.',
                )
            seen_resolved_targets.add(resolved_target)
            seen_resolved_endpoints.add(resolved_endpoint)
            _check_no_pending(pid, ssh['id'], unit, workspace, gcomm_uuid=gcomm_from_store)
            _check_no_topology_pending(workspace, ctx['group_name'], [(pid, ssh['id'], unit, gcomm_from_store)])

            if chosen.get('active_state') not in ('inactive', 'failed') or chosen.get('main_pid') != 0:
                raise RemoteActionRefusal(
                    '%s service %s is still running (state=%s, MainPID=%s). Stop all nodes before bootstrapping.'
                    % (pname, unit, chosen.get('active_state') or 'unknown', chosen.get('main_pid')),
                    code='galera_node_running',
                    fix='Wait until every Galera node is cleanly stopped before bootstrapping.',
                )

            boot_svc = None
            if check_pxc_bootstrap:
                boot_services = _read_systemd_units(run_ro, (galera_host.BOOTSTRAP_UNIT,))
                boot_svc = remote_service.choose_unit(galera_host.BOOTSTRAP_UNIT, boot_services, None)
                if boot_svc is None:
                    raise RemoteActionRefusal(
                        '%s bootstrap unit %s state could not be verified. Confirm it is stopped before bootstrapping.'
                        % (pname, galera_host.BOOTSTRAP_UNIT),
                        code='galera_node_running',
                        fix='Verify that mysql@bootstrap.service is stopped on every PXC member before bootstrapping.',
                    )
                if boot_svc.get('active_state') not in ('inactive', 'failed') or boot_svc.get('main_pid') != 0:
                    raise RemoteActionRefusal(
                        '%s service %s is still running (state=%s, MainPID=%s). Stop all nodes before bootstrapping.'
                        % (pname, galera_host.BOOTSTRAP_UNIT, boot_svc.get('active_state') or 'unknown', boot_svc.get('main_pid')),
                        code='galera_node_running',
                        fix='Stop mysql@bootstrap.service on every PXC member before bootstrapping.',
                    )

            # Host proof for every member (SEC N2): the target needs its saved same-machine proof;
            # a peer needs either that proof (host key and live /etc/hostname) or a gvwstate.dat
            # whose my_uuid is the peer's saved communication UUID. Galera deletes gvwstate.dat on
            # a clean shutdown (../galera/gcomm/src/pc.cpp:246) and with pc.recovery off at start
            # (pc.cpp:293-295), so after a clean stop the saved proof is the usual evidence.
            saved_lp = link.get('last_proved')
            stored_gcomm = galera_recovery._uuid(gcomm_from_store)
            host_proof = 'last_proved'
            if pid == profile_id:
                ok_lp, lp_reason = remote_service.validate_last_proved(
                    saved_lp, link['bound']['endpoint_fingerprint'], link['ssh_connection_id'],
                    unit=unit, host_key_fingerprint=trust['fingerprint'],
                    host_hostname=host_hostname, require_hostname=True,
                )
                if not ok_lp:
                    raise RemoteActionRefusal(
                        lp_reason or 'Saved same-machine proof is missing or does not match.',
                        code='proof_missing' if not isinstance(saved_lp, dict) else 'proof_mismatch',
                        fix='Establish same-machine proof on this node before bootstrapping.',
                    )
            elif saved_lp is not None:
                ok_lp, lp_reason = remote_service.validate_last_proved(
                    saved_lp, link['bound']['endpoint_fingerprint'], link['ssh_connection_id'],
                    unit=unit, host_key_fingerprint=trust['fingerprint'],
                    host_hostname=host_hostname, require_hostname=True, require_host_key=True,
                )
                if not ok_lp:
                    raise RemoteActionRefusal(
                        'Peer %s failed saved same-machine proof check: %s' % (pname, lp_reason or 'mismatch'),
                        code='proof_mismatch',
                        fix='Verify the SSH link and host identity for %s.' % pname,
                    )
            elif gvwstate is None or stored_gcomm is None:
                raise RemoteActionRefusal(
                    'Peer %s has no saved same-machine proof, and its host has no gvwstate.dat naming its '
                    'saved communication UUID, so its SSH link cannot be shown to reach that node. '
                    'Nothing was run.' % pname,
                    code='proof_missing',
                    fix='Prove the Remote management link of %s while it runs, or bootstrap on the host yourself.'
                        % pname,
                )
            else:
                # Matched below: gvwstate.dat my_uuid must equal the saved communication UUID.
                host_proof = 'gvwstate'

            # Verify gvwstate my_uuid matches stored gcomm_uuid when both exist.
            if gvwstate is not None and galera_recovery._uuid(gcomm_from_store):
                if galera_recovery._fixed_uuid(gvwstate['my_uuid']) != galera_recovery._fixed_uuid(gcomm_from_store):
                    raise RemoteActionRefusal(
                        "The SSH host gvwstate.dat UUID for %s does not match its last proved communication UUID." % pname,
                        code='galera_uuid_mismatch',
                        fix='Verify that the linked SSH host is the same Galera node.',
                    )

            _check_galera_startup_config(gnode)

            if grastate is None or grastate.get('seqno') is None or grastate.get('seqno') == -1 or galera_recovery._uuid(grastate.get('uuid')) is None:
                raise RemoteActionRefusal(
                    '%s has an unreconciled grastate.dat position (uuid=%s, seqno=%s). '
                    'Recover its position in Topology > Cluster actions (Recovery advisor) before bootstrapping.'
                    % (pname, (grastate or {}).get('uuid'), (grastate or {}).get('seqno')),
                    code='galera_seqno_unreconciled',
                    fix='Run wsrep position recovery in Topology > Cluster actions (Recovery advisor) on nodes with seqno -1 first.',
                )

            install_copy = copy.deepcopy(gnode.get('install') or {'kind': 'systemd'})
            if not install_copy.get('unit'):
                install_copy['unit'] = unit
            cfg = install_copy.get('config') or {}
            pc_recovery = cfg.get('pc.recovery')

            ev = {
                'name': rank_name,
                'running': False,
                'cluster_status': None,
                'state_uuid': grastate['uuid'],
                'seqno': grastate['seqno'],
                'safe_to_bootstrap': grastate['safe_to_bootstrap'],
                'source': 'grastate',
                'grastate': grastate,
                'gvwstate': gvwstate,
                'pc_recovery': pc_recovery,
                'gcomm_uuid': gcomm_from_store or (gvwstate['my_uuid'] if gvwstate else None),
                'install': install_copy,
            }
            evidence_nodes.append(ev)
            member_results[pid] = {
                'rank_name': rank_name,
                'name': pname,
                'ssh': ssh,
                'ssh_secret': m_ssh_secret,
                'trust': trust,
                'link': link,
                'link_core': meta['link_core'],
                'galera_node': gnode,
                'service': chosen,
                'boot_service': boot_svc,
                'unit': unit,
                'host_hostname': host_hostname,
                'grastate': grastate,
                'gvwstate': gvwstate,
                'run_ro': run_ro,
                'db_password': sdata['password'],
                'evidence': ev,
                'host_proof': host_proof,
            }

        # Step 3: Rank complete cluster evidence using galera_recovery.rank (reused by import).
        ranked = galera_recovery.rank(evidence_nodes)
        if ranked['decision'] == 'restart_all':
            raise RemoteActionRefusal(
                'All nodes are stopped and a complete saved Primary view (gvwstate.dat) exists with pc.recovery enabled. '
                'Start every node normally (systemctl start --no-block) instead of bootstrapping.',
                code='galera_use_restart_all',
                fix='Open Recovery advisor in Topology > Cluster actions and follow “Start every node normally” to restore the saved Primary view without bootstrapping.',
            )
        if ranked['decision'] == 'refuse':
            code = _classify_rank_refusal(ranked['reasons'], evidence_nodes)
            # If the only blocker in rank() was missing startup address metadata while a complete
            # gvwstate.dat Primary view exists with pc.recovery enabled, advise restart_all.
            if code == 'galera_bootstrap_refused' and galera_recovery._restart_all(evidence_nodes):
                non_cfg = [r for r in ranked['reasons'] if 'wsrep_cluster_address' not in r and 'wsrep-new-cluster' not in r]
                if not non_cfg:
                    raise RemoteActionRefusal(
                        'All nodes are stopped and a complete saved Primary view (gvwstate.dat) exists with pc.recovery enabled. '
                        'Start every node normally (systemctl start --no-block) instead of bootstrapping.',
                        code='galera_use_restart_all',
                        fix='Open Recovery advisor in Topology > Cluster actions and follow “Start every node normally” to restore the saved Primary view without bootstrapping.',
                    )
            raise RemoteActionRefusal(
                ' '.join(ranked['reasons']),
                code=code,
                fix='Resolve the Galera recovery blockers in Topology > Cluster actions (Recovery advisor) before bootstrapping.',
            )

        target_res = member_results[profile_id]
        target_gra = target_res['grastate']
        highest_seqno = max(ev['seqno'] for ev in evidence_nodes)
        highest_names = sorted(ev['name'] for ev in evidence_nodes if ev['seqno'] == highest_seqno)
        if target_gra['seqno'] < highest_seqno:
            raise RemoteActionRefusal(
                'Node %s has seqno %d, which is behind %s (seqno %d). Refusing to bootstrap from a node without the highest committed seqno.'
                % (target_res['name'], target_gra['seqno'], ', '.join(highest_names), highest_seqno),
                code='galera_not_highest_seqno',
                fix='Bootstrap from %s instead.' % highest_names[0],
            )
        if target_gra['safe_to_bootstrap'] is not True:
            raise RemoteActionRefusal(
                'Target node %s has safe_to_bootstrap: 0 in grastate.dat. Galera refuses bootstrap while safe_to_bootstrap is 0, '
                'and myflames never edits grastate.dat automatically.' % target_res['name'],
                code='galera_safe_to_bootstrap_zero',
                fix='After confirming no peer is ahead, manually set safe_to_bootstrap: 1 in %s/grastate.dat on %s, then review again.'
                    % (member_meta[profile_id]['state_dir'].rstrip('/'), target_res['name']),
            )

        # Step 4: Determine MariaDB vs PXC bootstrap command, verify unit/disabled/sudo/transport.
        target_unit = target_res['unit']
        target_gnode = target_res['galera_node']
        target_ssh = target_res['ssh']
        target_trust = target_res['trust']
        target_run_ro = target_res['run_ro']
        flavor = _resolve_bootstrap_engine(target_gnode, target_unit)
        warnings = []
        boot_enabled_state = None

        if flavor == 'mariadb':
            if target_unit != 'mariadb.service':
                raise RemoteActionRefusal(
                    'MariaDB galera_new_cluster targets mariadb.service, not %s.' % target_unit,
                    code='galera_bootstrap_unit',
                    fix='Use mariadb.service for MariaDB Galera bootstrap or bootstrap manually on the host.',
                )
            argv = ['sudo', '-n', '--', 'galera_new_cluster']
            sudo_unit = None
            sudo_verb = 'galera_new_cluster'
            command_unit = target_unit
            verify_unit = target_unit
            sudo_cmd_label = 'galera_new_cluster'
        else:
            # PXC: verify mysql@bootstrap.service is loaded, stopped, and live-checked disabled.
            cfg = (target_gnode.get('install') or {}).get('config') or {}
            if cfg.get('bootstrap_enabled') is True:
                raise RemoteActionRefusal(
                    'PXC mysql@bootstrap.service is recorded as enabled and must be disabled before bootstrapping.',
                    code='pxc_bootstrap_enabled',
                    fix='Disable mysql@bootstrap.service (systemctl disable -- mysql@bootstrap.service) and verify systemctl is-enabled reports disabled.',
                )
            boot_svc = target_res.get('boot_service')
            if boot_svc is None:
                boot_services = _read_systemd_units(target_run_ro, (galera_host.BOOTSTRAP_UNIT,))
                boot_svc = remote_service.choose_unit(galera_host.BOOTSTRAP_UNIT, boot_services, None)
            if boot_svc is None or boot_svc.get('load_state') in ('not-found', 'masked', 'error', None):
                raise RemoteActionRefusal(
                    'PXC bootstrap unit mysql@bootstrap.service is not installed or is masked.',
                    code='pxc_bootstrap_unit_invalid',
                    fix='Verify that Percona XtraDB Cluster systemd units are installed on this host.',
                )
            if boot_svc.get('active_state') not in ('inactive', 'failed') or boot_svc.get('main_pid') != 0:
                raise RemoteActionRefusal(
                    'mysql@bootstrap.service is already active (state=%s, MainPID=%s).'
                    % (boot_svc.get('active_state') or 'unknown', boot_svc.get('main_pid')),
                    code='galera_node_running',
                    fix='Check whether this PXC node is already running before bootstrapping.',
                )
            is_enabled_res = target_run_ro(['systemctl', 'is-enabled', '--', galera_host.BOOTSTRAP_UNIT])
            # Decide on the text before the SSH secret is replaced; show only
            # the display text.
            def _enabled_state(text):
                lines = [line.strip() for line in (text or '').strip().splitlines() if line.strip()]
                return lines[0] if len(lines) == 1 else None
            boot_enabled_state = _enabled_state(galera_host.parse_text(is_enabled_res))
            if is_enabled_res.get('exit_code') not in (0, 1) or boot_enabled_state != 'disabled':
                shown_state = _enabled_state(is_enabled_res.get('output'))
                safe_state = (shown_state
                              if (shown_state and re.fullmatch(r'[A-Za-z0-9_-]{1,32}', shown_state))
                              else 'unverified')
                raise RemoteActionRefusal(
                    'PXC mysql@bootstrap.service must report disabled from systemctl is-enabled (got %s).'
                    % safe_state,
                    code='pxc_bootstrap_enabled',
                    fix='Disable mysql@bootstrap.service (systemctl disable -- mysql@bootstrap.service) so a reboot cannot auto-bootstrap.',
                )
            argv = ['sudo', '-n', '--', 'systemctl', 'start', galera_host.BOOTSTRAP_UNIT]
            sudo_unit = galera_host.BOOTSTRAP_UNIT
            sudo_verb = 'start'
            command_unit = galera_host.BOOTSTRAP_UNIT
            verify_unit = galera_host.BOOTSTRAP_UNIT
            sudo_cmd_label = 'systemctl start mysql@bootstrap.service'
            warnings.append(
                'PXC bootstraps via mysql@bootstrap.service. Once peers rejoin and reach Synced, '
                'run a separate reviewed transition to stop mysql@bootstrap.service and start %s.' % target_unit
            )

        try:
            command = galera_host._command(argv, remote_action=True)
        except ValueError as exc:
            raise RemoteActionRefusal(str(exc), code='invalid_command') from None
        try:
            transport = cluster_recovery._transport_trust(target_ssh, target_trust, argv)
        except ValueError as exc:
            raise RemoteActionRefusal(str(exc), code='transport_untrusted') from None

        verb_sudo, sudo_matched = remote_service.check_sudo_verb(
            target_run_ro, target_ssh['user'], sudo_unit, verb=sudo_verb)
        if verb_sudo['status'] != 'ok':
            raise RemoteActionRefusal(
                verb_sudo['detail'],
                code='sudo_' + verb_sudo['status'],
                fix=('Install sudo and grant passwordless sudo for %s.' % sudo_cmd_label
                     if verb_sudo['status'] == 'missing' else
                     'Grant passwordless sudo for %s on this host.' % sudo_cmd_label),
                sudoers_line=verb_sudo.get('sudoers_line'),
            )

        # Re-read local authority and host keys across every member after all network reads.
        current()
        for pid, mres in member_results.items():
            if cluster_recovery._host_keys(mres['ssh']) != mres['trust']:
                raise RemoteActionRefusal(
                    'The SSH trusted-key file changed during preflight. Review again; nothing was run.',
                    code='host_key_changed',
                )

        target_link = target_res['link']
        saved_lp = target_link.get('last_proved')
        target_svc = target_res['service']
        safe_fragment = (_redact_text(target_svc['fragment_path'], *all_secrets())
                         if target_svc.get('fragment_path') else None)
        safe_ssh_host = (_redact_text(remote_service._hostname_label(target_res['host_hostname']), *all_secrets())
                         if remote_service._hostname_label(target_res['host_hostname']) else None)
        lp_summary = remote_service.last_proved_summary(
            saved_lp, target_link['bound']['endpoint_fingerprint'], target_link['ssh_connection_id'],
            unit=target_unit, host_key_fingerprint=target_trust['fingerprint'],
            host_hostname=target_res['host_hostname'], require_hostname=True,
        )
        proof_out = {
            'mode': 'last_proved',
            'status': 'proved',
            'detail': 'Matched saved same-machine proof from %s and live /etc/hostname.'
                      % (lp_summary.get('proved_at') or 'earlier read'),
            'last_proved': lp_summary,
            'fragment_path': safe_fragment,
            'timeout_stop_s': target_svc.get('timeout_stop_s'),
            'timeout_start_s': target_svc.get('timeout_start_s'),
        }
        proof_facts = {
            'mode': 'last_proved',
            'proved_at': saved_lp.get('proved_at'),
            'endpoint_fingerprint': saved_lp.get('endpoint_fingerprint'),
            'ssh_connection_id': saved_lp.get('ssh_connection_id'),
            'unit': saved_lp.get('unit'),
            'host_key_fingerprint': saved_lp.get('host_key_fingerprint'),
            'hostname': safe_ssh_host,
            'fragment_path': safe_fragment,
            'active_state': target_svc.get('active_state'),
            'grastate_uuid': target_gra['uuid'],
            'grastate_seqno': target_gra['seqno'],
            'safe_to_bootstrap': target_gra['safe_to_bootstrap'],
            'gvwstate_my_uuid': target_res['gvwstate']['my_uuid'] if target_res['gvwstate'] else None,
            'gvwstate_view': _gvwstate_snapshot(target_res['gvwstate']),
        }
        nodes_summary = [
            {
                'profile_id': pid,
                'profile_name': mres['name'],
                'unit': mres['unit'],
                'state_uuid': mres['grastate']['uuid'],
                'seqno': mres['grastate']['seqno'],
                'safe_to_bootstrap': mres['grastate']['safe_to_bootstrap'],
                'has_gvwstate': mres['gvwstate'] is not None,
                'host_proof': mres['host_proof'],
            }
            for pid, mres in sorted(member_results.items())
        ]
        cluster_impact = {
            'kind': 'galera',
            'action': 'galera_bootstrap',
            'flavor': flavor,
            'normal_unit': target_unit,
            'bootstrap_unit': command_unit,
            'cluster_state_uuid': target_gra['uuid'],
            'seqno': target_gra['seqno'],
            'safe_to_bootstrap': target_gra['safe_to_bootstrap'],
            'member_uuid': member_meta[profile_id]['gcomm_from_store'],
            'requires_ack': BOOTSTRAP_ACK_ID,
            'acknowledgement': galera_recovery._ACKNOWLEDGEMENT,
            'nodes': nodes_summary,
            'quorum_before': False,
            'quorum_after': True,
            'primary_failover': False,
        }
        cluster_snapshot = {
            'kind': 'galera_bootstrap',
            'flavor': flavor,
            'pxc_bootstrap_enabled_state': boot_enabled_state,
            'nodes': [
                [
                    pid,
                    mres['link']['revision'],
                    mres['galera_node']['revision'],
                    mres['ssh']['id'],
                    cluster_recovery._hash(mres['ssh']),
                    mres['trust']['fingerprint'],
                    mres['unit'],
                    mres['service'].get('active_state'),
                    mres['boot_service'].get('active_state') if mres.get('boot_service') else None,
                    mres['grastate']['uuid'],
                    mres['grastate']['seqno'],
                    mres['grastate']['safe_to_bootstrap'],
                    _gvwstate_snapshot(mres['gvwstate']),
                    mres['host_proof'],
                ]
                for pid, mres in sorted(member_results.items())
            ],
        }
        identity = {
            'database': dbops.connection_identity(ctx['route'], ctx['safety']),
            'ssh_fingerprint': ssh_connections._fingerprint(target_ssh),
            'requesting_endpoint': dbops.identity_endpoint(dbops.connection_identity(connection)),
        }
        details = {
            'action': 'galera_bootstrap',
            'argv': list(argv),
            'unit': command_unit,
            'ssh_id': target_ssh['id'],
            'ssh_record_hash': cluster_recovery._hash(target_ssh),
            'host_key_fingerprint': target_trust['fingerprint'],
            'known_hosts_hash': target_trust['file_hash'],
            'ssh_known_hosts_path': target_trust['path'],
            'transport': transport,
            'remote_access_revision': target_link['revision'],
            'galera_node_revision': target_gnode['revision'],
            'proof_facts': proof_facts,
            'sudo_matched_command': sudo_matched,
            'cluster_snapshot_hash': cluster_recovery._hash(cluster_snapshot),
            'order': None,
            'requires_ack': BOOTSTRAP_ACK_ID,
        }
        ssh_target = '%s@%s:%s' % (transport['user'], target_ssh['host'], target_ssh.get('port') or 22)
        return {
            'action': 'galera_bootstrap',
            'ctx': ctx,
            'decision': decision,
            'typed_guard': typed_guard,
            'profile_name': target_res['name'],
            'link': target_link,
            'link_core': target_res['link_core'],
            'ssh': target_ssh,
            'ssh_secret': target_res['ssh_secret'],
            'session_password': session_password if ctx['active']['id'] == profile_id else None,
            'db_password': target_res['db_password'],
            'peer_passwords': list(collected_secrets),
            'trust': target_trust,
            'transport': transport,
            'ssh_target': ssh_target,
            'service': target_svc,
            'unit': command_unit,
            'normal_unit': target_unit,
            'verify_unit': verify_unit,
            'verb': sudo_verb,
            'label': ACTIONS['galera_bootstrap']['label'],
            'argv': argv,
            'command': command,
            'proof': proof_out,
            'proof_facts': proof_facts,
            'sudo': dict(verb_sudo, verb=sudo_verb, matched_command=sudo_matched),
            'sudo_matched': sudo_matched,
            'cluster_impact': cluster_impact,
            'cluster_kind': 'galera',
            'member_uuid': member_meta[profile_id]['gcomm_from_store'],
            'warnings': warnings,
            'identity': identity,
            'details': details,
            'sql_version': None,
            'host_hostname': target_res['host_hostname'],
            'verify_timeout': VERIFY_GALERA_TIMEOUT_S,
            'require_pid_change': False,
            'expected_galera_uuid': target_gra['uuid'],
            'expected_min_cluster_size': 1,
            'tracked_links': tracked_links,
            'tracked_sshes': tracked_sshes,
            'member_specs': [
                (pid, mres['ssh']['id'], mres['unit'], member_meta[pid]['gcomm_from_store'])
                for pid, mres in sorted(member_results.items())
            ],
        }
    except (RemoteActionRefusal, read_cancel.CancelledRead):
        raise
    except Exception as exc:
        raise RemoteActionRefusal(_redact_text(str(exc), *all_secrets()), code='preflight_error') from None


def _resolve_rolling_order(ctx, requested_order):
    members_by_id = {m['id']: m for m in ctx['members']}
    if requested_order is not None:
        if set(requested_order) != set(members_by_id):
            raise RemoteActionRefusal(
                'order must include every saved member of topology %s exactly once.' % ctx['group_name'],
                code='invalid_order',
                fix='Include every member of the topology in order, or omit order for default order.',
            )
        return [members_by_id[pid] for pid in requested_order]
    active_id = ctx['active']['id']
    ordered = sorted(
        ctx['members'],
        key=lambda m: (m['id'] == active_id, (m.get('name') or m['id']).casefold(), m['id']),
    )
    return ordered


# wsrep_cluster_status values a server can report
# (../mariadb-server/sql/wsrep_mysqld.cc:287, sql/wsrep_server_service.cc:364-378).
_GALERA_CLUSTER_STATUSES = ('Primary', 'non-Primary', 'Disconnected')


def _safe_cluster_status(value):
    """wsrep_cluster_status for refusal text: a known value, never raw server text (SEC N4)."""
    if value is None or value == '':
        return 'unknown'
    return value if value in _GALERA_CLUSTER_STATUSES else 'unrecognized'


def _safe_local_state(comment, local_state):
    """wsrep_local_state_comment from the provider allowlist, else the numeric state (SEC N4)."""
    known = _GALERA_STATE_COMMENTS.get(str(comment or '').strip().casefold())
    if known:
        return known
    return str(local_state) if local_state is not None else 'unknown'


def _safe_switch(value):
    flag = _bool_var(value)
    return 'ON' if flag is True else 'OFF' if flag is False else 'unknown'


def _preflight_rolling_node(workspace, connection, ctx, member, tracked_links, tracked_sshes,
                            cancel_event, check_read_cancel, session_password, collected_secrets,
                            sql_data=None):
    """Run full preflight checks on one live Galera member for rolling restart.

    sql_data is the member's SQL read from _classify_rolling_members; it is
    reused so classification opens no extra connection.
    """
    store = workspace.store
    pid = member['id']
    pname = member.get('name') or pid
    link, link_core, ssh, trust = _load_member_ssh(store, member, require_link_code='unlinked_member')
    gnode = store.galera_node_effective(pid)
    gnode_rev = gnode['revision'] if isinstance(gnode, dict) else None
    gcomm_from_store = ((gnode or {}).get('install_provenance') or {}).get('gcomm_uuid')
    _check_no_pending(pid, ssh['id'], link.get('unit'), workspace, gcomm_uuid=gcomm_from_store)

    tracked_links[pid] = link_core
    tracked_sshes[ssh['id']] = cluster_recovery._hash(ssh)
    current = _make_member_guard(store, connection, ctx['profile']['id'], ctx, tracked_links, tracked_sshes,
                                 cancel_event, check_read_cancel)
    current()

    def all_secrets():
        return tuple(collected_secrets)

    try:
        ssh_secret = cluster_recovery._secret(ssh)
    except ValueError as exc:
        raise RemoteActionRefusal(str(exc), code='ssh_auth') from None
    if ssh_secret:
        collected_secrets.append(ssh_secret)

    node_session_pw = session_password if ctx['active']['id'] == pid else None
    if sql_data is None:
        sql_data = _read_member_sql(
            workspace, ctx, member, current, read_cluster=True,
            session_password=node_session_pw, require_saved_password=(ctx['active']['id'] != pid),
        )
    if sql_data['password']:
        collected_secrets.append(sql_data['password'])
    sql = sql_data['sql']
    if not sql.get('answered'):
        raise RemoteActionRefusal(
            'Galera member %s could not be reached over SQL. Refusing rolling restart while any member is down.' % pname,
            code='galera_peer_unhealthy',
            fix='Ensure every Galera member is running, Primary and Synced before starting a rolling restart.',
        )
    # C1: every read a guard depends on must have answered. A member kept
    # through one answer (its status names this cluster) with the other read
    # failed would skip the live bootstrap-address and desync checks.
    if sql_data.get('galera_read_errors'):
        raise RemoteActionRefusal(
            'The Galera state of member %s could not be read (SHOW GLOBAL VARIABLES or SHOW GLOBAL STATUS '
            'failed). Refusing rolling restart; nothing was run.' % pname,
            code='cluster_state_unreadable',
            fix='Make sure this account can run SHOW GLOBAL VARIABLES and SHOW GLOBAL STATUS on every Galera '
                'member, then review again.',
        )

    gvars = sql_data['galera_vars']
    gstatus = sql_data['galera_status']
    wsrep_on = _bool_var(gvars.get('wsrep_on'))
    comp = gstatus.get('wsrep_cluster_status')
    is_galera = bool(wsrep_on is True or comp in ('Primary', 'non-Primary', 'Disconnected'))
    if not is_galera:
        raise RemoteActionRefusal(
            'Member %s is not a Galera node.' % pname,
            code='not_galera',
            fix='Rolling restart applies only to Galera / PXC topologies.',
        )
    if comp != 'Primary':
        raise RemoteActionRefusal(
            'Galera member %s is not in a Primary component (wsrep_cluster_status=%s).'
            % (pname, _safe_cluster_status(comp)),
            code='galera_non_primary',
            fix='Restore Primary quorum across all members before starting a rolling restart.',
        )
    lstate = _int_val(gstatus.get('wsrep_local_state'))
    ready = _bool_var(gstatus.get('wsrep_ready'))
    desync = _bool_var(gvars.get('wsrep_desync'))
    if lstate != 4 or ready is not True or desync is True:
        raise RemoteActionRefusal(
            'Galera member %s is not a healthy Synced member (state=%s, ready=%s, desync=%s).'
            % (pname, _safe_local_state(gstatus.get('wsrep_local_state_comment'), lstate),
               _safe_switch(gstatus.get('wsrep_ready')), _safe_switch(gvars.get('wsrep_desync'))),
            code='galera_not_synced' if desync is not True else 'galera_peer_unhealthy',
            fix='Wait until every Galera member is Primary, Synced, wsrep_ready=ON and wsrep_desync=OFF.',
        )
    # A Synced member of a Primary component always reports its cluster's history UUID;
    # anything else is an unreadable answer, never a value to compare or store (SEC N4).
    cluster_state_uuid = galera_recovery._uuid(gstatus.get('wsrep_cluster_state_uuid'))
    if cluster_state_uuid is None:
        raise RemoteActionRefusal(
            'Galera member %s did not report a valid wsrep_cluster_state_uuid. Refusing rolling restart.' % pname,
            code='galera_state_unreadable',
            fix='Check that every Galera member answers SHOW GLOBAL STATUS with its cluster state UUID.',
        )
    _check_galera_startup_config(gnode, gvars)

    current()
    run_ro = _make_run_ro(ssh, ssh_secret, cancel_event, check_read_cancel, current, all_secrets)
    units = (link['unit'],) if link['unit'] else galera_host.SERVICE_CANDIDATES
    services = _read_systemd_units(run_ro, units)
    main_pid = sql_data['pid']
    pid_source = sql_data['pid_source']
    host_hostname, sftp_pid, sftp_pid_source, _gra, _gvw = _read_sftp_host_and_galera(
        ssh, ssh_secret, current,
        pid_file=sql.get('pid_file') if main_pid is None else None,
        redact_secrets=all_secrets(),
    )
    if main_pid is None and sftp_pid is not None:
        main_pid, pid_source = sftp_pid, sftp_pid_source

    chosen, unit = _select_unit_for_member(link, services, main_pid, is_stopped=False)
    gcomm_uuid = (galera_recovery._uuid(gstatus.get('wsrep_gcomm_uuid'))
                  or galera_recovery._uuid(gcomm_from_store))
    _check_no_pending(pid, ssh['id'], unit, workspace, gcomm_uuid=gcomm_uuid)

    argv = ['sudo', '-n', '--', 'systemctl', 'restart', unit]
    try:
        command = galera_host._command(argv, remote_action=True)
    except ValueError as exc:
        raise RemoteActionRefusal(str(exc), code='invalid_command') from None
    try:
        transport = cluster_recovery._transport_trust(ssh, trust, argv)
    except ValueError as exc:
        raise RemoteActionRefusal(str(exc), code='transport_untrusted') from None

    verb_sudo, sudo_matched = remote_service.check_sudo_verb(run_ro, ssh['user'], unit, verb='restart')
    if verb_sudo['status'] != 'ok':
        raise RemoteActionRefusal(
            '%s: %s' % (pname, verb_sudo['detail']),
            code='sudo_' + verb_sudo['status'],
            fix=('Install sudo and grant passwordless sudo for systemctl restart %s on %s.' % (unit, pname)
                 if verb_sudo['status'] == 'missing' else
                 'Grant passwordless sudo for systemctl restart %s on %s.' % (unit, pname)),
            sudoers_line=verb_sudo.get('sudoers_line'),
        )

    if chosen.get('active_state') != 'active':
        raise RemoteActionRefusal(
            'Member %s service %s is not active (%s).' % (pname, unit, chosen.get('active_state') or 'unknown'),
            code='not_active',
            fix='Ensure every Galera member service is active before starting a rolling restart.',
        )
    proof = remote_service.prove(sql, chosen, main_pid, host_hostname, pid_source=pid_source, ssh_user=ssh['user'])
    if proof['status'] != 'proved':
        raise RemoteActionRefusal(
            'Same-machine proof for %s is %s: %s' % (pname, proof['status'], proof['detail']),
            code='proof_' + proof['status'],
            fix='Establish full same-machine proof on every Galera member before running a rolling restart.',
        )

    cluster_size = _int_val(gstatus.get('wsrep_cluster_size'))
    cluster_weight = _int_val(gstatus.get('wsrep_cluster_weight'))
    parsed_weight = _parse_pc_weight(gvars.get('wsrep_provider_options'))
    if cluster_size is None or cluster_size <= 1:
        raise RemoteActionRefusal(
            'Member %s is the sole Primary node (wsrep_cluster_size=%s). Refusing rolling restart.'
            % (pname, cluster_size if cluster_size is not None else 'unknown'),
            code='galera_sole_primary',
            fix='A rolling restart requires at least three equal-weight Primary Synced members (or majority-preserving weights).',
        )
    if cluster_weight is not None and cluster_weight != cluster_size:
        if parsed_weight is None:
            raise RemoteActionRefusal(
                'Galera node weights differ on %s (wsrep_cluster_weight=%d for %d nodes), and pc.weight could not be read.'
                % (pname, cluster_weight, cluster_size),
                code='galera_weight_unknown',
                fix='Verify pc.weight on every node before running a rolling restart.',
            )
        local_weight = parsed_weight
        total_pc_weight = cluster_weight
    else:
        local_weight = parsed_weight if parsed_weight is not None else 1
        total_pc_weight = cluster_weight if cluster_weight is not None else cluster_size

    safe_fragment = (_redact_text(chosen['fragment_path'], *all_secrets())
                     if chosen.get('fragment_path') else None)
    safe_sql_host = (_redact_text(remote_service._hostname_label(sql.get('hostname')), *all_secrets())
                     if remote_service._hostname_label(sql.get('hostname')) else None)
    safe_ssh_host = (_redact_text(remote_service._hostname_label(host_hostname), *all_secrets())
                     if remote_service._hostname_label(host_hostname) else None)
    proof_out = dict(
        proof, mode='live',
        main_pid=chosen.get('main_pid'), started_at=chosen.get('started_at'),
        fragment_path=safe_fragment,
        timeout_stop_s=chosen.get('timeout_stop_s'), timeout_start_s=chosen.get('timeout_start_s'),
    )
    proof_facts = {
        'mode': 'live', 'status': 'proved',
        'main_pid': chosen.get('main_pid'), 'started_at': chosen.get('started_at'),
        'fragment_path': safe_fragment, 'sql_hostname': safe_sql_host,
        'host_hostname': safe_ssh_host, 'pid_source': pid_source,
    }
    route = _member_route(member, ctx['group_name'])
    safety = dbops.connection_safety(member, route, store=store)
    ssh_target = '%s@%s:%s' % (transport['user'], ssh['host'], ssh.get('port') or 22)
    binding = {
        'profile_id': pid,
        'argv': list(argv),
        'unit': unit,
        'ssh_id': ssh['id'],
        'ssh_record_hash': cluster_recovery._hash(ssh),
        'host_key_fingerprint': trust['fingerprint'],
        'known_hosts_hash': trust['file_hash'],
        'ssh_known_hosts_path': trust['path'],
        'transport': transport,
        'remote_access_revision': link['revision'],
        'galera_node_revision': gnode_rev,
        'proof_facts': proof_facts,
        'sudo_matched_command': sudo_matched,
    }
    recv_q = _int_val(gstatus.get('wsrep_local_recv_queue'))
    warnings = []
    if recv_q and recv_q > 0:
        warnings.append('%s currently has %d write sets in wsrep_local_recv_queue.' % (pname, recv_q))
    return {
        'profile': member,
        'profile_id': pid,
        'profile_name': pname,
        'route': route,
        'safety': safety,
        'link': link,
        'link_core': link_core,
        'ssh': ssh,
        'ssh_secret': ssh_secret,
        'session_password': node_session_pw,
        'db_password': sql_data['password'],
        'trust': trust,
        'transport': transport,
        'ssh_target': ssh_target,
        'service': chosen,
        'unit': unit,
        'verify_unit': unit,
        'argv': argv,
        'command': command,
        'proof': proof_out,
        'proof_facts': proof_facts,
        'sudo': dict(verb_sudo, verb='restart', matched_command=sudo_matched),
        'sudo_matched': sudo_matched,
        'cluster_state_uuid': cluster_state_uuid,
        'cluster_size': cluster_size,
        'total_pc_weight': total_pc_weight,
        'local_weight': local_weight,
        'member_uuid': gcomm_uuid,
        'sql_version': sql.get('version'),
        'host_hostname': host_hostname,
        'binding': binding,
        'warnings': warnings,
    }


def _saved_galera_evidence(store, member):
    """Saved local evidence that a member is a Galera node (a restriction, never a permission)."""
    identity = member.get('topology_identity') if isinstance(member.get('topology_identity'), dict) else {}
    return (isinstance(store.galera_node_effective(member['id']), dict)
            or identity.get('cluster_kind') in ('galera', 'pxc')
            or bool(galera_recovery._uuid(identity.get('wsrep_cluster_uuid')))
            or bool(galera_recovery._uuid(identity.get('wsrep_node_uuid'))))


def _proxy_member(workspace, ctx, member, guard, errors):
    """True when every unexplained error is 1105 and the member identifies as Readyset or ProxySQL admin.

    One extra read-only connection, opened only in that case.
    """
    if any(dbops.error_code(str(e)) != 1105 for e in errors) or member['id'] == ctx['active']['id']:
        return False
    try:
        with group_members.open_group_member(
            workspace.store, ctx['group_name'], member, guard,
            options_override={'query_timeout': SQL_TIMEOUT, 'connect_timeout': SQL_TIMEOUT},
        ) as (conn, _opts):
            return remote_actions._is_non_galera_statement_error(errors[0], conn=conn)
    except ConnectorError:
        return False


def _classify_rolling_members(workspace, ctx, ordered_members, guard, session_password, collected_secrets,
                              deferred_link_errors):
    """Keep the topology members that are Galera nodes of this cluster (R3).

    Each member's own SQL answer decides: wsrep_on=ON, or this cluster's
    wsrep_cluster_state_uuid, makes it a Galera node; a member reporting
    another cluster's UUID, or a server without wsrep (an async replica,
    ProxySQL admin, Readyset), is not part of the rolling restart. Plain
    MariaDB reports wsrep_on=OFF and wsrep_cluster_status Disconnected
    (../mariadb-server/sql/wsrep_mysqld.cc:285-287,890), so Disconnected
    alone is not Galera. A member that cannot be reached or read still
    refuses, as does a member reporting a Galera node identity
    (wsrep_gcomm_uuid) that another linked member also reports, unless it has
    no SSH link (a proxy forwarding to that node). A member without a saved
    password refuses unless saved evidence says it is not Galera and every
    node counted in wsrep_cluster_size was already verified.

    Returns (galera_members, sql_by_id, skipped) where skipped lists
    [profile_id, reason].
    """
    store = workspace.store
    reads = []
    unverified = []
    for member in ordered_members:
        pid = member['id']
        pname = member.get('name') or pid
        guard()
        is_active = ctx['active']['id'] == pid
        if not is_active and not member.get('remember_password'):
            unverified.append(member)
            continue
        data = _read_member_sql(
            workspace, ctx, member, guard, read_cluster=True,
            session_password=session_password if is_active else None,
        )
        if data['password']:
            collected_secrets.append(data['password'])
        if not data['sql'].get('answered'):
            raise RemoteActionRefusal(
                'Topology member %s could not be reached over SQL. Refusing rolling restart while any member '
                'is down.' % pname,
                code='galera_peer_unhealthy',
                fix='Ensure every topology member is running, or remove members that are not part of this '
                    'Galera cluster from the topology.',
            )
        reads.append((member, data))

    target_uuid = None
    for member, data in reads:
        if member['id'] == ctx['profile']['id'] and _bool_var(data['galera_vars'].get('wsrep_on')) is True:
            target_uuid = galera_recovery._uuid(data['galera_status'].get('wsrep_cluster_state_uuid'))
    if target_uuid is None:
        found = {galera_recovery._uuid(d['galera_status'].get('wsrep_cluster_state_uuid'))
                 for _m, d in reads if _bool_var(d['galera_vars'].get('wsrep_on')) is True} - {None}
        if len(found) == 1:
            target_uuid = next(iter(found))

    galera = []
    skipped = []
    for member, data in reads:
        pid = member['id']
        pname = member.get('name') or pid
        gvars, gstatus = data['galera_vars'], data['galera_status']
        p_uuid = galera_recovery._uuid(gstatus.get('wsrep_cluster_state_uuid'))
        wsrep_on = _bool_var(gvars.get('wsrep_on'))
        same_cluster = bool(target_uuid and p_uuid == target_uuid)
        if wsrep_on is not True and not same_cluster:
            errors = data.get('galera_read_errors') or []
            unexplained = [e for e in errors if not remote_actions._is_non_galera_statement_error(e)]
            if unexplained and not _proxy_member(workspace, ctx, member, guard, unexplained):
                raise RemoteActionRefusal(
                    'The Galera state of topology member %s could not be read. Refusing rolling restart.' % pname,
                    code='galera_peer_unhealthy',
                    fix='Ensure every topology member answers SHOW GLOBAL VARIABLES and SHOW GLOBAL STATUS.',
                )
            if _saved_galera_evidence(store, member):
                raise RemoteActionRefusal(
                    'Topology member %s is saved as a Galera node but does not report wsrep_on=ON.' % pname,
                    code='not_galera',
                    fix='Check that this saved connection still points to the Galera node.',
                )
            skipped.append([pid, 'not_galera'])
            continue
        if target_uuid and p_uuid is not None and not same_cluster:
            skipped.append([pid, 'other_galera_cluster'])
            continue
        galera.append((member, data))

    # A member that forwards SQL to another node (a proxy) reports that node's
    # identity; keep the linked member and drop the unlinked alias.
    by_gcomm = {}
    for member, data in galera:
        g = data['galera_status'].get('wsrep_gcomm_uuid')
        if galera_recovery._uuid(g):
            by_gcomm.setdefault(galera_recovery._fixed_uuid(galera_recovery._uuid(g)), []).append(member)
    aliases = set()
    for members in by_gcomm.values():
        if len(members) < 2:
            continue
        linked = [m for m in members if (store.remote_access_get(m['id']) or {}).get('ssh_connection_id')]
        if linked:
            aliases.update(m['id'] for m in members if m not in linked)
    for pid in sorted(aliases):
        skipped.append([pid, 'alias_of_member'])
    galera = [(m, d) for m, d in galera if m['id'] not in aliases]

    sizes = [_int_val(d['galera_status'].get('wsrep_cluster_size')) for _m, d in galera]
    cluster_size = max([size for size in sizes if size is not None] or [0])
    for member in unverified:
        pname = member.get('name') or member['id']
        if _saved_galera_evidence(store, member) or len(galera) < cluster_size or not galera:
            raise RemoteActionRefusal(
                'Cannot verify topology member %s over SQL because its database password is not saved.' % pname,
                code='galera_peer_unverified',
                fix='Save passwords for all topology members so every member state can be verified.',
            )
        skipped.append([member['id'], 'unverified_not_counted'])

    for member, _data in galera:
        if member['id'] in deferred_link_errors:
            raise deferred_link_errors[member['id']]
    return [m for m, _d in galera], {m['id']: d for m, d in galera}, sorted(skipped)


def _validate_rolling_cluster_quorum(nodes):
    """Validate unified cluster UUID, distinct members, and strict majority quorum for every step."""
    if len(nodes) < 2:
        raise RemoteActionRefusal(
            'Refusing rolling restart: at least two verified Primary Synced topology members are required.',
            code='galera_quorum_loss',
            fix='Add all Galera cluster members to the saved topology so majority quorum can be verified.',
        )
    uuids = {n['cluster_state_uuid'] for n in nodes if n['cluster_state_uuid']}
    if len(uuids) != 1:
        raise RemoteActionRefusal(
            'Galera topology members do not share one wsrep_cluster_state_uuid.',
            code='galera_split_brain',
            fix='Verify all topology members belong to the same Galera cluster before rolling restart.',
        )
    cluster_uuid = next(iter(uuids))
    sizes = {n['cluster_size'] for n in nodes}
    if len(sizes) != 1:
        raise RemoteActionRefusal(
            'Galera topology members disagree on wsrep_cluster_size. Wait for cluster view to settle.',
            code='galera_view_mismatch',
            fix='Wait until every member agrees on wsrep_cluster_size before running a rolling restart.',
        )
    cluster_size = next(iter(sizes))
    if len(nodes) > cluster_size:
        raise RemoteActionRefusal(
            'Saved topology has %d members, exceeding reported wsrep_cluster_size (%d).'
            % (len(nodes), cluster_size),
            code='galera_view_mismatch',
            fix='Wait until every member agrees on wsrep_cluster_size and check saved topology membership.',
        )
    weights = {n['total_pc_weight'] for n in nodes}
    if len(weights) != 1:
        raise RemoteActionRefusal(
            'Galera topology members disagree on wsrep_cluster_weight. Wait for cluster view to settle.',
            code='galera_view_mismatch',
            fix='Wait until every member agrees on wsrep_cluster_weight before running a rolling restart.',
        )
    seen_targets = set()
    seen_gcomm = set()
    for node in nodes:
        tkey = (node['ssh']['id'], node['unit'])
        if tkey in seen_targets:
            raise RemoteActionRefusal(
                'Two topology members map to the same SSH host and systemd unit (%s).' % node['unit'],
                code='duplicate_host_target',
                fix='Check Remote management links so each member points to its own host and unit.',
            )
        seen_targets.add(tkey)
        if node['member_uuid'] and galera_recovery._uuid(node['member_uuid']):
            fixed = galera_recovery._fixed_uuid(node['member_uuid'])
            if fixed in seen_gcomm:
                raise RemoteActionRefusal(
                    'Two topology members reported the same wsrep_gcomm_uuid.',
                    code='duplicate_host_target',
                    fix='Check that each saved connection in the topology points to a distinct Galera node.',
                )
            seen_gcomm.add(fixed)

    total_pc_weight = next(iter(weights))
    sum_node_weights = sum(n['local_weight'] for n in nodes)
    min_remaining = None
    for node in nodes:
        # Count only verified Synced topology members; never assume uninspected members are Synced.
        remaining = max(0, sum_node_weights - node['local_weight'])
        if remaining * 2 <= total_pc_weight:
            if len(nodes) < cluster_size:
                raise RemoteActionRefusal(
                    'Refusing rolling restart: only %d of %d cluster members are in this saved topology; '
                    'stopping %s leaves verified Synced weight %d of %d, which does not prove a strict majority.'
                    % (len(nodes), cluster_size, node['profile_name'], remaining, total_pc_weight),
                    code='galera_quorum_loss',
                    fix='Add the remaining cluster members to the saved topology so every peer can be verified Primary and Synced.',
                )
            raise RemoteActionRefusal(
                'Refusing rolling restart: stopping %s leaves Synced weight %d of %d, which would not retain a strict majority '
                'if it stops ungracefully.' % (node['profile_name'], remaining, total_pc_weight),
                code='galera_quorum_loss',
                fix='Ensure at least three equal-weight Primary Synced nodes (or majority-preserving weights) are online.',
            )
        min_remaining = remaining if min_remaining is None else min(min_remaining, remaining)
    return cluster_uuid, cluster_size, total_pc_weight, min_remaining


def _preflight_galera_rolling_restart(workspace, connection, profile_id, opts, cancel_event=None, check_read_cancel=False):
    """Preflight Galera/PXC sequential one-node-at-a-time rolling restart."""
    store = workspace.store
    ctx = _resolve_target(store, connection, profile_id)
    _require_topology(ctx, ACTIONS['galera_rolling_restart']['label'])
    effective_safety, decision, typed_guard = _rolling_policy_decision(store, connection, ctx)
    ordered_members = _resolve_rolling_order(ctx, opts.get('order'))
    order_ids = [m['id'] for m in ordered_members]

    session_password = (connection.get('password')
                        if isinstance(connection.get('password'), str) and connection.get('password') else None)
    if session_password:
        request_secrets.capture(session_password)
    collected_secrets = []
    if session_password:
        collected_secrets.append(session_password)
    tracked_links = {}
    tracked_sshes = {}

    # Fail fast locally before opening any SQL or SSH connection. A member
    # without a usable SSH link refuses here only when saved evidence names it
    # a Galera node; otherwise its own SQL answer decides (R3): an async
    # replica, ProxySQL or Readyset member is not restarted and needs no link.
    deferred_link_errors = {}
    member_ssh_ids = {}
    for member in ordered_members:
        pid = member['id']
        try:
            link, link_core, ssh, _trust = _load_member_ssh(store, member, require_link_code='unlinked_member')
        except RemoteActionRefusal as exc:
            if _saved_galera_evidence(store, member):
                raise
            deferred_link_errors[pid] = exc
            continue
        gnode = store.galera_node_effective(pid)
        gcomm_from_store = ((gnode or {}).get('install_provenance') or {}).get('gcomm_uuid')
        _check_no_pending(pid, ssh['id'], link.get('unit'), workspace, gcomm_uuid=gcomm_from_store)
        tracked_links[pid] = link_core
        tracked_sshes[ssh['id']] = cluster_recovery._hash(ssh)
        member_ssh_ids[pid] = ssh['id']

    try:
        nodes = []
        warnings = []
        classify_guard = _make_member_guard(store, connection, ctx['profile']['id'], ctx, tracked_links,
                                            tracked_sshes, cancel_event, check_read_cancel)
        galera_members, sql_by_id, skipped_members = _classify_rolling_members(
            workspace, ctx, ordered_members, classify_guard, session_password, collected_secrets,
            deferred_link_errors,
        )
        galera_ids = {m['id'] for m in galera_members}
        for pid in list(tracked_links):
            if pid not in galera_ids:
                tracked_links.pop(pid, None)
        galera_ssh_ids = {member_ssh_ids[pid] for pid in galera_ids if pid in member_ssh_ids}
        for ssh_id in list(tracked_sshes):
            if ssh_id not in galera_ssh_ids:
                tracked_sshes.pop(ssh_id, None)
        order_ids = [pid for pid in order_ids if pid in galera_ids]
        for member in ordered_members:
            if member['id'] not in galera_ids:
                continue
            node = _preflight_rolling_node(
                workspace, connection, ctx, member, tracked_links, tracked_sshes,
                cancel_event, check_read_cancel, session_password, collected_secrets,
                sql_data=sql_by_id[member['id']],
            )
            nodes.append(node)
            warnings.extend(node['warnings'])
        if skipped_members:
            names = {m['id']: (m.get('name') or m['id']) for m in ordered_members}
            warnings.append(
                'Not part of this rolling restart (not a Galera node of this cluster): %s.'
                % ', '.join(names.get(pid, pid) for pid, _reason in skipped_members)
            )

        cluster_uuid, cluster_size, total_pc_weight, min_remaining = _validate_rolling_cluster_quorum(nodes)

        current = _make_member_guard(store, connection, profile_id, ctx, tracked_links, tracked_sshes,
                                     cancel_event, check_read_cancel)
        current()
        for node in nodes:
            if cluster_recovery._host_keys(node['ssh']) != node['trust']:
                raise RemoteActionRefusal(
                    'The SSH trusted-key file changed during preflight. Review again; nothing was run.',
                    code='host_key_changed',
                )

        cluster_snapshot = {
            'kind': 'galera_rolling_restart',
            'cluster_state_uuid': cluster_uuid,
            'cluster_size': cluster_size,
            'total_pc_weight': total_pc_weight,
            'nodes': [
                [n['profile_id'], n['member_uuid'], n['local_weight'], n['unit']]
                for n in nodes
            ],
            'skipped': skipped_members,
        }
        identity = {
            'database': dbops.connection_identity(ctx['route'], effective_safety),
            'members': [
                dbops.connection_identity(n['route'], dict(n['safety'], type=effective_safety['type']))
                for n in nodes
            ],
            'ssh_fingerprints': [ssh_connections._fingerprint(n['ssh']) for n in nodes],
            'requesting_endpoint': dbops.identity_endpoint(dbops.connection_identity(connection)),
        }
        lead = nodes[0]
        details = {
            'action': 'galera_rolling_restart',
            'argv': [n['argv'] for n in nodes],
            'unit': [n['unit'] for n in nodes],
            'ssh_id': [n['ssh']['id'] for n in nodes],
            'ssh_record_hash': [n['binding']['ssh_record_hash'] for n in nodes],
            'host_key_fingerprint': [n['binding']['host_key_fingerprint'] for n in nodes],
            'known_hosts_hash': [n['binding']['known_hosts_hash'] for n in nodes],
            'ssh_known_hosts_path': [n['binding']['ssh_known_hosts_path'] for n in nodes],
            'transport': [n['binding']['transport'] for n in nodes],
            'remote_access_revision': [n['binding']['remote_access_revision'] for n in nodes],
            'galera_node_revision': [n['binding']['galera_node_revision'] for n in nodes],
            'proof_facts': [n['binding']['proof_facts'] for n in nodes],
            'sudo_matched_command': [n['binding']['sudo_matched_command'] for n in nodes],
            'cluster_snapshot_hash': cluster_recovery._hash(cluster_snapshot),
            'order': list(order_ids),
            'ack': None,
        }
        cluster_impact = {
            'kind': 'galera',
            'action': 'galera_rolling_restart',
            'topology': ctx['group_name'],
            'cluster_size': cluster_size,
            'cluster_state_uuid': cluster_uuid,
            'weight_before': total_pc_weight,
            'weight_after': min_remaining,
            'quorum_before': True,
            'quorum_after': min_remaining * 2 > total_pc_weight,
            'primary_failover': False,
            'order': list(order_ids),
            'skipped_members': [{'profile_id': pid, 'reason': reason} for pid, reason in skipped_members],
            'nodes': [
                {
                    'profile_id': n['profile_id'],
                    'profile_name': n['profile_name'],
                    'unit': n['unit'],
                    'ssh_target': n['ssh_target'],
                    'host_key_fingerprint': n['trust']['fingerprint'],
                    'local_weight': n['local_weight'],
                    'member_uuid': n['member_uuid'],
                    'timeout_stop_s': n['service'].get('timeout_stop_s'),
                    'timeout_start_s': n['service'].get('timeout_start_s'),
                }
                for n in nodes
            ],
        }
        req_profile = ctx['profile']
        return {
            'action': 'galera_rolling_restart',
            'ctx': ctx,
            'effective_safety': effective_safety,
            'decision': decision,
            'typed_guard': typed_guard,
            'profile_name': req_profile.get('name') or profile_id,
            'lead': lead,
            'nodes': nodes,
            'order': order_ids,
            'cluster_uuid': cluster_uuid,
            'cluster_size': cluster_size,
            'cluster_impact': cluster_impact,
            'warnings': warnings,
            'identity': identity,
            'details': details,
            'collected_secrets': collected_secrets,
            'tracked_links': tracked_links,
            'tracked_sshes': tracked_sshes,
            'session_password': session_password,
            'label': ACTIONS['galera_rolling_restart']['label'],
        }
    except (RemoteActionRefusal, read_cancel.CancelledRead):
        raise
    except Exception as exc:
        raise RemoteActionRefusal(_redact_text(str(exc), *collected_secrets), code='preflight_error') from None


# Exact wsrep_local_state_comment values from Galera provider
# (../galera/galera/src/replicator_smm_stats.cpp:28-65,263-273;
# MariaDB wsrep-lib delegates status() to the provider at
# ../mariadb-server/wsrep-lib/src/server_state.cpp:555-558).
_GALERA_STATE_COMMENTS = {
    s.casefold(): s for s in (
        'Destroyed',
        'Joining: State Transfer request failed',
        'Joining: State Transfer failed',
        'Initialized',
        'Joining: receiving State Transfer',
        'Joining',
        'Joined',
        'Synced',
        'Donor/Desynced',
        'Inconsistent',
    )
}


def _is_galera_joining_state(g_status):
    """True when Galera is actively receiving or catching up from SST/IST (never on SST failure).

    Engine ground truth: mariadb-server/wsrep-lib/wsrep-API/v26/wsrep_api.h:306-314
    and galera/galera/src/replicator_smm_stats.cpp:9-65:
      1 = WSREP_MEMBER_JOINER ("Joining" / "Joining: receiving State Transfer")
      3 = WSREP_MEMBER_JOINED ("Joined")
      0 with "Joining: State Transfer failed" is a failure, NOT active joining.
    """
    lstate = _int_val(g_status.get('wsrep_local_state'))
    comment = str(g_status.get('wsrep_local_state_comment') or '').strip()
    lower = comment.lower()
    if 'failed' in lower:
        return False
    if lstate in (1, 3):
        return True
    return lower in ('joining', 'joining: receiving state transfer', 'joined')


def _verify_cluster_node(workspace, node_ctx, cancel_event):
    """Bounded cancellable post-action verification poll for Galera or InnoDB Cluster."""
    action = node_ctx['action']
    unit = node_ctx['verify_unit']
    normal_unit = node_ctx.get('normal_unit', unit)
    ssh = node_ctx['ssh']
    ssh_secret = node_ctx['ssh_secret']
    alias = cluster_recovery._host_key_alias(ssh)
    before_pid = node_ctx['service'].get('main_pid')
    before_started = node_ctx['service'].get('started_at')
    cluster_kind = node_ctx['cluster_kind']
    before_gr_role = (node_ctx.get('cluster_impact') or {}).get('member_role')
    before_gr_total = _int_val((node_ctx.get('cluster_impact') or {}).get('total_members'))
    expected_galera_uuid = node_ctx.get('expected_galera_uuid')
    expected_min_size = node_ctx.get('expected_min_cluster_size')
    require_pid_change = bool(node_ctx.get('require_pid_change'))
    verify_timeout = node_ctx.get('verify_timeout', VERIFY_GALERA_TIMEOUT_S if cluster_kind == 'galera' else VERIFY_TIMEOUT_S)
    deadline = time.monotonic() + verify_timeout
    last_galera_joining = False
    last_snapshot = {}
    recorded_proof = None
    profile = node_ctx['profile']
    profile_id = profile['id']
    route = node_ctx['route']
    all_secrets = tuple(node_ctx.get('all_secrets') or (ssh_secret, node_ctx.get('db_password')))
    expected_link_core = dict(node_ctx.get('link_core') or remote_service._link_core(node_ctx['link']))
    expected_ssh_hash = node_ctx.get('ssh_record_hash') or cluster_recovery._hash(ssh)
    expected_trust = node_ctx['trust']
    no_block_start = action == 'galera_rejoin'
    seen_not_failed = False

    def poll_guard():
        if cancel_event.is_set():
            raise RemoteActionRefusal('Verification cancelled.', code='cancelled')
        latest_profile = workspace.store.get('profile', profile_id)
        if not isinstance(latest_profile, dict) or not _same_endpoint(latest_profile, profile):
            raise RemoteActionRefusal('The saved endpoint changed during verification.', code='endpoint_changed')
        latest_link = workspace.store.remote_access_effective(profile_id)
        if remote_service._link_core(latest_link) != expected_link_core:
            raise RemoteActionRefusal('Remote management changed during verification.', code='link_changed')
        try:
            latest_ssh = ssh_connections.get(workspace.store, ssh['id'])
        except ValueError:
            raise RemoteActionRefusal('The SSH connection was removed during verification.', code='ssh_missing') from None
        if cluster_recovery._hash(latest_ssh) != expected_ssh_hash:
            raise RemoteActionRefusal('The SSH connection changed during verification.', code='ssh_changed')
        try:
            latest_trust = cluster_recovery._host_keys(latest_ssh)
        except ValueError as exc:
            raise RemoteActionRefusal(str(exc), code='host_key_unknown') from None
        if latest_trust != expected_trust:
            raise RemoteActionRefusal('The SSH trusted-key file changed during verification.', code='host_key_changed')

    def _stop_on_guard(exc):
        if cancel_event.is_set() or getattr(exc, 'code', None) == 'cancelled':
            return dict(
                last_snapshot,
                state='cancelled',
                detail='Verification was cancelled after the command exited 0.',
            ), None
        detail = (_redact_text(str(exc), *all_secrets)
                  or 'Verification stopped because the target changed after the command exited 0.')
        return dict(
            last_snapshot,
            state='failed',
            detail=detail,
        ), None

    while True:
        try:
            poll_guard()
        except RemoteActionRefusal as exc:
            return _stop_on_guard(exc)

        # 1. Read systemd state for the verified unit.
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
            return _stop_on_guard(exc)
        except Exception:
            svc = None

        try:
            poll_guard()
        except RemoteActionRefusal as exc:
            return _stop_on_guard(exc)

        # 2. Check SQL (SELECT 1 and cluster status; SHOW GLOBAL STATUS can answer during SST).
        sql_ping_ok = False
        sql_state = None
        pid = None
        pid_source = None
        host_hostname = None
        try:
            conn, _pw = _open_sql(workspace, route, guard=poll_guard,
                                  session_password=node_ctx.get('session_password'))
            with conn:
                conn.query_rows(SQL_PING)
                sql_ping_ok = True
        except RemoteActionRefusal as exc:
            return _stop_on_guard(exc)
        except Exception:
            sql_ping_ok = False

        try:
            sql_state = _read_sql_state(workspace, route, guard=poll_guard,
                                        read_cluster=True, session_password=node_ctx.get('session_password'))
        except RemoteActionRefusal as exc:
            return _stop_on_guard(exc)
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
                return _stop_on_guard(exc)
            except Exception:
                pass
            try:
                poll_guard()
            except RemoteActionRefusal as exc:
                return _stop_on_guard(exc)

        svc_active = svc.get('active_state') if svc else None
        g_status_now = (sql_state.get('galera_status') or {}) if sql_state is not None else {}
        g_comment_now = str(g_status_now.get('wsrep_local_state_comment') or '').strip()
        # Recompute active Galera joining state on every poll; never keep stale joining across a failed/stopped unit.
        last_galera_joining = bool(
            cluster_kind == 'galera'
            and svc_active in ('active', 'activating')
            and sql_state is not None
            and _is_galera_joining_state(g_status_now)
        )

        active_ok = bool(
            svc and svc_active == 'active' and svc.get('sub_state') == 'running'
            and svc.get('main_pid') is not None and svc.get('main_pid') > 0
        )
        restarted_ok = True
        if require_pid_change and svc is not None:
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

        if cluster_kind == 'galera':
            if 'failed' in g_comment_now.lower():
                known_comment = _GALERA_STATE_COMMENTS.get(g_comment_now.casefold())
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
        # A failed unit after the command exited 0 is a failure on every kind. A
        # blocking systemctl start or restart finished its start job, so the state
        # is new; galera_rejoin starts with --no-block, so a unit that was already
        # failed counts only once it changed (another start time, or seen not failed).
        if svc is not None and svc_active != 'failed':
            seen_not_failed = True
        if svc is not None and svc_active == 'failed' and (
                not no_block_start or seen_not_failed or svc.get('started_at') != before_started):
            return dict(
                last_snapshot,
                state='failed',
                detail='The service %s entered failed state during verification.' % unit,
            ), None

        if active_ok and restarted_ok and sql_ping_ok and proof_ok:
            try:
                poll_guard()
            except RemoteActionRefusal as exc:
                return _stop_on_guard(exc)
            # Persist updated last_proved once per verify, never storing mysql@bootstrap.service as normal unit.
            proved_record = recorded_proof
            if recorded_proof is None and unit != galera_host.BOOTSTRAP_UNIT:
                safe_host = (_redact_text(host_hostname, *all_secrets)[:255]
                             if isinstance(host_hostname, str) and host_hostname.strip() else None)
                if safe_host is not None and not any(ch.isspace() for ch in safe_host):
                    candidate_proof = {
                        'proved_at': _now_iso(),
                        'endpoint_fingerprint': node_ctx['link']['bound']['endpoint_fingerprint'],
                        'ssh_connection_id': node_ctx['link']['ssh_connection_id'],
                        'unit': normal_unit,
                        'host_key_fingerprint': expected_trust['fingerprint'],
                        'hostname': safe_host,
                    }
                    try:
                        updated = remote_service.record_last_proved(
                            workspace.store, profile_id, candidate_proof,
                            expect_revision=expected_link_core['revision'],
                        )
                        if isinstance(updated, dict) and isinstance(updated.get('revision'), int):
                            expected_link_core['revision'] = updated['revision']
                            node_ctx['verified_link_core'] = dict(expected_link_core)
                        recorded_proof = candidate_proof
                        proved_record = candidate_proof
                    except ValueError:
                        try:
                            poll_guard()
                        except RemoteActionRefusal as exc:
                            return _stop_on_guard(exc)

            if cluster_kind == 'galera':
                g_status = sql_state['galera_status']
                comp = g_status.get('wsrep_cluster_status')
                lstate = _int_val(g_status.get('wsrep_local_state'))
                ready = _bool_var(g_status.get('wsrep_ready'))
                cuuid = galera_recovery._uuid(g_status.get('wsrep_cluster_state_uuid'))
                csize = _int_val(g_status.get('wsrep_cluster_size'))
                uuid_ok = (not expected_galera_uuid) or (cuuid is not None and cuuid == expected_galera_uuid)
                size_ok = (expected_min_size is None) or (csize is not None and csize >= expected_min_size)
                if comp == 'Primary' and ready is True and lstate == 4 and uuid_ok and size_ok:
                    return dict(
                        last_snapshot,
                        state='verified',
                        cluster_status=comp,
                        local_state=lstate,
                        cluster_state_uuid=cuuid,
                        cluster_size=csize,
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
                        rejoin = remote_actions._gr_rejoin_problem(
                            sql_state, node_ctx.get('gr_view_fixed'), node_ctx.get('gr_member_ids_before'),
                            lambda: remote_actions._read_gr_view_fixed(
                                workspace, route, guard=poll_guard,
                                session_password=node_ctx.get('session_password')),
                        )
                    except RemoteActionRefusal as exc:
                        return _stop_on_guard(exc)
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

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if cluster_kind == 'galera' and last_galera_joining:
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


def _pre_cluster_scope(action, pre):
    """(galera_cluster_uuid, gr_group_name) one Phase 3 action binds its claims and locks to (R5)."""
    if action == 'ic_restart_member':
        return None, galera_recovery._uuid(pre.get('gr_group_name'))
    if action == 'galera_rolling_restart':
        return galera_recovery._uuid(pre.get('cluster_uuid')), None
    if action == 'galera_rejoin':
        return galera_recovery._uuid(pre.get('expected_galera_uuid')), None
    return galera_recovery._uuid((pre.get('cluster_impact') or {}).get('cluster_state_uuid')), None


def _check_no_cluster_pending(workspace, action, pre):
    galera_uuid, gr_group = _pre_cluster_scope(action, pre)
    if galera_uuid or gr_group:
        _check_no_pending(None, None, None, workspace, galera_cluster_uuid=galera_uuid, gr_group_name=gr_group)


@request_secrets.scoped
def plan(payload, workspace):
    """Plan one reviewed Phase 3 cluster action and issue a bound one-use review token."""
    from . import ui
    _check_workspace(workspace)
    _check_fields(payload, PLAN_FIELDS)
    connection = _check_connection_dict(payload['connection'])
    profile_id = _check_profile_id(payload['profile_id'])
    action = payload['action']
    _check_cluster_action(action)
    opts = _check_cluster_options(payload['options'], action, require_ack=False)

    read_cancel.check()
    if action == 'ic_restart_member':
        pre = _preflight_ic_restart_member(workspace, connection, profile_id, check_read_cancel=True)
    elif action == 'galera_rejoin':
        pre = _preflight_galera_rejoin(workspace, connection, profile_id, check_read_cancel=True)
    elif action == 'galera_bootstrap':
        pre = _preflight_galera_bootstrap(
            workspace, connection, profile_id, opts, check_read_cancel=True, require_ack=False)
    else:
        pre = _preflight_galera_rolling_restart(workspace, connection, profile_id, opts, check_read_cancel=True)
    _check_no_cluster_pending(workspace, action, pre)

    tokens = ui._review_tokens(workspace)
    review_token = tokens.issue(OPERATION, pre['identity'], pre['details'])
    progress_id = secrets.token_hex(16)
    policy_out = {
        key: pre['decision'].get(key)
        for key in ('action', 'kind', 'category', 'connection_type', 'read_only', 'tone', 'title', 'text')
    }

    if action == 'galera_rolling_restart':
        lead = pre['lead']
        commands = [
            {
                'profile_id': n['profile_id'],
                'profile_name': n['profile_name'],
                'unit': n['unit'],
                'argv': list(n['argv']),
                'command': n['command'],
            }
            for n in pre['nodes']
        ]
        proof_out = {
            'mode': 'live',
            'status': 'proved',
            'detail': 'All %d Galera members passed live same-machine proof.' % len(pre['nodes']),
            'nodes': [
                {'profile_id': n['profile_id'], 'profile_name': n['profile_name'], 'proof': n['proof']}
                for n in pre['nodes']
            ],
        }
        sudo_out = {
            'status': 'ok',
            'verb': 'restart',
            'detail': 'All %d Galera members allow passwordless sudo for systemctl restart.' % len(pre['nodes']),
            'sudoers_line': lead['sudo'].get('sudoers_line'),
            'nodes': [
                {'profile_id': n['profile_id'], 'profile_name': n['profile_name'], 'sudo': n['sudo']}
                for n in pre['nodes']
            ],
        }
        return {
            'schema': PLAN_SCHEMA,
            'action': action,
            'label': pre['label'],
            'danger': True,
            'profile_id': profile_id,
            'profile_name': pre['profile_name'],
            'unit': lead['unit'],
            'ssh_target': lead['ssh_target'],
            'host_key_fingerprint': lead['trust']['fingerprint'],
            'runs_as': 'root via sudo -n',
            'commands': commands,
            'proof': proof_out,
            'sudo': sudo_out,
            'cluster_impact': pre['cluster_impact'],
            'warnings': pre['warnings'],
            'typed_guard': pre['typed_guard'],
            'progress_id': progress_id,
            'review_token': review_token,
            'expires_in': tokens.ttl,
            'policy': policy_out,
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


def _not_sent_step(profile_id, unit, command, reason):
    return {
        'profile_id': profile_id,
        'unit': unit,
        'command': command,
        'exit_code': None,
        'outcome': 'not_sent',
        'output': '',
        'truncated': False,
        'reason': reason,
        'verification': None,
    }


def _run_single_cluster_action(payload, workspace, connection, profile_id, action, opts, review_token, typed, progress_id):
    """Execute one single-node Phase 3 action (ic_restart_member, galera_rejoin, galera_bootstrap)."""
    from . import ui
    store = workspace.store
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

    event = threading.Event()
    owner = _owner_key(connection, profile_id, connection.get('group_name'))
    acquired_keys = []

    def _acquire_keys(keys):
        with cluster_recovery._RUN_LOCK:
            for k in keys:
                if k in cluster_recovery._RUNS:
                    return False
            entry = {
                'owner': owner,
                'profile_id': profile_id,
                'progress_id': progress_id,
                'event': event,
                'kind': OPERATION,
            }
            for k in keys:
                cluster_recovery._RUNS[k] = entry
                acquired_keys.append(k)
        return True

    if action != 'galera_bootstrap':
        if not _acquire_keys([_run_key(workspace, profile_id)]):
            msg = 'A remote action is already running on this node. Nothing was run.'
            audit.outcome([], 'refused', outcome='busy', message=msg,
                          target={'action': action, 'profile_id': profile_id})
            return _refused_result(action, profile_id, None, None, msg, 'busy', audit.id, progress_id)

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

        if action == 'galera_bootstrap':
            _require_topology(ctx, ACTIONS['galera_bootstrap']['label'])
            if opts.get('ack') != BOOTSTRAP_ACK_ID:
                _require_bootstrap_ack()
            # Atomically lock the topology and every member before preflight so two concurrent
            # bootstraps (or a peer service_start) cannot both pass preflight and spawn.
            boot_keys = [_topology_run_key(workspace, ctx['group_name']), _run_key(workspace, profile_id)]
            for member in ctx['members']:
                mk = _run_key(workspace, member['id'])
                if mk not in boot_keys:
                    boot_keys.append(mk)
            if not _acquire_keys(boot_keys):
                raise RemoteActionRefusal(
                    'A remote action is already running on this topology or one of its members. Nothing was run.',
                    code='busy',
                )

        if action == 'ic_restart_member':
            pre = _preflight_ic_restart_member(workspace, connection, profile_id, cancel_event=event, check_read_cancel=False)
        elif action == 'galera_rejoin':
            pre = _preflight_galera_rejoin(workspace, connection, profile_id, cancel_event=event, check_read_cancel=False)
        else:
            pre = _preflight_galera_bootstrap(
                workspace, connection, profile_id, opts, cancel_event=event, check_read_cancel=False, require_ack=True)

        unit = pre['unit']
        command = pre['command']
        ssh_secret = pre['ssh_secret']
        db_password = pre['db_password']
        peer_passwords = list(pre['peer_passwords'])

        extra_keys = []
        if action == 'galera_bootstrap':
            for m_pid, _m_ssh, _m_unit, m_gcomm in pre.get('member_specs') or ():
                if m_gcomm and galera_recovery._uuid(m_gcomm):
                    gk = cluster_recovery._run_key(
                        workspace, {'node': m_pid, 'last_proved_gcomm_uuid': m_gcomm})
                    if gk not in acquired_keys and gk not in extra_keys:
                        extra_keys.append(gk)
        elif pre['member_uuid'] and galera_recovery._uuid(pre['member_uuid']):
            gk = cluster_recovery._run_key(
                workspace, {'node': profile_id, 'last_proved_gcomm_uuid': pre['member_uuid']})
            if gk not in acquired_keys:
                extra_keys.append(gk)
        scope_galera, scope_gr = _pre_cluster_scope(action, pre)
        cluster_key = remote_actions._cluster_run_key(
            workspace, galera_cluster_uuid=scope_galera, gr_group_name=scope_gr)
        if cluster_key is not None and cluster_key not in acquired_keys:
            extra_keys.append(cluster_key)
        if extra_keys and not _acquire_keys(extra_keys):
            raise RemoteActionRefusal(
                'A host command is already running on this node or cluster member. Nothing was run.',
                code='busy',
            )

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
        if action == 'galera_bootstrap':
            _claim_cluster_attempt(
                audit, profile_id, pre['ssh']['id'], unit, workspace,
                command, audit_target, audit_verified,
                gcomm_uuid=pre['member_uuid'],
                group_name=ctx['group_name'],
                member_specs=pre.get('member_specs') or (),
                topology_claim=True,
                galera_cluster_uuid=scope_galera,
            )
        elif action == 'galera_rejoin':
            _claim_cluster_attempt(
                audit, profile_id, pre['ssh']['id'], unit, workspace,
                command, audit_target, audit_verified,
                gcomm_uuid=pre['member_uuid'],
                group_name=ctx['group_name'],
                member_specs=pre.get('member_specs') or ((profile_id, pre['ssh']['id'], unit, pre['member_uuid']),),
                topology_claim=False,
                galera_cluster_uuid=scope_galera,
            )
        else:
            _claim_attempt(
                audit, profile_id, pre['ssh']['id'], unit, workspace,
                command, audit_target, audit_verified, gcomm_uuid=pre['member_uuid'],
                gr_group_name=scope_gr,
            )

        def final_check():
            latest_ctx = _recheck_consent(store, connection, profile_id, ctx)
            _policy_decision(latest_ctx)
            latest_link = store.remote_access_effective(profile_id)
            if remote_service._link_core(latest_link) != pre['link_core']:
                raise RemoteActionRefusal('Remote management changed before spawn. Review again; nothing was run.', code='link_changed')
            for pid_k, core_v in (pre.get('tracked_links') or {}).items():
                if remote_service._link_core(store.remote_access_effective(pid_k)) != core_v:
                    raise RemoteActionRefusal('Remote management changed before spawn. Review again; nothing was run.', code='link_changed')
            for ssh_k, hash_v in (pre.get('tracked_sshes') or {}).items():
                try:
                    cur_s = ssh_connections.get(store, ssh_k)
                except ValueError:
                    raise RemoteActionRefusal('A linked SSH connection was removed before spawn. Nothing was run.', code='ssh_missing') from None
                if cluster_recovery._hash(cur_s) != hash_v:
                    raise RemoteActionRefusal('A linked SSH connection changed before spawn. Review again; nothing was run.', code='ssh_changed')
            if pre['details'].get('galera_node_revision') is not None:
                latest_gnode = store.galera_node_effective(profile_id)
                if not isinstance(latest_gnode, dict) or latest_gnode.get('revision') != pre['details']['galera_node_revision']:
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
                'exit_code': exit_code, 'output_sha256': output_sha256,
                'output_preview': output_preview, 'verification': None,
            }
            if _run_quitting(acquired_keys):
                # C2: a quit ends the watching, not the command: the claim stays pending.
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
                    'profile_id': profile_id, 'unit': unit, 'command': command,
                    'exit_code': exit_code, 'outcome': 'unknown',
                    'output': capped_output, 'truncated': truncated,
                    'reason': clean_reason, 'verification': None,
                }],
                'after_report': None,
            }

        if ssh_outcome == 'error' or exit_code != 0:
            msg = clean_reason or ('The host command exited with status %s.' % exit_code)
            after = {
                'exit_code': exit_code, 'output_sha256': output_sha256,
                'output_preview': output_preview, 'verification': None,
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
                    'profile_id': profile_id, 'unit': unit, 'command': command,
                    'exit_code': exit_code, 'outcome': 'error',
                    'output': capped_output, 'truncated': truncated,
                    'reason': clean_reason, 'verification': None,
                }],
                'after_report': None,
            }

        progress.set('reading', ['done'])
        verify_ctx = {
            'action': action,
            'verify_unit': pre['verify_unit'],
            'normal_unit': pre.get('normal_unit', pre['unit']),
            'ssh': pre['ssh'],
            'ssh_secret': ssh_secret,
            'db_password': db_password,
            'session_password': pre.get('session_password'),
            'all_secrets': all_secrets,
            'service': pre['service'],
            'cluster_kind': pre['cluster_kind'],
            'cluster_impact': pre['cluster_impact'],
            'expected_galera_uuid': pre['expected_galera_uuid'],
            'expected_min_cluster_size': pre['expected_min_cluster_size'],
            'require_pid_change': pre['require_pid_change'],
            'verify_timeout': pre['verify_timeout'],
            'gr_view_fixed': pre.get('gr_view_fixed'),
            'gr_member_ids_before': pre.get('gr_member_ids_before'),
            'profile': pre['ctx']['profile'],
            'route': pre['ctx']['route'],
            'link': pre['link'],
            'link_core': pre['link_core'],
            'ssh_record_hash': pre['details']['ssh_record_hash'],
            'trust': pre['trust'],
        }
        verification, _proved = _verify_cluster_node(workspace, verify_ctx, event)
        if verify_ctx.get('verified_link_core') is not None:
            pre['verified_link_core'] = verify_ctx['verified_link_core']
        vstate = verification.get('state')
        after_report = _read_after_report(workspace, pre) if vstate == 'verified' else None
        msg = verification.get('detail') or ('%s completed.' % pre['label'])
        after = {
            'exit_code': exit_code, 'output_sha256': output_sha256,
            'output_preview': output_preview, 'verification': verification,
        }
        if vstate == 'failed':
            res_status = 'failed' if action in ('galera_rejoin', 'galera_bootstrap') else 'done'
            res_outcome = 'failed'
            prog_states = ['failed']
            prog_status = 'failed'
            audit_outcome = 'failed'
        elif vstate == 'timeout':
            res_status = 'done'
            res_outcome = 'timeout'
            prog_states = ['done']
            prog_status = 'done'
            audit_outcome = 'timeout'
        elif vstate in ('cancelled', 'joining'):
            res_status = 'done'
            res_outcome = 'ok'
            prog_states = ['done']
            prog_status = 'done'
            audit_outcome = vstate
        else:
            res_status = 'done'
            res_outcome = 'ok'
            prog_states = ['done']
            prog_status = 'done'
            audit_outcome = 'ok'
        response = {
            'schema': RESULT_SCHEMA,
            'action': action,
            'status': res_status,
            'outcome': res_outcome,
            'message': msg,
            'audit_id': audit.id,
            'progress_id': progress_id,
            'steps': [{
                'profile_id': profile_id, 'unit': unit, 'command': command,
                'exit_code': exit_code, 'outcome': 'ok',
                'output': capped_output, 'truncated': truncated,
                'reason': clean_reason, 'verification': verification,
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
            if not ssh_finished and _run_quitting(acquired_keys):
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
            for k in acquired_keys:
                cluster_recovery._RUNS.pop(k, None)


def _recheck_rolling_step(workspace, connection, initial_pre, step_index, cancel_event):
    """Re-run preflight & quorum checks before step i >= 1 in a Galera rolling restart."""
    store = workspace.store
    ctx = _recheck_consent(store, connection, initial_pre['ctx']['profile']['id'], initial_pre['ctx'])
    effective_safety, _dec, _tg = _rolling_policy_decision(store, connection, ctx)
    if effective_safety['type'] != initial_pre['effective_safety']['type'] or effective_safety['read_only']:
        raise RemoteActionRefusal('The topology write policy changed during rolling restart.', code='policy_changed')

    # The reviewed order holds only the Galera members (non-Galera topology
    # members were classified out in preflight); _recheck_consent already
    # refused any topology membership change.
    members_by_id = {m['id']: m for m in ctx['members']}
    if any(pid not in members_by_id for pid in initial_pre['order']):
        raise RemoteActionRefusal('The topology membership changed during rolling restart.', code='topology_changed')
    ordered_members = [members_by_id[pid] for pid in initial_pre['order']]
    target_member = ordered_members[step_index]
    expected_node = initial_pre['nodes'][step_index]

    tracked_links = {}
    tracked_sshes = {}
    collected_secrets = list(initial_pre['collected_secrets'])
    # Verify target node and every peer is Primary + Synced + majority quorum before restarting target.
    fresh_nodes = []
    for member in ordered_members:
        node = _preflight_rolling_node(
            workspace, connection, ctx, member, tracked_links, tracked_sshes,
            cancel_event, False, initial_pre['session_password'], collected_secrets,
        )
        fresh_nodes.append(node)
    cluster_uuid, cluster_size, total_pc_weight, _min_rem = _validate_rolling_cluster_quorum(fresh_nodes)
    if cluster_uuid != initial_pre['cluster_uuid']:
        raise RemoteActionRefusal(
            'The Galera cluster UUID changed during rolling restart.',
            code='cluster_changed',
        )
    if cluster_size != initial_pre['cluster_size']:
        raise RemoteActionRefusal(
            'The Galera cluster size changed during rolling restart (%d -> %d).'
            % (initial_pre['cluster_size'], cluster_size),
            code='cluster_changed',
        )
    expected_total_weight = (initial_pre.get('cluster_impact') or {}).get('weight_before')
    if expected_total_weight is not None and total_pc_weight != expected_total_weight:
        raise RemoteActionRefusal(
            'The Galera cluster weight changed during rolling restart (%d -> %d).'
            % (expected_total_weight, total_pc_weight),
            code='cluster_changed',
        )
    for idx_n, (fresh_n, exp_n) in enumerate(zip(fresh_nodes, initial_pre['nodes'])):
        if fresh_n['local_weight'] != exp_n['local_weight']:
            raise RemoteActionRefusal(
                'Galera node %s weight changed during rolling restart (%d -> %d).'
                % (fresh_n['profile_name'], exp_n['local_weight'], fresh_n['local_weight']),
                code='cluster_changed',
            )
        if idx_n >= step_index:
            f_uuid = fresh_n.get('member_uuid')
            e_uuid = exp_n.get('member_uuid')
            same_uuid = (
                f_uuid == e_uuid
                or (bool(f_uuid and e_uuid and galera_recovery._uuid(f_uuid) and galera_recovery._uuid(e_uuid))
                    and galera_recovery._fixed_uuid(f_uuid) == galera_recovery._fixed_uuid(e_uuid))
            )
            if not same_uuid:
                raise RemoteActionRefusal(
                    'Galera member %s communication UUID changed before its turn in the rolling restart.'
                    % fresh_n['profile_name'],
                    code='node_drifted' if idx_n == step_index else 'cluster_changed',
                )
    fresh_target = fresh_nodes[step_index]
    # Compare the target node's reviewed binding against what was approved in the review token.
    if fresh_target['binding'] != expected_node['binding']:
        raise RemoteActionRefusal(
            'Target node %s configuration, trust or proof changed before its turn in the rolling restart.'
            % fresh_target['profile_name'],
            code='node_drifted',
        )
    if cluster_recovery._host_keys(fresh_target['ssh']) != expected_node['trust']:
        raise RemoteActionRefusal(
            'The SSH trusted-key file for %s changed before its turn in the rolling restart.'
            % fresh_target['profile_name'],
            code='host_key_changed',
        )
    return fresh_target, ctx, effective_safety, cluster_size, collected_secrets


def _run_galera_rolling_restart(payload, workspace, connection, profile_id, opts, review_token, typed, progress_id):
    """Execute sequential one-node-at-a-time Galera rolling restart with per-node spawn guards and verification."""
    from . import ui
    store = workspace.store
    action = 'galera_rolling_restart'

    # Initial audit trail for pre-flight / lock / typed-guard refusals.
    initial_profile = store.get('profile', profile_id)
    initial_route = ({k: initial_profile[k] for k in ENDPOINT_FIELDS if k in initial_profile}
                     if isinstance(initial_profile, dict) else {k: connection[k] for k in ENDPOINT_FIELDS if k in connection})
    initial_route['profile_id'] = profile_id
    if connection.get('group_name'):
        initial_route['group_name'] = connection['group_name']
    initial_safety = dbops.connection_safety(initial_profile, connection, store=store)
    initial_policy = dbops.decide('risky', initial_safety['type'], initial_safety['read_only'],
                                  (initial_profile or {}).get('name') or profile_id)
    lead_audit = dbops.AuditTrail(store, OPERATION, 'ui', connection=initial_route,
                                  safety=initial_safety, policy=initial_policy)

    event = threading.Event()
    owner = _owner_key(connection, profile_id, connection.get('group_name'))
    acquired_keys = []
    progress = None
    pre = None
    active_audit = lead_audit
    active_spawned = False
    active_ssh_finished = False
    active_command = None
    all_secrets = []
    completed_steps = []
    verified_after_ctxs = {}
    step_states = []
    remaining_plan_nodes = []

    def _acquire_keys(keys):
        with cluster_recovery._RUN_LOCK:
            for k in keys:
                if k in cluster_recovery._RUNS:
                    return False
            entry = {
                'owner': owner,
                'profile_id': profile_id,
                'progress_id': progress_id,
                'event': event,
                'kind': OPERATION,
            }
            for k in keys:
                cluster_recovery._RUNS[k] = entry
                acquired_keys.append(k)
        return True

    if not _acquire_keys([_run_key(workspace, profile_id)]):
        msg = 'A remote action is already running on this node. Nothing was run.'
        lead_audit.outcome([], 'refused', outcome='busy', message=msg,
                           target={'action': action, 'profile_id': profile_id})
        return _refused_result(action, profile_id, None, None, msg, 'busy', lead_audit.id, progress_id)

    try:
        ctx = _resolve_target(store, connection, profile_id)
        _require_topology(ctx, ACTIONS[action]['label'])
        effective_safety, decision, typed_guard = _rolling_policy_decision(store, connection, ctx)
        lead_audit.connection = dict(ctx['route'])
        lead_audit.safety = effective_safety
        lead_audit.policy = decision

        if typed_guard is not None and (not isinstance(typed, str) or typed != typed_guard):
            raise RemoteActionRefusal(
                'Type the topology name "%s" exactly before running rolling restart. Nothing was run.' % typed_guard,
                code='typed_guard',
            )

        # Lock topology and every member before network preflight so no concurrent action can interleave.
        ordered_members = _resolve_rolling_order(ctx, opts.get('order'))
        extra_keys = [_topology_run_key(workspace, ctx['group_name'])] + [
            _run_key(workspace, m['id']) for m in ordered_members if m['id'] != profile_id
        ]
        if not _acquire_keys(extra_keys):
            raise RemoteActionRefusal(
                'A remote action is already running on this topology or one of its members. Nothing was run.',
                code='busy',
            )

        # Step 2: full preflight across all members + non-consuming review-token verification.
        pre = _preflight_galera_rolling_restart(workspace, connection, profile_id, opts,
                                                cancel_event=event, check_read_cancel=False)
        all_secrets = list(pre['collected_secrets'])
        remaining_plan_nodes = list(pre['nodes'])

        gcomm_keys = []
        for n in pre['nodes']:
            if n['member_uuid'] and galera_recovery._uuid(n['member_uuid']):
                gk = cluster_recovery._run_key(workspace, {'node': n['profile_id'], 'last_proved_gcomm_uuid': n['member_uuid']})
                if gk not in acquired_keys:
                    gcomm_keys.append(gk)
        rolling_cluster_uuid = galera_recovery._uuid(pre['cluster_uuid'])
        cluster_key = remote_actions._cluster_run_key(workspace, galera_cluster_uuid=rolling_cluster_uuid)
        if cluster_key is not None and cluster_key not in acquired_keys:
            gcomm_keys.append(cluster_key)
        if gcomm_keys and not _acquire_keys(gcomm_keys):
            raise RemoteActionRefusal(
                'A host command is already running on one of the Galera members. Nothing was run.',
                code='busy',
            )

        try:
            consume = ui._review_tokens(workspace).consumer(review_token, OPERATION, pre['identity'], pre['details'])
        except ValueError as exc:
            raise RemoteActionRefusal(str(exc), code='review') from None

        for n in pre['nodes']:
            if n['ssh_secret'] and any(n['ssh_secret'] in part for part in n['argv']):
                raise RemoteActionRefusal('A saved secret cannot be part of a host command. Nothing was run.', code='secret_in_argv')
        if event.is_set():
            raise RemoteActionRefusal('Cancelled before SSH started. Nothing was run.', code='cancelled')

        node_count = len(pre['nodes'])
        total_timeout = sum(_ssh_timeout_seconds(n['service']) for n in pre['nodes'])
        progress = ui._action_progress(workspace).start(progress_id, node_count, timeout=total_timeout)
        if progress is None:
            raise RemoteActionRefusal(
                'This action progress ID was already used. Review again; nothing was run.',
                code='progress_reused',
            )
        progress.cancel = event
        step_states = ['not_sent'] * node_count
        progress.set('checking', step_states)

        run_host = cluster_recovery._transport_function(
            galera_host, 'run', ('host_key_alias', 'on_spawn', 'remote_action'))
        token_consumed = False
        last_audit_id = None

        def _finish_partial(status, outcome, message, audit_id, stop_index, stop_reason_for_rest):
            steps = list(completed_steps)
            for rem in pre['nodes'][stop_index:]:
                steps.append(_not_sent_step(rem['profile_id'], rem['unit'], rem['command'], stop_reason_for_rest))
            prog_status = 'unknown' if status == 'unknown' else ('refused' if status == 'refused' else 'partial')
            progress.set('finished', step_states, prog_status)
            return {
                'schema': RESULT_SCHEMA,
                'action': action,
                'status': status,
                'outcome': outcome,
                'message': message,
                'audit_id': audit_id,
                'progress_id': progress_id,
                'steps': steps,
                'after_report': None,
            }

        for idx, planned_node in enumerate(pre['nodes']):
            active_spawned = False
            active_ssh_finished = False
            active_command = planned_node['command']
            progress.set('checking', step_states)

            # Build per-node audit trail (each host command gets its own cross-process host_claim).
            node_audit = dbops.AuditTrail(
                store, OPERATION, 'ui',
                connection=dict(
                    planned_node['route'],
                    ssh_host=planned_node['ssh']['host'],
                    ssh_user=planned_node['ssh'].get('user'),
                    ssh_port=planned_node['ssh'].get('port'),
                ),
                safety=effective_safety,
                policy=decision,
                password=planned_node['ssh_secret'],
            )
            node_audit.server('galera', planned_node['sql_version'])
            active_audit = node_audit

            # For step i >= 1, re-run preflight, quorum and drift checks before touching node i.
            if idx > 0:
                if event.is_set():
                    msg = 'Rolling restart cancelled before %s.' % planned_node['profile_name']
                    node_audit.outcome([], 'refused', outcome='cancelled', message=msg,
                                       target={'action': action, 'profile_id': planned_node['profile_id'], 'unit': planned_node['unit']})
                    last_audit_id = node_audit.id
                    return _finish_partial('partial', 'cancelled', msg, last_audit_id, idx, msg)
                try:
                    node, _cur_ctx, _cur_safety, _cur_size, fresh_secrets = _recheck_rolling_step(
                        workspace, connection, pre, idx, event)
                    all_secrets = fresh_secrets
                except RemoteActionRefusal as exc:
                    msg = _redact_text(str(exc), *all_secrets)
                    node_audit.outcome([], 'refused', outcome=exc.code, message=msg,
                                       target={'action': action, 'profile_id': planned_node['profile_id'], 'unit': planned_node['unit']})
                    last_audit_id = node_audit.id
                    return _finish_partial('partial', exc.code, msg, last_audit_id, idx, msg)
            else:
                node = planned_node

            audit_target = {
                'action': action,
                'profile_id': node['profile_id'],
                'unit': node['unit'],
                'ssh_id': node['ssh']['id'],
                'host_key_fingerprint': node['trust']['fingerprint'],
                'remote_access_revision': node['link']['revision'],
                'spawned_at': None,
                'cluster_kind': 'galera',
                'member_uuid': node['member_uuid'],
                'step_index': idx,
                'step_total': node_count,
            }
            audit_verified = {
                'proof': node['proof_facts'],
                'sudo': {
                    'status': node['sudo']['status'],
                    'verb': 'restart',
                    'matched_command': node['sudo_matched'],
                },
                'quorum_before': pre['cluster_impact'],
            }
            preparation_started = time.monotonic()
            try:
                _claim_attempt(
                    node_audit, node['profile_id'], node['ssh']['id'], node['unit'], workspace,
                    node['command'], audit_target, audit_verified, gcomm_uuid=node['member_uuid'],
                    galera_cluster_uuid=rolling_cluster_uuid,
                )
            except RemoteActionRefusal as exc:
                msg = _redact_text(str(exc), *all_secrets)
                node_audit.outcome([], 'refused', outcome=exc.code, message=msg,
                                   target={'action': action, 'profile_id': node['profile_id'], 'unit': node['unit']})
                last_audit_id = node_audit.id
                if idx == 0:
                    return _finish_partial('refused', exc.code, msg, last_audit_id, 0, msg)
                return _finish_partial('partial', exc.code, msg, last_audit_id, idx, msg)
            last_audit_id = node_audit.id

            def _make_final_check(n, prep_start, step_idx):
                def final_check():
                    latest_ctx = _recheck_consent(store, connection, profile_id, ctx)
                    latest_eff, _d, _t = _rolling_policy_decision(store, connection, latest_ctx)
                    if latest_eff['type'] != effective_safety['type'] or latest_eff['read_only']:
                        raise RemoteActionRefusal('The topology write policy changed before spawn. Nothing was run.', code='policy_changed')
                    if step_idx == 0:
                        for pn in pre['nodes']:
                            if remote_service._link_core(store.remote_access_effective(pn['profile_id'])) != pn['link_core']:
                                raise RemoteActionRefusal('Remote management changed before spawn. Nothing was run.', code='link_changed')
                            pn_gnode = store.galera_node_effective(pn['profile_id'])
                            pn_gnode_rev = pn_gnode.get('revision') if isinstance(pn_gnode, dict) else None
                            if pn_gnode_rev != pn['binding'].get('galera_node_revision'):
                                raise RemoteActionRefusal('Galera node configuration changed before spawn. Review again; nothing was run.', code='galera_node_changed')
                    latest_link = store.remote_access_effective(n['profile_id'])
                    if remote_service._link_core(latest_link) != n['link_core']:
                        raise RemoteActionRefusal('Remote management changed before spawn. Nothing was run.', code='link_changed')
                    latest_gnode = store.galera_node_effective(n['profile_id'])
                    latest_gnode_rev = latest_gnode.get('revision') if isinstance(latest_gnode, dict) else None
                    if latest_gnode_rev != n['binding'].get('galera_node_revision'):
                        raise RemoteActionRefusal('Galera node configuration changed before spawn. Review again; nothing was run.', code='galera_node_changed')
                    try:
                        latest_ssh = ssh_connections.get(store, n['ssh']['id'])
                    except ValueError:
                        raise RemoteActionRefusal('The SSH connection was removed before spawn. Nothing was run.', code='ssh_missing') from None
                    if cluster_recovery._hash(latest_ssh) != n['binding']['ssh_record_hash']:
                        raise RemoteActionRefusal('The SSH connection changed before spawn. Nothing was run.', code='ssh_changed')
                    try:
                        latest_trust = cluster_recovery._host_keys(latest_ssh)
                    except ValueError as exc:
                        raise RemoteActionRefusal(str(exc), code='host_key_unknown') from None
                    if latest_trust != n['trust']:
                        raise RemoteActionRefusal('The SSH trusted-key file changed before spawn. Nothing was run.', code='host_key_changed')
                    try:
                        latest_transport = cluster_recovery._transport_trust(latest_ssh, latest_trust, n['argv'])
                    except ValueError as exc:
                        raise RemoteActionRefusal(str(exc), code='transport_untrusted') from None
                    if latest_transport != n['transport']:
                        raise RemoteActionRefusal('The effective SSH configuration changed before spawn. Nothing was run.', code='transport_changed')
                    if time.monotonic() - prep_start > cluster_recovery.PRE_SPAWN_TIMEOUT:
                        raise RemoteActionRefusal('Host-command preparation timed out. Nothing was run.', code='timeout')
                return final_check

            step_final_check = _make_final_check(node, preparation_started, idx)
            try:
                step_final_check()
                if event.is_set():
                    raise RemoteActionRefusal('Cancelled before SSH started. Nothing was run.', code='cancelled')
            except RemoteActionRefusal as exc:
                msg = _redact_text(str(exc), *all_secrets)
                node_audit.complete_unsent('refused', [node['command']], outcome=exc.code, message=msg)
                if idx == 0:
                    return _finish_partial('refused', exc.code, msg, last_audit_id, 0, msg)
                return _finish_partial('partial', exc.code, msg, last_audit_id, idx, msg)

            if not token_consumed:
                consume()
                token_consumed = True

            step_states[idx] = 'sent'
            progress.set('sending', step_states)
            boundary = cluster_recovery._SpawnGuard(event, step_final_check)

            def _make_on_spawn(n_audit):
                def on_spawn():
                    nonlocal active_spawned
                    active_spawned = True
                    _record_spawn(n_audit, OPERATION)
                return on_spawn

            ssh_timeout = _ssh_timeout_seconds(node['service'])
            try:
                ssh_result = run_host(
                    node['argv'], node['ssh'], node['ssh_secret'], ssh_timeout,
                    cancel=boundary, cap=OUTPUT_CAP,
                    host_key_alias=cluster_recovery._host_key_alias(node['ssh']),
                    on_spawn=_make_on_spawn(node_audit),
                    remote_action=True,
                )
            except RemoteActionRefusal as exc:
                if active_spawned:
                    raise
                msg = _redact_text(str(exc), *all_secrets)
                step_states[idx] = 'not_sent'
                node_audit.complete_unsent('refused', [node['command']], outcome=exc.code, message=msg)
                if idx == 0:
                    return _finish_partial('refused', exc.code, msg, last_audit_id, 0, msg)
                return _finish_partial('partial', exc.code, msg, last_audit_id, idx, msg)

            if not active_spawned:
                was_cancelled = event.is_set()
                outcome = 'cancelled' if was_cancelled else 'refused'
                msg = ('Cancelled before SSH started. Nothing was run.' if was_cancelled
                       else _redact_text(ssh_result.get('reason') or 'SSH did not start. Nothing was run.', *all_secrets))
                step_states[idx] = 'not_sent'
                node_audit.complete_unsent('refused', [node['command']], outcome=outcome, message=msg)
                if idx == 0:
                    return _finish_partial('refused', outcome, msg, last_audit_id, 0, msg)
                return _finish_partial('partial', outcome, msg, last_audit_id, idx, msg)

            raw_truncated = bool(ssh_result.get('truncated'))
            ssh_outcome = ssh_result.get('outcome') if ssh_result.get('outcome') in ('ok', 'error', 'unknown') else 'unknown'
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
            active_ssh_finished = ssh_outcome != 'unknown'

            if ssh_outcome == 'unknown':
                msg = clean_reason or ('The SSH command outcome on %s is unknown. It may have run.' % node['profile_name'])
                after = {
                    'exit_code': exit_code, 'output_sha256': output_sha256,
                    'output_preview': output_preview, 'verification': None,
                }
                if _run_quitting(acquired_keys):
                    # C2: the step's claim stays pending after a quit.
                    msg = QUIT_PENDING_MESSAGE
                else:
                    node_audit.complete('unknown', outcome='unknown', message=msg, after=after)
                step_states[idx] = 'unknown'
                completed_steps.append({
                    'profile_id': node['profile_id'], 'unit': node['unit'], 'command': node['command'],
                    'exit_code': exit_code, 'outcome': 'unknown',
                    'output': capped_output, 'truncated': truncated,
                    'reason': clean_reason, 'verification': None,
                })
                return _finish_partial(
                    'unknown', 'unknown', msg, last_audit_id, idx + 1,
                    'Stopped because %s had an unknown outcome.' % node['profile_name'],
                )

            if ssh_outcome == 'error' or exit_code != 0:
                msg = clean_reason or ('The host command on %s exited with status %s.' % (node['profile_name'], exit_code))
                after = {
                    'exit_code': exit_code, 'output_sha256': output_sha256,
                    'output_preview': output_preview, 'verification': None,
                }
                node_audit.complete('error', outcome='error', message=msg, after=after)
                step_states[idx] = 'failed'
                completed_steps.append({
                    'profile_id': node['profile_id'], 'unit': node['unit'], 'command': node['command'],
                    'exit_code': exit_code, 'outcome': 'error',
                    'output': capped_output, 'truncated': truncated,
                    'reason': clean_reason, 'verification': None,
                })
                return _finish_partial(
                    'partial', 'error', msg, last_audit_id, idx + 1,
                    'Stopped because %s failed.' % node['profile_name'],
                )

            # Command exited 0: wait for Primary + Synced + re-proved before advancing.
            step_states[idx] = 'done'
            progress.set('reading', step_states)
            verify_ctx = {
                'action': action,
                'verify_unit': node['verify_unit'],
                'normal_unit': node['unit'],
                'ssh': node['ssh'],
                'ssh_secret': node['ssh_secret'],
                'db_password': node['db_password'],
                'session_password': node['session_password'],
                'all_secrets': all_secrets,
                'service': node['service'],
                'cluster_kind': 'galera',
                'cluster_impact': pre['cluster_impact'],
                'expected_galera_uuid': pre['cluster_uuid'],
                'expected_min_cluster_size': pre['cluster_size'],
                'require_pid_change': True,
                'verify_timeout': VERIFY_GALERA_TIMEOUT_S,
                'profile': node['profile'],
                'route': node['route'],
                'link': node['link'],
                'link_core': node['link_core'],
                'ssh_record_hash': node['binding']['ssh_record_hash'],
                'trust': node['trust'],
            }
            verification, _proved = _verify_cluster_node(workspace, verify_ctx, event)
            after = {
                'exit_code': exit_code, 'output_sha256': output_sha256,
                'output_preview': output_preview, 'verification': verification,
            }
            step_record = {
                'profile_id': node['profile_id'], 'unit': node['unit'], 'command': node['command'],
                'exit_code': exit_code, 'outcome': 'ok',
                'output': capped_output, 'truncated': truncated,
                'reason': clean_reason, 'verification': verification,
            }
            completed_steps.append(step_record)
            vstate = verification.get('state')
            if vstate != 'verified':
                msg = verification.get('detail') or (
                    'Stopped rolling restart because %s did not return to Primary Synced.' % node['profile_name']
                )
                node_audit.complete('ok', outcome=vstate or 'timeout', message=msg, after=after)
                if idx + 1 >= node_count and vstate in ('cancelled', 'joining'):
                    progress.set('finished', step_states, 'done')
                    return {
                        'schema': RESULT_SCHEMA,
                        'action': action,
                        'status': 'done',
                        'outcome': 'ok',
                        'message': msg,
                        'audit_id': last_audit_id,
                        'progress_id': progress_id,
                        'steps': completed_steps,
                        'after_report': None,
                    }
                if vstate != 'cancelled':
                    step_states[idx] = 'failed'
                return _finish_partial(
                    'partial', vstate or 'timeout', msg, last_audit_id, idx + 1,
                    'Stopped because %s did not verify Primary Synced (%s).' % (node['profile_name'], vstate or 'timeout'),
                )
            node_audit.complete('ok', outcome='ok', message=verification.get('detail') or 'Restarted and Synced.', after=after)
            verified_after_ctxs[node['profile_id']] = {
                'ctx': {'profile': node['profile'], 'route': node['route'], 'safety': effective_safety},
                'session_password': node['session_password'],
                'link_core': verify_ctx.get('verified_link_core') or node['link_core'],
                'ssh': node['ssh'],
                'ssh_record_hash': node['binding']['ssh_record_hash'],
                'trust': node['trust'],
            }
            active_spawned = False

        # All nodes restarted and verified Primary + Synced.
        req_node = next((n for n in pre['nodes'] if n['profile_id'] == profile_id), pre['lead'])
        after_ctx = verified_after_ctxs.get(req_node['profile_id']) or {
            'ctx': {'profile': req_node['profile'], 'route': req_node['route'], 'safety': effective_safety},
            'session_password': req_node['session_password'],
            'link_core': req_node['link_core'],
            'ssh': req_node['ssh'],
            'ssh_record_hash': req_node['binding']['ssh_record_hash'],
            'trust': req_node['trust'],
        }
        after_report = _read_after_report(workspace, after_ctx)
        msg = 'Rolling restart completed across all %d Galera members.' % node_count
        progress.set('finished', step_states, 'done')
        return {
            'schema': RESULT_SCHEMA,
            'action': action,
            'status': 'done',
            'outcome': 'ok',
            'message': msg,
            'audit_id': last_audit_id,
            'progress_id': progress_id,
            'steps': completed_steps,
            'after_report': after_report,
        }

    except BaseException as exc:
        clean_err = _redact_text(str(exc), *all_secrets)
        if active_spawned:
            msg = 'The host command outcome is unknown. It may have run. ' + clean_err
            if not active_ssh_finished and _run_quitting(acquired_keys):
                msg = QUIT_PENDING_MESSAGE
            else:
                active_audit.complete('unknown', outcome='unknown', message=msg)
            if progress is not None:
                try:
                    progress.set('finished', ['unknown' if s == 'sent' else s for s in step_states], 'unknown')
                except Exception:
                    pass
            if isinstance(exc, Exception):
                raise cluster_recovery.RunOutcomeUnknown(msg, audit_id=active_audit.id, progress_id=progress_id) from None
            raise
        outcome = getattr(exc, 'code', None) if isinstance(exc, RemoteActionRefusal) else 'refused'
        if active_audit.pending:
            active_audit.complete_unsent('refused', [active_command] if active_command else [], outcome=outcome, message=clean_err)
        elif not active_audit.finished:
            active_audit.outcome([], 'refused', outcome=outcome, message=clean_err,
                                 target={'action': action, 'profile_id': profile_id})
        if progress is not None:
            try:
                progress.fail()
            except Exception:
                pass
        if isinstance(exc, Exception):
            if completed_steps:
                steps = list(completed_steps)
                for rem in remaining_plan_nodes[len(completed_steps):]:
                    steps.append(_not_sent_step(rem['profile_id'], rem['unit'], rem['command'], clean_err))
                return {
                    'schema': RESULT_SCHEMA,
                    'action': action,
                    'status': 'partial',
                    'outcome': outcome,
                    'message': clean_err,
                    'audit_id': active_audit.id,
                    'progress_id': progress_id,
                    'steps': steps,
                    'after_report': None,
                }
            return _refused_result(action, profile_id, None, None, clean_err, outcome, active_audit.id, progress_id)
        raise
    finally:
        with cluster_recovery._RUN_LOCK:
            for k in acquired_keys:
                cluster_recovery._RUNS.pop(k, None)


@request_secrets.scoped
def run(payload, workspace):
    """Execute one reviewed Phase 3 cluster action with spawn-guard re-checks, audit and verification."""
    _check_workspace(workspace)
    _check_fields(payload, RUN_FIELDS)
    connection = _check_connection_dict(payload['connection'])
    profile_id = _check_profile_id(payload['profile_id'])
    action = payload['action']
    _check_cluster_action(action)
    opts = _check_cluster_options(payload['options'], action, require_ack=False)

    review_token = payload['review_token']
    if not isinstance(review_token, str):
        raise RemoteActionRefusal('Send the review_token string from plan.', code='invalid_request')
    typed = payload['typed']
    if typed is not None and (not isinstance(typed, str) or len(typed) > 512):
        raise RemoteActionRefusal('typed must be a string or null.', code='invalid_request')
    progress_id = payload['progress_id']
    if not isinstance(progress_id, str) or not reviewed_writes._PROGRESS_ID.fullmatch(progress_id):
        raise RemoteActionRefusal('Send a valid progress_id.', code='invalid_request')

    if action == 'galera_rolling_restart':
        return _run_galera_rolling_restart(
            payload, workspace, connection, profile_id, opts, review_token, typed, progress_id)
    return _run_single_cluster_action(
        payload, workspace, connection, profile_id, action, opts, review_token, typed, progress_id)


def cancel(payload, workspace):
    """Cancel an in-flight Phase 3 cluster action, enforcing endpoint/topology ownership."""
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
        if active is None or active.get('kind') != OPERATION:
            return {'cancelled': False}
        if active.get('progress_id') != progress_id or active.get('owner') != caller_owner:
            raise RemoteActionRefusal(
                'This cluster action belongs to another connection or request.',
                code='not_owner',
            )
        active['event'].set()
    return {'cancelled': True}


def acknowledge(payload, workspace):
    """Resolve abandoned pending host-command audits for cluster actions via remote_actions.acknowledge."""
    return remote_actions.acknowledge(payload, workspace)
