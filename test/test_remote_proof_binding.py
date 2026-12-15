"""Proof binding, trust snapshots, and verification-guard tests (RMBR-B F1, F2, F3, F7)."""
import base64
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from myflames import (
    cluster_recovery,
    connector,
    galera_host,
    remote_actions,
    remote_service,
    sftp,
    ssh_connections,
    ui,
)
from myflames.connector import ConnectorError
from myflames.workspace_store import ENDPOINT_FIELDS, WorkspaceStore, _endpoint_fingerprint


def _fake_ssh_pubkey_line(host, seed=b'proof-key-1'):
    key_type = b'ssh-ed25519'
    raw_key = hashlib.sha256(seed).digest()
    blob = struct.pack('>I', len(key_type)) + key_type + struct.pack('>I', len(raw_key)) + raw_key
    b64 = base64.b64encode(blob).decode('ascii')
    fp = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode('ascii').rstrip('=')
    return '%s ssh-ed25519 %s\n' % (host, b64), fp


def _show_block(unit='mysql.service', load='loaded', active='active', sub='running',
                pid=104, started='@1700000000', frag='/usr/lib/systemd/system/mysql.service',
                tstop='90s', tstart='90s', restarts=0):
    return (
        'Id=%s\nLoadState=%s\nActiveState=%s\nSubState=%s\nMainPID=%d\n'
        'ExecMainStartTimestamp=%s\nFragmentPath=%s\nNRestarts=%d\n'
        'TimeoutStopUSec=%s\nTimeoutStartUSec=%s\n'
        % (unit, load, active, sub, pid, started, frag, restarts, tstop, tstart)
    )


def _sudo_1915(verb, unit='mysql.service', path='/usr/bin/systemctl', runas='root'):
    cmd = '%s %s %s' % (path, verb, unit)
    return (
        'Sudoers entry: /etc/sudoers.d/ops\n'
        '    RunAsUsers: %s\n'
        '    Options: !authenticate\n'
        '    Commands:\n'
        '\t%s\n'
        '    Matched: %s\n'
        % (runas, cmd, cmd)
    )


def _ssh_g_output(host='db1.example', port=22, user='ops', known_hosts='/tmp/kh',
                  global_kh='/dev/null', extra=None):
    lines = [
        'hostkeyalias %s' % (host if port == 22 else '[%s]:%d' % (host, port)),
        'hostname %s' % host,
        'port %d' % port,
        'user %s' % user,
        'stricthostkeychecking yes',
        'updatehostkeys no',
        'permitlocalcommand no',
        'controlmaster no',
        'requesttty no',
        'proxycommand none',
        'proxyjump none',
        'knownhostscommand none',
        'remotecommand none',
        'canonicalizehostname no',
        'verifyhostkeydns no',
        'checkhostip no',
        'nohostauthenticationforlocalhost no',
        'nohostauthenticationforproxycommand no',
        'userknownhostsfile %s' % known_hosts,
        'globalknownhostsfile %s' % global_kh,
    ]
    if extra:
        overrides = dict(extra)
        out = []
        for line in lines:
            k = line.partition(' ')[0]
            if k in overrides:
                out.append('%s %s' % (k, overrides.pop(k)))
            else:
                out.append(line)
        for k, v in overrides.items():
            out.append('%s %s' % (k, v))
        lines = out
    return ('\n'.join(lines) + '\n').encode('utf-8')


class _FakeSqlConn:
    def __init__(self, owner, options):
        self.owner = owner
        self.options = dict(options)

    def __enter__(self):
        guard = getattr(self, '_login_guard', None)
        if guard is not None:
            guard()
        return self

    def __exit__(self, *unused):
        return False

    def query_rows(self, sql):
        guard = getattr(self, '_login_guard', None)
        if guard is not None:
            guard()
        if self.owner.sql_hook is not None:
            self.owner.sql_hook(sql)
        if self.owner.sql_down:
            raise ConnectorError("ERROR 2003 (HY000): Can't connect to MySQL server")
        if sql == remote_actions.SQL_PING:
            return [['1']]
        if sql == remote_service.SQL_IDENTITY:
            return list(self.owner.sql_identity)
        if sql == remote_service.SQL_UPTIME:
            return list(self.owner.sql_uptime)
        if sql == remote_service.SQL_MAIN_PID:
            return list(self.owner.sql_main_pid)
        if sql == remote_actions.SQL_GALERA_VARS:
            return list(self.owner.sql_galera_vars)
        if sql == remote_actions.SQL_GALERA_STATUS:
            return list(self.owner.sql_galera_status)
        if sql in (remote_actions.SQL_GR_VARS_FALLBACK, remote_actions.SQL_GR_MEMBERS):
            return []
        if sql == remote_actions.SQL_GR_VARS:
            raise ConnectorError("ERROR 1193 (HY000): Unknown system variable 'group_replication_start_on_boot'")
        raise AssertionError('Unexpected SQL: ' + sql)


class _FakeSftpSession:
    def __init__(self, owner, kwargs):
        self.owner = owner
        self.kwargs = dict(kwargs)

    def __enter__(self):
        if self.kwargs.get('before_login'):
            self.kwargs['before_login']()
        return self

    def __exit__(self, *unused):
        return False

    def read_small(self, path, limit=65536):
        if self.owner.sftp_read_hook is not None:
            self.owner.sftp_read_hook(path)
        if path in self.owner.sftp_files:
            return self.owner.sftp_files[path]
        raise sftp.SftpError('No such file', reason='missing')


class RemoteProofBindingTests(unittest.TestCase):
    """Targeted regression tests for RMBR-B F1, F2, F3 and F7."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='myflames-rmfb1-')
        self.addCleanup(self.temp.cleanup)
        env = mock.patch.dict(os.environ, HOME=self.temp.name, USERPROFILE=self.temp.name,
                              MYFLAMES_SECRET_BACKEND='vault')
        env.start()
        self.addCleanup(env.stop)
        self.store = WorkspaceStore(Path(self.temp.name) / 'private' / 'workspace.sqlite3')
        self.workspace = types.SimpleNamespace(
            store=self.store,
            origin='http://127.0.0.1:12345',
            token='rmfb1-token',
            cookie_name='session',
            session_secret='rmfb1-session',
        )
        self.profile = self.store.save('profile', {
            'name': 'db1-prod', 'host': 'db1.example', 'port': 3306, 'user': 'ops', 'type': 'production',
        }, 'p1', password='db-secret-value-42', remember=True)
        saved_ssh = ssh_connections.save(self.store, {
            'connection': {'name': 'DB1 SSH', 'host': 'db1.example', 'port': 22, 'user': 'ops', 'auth': 'password'},
            'secret': 'ssh-secret-value-99',
        })['connection']
        self.ssh = ssh_connections.get(self.store, saved_ssh['id'])
        self.kh_path = Path(self.ssh['_known_hosts'])
        self.kh_path.parent.mkdir(parents=True, exist_ok=True)
        self.kh_line, self.host_fp = _fake_ssh_pubkey_line('db1.example', seed=b'host-a')
        self.kh_path.write_text(self.kh_line, encoding='utf-8')
        os.chmod(self.kh_path, 0o600)
        self.link = self.store.remote_access_save('p1', {'ssh_connection_id': self.ssh['id'], 'unit': 'mysql.service'})

        self.sql_down = False
        self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000100', '8.4.7']]
        self.sql_uptime = [['Uptime', '100']]
        self.sql_main_pid = [['104']]
        self.sql_galera_vars = []
        self.sql_galera_status = []
        self.sftp_files = {'/etc/hostname': b'db1\n', '/run/mysqld/mysqld.pid': b'104\n'}
        self.show_text = _show_block(pid=104, started='@1700000000')
        self.ssh_g_extra = None
        self.keygen_override = None
        self.write_cmds = []
        self.write_handler = None
        self.ro_hook = None
        self.sql_hook = None
        self.sftp_read_hook = None

        self.patchers = [
            mock.patch.object(remote_actions, 'VERIFY_POLL_S', 0.01),
            mock.patch.object(remote_actions, 'VERIFY_TIMEOUT_S', 0.25),
            mock.patch.object(remote_actions, 'VERIFY_GALERA_TIMEOUT_S', 0.25),
            mock.patch.object(connector, 'MySQLConnection', side_effect=lambda **opts: _FakeSqlConn(self, opts)),
            mock.patch.object(sftp, 'SftpSession', side_effect=lambda **kw: _FakeSftpSession(self, kw)),
            mock.patch.object(sftp, 'find_ssh', return_value='/usr/bin/ssh'),
            mock.patch.object(sftp, 'session_overrides_ok', return_value=(True, None)),
            mock.patch.object(sftp, 'ssh_options', side_effect=self._fake_ssh_options),
            mock.patch.object(connector, '_run_bounded', side_effect=self._fake_local_ssh_tool),
            mock.patch.object(galera_host, 'run', side_effect=self._fake_host_run),
        ]
        for p in self.patchers:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self._clear_runs)

    def _clear_runs(self):
        with cluster_recovery._RUN_LOCK:
            cluster_recovery._RUNS.clear()

    def _conn_dict(self, profile=None):
        prof = profile or self.profile
        out = {k: prof[k] for k in ENDPOINT_FIELDS if k in prof}
        out['profile_id'] = prof['id']
        return out

    def _plan(self, action='service_restart'):
        return remote_actions.plan({
            'connection': self._conn_dict(),
            'profile_id': 'p1',
            'action': action,
            'options': {},
        }, self.workspace)

    def _run(self, planned, typed='db1-prod'):
        return remote_actions.run({
            'connection': self._conn_dict(),
            'profile_id': 'p1',
            'action': planned['action'],
            'options': {},
            'review_token': planned['review_token'],
            'typed': typed,
            'progress_id': planned['progress_id'],
        }, self.workspace)

    def _fake_ssh_options(self, record, has_secret=False, binary=None, host_key_alias=None, pin_known_hosts=False):
        opts = ['-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=%s' % record['_known_hosts']]
        if pin_known_hosts:
            opts += ['-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'HostKeyAlias=%s' % host_key_alias]
        return opts

    def _fake_local_ssh_tool(self, argv, timeout, **kwargs):
        exe = os.path.basename(argv[0])
        if exe == 'ssh':
            pinned = '-o' in argv and 'GlobalKnownHostsFile=/dev/null' in argv
            out = _ssh_g_output(
                host=self.ssh['host'], port=self.ssh.get('port') or 22, user=self.ssh['user'],
                known_hosts=str(self.kh_path), global_kh='/dev/null' if pinned else '/dev/null',
                extra=self.ssh_g_extra,
            )
            return subprocess.CompletedProcess(argv, 0, out, b'')
        if exe == 'ssh-keygen':
            if self.keygen_override is not None:
                return subprocess.CompletedProcess(argv, 0, self.keygen_override, b'')
            return subprocess.CompletedProcess(argv, 0, self.kh_path.read_bytes(), b'')
        raise AssertionError('Unexpected local tool: %r' % (argv,))

    def _fake_host_run(self, argv, record, secret, timeout_s, cancel=None, cap=1 << 20,
                       host_key_alias=None, on_spawn=None, read_only=False, before_login=None,
                       remote_action=False):
        galera_host._command(argv, read_only=read_only, remote_action=remote_action)
        if read_only:
            if before_login:
                before_login()
            if self.ro_hook is not None:
                self.ro_hook(argv)
            if argv[0] == 'systemctl':
                return {'exit_code': 0, 'output': self.show_text, 'truncated': False, 'outcome': 'ok', 'reason': None}
            if argv[:6] == ['sudo', '-n', '-l', '-l', '--', 'systemctl']:
                return {'exit_code': 0, 'output': _sudo_1915(argv[6], argv[7]),
                        'truncated': False, 'outcome': 'ok', 'reason': None}
            raise AssertionError('Unexpected read-only command: %r' % (argv,))

        if cancel is not None and cancel.is_set():
            return {'exit_code': None, 'output': '', 'truncated': False, 'outcome': 'error',
                    'reason': 'Cancelled before SSH started; nothing was run.'}
        if cancel is not None and cancel.is_set():
            return {'exit_code': None, 'output': '', 'truncated': False, 'outcome': 'error',
                    'reason': 'Cancelled before SSH started; nothing was run.'}
        self.write_cmds.append(list(argv))
        if self.write_handler is not None:
            return self.write_handler(argv, record, secret, timeout_s, cancel=cancel, on_spawn=on_spawn)
        if on_spawn is not None:
            on_spawn()
        if argv[4] == 'restart':
            self.show_text = _show_block(pid=208, started='@1700000200')
            self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000210', '8.4.7']]
            self.sql_uptime = [['Uptime', '10']]
            self.sql_main_pid = [['208']]
            self.sftp_files['/run/mysqld/mysqld.pid'] = b'208\n'
        return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

    def test_f1_cancel_during_read_sql_state_after_exit_zero(self):
        planned = self._plan('service_restart')

        def trigger_cancel_on_ping(sql):
            if sql == remote_actions.SQL_PING:
                remote_actions.cancel({
                    'connection': self._conn_dict(),
                    'profile_id': 'p1',
                    'progress_id': planned['progress_id'],
                }, self.workspace)

        def post_restart_hook(argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            on_spawn()
            self.show_text = _show_block(pid=208, started='@1700000200')
            self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000210', '8.4.7']]
            self.sql_uptime = [['Uptime', '10']]
            self.sql_main_pid = [['208']]
            self.sql_hook = trigger_cancel_on_ping
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_handler = post_restart_hook
        res = self._run(planned)
        self.assertEqual(res['status'], 'done')
        self.assertEqual(res['outcome'], 'ok')
        self.assertEqual(res['steps'][0]['verification']['state'], 'cancelled')
        self.assertIsNone(res['after_report'])
        self.assertEqual(self.store.audit_records()[0]['status'], 'ok')

    def test_f1_endpoint_change_during_read_sql_state_after_exit_zero(self):
        planned = self._plan('service_restart')

        def mutate_endpoint_on_ping(sql):
            if sql == remote_actions.SQL_PING:
                self.store.save('profile', {
                    'name': 'db1-prod', 'host': 'moved.example', 'port': 3306, 'user': 'ops', 'type': 'production',
                }, 'p1', password='db-secret-value-42', remember=True)

        def post_restart_hook(argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            on_spawn()
            self.show_text = _show_block(pid=208, started='@1700000200')
            self.sql_hook = mutate_endpoint_on_ping
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_handler = post_restart_hook
        res = self._run(planned)
        # OPUS N3: a failed verification fails the action (the command exited 0).
        self.assertEqual(res['status'], 'failed')
        self.assertEqual(res['outcome'], 'failed')
        self.assertEqual(res['steps'][0]['verification']['state'], 'failed')
        self.assertIsNone(self.store.remote_access_get('p1')['last_proved'])
        self.assertEqual(self.store.audit_records()[0]['status'], 'ok')

    def test_f1_cancel_and_endpoint_change_during_stop_ping_and_sftp(self):
        # 1. Cancel during service_stop SQL_PING _open_sql must yield state='cancelled', never 'verified'.
        stop_plan = self._plan('service_stop')

        def mutate_stop_ping(sql):
            if sql == remote_actions.SQL_PING:
                remote_actions.cancel({
                    'connection': self._conn_dict(),
                    'profile_id': 'p1',
                    'progress_id': stop_plan['progress_id'],
                }, self.workspace)

        def stop_with_sql_up(argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            on_spawn()
            self.show_text = _show_block(active='inactive', sub='dead', pid=0, started='')
            self.sql_hook = mutate_stop_ping
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_handler = stop_with_sql_up
        stop_res = self._run(stop_plan)
        self.assertEqual(stop_res['steps'][0]['verification']['state'], 'cancelled')

        # 2. Endpoint change during SFTP read in service_restart verification yields state='failed'.
        self.show_text = _show_block(pid=104, started='@1700000000')
        self.sql_hook = None
        self.write_handler = None
        restart_plan = self._plan('service_restart')

        def mutate_endpoint_on_sftp(path):
            if path == '/etc/hostname':
                self.store.save('profile', {
                    'name': 'db1-prod', 'host': 'moved2.example', 'port': 3306, 'user': 'ops', 'type': 'production',
                }, 'p1', password='db-secret-value-42', remember=True)

        def restart_then_mutate_sftp(argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            on_spawn()
            self.show_text = _show_block(pid=208, started='@1700000200')
            self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000210', '8.4.7']]
            self.sql_uptime = [['Uptime', '10']]
            self.sql_main_pid = [['208']]
            self.sftp_files['/run/mysqld/mysqld.pid'] = b'208\n'
            self.sftp_read_hook = mutate_endpoint_on_sftp
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_handler = restart_then_mutate_sftp
        restart_res = self._run(restart_plan)
        self.assertEqual(restart_res['status'], 'failed')
        self.assertEqual(restart_res['steps'][0]['verification']['state'], 'failed')
        self.assertIsNone(self.store.remote_access_get('p1')['last_proved'])

    def test_f2_read_service_known_hosts_drift_never_persists_unproved_key(self):
        alt_line, alt_fp = _fake_ssh_pubkey_line('db1.example', seed=b'host-b-unproved')
        self.assertNotEqual(alt_fp, self.host_fp)

        def tamper_kh_on_sudo(argv):
            if argv[:2] == ['sudo', '-n'] and argv[6] == 'stop':
                self.kh_path.write_text(alt_line, encoding='utf-8')

        self.ro_hook = tamper_kh_on_sudo

        class _Conn:
            def query_rows(self, sql):
                if sql == remote_service.SQL_IDENTITY:
                    return [['/run/mysqld/mysqld.pid', 'db1.example', '1700000100', '8.4.7']]
                if sql == remote_service.SQL_UPTIME:
                    return [['Uptime', '100']]
                return [['104']]

        with self.assertRaises(ValueError):
            remote_service.read_service(self.store, 'p1', _Conn())
        self.assertIsNone(self.store.remote_access_get('p1')['last_proved'])

        # 2. Empty known_hosts at start, then populated mid-read -> raises ValueError, never records Host B.
        self.ro_hook = None
        self.kh_path.write_text('', encoding='utf-8')
        self.ro_hook = tamper_kh_on_sudo
        with self.assertRaises(ValueError):
            remote_service.read_service(self.store, 'p1', _Conn())
        self.assertIsNone(self.store.remote_access_get('p1')['last_proved'])

        # 3. Valid transport at start, then ProxyCommand introduced before record_last_proved -> refuses.
        self.kh_path.write_text(self.kh_line, encoding='utf-8')

        def tamper_ssh_g_on_sudo(argv):
            if argv[:2] == ['sudo', '-n'] and argv[6] == 'stop':
                self.ssh_g_extra = {'proxycommand': 'nc %h %p'}

        self.ro_hook = tamper_ssh_g_on_sudo
        with self.assertRaises(ValueError):
            remote_service.read_service(self.store, 'p1', _Conn())
        self.assertIsNone(self.store.remote_access_get('p1')['last_proved'])
        self.ssh_g_extra = None
        self.ro_hook = None

    def test_f2_read_service_untrusted_transport_proxy_or_ca_never_records_last_proved(self):
        class _Conn:
            def query_rows(self, sql):
                if sql == remote_service.SQL_IDENTITY:
                    return [['/run/mysqld/mysqld.pid', 'db1.example', '1700000100', '8.4.7']]
                if sql == remote_service.SQL_UPTIME:
                    return [['Uptime', '100']]
                return [['104']]

        # 1. ProxyCommand configured in ssh -G -> read_service completes read-only report, never persists last_proved.
        self.ssh_g_extra = {'proxycommand': 'nc %h %p'}
        report = remote_service.read_service(self.store, 'p1', _Conn())
        self.assertEqual(report['state'], 'ready')
        self.assertIsNone(self.store.remote_access_get('p1')['last_proved'])
        self.assertIsNone(report['last_proved'])
        self.ssh_g_extra = None

        # 2. @cert-authority in known_hosts -> read_service never persists last_proved.
        self.keygen_override = b'@cert-authority db1.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA\n'
        report2 = remote_service.read_service(self.store, 'p1', _Conn())
        self.assertEqual(report2['state'], 'ready')
        self.assertIsNone(self.store.remote_access_get('p1')['last_proved'])
        self.keygen_override = None

    def test_f2_read_service_catches_remote_access_conflict(self):
        class _Conn:
            def query_rows(self, sql):
                if sql == remote_service.SQL_IDENTITY:
                    return [['/run/mysqld/mysqld.pid', 'db1.example', '1700000100', '8.4.7']]
                if sql == remote_service.SQL_UPTIME:
                    return [['Uptime', '100']]
                return [['104']]

        orig_record = remote_service.record_last_proved

        def conflict_then_record(store, profile_id, proof_record, expect_revision=None, **kwargs):
            cur = store.remote_access_get(profile_id)
            store.remote_access_save(
                profile_id,
                {'ssh_connection_id': cur['ssh_connection_id'], 'unit': 'mysql.service'},
                expect_revision=cur['revision'],
            )
            return orig_record(store, profile_id, proof_record, expect_revision=expect_revision, **kwargs)

        with mock.patch.object(remote_service, 'record_last_proved', side_effect=conflict_then_record):
            report = remote_service.read_service(self.store, 'p1', _Conn())
        self.assertEqual(report['state'], 'ready')
        self.assertIsNone(report['last_proved'])
        self.assertIsNone(self.store.remote_access_get('p1')['last_proved'])
        self.assertTrue(any('concurrently' in note.lower() for note in report['notes']))

    def test_f2_validate_last_proved_requires_host_key_when_required(self):
        ep_fp = _endpoint_fingerprint(self.profile)
        self.store.remote_access_record_proof('p1', {
            'proved_at': '2026-12-08T10:00:00+00:00',
            'endpoint_fingerprint': ep_fp,
            'ssh_connection_id': self.ssh['id'],
            'unit': 'mysql.service',
            'host_key_fingerprint': self.host_fp,
            'hostname': 'db1',
        }, expect_revision=self.link['revision'])
        saved = self.store.remote_access_get('p1')['last_proved']

        ok_optional, _ = remote_service.validate_last_proved(
            saved, ep_fp, self.ssh['id'], unit='mysql.service', host_key_fingerprint=None,
        )
        self.assertTrue(ok_optional)

        ok_req, reason = remote_service.validate_last_proved(
            saved, ep_fp, self.ssh['id'], unit='mysql.service',
            host_key_fingerprint=None, require_host_key=True,
        )
        self.assertFalse(ok_req)
        self.assertIn('host key', reason.lower())

        # In read_service on a stopped server with empty known_hosts, last_proved.valid must be False.
        self.kh_path.write_text('', encoding='utf-8')
        self.show_text = _show_block(active='inactive', sub='dead', pid=0, started='')
        self.sql_down = True

        class _DownConn:
            def query_rows(self, sql):
                raise ConnectorError("ERROR 2003 (HY000): Can't connect to MySQL server")

        report = remote_service.read_service(self.store, 'p1', _DownConn())
        self.assertIsNotNone(report['last_proved'])
        self.assertFalse(report['last_proved']['valid'])
        by_id = {a['id']: a for a in report['actions']}
        self.assertFalse(by_id['service_start']['enabled'])

    def test_f3_verify_after_ssh_connection_edit_never_records_last_proved(self):
        planned = self._plan('service_restart')

        def edit_ssh_before_record(path):
            if path == '/etc/hostname':
                ssh_connections.save(self.store, {
                    'connection': {
                        'id': self.ssh['id'],
                        'name': 'DB1 SSH',
                        'host': 'attacker.example',
                        'port': 22,
                        'user': 'ops',
                        'auth': 'password',
                    },
                    'secret': 'ssh-secret-value-99',
                })

        def arm_on_spawn(argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            on_spawn()
            self.show_text = _show_block(pid=208, started='@1700000200')
            self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000210', '8.4.7']]
            self.sql_uptime = [['Uptime', '10']]
            self.sql_main_pid = [['208']]
            self.sftp_files['/run/mysqld/mysqld.pid'] = b'208\n'
            self.sftp_read_hook = edit_ssh_before_record
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_handler = arm_on_spawn
        res = self._run(planned)
        self.assertEqual(res['status'], 'failed')
        self.assertEqual(res['steps'][0]['verification']['state'], 'failed')
        self.assertIsNone(res['after_report'])
        self.assertIsNone(self.store.remote_access_get('p1')['last_proved'])

    def test_f3_verify_after_known_hosts_and_link_edit_never_record_last_proved(self):
        # 1. known_hosts edited during verification right before record_last_proved.
        planned = self._plan('service_restart')
        alt_line, _alt_fp = _fake_ssh_pubkey_line('db1.example', seed=b'host-b-verification')

        def edit_kh_before_record(path):
            if path == '/etc/hostname':
                self.kh_path.write_text(alt_line, encoding='utf-8')

        # Test _verify_after directly so we assert _verify_after itself neither calls
        # record_last_proved nor returns verified when known_hosts changes.
        pre = remote_actions._preflight(self.workspace, self._conn_dict(), 'p1', 'service_restart')
        self.show_text = _show_block(pid=208, started='@1700000200')
        self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000210', '8.4.7']]
        self.sql_uptime = [['Uptime', '10']]
        self.sql_main_pid = [['208']]
        self.sftp_files['/run/mysqld/mysqld.pid'] = b'208\n'
        self.sftp_read_hook = edit_kh_before_record
        import threading
        ver, proved = remote_actions._verify_after(self.workspace, pre, threading.Event())
        self.assertEqual(ver['state'], 'failed')
        self.assertIsNone(proved)
        self.assertIsNone(self.store.remote_access_get('p1')['last_proved'])

        # And through run() when _read_after_report does not mask the failed verification.
        self.kh_path.write_text(self.kh_line, encoding='utf-8')
        self.show_text = _show_block(pid=104, started='@1700000000')
        self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000100', '8.4.7']]
        self.sql_uptime = [['Uptime', '100']]
        self.sql_main_pid = [['104']]
        self.sql_galera_vars = []
        self.sql_galera_status = []
        self.sftp_files['/run/mysqld/mysqld.pid'] = b'104\n'
        self.sftp_read_hook = None
        planned = self._plan('service_restart')

        def arm_kh_on_spawn(argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            on_spawn()
            self.show_text = _show_block(pid=208, started='@1700000200')
            self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000210', '8.4.7']]
            self.sql_uptime = [['Uptime', '10']]
            self.sql_main_pid = [['208']]
            self.sftp_files['/run/mysqld/mysqld.pid'] = b'208\n'
            self.sftp_read_hook = edit_kh_before_record
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_handler = arm_kh_on_spawn
        res = self._run(planned)
        self.assertEqual(res['status'], 'failed')
        self.assertEqual(res['steps'][0]['verification']['state'], 'failed')
        self.assertIsNone(res['after_report'])
        self.assertIsNone(self.store.remote_access_get('p1')['last_proved'])

        # 2. remote_access link edited during verification (e.g. unit changed) before record_last_proved.
        self.kh_path.write_text(self.kh_line, encoding='utf-8')
        self.show_text = _show_block(pid=104, started='@1700000000')
        self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000100', '8.4.7']]
        self.sql_uptime = [['Uptime', '100']]
        self.sql_main_pid = [['104']]
        self.sql_galera_vars = []
        self.sql_galera_status = []
        self.sftp_files['/run/mysqld/mysqld.pid'] = b'104\n'
        self.sftp_read_hook = None
        self.write_handler = None
        planned2 = self._plan('service_restart')

        def edit_link_before_record(path):
            if path == '/etc/hostname':
                cur = self.store.remote_access_get('p1')
                self.store.remote_access_save(
                    'p1',
                    {'ssh_connection_id': self.ssh['id'], 'unit': 'mariadb.service'},
                    expect_revision=cur['revision'],
                )

        def arm_link_on_spawn(argv, record, secret, timeout_s, cancel=None, on_spawn=None):
            on_spawn()
            self.show_text = _show_block(pid=208, started='@1700000200')
            self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000210', '8.4.7']]
            self.sql_uptime = [['Uptime', '10']]
            self.sql_main_pid = [['208']]
            self.sftp_files['/run/mysqld/mysqld.pid'] = b'208\n'
            self.sftp_read_hook = edit_link_before_record
            return {'exit_code': 0, 'output': '', 'truncated': False, 'outcome': 'ok', 'reason': None}

        self.write_handler = arm_link_on_spawn
        res2 = self._run(planned2)
        self.assertEqual(res2['status'], 'failed')
        self.assertEqual(res2['steps'][0]['verification']['state'], 'failed')
        self.assertIsNone(res2['after_report'])
        self.assertIsNone(self.store.remote_access_get('p1')['last_proved'])

        # 3. Direct record_last_proved refuses stale host_key_fingerprint if known_hosts already drifted.
        self.kh_path.write_text(alt_line, encoding='utf-8')
        cur = self.store.remote_access_get('p1')
        with self.assertRaises(ValueError):
            remote_service.record_last_proved(self.store, 'p1', {
                'proved_at': '2026-12-08T10:00:00+00:00',
                'endpoint_fingerprint': _endpoint_fingerprint(self.profile),
                'ssh_connection_id': self.ssh['id'],
                'unit': 'mariadb.service',
                'host_key_fingerprint': self.host_fp,
                'hostname': 'db1',
            }, expect_revision=cur['revision'])
        self.assertIsNone(self.store.remote_access_get('p1')['last_proved'])

    def test_f7_spawn_guard_catches_tampering_after_consume(self):
        planned = self._plan('service_restart')
        alt_line, _alt_fp = _fake_ssh_pubkey_line('db1.example', seed=b'spawn-guard-tamper')
        seen_spawn_guard = []

        orig_run_host = self._fake_host_run

        def tamper_inside_spawn_guard(argv, record, secret, timeout_s, **kwargs):
            if not kwargs.get('read_only'):
                cancel = kwargs.get('cancel')
                self.assertIsInstance(cancel, cluster_recovery._SpawnGuard)
                # Mutate known_hosts AFTER tokens.consume() and right before _SpawnGuard.is_set() checks.
                self.kh_path.write_text(alt_line, encoding='utf-8')
                seen_spawn_guard.append(cancel)
            return orig_run_host(argv, record, secret, timeout_s, **kwargs)

        with mock.patch.object(galera_host, 'run', side_effect=tamper_inside_spawn_guard):
            res = self._run(planned)

        self.assertEqual(len(seen_spawn_guard), 1)
        self.assertTrue(seen_spawn_guard[0].failed_before_spawn)
        self.assertEqual(res['status'], 'refused')
        self.assertEqual(res['outcome'], 'host_key_changed')
        self.assertEqual(self.write_cmds, [])
        self.assertEqual(self.store.audit_records()[0]['status'], 'refused')
        # Token was already consumed before _SpawnGuard tripped, so replay cannot succeed.
        replay = ui._review_tokens(self.workspace)
        self.assertIsNone(replay.entries.get(planned['review_token']))

    def test_f3_multi_iteration_galera_poll_keeps_own_proof_revision_and_catches_later_drift(self):
        self.sql_galera_vars = [
            ['wsrep_on', 'ON'],
            ['wsrep_cluster_address', 'gcomm://10.0.0.1,10.0.0.2,10.0.0.3'],
            ['wsrep_provider_options', 'base_dir = /var/lib/mysql/; pc.weight = 1; '],
        ]
        self.sql_galera_status = [
            ['wsrep_cluster_status', 'Primary'],
            ['wsrep_cluster_size', '3'],
            ['wsrep_cluster_weight', '3'],
            ['wsrep_local_state', '4'],
            ['wsrep_ready', 'ON'],
            ['wsrep_cluster_state_uuid', '11111111-1111-1111-1111-111111111111'],
            ['wsrep_gcomm_uuid', '22222222-2222-2222-2222-222222222222'],
        ]
        pre = remote_actions._preflight(self.workspace, self._conn_dict(), 'p1', 'service_restart')
        self.show_text = _show_block(pid=208, started='@1700000200')
        self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000210', '10.11.14-MariaDB']]
        self.sql_uptime = [['Uptime', '10']]
        self.sql_main_pid = [['208']]
        self.sftp_files['/run/mysqld/mysqld.pid'] = b'208\n'

        import threading
        max_polls = 25
        polls = {'count': 0}
        cancel1 = threading.Event()

        def transition_on_second_poll(sql):
            if sql == remote_actions.SQL_PING:
                polls['count'] += 1
                if polls['count'] == 2:
                    self.sql_galera_status[3] = ['wsrep_local_state', '4']
                    self.sql_galera_status[4] = ['wsrep_ready', 'ON']
                elif polls['count'] > max_polls:
                    cancel1.set()

        # End by state, not wall clock; cancel_event caps any regression at max_polls.
        with mock.patch.object(remote_actions, 'VERIFY_TIMEOUT_S', 60), \
                mock.patch.object(remote_actions, 'VERIFY_GALERA_TIMEOUT_S', 60):
            # Start Joining on iteration 1 (records last_proved, bumping revision), then Synced on iteration 2.
            self.sql_galera_status[3] = ['wsrep_local_state', '2']
            self.sql_galera_status[4] = ['wsrep_ready', 'OFF']
            self.sql_hook = transition_on_second_poll
            ver, proved = remote_actions._verify_after(self.workspace, pre, cancel1)
            self.assertEqual(ver['state'], 'verified')
            self.assertIsNotNone(proved)
            self.assertGreaterEqual(polls['count'], 2)
            self.assertGreater(self.store.remote_access_get('p1')['revision'], pre['link']['revision'])

            # If an external remote_access edit happens on iteration 2, poll_guard catches it.
            pre2 = remote_actions._preflight(self.workspace, self._conn_dict(), 'p1', 'service_restart')
            self.show_text = _show_block(pid=309, started='@1700000300')
            self.sql_identity = [['/run/mysqld/mysqld.pid', 'db1.example', '1700000310', '10.11.14-MariaDB']]
            self.sql_main_pid = [['309']]
            self.sftp_files['/run/mysqld/mysqld.pid'] = b'309\n'
            self.sql_galera_status[3] = ['wsrep_local_state', '2']
            self.sql_galera_status[4] = ['wsrep_ready', 'OFF']
            polls2 = {'count': 0}
            cancel2 = threading.Event()

            def external_edit_on_second_poll(sql):
                if sql == remote_actions.SQL_PING:
                    polls2['count'] += 1
                    if polls2['count'] == 2:
                        cur = self.store.remote_access_get('p1')
                        self.store.remote_access_save(
                            'p1',
                            {'ssh_connection_id': self.ssh['id'], 'unit': 'mariadb.service'},
                            expect_revision=cur['revision'],
                        )
                    elif polls2['count'] > max_polls:
                        cancel2.set()

            self.sql_hook = external_edit_on_second_poll
            ver2, _proved2 = remote_actions._verify_after(self.workspace, pre2, cancel2)
            self.assertEqual(ver2['state'], 'failed')
            self.assertGreaterEqual(polls2['count'], 2)
            self.assertIn('changed during verification', ver2['detail'])


if __name__ == '__main__':
    unittest.main()
