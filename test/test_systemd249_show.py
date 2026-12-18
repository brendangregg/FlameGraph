"""systemd 249 compatibility at each service-show read boundary.

SQL/SSH/SFTP are fake transports; argv validation and service proof stay real.
"""
import threading
import types
import unittest
from unittest import mock

from myflames import galera_host, remote_actions, remote_cluster_actions, remote_service, remote_trace
import test_remote_service as service_tests
import test_remote_service_actions as action_tests


TEXT_TIME = 'Tue 2023-11-14 22:13:20 UTC'
ISO_TIME = '2023-11-14T22:13:20+00:00'


def reply(code=1, output='Invalid value: unix.\n', **extra):
    return dict(exit_code=code, output=output, outcome='ok' if code == 0 else 'error',
                truncated=False, **extra)


class Systemd249Callers(action_tests.RemoteActionsHarness):
    def setUp(self):
        super().setUp()
        self.show_text = action_tests._show_block(pid=104, started=TEXT_TIME)
        self.conn = service_tests.FakeConn(
            identity=self.default_sql['identity'], uptime=self.default_sql['uptime'],
            main_pid=self.default_sql['main_pid'])

    def exercise(self, caller, first):
        # Obtain real saved-link, SSH and policy context before fault injection.
        pre = None
        if caller in ('verify', 'cluster'):
            pre = remote_actions._preflight(self.workspace, self._conn_dict(), 'p1', 'service_restart')
        calls = []
        def transport(argv, *args, **kwargs):
            if argv[:2] != ['systemctl', 'show']:
                return self._fake_host_run(argv, *args, **kwargs)
            galera_host._command(argv, read_only=True)
            if args:
                self.assertTrue(kwargs['read_only'])
                kwargs['before_login']()
            calls.append(list(argv))
            if '--timestamp=unix' in argv:
                return dict(first)
            return reply(0, self.show_text)

        result = None
        with mock.patch.object(galera_host, 'run', side_effect=transport):
            try:
                if caller == 'service':
                    result = remote_service.read_service(self.store, 'p1', self.conn)
                elif caller == 'units':
                    result = remote_actions._read_systemd_units(transport, ('mysql.service',))
                elif caller == 'trace':
                    remote = types.SimpleNamespace(
                        read_small=lambda path, **kw: b'db1\n',
                        read_pseudo=lambda path, **kw: b'104 (mysqld) S ' + b'0 ' * 18 + b'333')
                    result = remote_trace._prove(self.workspace, {'link': self.link, 'ssh': self.ssh},
                                                 remote, self.conn, transport)
                elif caller == 'verify':
                    # One poll: no repeated polling can disguise a missing fallback.
                    with mock.patch.object(remote_actions, 'VERIFY_TIMEOUT_S', 0):
                        result, _ = remote_actions._verify_after(self.workspace, pre, threading.Event())
                else:
                    ctx = dict(pre, action='ic_restart_member', verify_unit=pre['unit'],
                               profile=pre['ctx']['profile'], route=pre['ctx']['route'],
                               verify_timeout=0, require_pid_change=False)
                    result, _ = remote_cluster_actions._verify_cluster_node(self.workspace, ctx, threading.Event())
            except remote_actions.RemoteActionRefusal:
                if first.get('exit_code') == 0 or not first.get('truncated'):
                    raise
        return calls, result

    def check_caller(self, caller):
        calls, result = self.exercise(caller, reply())
        self.assertEqual(len(calls), 2, (caller, result, calls))
        self.assertEqual(calls[1], [arg for arg in calls[0] if arg != '--timestamp=unix'])
        if caller == 'service':
            self.assertEqual(result['proof']['status'], 'proved')
            self.assertEqual(result['service']['started_at'], ISO_TIME)
        elif caller == 'units':
            self.assertEqual(result[0]['started_at'], ISO_TIME)
        elif caller == 'trace':
            self.assertEqual(result, dict(status='proved', pid=104, unit='mysql.service', start_time=333))
        else:
            self.assertEqual(result['proof_status'], 'proved')
            self.assertEqual(result['started_at'], ISO_TIME)

    def test_service_read(self):
        self.check_caller('service')

    def test_action_preflight_read(self):
        self.check_caller('units')

    def test_trace_proof_read(self):
        self.check_caller('trace')

    def test_action_verification_read(self):
        self.check_caller('verify')

    def test_cluster_verification_read(self):
        self.check_caller('cluster')

    def test_truncated_failure_never_retries(self):
        for caller in ('service', 'units', 'trace', 'verify', 'cluster'):
            with self.subTest(caller=caller):
                first = reply(output="unrecognized --timestamp=unix")
                first['truncated'] = True
                calls, _ = self.exercise(caller, first)
                self.assertEqual(len(calls), 1)

    def test_success_never_retries(self):
        for caller in ('service', 'units', 'trace', 'verify', 'cluster'):
            with self.subTest(caller=caller):
                calls, _ = self.exercise(caller, reply(0, self.show_text))
                self.assertEqual(len(calls), 1)


class SystemdShowRetryBounds(unittest.TestCase):
    def test_only_completed_short_failures_retry(self):
        base = reply(output='unrecognized --timestamp=unix')
        cases = [
            dict(base, outcome='unknown'), dict(base, outcome='cancelled'),
            dict(base, outcome='ok'), dict(base, outcome=None),
            dict(base, exit_code=None), dict(base, exit_code=255),
            dict(base, exit_code=-15), dict(base, exit_code=True),
            dict(base, truncated=True), dict(base, output='x' * 4097),
            dict(base, output='é' * 2049),
        ]
        for first in cases:
            with self.subTest(first=first):
                reader = mock.Mock(return_value=first)
                self.assertIs(remote_service.read_systemd_show(reader, ('mysql.service',)), first)
                self.assertEqual(reader.call_count, 1)

    def test_fallback_is_once_even_when_it_fails(self):
        padded = 'Invalid value: unix.' + 'x' * (4096 - len('Invalid value: unix.'))
        for output in ('Invalid value: unix.', "systemctl: unrecognized option '--timestamp=unix'", padded):
            with self.subTest(output=output):
                first, second = reply(output=output), reply(output='still failed')
                reader = mock.Mock(side_effect=[first, second])
                self.assertIs(remote_service.read_systemd_show(reader, galera_host.SERVICE_CANDIDATES), second)
                self.assertEqual(reader.call_count, 2)
                for call in reader.call_args_list:
                    galera_host._command(call.args[0], read_only=True)

    def test_other_failures_are_read_once(self):
        # A host without systemd, or any error that is not the timestamp flag,
        # gets no second SSH read.
        for code, output in ((127, 'systemctl: command not found'),
                             (1, "System has not been booted with systemd as init system (PID 1). Can't operate."),
                             (1, 'Failed to connect to bus: Host is down'),
                             (1, ''), (1, 'x' * 100)):
            with self.subTest(output=output):
                first = reply(output=output)
                first['exit_code'] = code
                reader = mock.Mock(return_value=first)
                self.assertIs(remote_service.read_systemd_show(reader, galera_host.SERVICE_CANDIDATES), first)
                reader.assert_called_once()

    def test_allowlist_refuses_injection_before_transport(self):
        for units in ((), ('--help',), ('mysql.service;restart',),
                      ('mysql.service', 'mariadb.service'), tuple(reversed(galera_host.SERVICE_CANDIDATES))):
            with self.subTest(units=units):
                reader = mock.Mock()
                with self.assertRaises(ValueError):
                    remote_service.read_systemd_show(reader, units)
                reader.assert_not_called()

    def test_redaction_cannot_make_a_long_reply_eligible(self):
        first = galera_host.HostResult(reply())
        first._parse_text = 'x' * 4097
        reader = mock.Mock(return_value=first)
        self.assertIs(remote_service.read_systemd_show(reader, ('mysql.service',)), first)
        reader.assert_called_once()

    def test_reader_cancellation_prevents_fallback(self):
        first = reply()
        def guarded(argv):
            if '--timestamp=unix' not in argv:
                raise remote_actions.RemoteActionRefusal('Cancelled', code='cancelled')
            return first
        with self.assertRaises(remote_actions.RemoteActionRefusal):
            remote_service.read_systemd_show(guarded, ('mysql.service',))
