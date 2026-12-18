"""systemd 249 compatibility at each service-show read boundary.

SQL/SSH/SFTP are fake transports; argv validation and service proof stay real.
"""
import os
import threading
import time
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

    def exercise(self, caller, first, fallback=None):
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
            if fallback is not None:
                return dict(fallback(argv))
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
        self.assertEqual(calls[1], ['--timestamp=utc' if arg == '--timestamp=unix' else arg for arg in calls[0]])
        if caller == 'service':
            self.assertEqual(result['proof']['status'], 'proved')
            self.assertEqual(result['service']['started_at'], ISO_TIME)
        elif caller == 'units':
            self.assertEqual(result[0]['started_at'], ISO_TIME)
        elif caller == 'trace':
            self.assertEqual(result, dict(status='proved', pid=104, unit='mysql.service', start_time=333,
                                          pid_source='performance_schema'))
        else:
            self.assertEqual(result['proof_status'], 'proved')
            self.assertEqual(result['started_at'], ISO_TIME)

    def test_systemd249_uses_timestamp_utc_in_america_new_york(self):
        est_block = action_tests._show_block(pid=104, started='Tue 2023-11-14 17:13:20 EST')
        utc_block = action_tests._show_block(pid=104, started=TEXT_TIME)

        def ny_host(argv):
            if '--timestamp=utc' in argv:
                return reply(0, utc_block)
            return reply(0, est_block)

        prev_tz = os.environ.get('TZ')
        os.environ['TZ'] = 'America/New_York'
        if hasattr(time, 'tzset'):
            time.tzset()
        try:
            calls, result = self.exercise('service', reply(), fallback=ny_host)
        finally:
            if prev_tz is None:
                os.environ.pop('TZ', None)
            else:
                os.environ['TZ'] = prev_tz
            if hasattr(time, 'tzset'):
                time.tzset()
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1], ['--timestamp=utc' if arg == '--timestamp=unix' else arg for arg in calls[0]])
        self.assertEqual(result['proof']['status'], 'proved')
        self.assertEqual(result['service']['started_at'], ISO_TIME)

    def test_unknown_option_timestamp_drops_flag(self):
        for output in ('unknown option --timestamp\n', "systemctl: unrecognized option '--timestamp=unix'\n"):
            with self.subTest(output=output):
                calls, result = self.exercise('service', reply(output=output))
                self.assertEqual(len(calls), 2)
                self.assertEqual(calls[1], [arg for arg in calls[0] if arg != '--timestamp=unix'])
                self.assertEqual(result['proof']['status'], 'proved')
                self.assertEqual(result['service']['started_at'], ISO_TIME)

    def test_systemd251_failed_read_with_property_lines_is_used_as_is(self):
        unix_block = action_tests._show_block(pid=104, started='@1700000000')
        est_block = action_tests._show_block(pid=104, started='Tue 2023-11-14 17:13:20 EST')
        calls, result = self.exercise('service', reply(1, unix_block), fallback=lambda _argv: reply(0, est_block))
        self.assertEqual(len(calls), 1)
        self.assertEqual(result['proof']['status'], 'proved')
        self.assertEqual(result['service']['started_at'], ISO_TIME)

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
        utc_cases = (
            ('Invalid value: unix.', ['--timestamp=utc']),
            (padded, ['--timestamp=utc']),
            ("systemctl: unrecognized option '--timestamp=unix'", []),
            ('unknown option --timestamp', []),
        )
        for output, expected_flag in utc_cases:
            with self.subTest(output=output):
                first, second = reply(output=output), reply(output='still failed')
                reader = mock.Mock(side_effect=[first, second])
                self.assertIs(remote_service.read_systemd_show(reader, galera_host.SERVICE_CANDIDATES), second)
                self.assertEqual(reader.call_count, 2)
                self.assertEqual(
                    reader.call_args_list[1].args[0],
                    ['systemctl', 'show', '--property=' + galera_host.SERVICE_PROPERTIES,
                     *expected_flag, '--', *galera_host.SERVICE_CANDIDATES],
                )
                for call in reader.call_args_list:
                    galera_host._command(call.args[0], read_only=True)

    def test_property_lines_and_non_option_timestamp_text_never_retry(self):
        cases = (
            'ExecMainStartTimestamp=@1700000000\n',
            'Id=mysql.service\nExecMainStartTimestamp=@1700000000\n',
            'Id=mysql.service\nMainPID=0\nExecMainStartTimestamp=\nInvalid value: unix.\n',
            'ExecMainStartTimestamp=@1700000000\nunknown option --timestamp\n',
            'Failed to parse ExecMainStartTimestamp\n',
            'timestamp mismatch while reading unit\n',
        )
        for output in cases:
            with self.subTest(output=output):
                first = reply(1, output)
                reader = mock.Mock(return_value=first)
                self.assertIs(remote_service.read_systemd_show(reader, ('mysql.service',)), first)
                reader.assert_called_once()

    def test_galera_host_allows_only_unix_or_utc_timestamp_flag(self):
        props = '--property=' + galera_host.SERVICE_PROPERTIES
        self.assertEqual(
            galera_host._command(['systemctl', 'show', props, '--timestamp=utc', '--', 'mysql.service'], read_only=True),
            f'systemctl show {props} --timestamp=utc -- mysql.service',
        )
        self.assertEqual(
            galera_host._command(['systemctl', 'show', props, '--timestamp=utc', '--', *galera_host.SERVICE_CANDIDATES],
                                 read_only=True),
            f'systemctl show {props} --timestamp=utc -- ' + ' '.join(galera_host.SERVICE_CANDIDATES),
        )
        for bad_flag in ('--timestamp=pretty', '--timestamp=us', '--timestamp=us+utc', '--timestamp=UTC',
                         '--timestamp=unix2', '--timestamp=', '--timestamp', '--timestamp=unix,utc'):
            with self.subTest(bad_flag=bad_flag):
                with self.assertRaises(ValueError):
                    galera_host._command(['systemctl', 'show', props, bad_flag, '--', 'mysql.service'], read_only=True)
        with self.assertRaises(ValueError):
            galera_host._command(['systemctl', 'show', props, '--', '--timestamp=utc', 'mysql.service'], read_only=True)
        with self.assertRaises(ValueError):
            galera_host._command(['systemctl', 'show', '--timestamp=utc', props, '--', 'mysql.service'], read_only=True)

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
