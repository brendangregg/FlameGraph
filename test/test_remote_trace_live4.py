"""Defects found by the LIVE4 lab pass (2026-12-18).

D1: a stack recording the catalog disables for a missing sudoers env_keep
line is refused with that Defaults line in sudoers_line.
D2: off_cpu at 120 s printed 8.8 MB on bpftrace 0.26, so the output cap is
32 MiB and a bigger output says to record for fewer seconds.
D3: with Performance Schema off, a refresh (open=False) reuses a proof the
click made from @@pid_file, checks the proved PID's start time, and never
reads @@pid_file itself.
"""
import json
import unittest
from unittest import mock

from myflames import ebpf_output, galera_host, remote_actions, remote_trace
from myflames.connector import ConnectorError
from test_remote_trace import TraceHarness
import test_remote_trace_secfix

DEFAULTS_LINE = 'Defaults!/usr/bin/bpftrace env_keep += "BPFTRACE_MAP_KEYS_MAX BPFTRACE_CACHE_USER_SYMBOLS"'


class StackRefusalCarriesDefaultsLineTests(TraceHarness):
    def _env_keep_missing(self):
        self.ebpf['bpftrace']['version'] = '0.17.0'
        self.ebpf['sudo'] = {'status': 'allowed', 'detail': 'missing', 'sudoers_line': None,
                             'env_keep': 'missing', 'defaults_line': DEFAULTS_LINE}
        why = 'CPU profile on bpftrace 0.17.0 needs the sudoers Defaults line shown above.'
        self.entries[0].update({'kind': 'stacks', 'enabled': False, 'why_not': why})
        self.entries[1].update({'kind': 'table'})
        return why

    def test_disabled_stack_recording_returns_the_defaults_line(self):
        why = self._env_keep_missing()
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
            self.planned()
        self.assertEqual(caught.exception.code, 'unavailable')
        self.assertEqual(caught.exception.sudoers_line, DEFAULTS_LINE)
        self.assertEqual(str(caught.exception), why)
        self.assertEqual(caught.exception.to_error_dict()['sudoers_line'], DEFAULTS_LINE)

    def test_other_disabled_recordings_carry_no_sudoers_line(self):
        self._env_keep_missing()
        self.entries[0]['kind'] = 'histogram'
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
            self.planned()
        self.assertIsNone(caught.exception.sudoers_line)
        # A root login never needs the line.
        self.entries[0]['kind'] = 'stacks'
        original = remote_trace._readiness

        def as_root(*args, **kwargs):
            ready = original(*args, **kwargs)
            ready['ssh']['root'] = True
            return ready
        with mock.patch.object(remote_trace, '_readiness', side_effect=as_root), \
                self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
            self.planned()
        self.assertIsNone(caught.exception.sudoers_line)


class OutputCapTests(unittest.TestCase):
    def test_cap_is_32_mib_everywhere(self):
        self.assertEqual(galera_host.TRACE_OUTPUT_CAP, 32 << 20)
        self.assertEqual(remote_trace.OUTPUT_CAP, 32 << 20)

    def test_nine_mib_of_output_parses(self):
        line = json.dumps({'type': 'printf', 'data': 'x' * 900}) + '\n'
        text = line * ((9 << 20) // len(line) + 1)
        self.assertGreater(len(text.encode('utf-8')), 9 << 20)
        events = ebpf_output.read_events(text, '0.26.0')
        self.assertTrue(events)
        with self.assertRaisesRegex(ebpf_output.EbpfOutputError, 'size limit'):
            ebpf_output.read_events(text * 4, '0.26.0')


class PidFileProofRefreshTests(TraceHarness):
    _host_read = test_remote_trace_secfix.RemoteTraceSecfixTests._host_read

    def setUp(self):
        super().setUp()
        self.small_reads = []
        original = self.read_small

        def recording_read_small(path, limit=65536):
            self.small_reads.append(path)
            return original(path, limit)
        self.remote.read_small = recording_read_small
        self.default_sql['identity'][0][3] = '11.4.5-MariaDB'
        self.default_sql['main_pid'] = ConnectorError('performance_schema unavailable')
        self.pid_file = self.default_sql['identity'][0][0]

    def test_refresh_reuses_a_pid_file_proof_without_reading_the_pid_file(self):
        explicit = self._host_read(open_session=True)
        self.assertIn(self.pid_file, self.small_reads, 'the click proves the PID from @@pid_file')
        self.assertEqual(explicit['readiness']['proof']['pid_source'], 'pid_file')
        self.small_reads.clear()
        self.session_opener.reset_mock()
        with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden')):
            cached = self._host_read(open_session=False)
        self.assertEqual(cached['readiness']['checked_at'], explicit['readiness']['checked_at'])
        self.assertNotIn(self.pid_file, self.small_reads, 'a refresh never reads the server-chosen path')
        self.session_opener.assert_not_called()

    def test_refresh_refuses_when_the_proved_process_restarted(self):
        self._host_read(open_session=True)
        self.proc_start = 999
        with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden')), \
                self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
            self._host_read(open_session=False)
        self.assertEqual(caught.exception.code, 'needs_check')

    def test_refresh_refuses_when_sql_now_reports_another_server(self):
        self._host_read(open_session=True)
        host = self.default_sql['identity'][0][1]
        for change in ('hostname', 'domain', 'version', 'uptime', 'no_uptime'):
            with self.subTest(change=change):
                identity = [list(r) for r in self.default_sql['identity']]
                uptime = [list(r) for r in self.default_sql['uptime']]
                if change == 'hostname':
                    self.default_sql['identity'][0][1] = 'other.example'
                elif change == 'domain':
                    # Same first label, another domain: RR5 (Codex) showed the
                    # short label alone let another server pass.
                    self.default_sql['identity'][0][1] = host.split('.')[0] + '.other-domain.example'
                elif change == 'version':
                    self.default_sql['identity'][0][3] = '11.4.6-MariaDB'
                elif change == 'uptime':
                    self.default_sql['uptime'] = [['Uptime', '40']]
                else:
                    self.default_sql['uptime'] = [['Questions', '5']]
                self.small_reads.clear()
                with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden')), \
                        self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
                    self._host_read(open_session=False)
                self.assertEqual(caught.exception.code, 'needs_check')
                self.assertNotIn(self.pid_file, self.small_reads)
                self.default_sql['identity'], self.default_sql['uptime'] = identity, uptime

    def test_run_allows_a_one_second_start_tick_and_refuses_a_larger_move(self):
        # RR5 (Gemini): plan and run each read UNIX_TIMESTAMP() and Uptime in
        # two statements, so the server start they compute can tick by 1 s.
        uptime = int(self.default_sql['uptime'][0][1])
        plan = self.planned()
        self.assertEqual(self.workspace.remote_traces['plans'][plan['token']]['details']['proof']['pid_source'],
                         'pid_file')
        self.default_sql['uptime'] = [['Uptime', str(uptime - 1)]]
        result = self.finish(self.start(plan))
        self.assertEqual(result['state'], 'done', result)
        self.default_sql['uptime'] = [['Uptime', str(uptime)]]
        plan = self.planned()
        self.default_sql['uptime'] = [['Uptime', str(uptime - 5)]]
        result = self.finish(self.start(plan))
        self.assertNotEqual(result['state'], 'done', result)
        self.assertIn('PID or its start time changed', json.dumps(result))

    def test_short_secret_inside_the_identity_digest_keeps_refresh_working(self):
        first = self._host_read(open_session=True)
        digest = first['readiness']['proof']['sql_identity']
        self.assertRegex(digest, r'^[0-9a-f]{64}$')
        # A one-character session password that occurs in the digest: the
        # click and the refresh both redact with it.
        original = self._conn_dict
        self._conn_dict = lambda *args, **kwargs: original(*args, password=digest[0], **kwargs)
        explicit = self._host_read(open_session=True)
        stored = remote_trace._registry(self.workspace)['proofs'][self.profile['id']]['proof']
        self.assertEqual(stored['sql_identity'], digest, 'the stored proof keeps the digest')
        with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden')):
            cached = self._host_read(open_session=False)
        self.assertEqual(cached['readiness']['checked_at'], explicit['readiness']['checked_at'])

    def test_performance_schema_proof_still_needs_the_sql_pid(self):
        self.default_sql['main_pid'] = [[str(self.proc_pid)]]
        explicit = self._host_read(open_session=True)
        self.assertEqual(explicit['readiness']['proof']['pid_source'], 'performance_schema')
        self.default_sql['main_pid'] = ConnectorError('performance_schema unavailable')
        self.small_reads.clear()
        with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden')), \
                self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
            self._host_read(open_session=False)
        self.assertEqual(caught.exception.code, 'needs_check')
        self.assertNotIn(self.pid_file, self.small_reads)


if __name__ == '__main__':
    unittest.main()
