"""Health and the Full analysis report reuse a pid-file proof (LIVE5, 2026-12-18).

On MariaDB with Performance Schema off (u2204-ma1011 in the lab), the click
proves the PID from @@pid_file. Refresh all already reused that proof
(remote_trace._cached_readiness); Health and the report refused with "The
proved process changed" because they asked SQL for the PID only. They now share
remote_trace._refresh_pid: the proved PID stands while SQL still reports the
proved hostname, version and start, and the pid file is never read again.
"""
import unittest
from unittest import mock

from myflames import health, remote_service, ui
from myflames.connector import ConnectorError
from test_remote_trace import TraceHarness
import test_remote_trace_secfix


class HostPidFileProofTests(TraceHarness):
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

    def _conn(self):
        conn = mock.Mock()

        def rows(sql):
            if sql == remote_service.SQL_MAIN_PID:
                raise ConnectorError('performance_schema unavailable')
            if sql == remote_service.SQL_IDENTITY:
                return [list(r) for r in self.default_sql['identity']]
            if sql == remote_service.SQL_UPTIME:
                return [list(r) for r in self.default_sql['uptime']]
            if 'SHOW GLOBAL VARIABLES WHERE' in sql:
                return [['datadir', '/var/lib/mysql']]
            raise AssertionError(sql)
        conn.query_rows.side_effect = rows
        return conn

    def _click(self):
        explicit = self._host_read(open_session=True)
        self.assertEqual(explicit['readiness']['proof']['pid_source'], 'pid_file')
        self.small_reads.clear()
        self.session_opener.reset_mock()
        self.metrics.take_sample.reset_mock()
        self.metrics.take_sample.side_effect = [{'t': 10.0}, {'t': 15.0}]

    def _health(self):
        samples = [{'t': 100.0, 'status': {'Questions': '10', 'Uptime': '10'}},
                   {'t': 105.0, 'status': {'Questions': '30', 'Uptime': '15'}}]
        with mock.patch.object(health, 'read_variables', return_value={'max_connections': '100'}), \
                mock.patch.object(health, '_rows', return_value=[['back_log', '151']]), \
                mock.patch.object(health, 'take_sample', side_effect=samples), \
                mock.patch.object(health, 'compute_health', return_value={'notes': []}), \
                mock.patch.object(ui.time, 'monotonic', return_value=100.0), \
                mock.patch.object(ui.read_cancel, 'wait'):
            return ui._health_host_response(self._conn(), {'connection': self._conn_dict(), 'interval': 5},
                                            self.workspace)

    def test_health_samples_the_host_of_a_pid_file_proof(self):
        self._click()
        result = self._health()
        self.assertEqual(result['host'], {'family': 'host', 'status': 'ok'}, result['host'])
        self.assertEqual(self.metrics.take_sample.call_count, 2)
        self.assertEqual(self.metrics.take_sample.call_args_list[0][0][1], self.proc_pid)
        self.assertNotIn(self.pid_file, self.small_reads, 'Health never reads the server-chosen path')
        self.session_opener.assert_not_called()

    def test_health_refuses_when_sql_reports_another_server(self):
        self._click()
        self.default_sql['identity'][0][1] = 'other.example'
        result = self._health()
        self.assertEqual(result['host']['state'], 'no_session')
        self.assertIn('proved process changed', result['host']['reason'])
        self.metrics.take_sample.assert_not_called()
        self.assertNotIn(self.pid_file, self.small_reads)

    def test_health_refuses_when_the_server_restarts_between_samples(self):
        self._click()
        uptime = int(self.default_sql['uptime'][0][1])
        original = [{'t': 10.0}, {'t': 15.0}]

        def sample_then_restart(*args, **kwargs):
            value = original.pop(0)
            if not original:
                # SQL now reports a start 60 s later than the proof saw.
                self.default_sql['uptime'] = [['Uptime', str(max(uptime - 60, 1))]]
            return value
        self.metrics.take_sample.side_effect = sample_then_restart
        result = self._health()
        self.assertEqual(result['host']['state'], 'no_session')
        self.assertIn('changed between host samples', result['host']['reason'])

    def test_report_host_uses_a_pid_file_proof(self):
        self._click()
        samples = [{'t': 100.0, 'status': {'Questions': '10'}}, {'t': 110.0, 'status': {'Questions': '60'}}]
        with mock.patch.object(health, 'read_variables', return_value={'max_connections': '100'}), \
                mock.patch.object(health, '_rows', return_value=[['back_log', '151']]), \
                mock.patch.object(health, 'take_sample', side_effect=samples):
            finish = ui._report_host(self._conn(), self._conn_dict(), self.workspace)
            self.assertTrue(callable(finish), finish)
            result = finish({})
        self.assertEqual(result, {'family': {'family': 'host', 'status': 'ok'}})
        self.assertNotIn(self.pid_file, self.small_reads)
        self.session_opener.assert_not_called()


if __name__ == '__main__':
    unittest.main()
