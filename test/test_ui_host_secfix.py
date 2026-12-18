"""Security gate abuse-case tests for Host endpoints, Health and Report host attach (S3, S4)."""
import copy
import io
import json
import unittest
from email.message import Message
from unittest import mock

from myflames import galera_host, health, remote_trace, ui
from test_remote_trace import TraceHarness

SSH_SECRET = 'ssh-secret-value-99'
SQL_SECRET = 'db-secret-value-42'


class UiHostSecfixTests(TraceHarness):
    def post(self, path, payload, overrides=None):
        body = json.dumps(payload).encode()
        headers = {'Host': '127.0.0.1:12345', 'Origin': self.workspace.origin,
                   'Cookie': 'session=' + self.workspace.session_secret,
                   'X-Myflames-Token': self.workspace.token, 'Content-Type': 'application/json',
                   'Content-Length': str(len(body))}
        headers.update(overrides or {})
        handler = object.__new__(ui.WorkspaceHandler)
        handler.server = self.workspace
        handler.connection = mock.Mock()
        handler.path, handler.command = path, 'POST'
        handler.request_version = 'HTTP/1.1'
        handler.requestline = 'POST ' + path + ' HTTP/1.1'
        handler.headers = Message()
        for key, value in headers.items():
            if value is not None:
                handler.headers[key] = value
        handler.rfile, handler.wfile = io.BytesIO(body), io.BytesIO()
        handler.do_POST()
        head, raw = handler.wfile.getvalue().split(b'\r\n\r\n', 1)
        status = int(head.split(b' ', 2)[1])
        self.assertNotIn(SSH_SECRET.encode('utf-8'), raw)
        self.assertNotIn(SQL_SECRET.encode('utf-8'), raw)
        return status, json.loads(raw)

    def _report_conn(self):
        conn = mock.Mock()

        def rows(sql):
            if 'THREAD_OS_ID' in sql:
                return [['104']]
            if 'SHOW GLOBAL VARIABLES WHERE' in sql:
                return [['datadir', '/var/lib/mysql']]
            raise AssertionError(sql)

        conn.query_rows.side_effect = rows
        return conn

    def read_host(self, open_session=True, sql=None):
        sql = sql or [{'t': 100.0, 'status': {'Questions': '10'}}, {'t': 105.0, 'status': {'Questions': '30'}}]
        with mock.patch.object(remote_trace.read_cancel, 'wait') as wait, \
                mock.patch.object(remote_trace, '_paths', return_value={'datadir': '/var/lib/mysql'}), \
                mock.patch.object(remote_trace.time, 'time', return_value=11.0), \
                mock.patch.object(health, 'read_variables', return_value={'max_connections': '100'}), \
                mock.patch.object(health, 'take_sample', side_effect=sql), \
                mock.patch.object(health, '_rows', return_value=[['back_log', '151']]):
            status, result = self.post('/api/remote/host', {'connection': self._conn_dict(), 'interval': 5,
                                                            'open': open_session})
        return status, result, wait

    def test_s4_http_host_open_false_never_calls_galera_host_run_and_refuses_needs_check(self):
        # Cached session without cached proof: refuses needs_check without calling galera_host.run.
        with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden')):
            status, body, _wait = self.read_host(open_session=False)
        self.assertEqual(status, 400, body)
        self.assertEqual(body.get('code'), 'needs_check')
        self.assertEqual(body.get('error'), 'Read host to check this host again.')

        # After an explicit open=True read, open=False succeeds without calling galera_host.run.
        self.metrics.take_sample.side_effect = [{'t': 10}, {'t': 15}]
        status, first, _wait = self.read_host(open_session=True)
        self.assertEqual(status, 200, first)
        self.assertTrue(first['readiness'].get('checked_at'))

        self.metrics.take_sample.side_effect = [{'t': 10}, {'t': 15}]
        with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden')):
            status, second, _wait = self.read_host(open_session=False)
        self.assertEqual(status, 200, second)
        self.assertEqual(second['readiness']['checked_at'], first['readiness']['checked_at'])

        # Changed start time makes open=False refuse with needs_check.
        self.proc_start = 777
        with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden')):
            status, refused, _wait = self.read_host(open_session=False)
        self.assertEqual(status, 400, refused)
        self.assertEqual(refused.get('code'), 'needs_check')

    def _establish_session_proof(self):
        ready = remote_trace.readiness({'connection': self._conn_dict()}, self.workspace)
        self.assertEqual(ready['state'], 'ready')
        self.ro_cmds.clear()
        self.session_opener.reset_mock()

    def test_s3_health_host_response_redacts_both_secrets_in_family_and_errors(self):
        self._record_proof()
        self._establish_session_proof()
        conn = self._report_conn()
        tainted_family = {
            'family': 'host',
            'status': 'watch',
            'diagnostics': [{
                'key': 'memory',
                'verdict': 'Host db1-%s-%s mount /mnt/%s/%s thread thr-%s-%s' % (
                    SSH_SECRET, SQL_SECRET, SSH_SECRET, SQL_SECRET, SSH_SECRET, SQL_SECRET),
                'count': 3,
                'flag': True,
            }],
            'metrics': [{'name': 'rss', 'value': 128.5}],
        }
        self.rules.host_family.side_effect = lambda rep, sql: copy.deepcopy(tainted_family)
        samples = [
            {'t': 100.0, 'status': {'Questions': '10', 'Uptime': '10'}},
            {'t': 105.0, 'status': {'Questions': '30', 'Uptime': '15'}},
        ]
        with mock.patch.object(health, 'read_variables', return_value={'max_connections': '100'}), \
                mock.patch.object(health, '_rows', return_value=[['back_log', '151']]), \
                mock.patch.object(health, 'take_sample', side_effect=samples), \
                mock.patch.object(health, 'compute_health', return_value={'notes': []}), \
                mock.patch.object(ui.time, 'monotonic', return_value=100.0), \
                mock.patch.object(ui.read_cancel, 'wait'):
            result = ui._health_host_response(conn, {'connection': self._conn_dict(), 'interval': 5}, self.workspace)

        blob = json.dumps(result['host'])
        self.assertNotIn(SSH_SECRET, blob)
        self.assertNotIn(SQL_SECRET, blob)
        self.assertIs(result['host']['diagnostics'][0]['count'], 3)
        self.assertIs(result['host']['diagnostics'][0]['flag'], True)
        self.assertEqual(result['host']['metrics'][0]['value'], 128.5)

        # Error during host sample also redacts both secrets from unavailable['reason'].
        self.metrics.take_sample.side_effect = ValueError('host read failed: %s and %s' % (SSH_SECRET, SQL_SECRET))
        with mock.patch.object(health, 'read_variables', return_value={'max_connections': '100'}), \
                mock.patch.object(health, '_rows', return_value=[['back_log', '151']]), \
                mock.patch.object(health, 'take_sample', side_effect=samples), \
                mock.patch.object(health, 'compute_health', return_value={'notes': []}), \
                mock.patch.object(ui.time, 'monotonic', return_value=100.0), \
                mock.patch.object(ui.read_cancel, 'wait'):
            errored = ui._health_host_response(conn, {'connection': self._conn_dict(), 'interval': 5}, self.workspace)
        self.assertEqual(errored['host']['state'], 'no_session')
        self.assertNotIn(SSH_SECRET, errored['host']['reason'])
        self.assertNotIn(SQL_SECRET, errored['host']['reason'])

    def test_s3_report_host_redacts_both_secrets_in_family_and_errors(self):
        self._record_proof()
        self._establish_session_proof()
        conn = self._report_conn()
        tainted_family = {
            'family': 'host',
            'status': 'watch',
            'diagnostics': [{
                'key': 'io',
                'verdict': 'Host db1-%s-%s mount /mnt/%s/%s thread thr-%s-%s' % (
                    SSH_SECRET, SQL_SECRET, SSH_SECRET, SQL_SECRET, SSH_SECRET, SQL_SECRET),
                'count': 5,
                'ok': False,
            }],
        }
        self.rules.host_family.side_effect = lambda rep, sql: copy.deepcopy(tainted_family)
        samples = [{'t': 100.0, 'status': {'Questions': '10'}}, {'t': 110.0, 'status': {'Questions': '60'}}]
        with mock.patch.object(health, 'read_variables', return_value={'max_connections': '100'}), \
                mock.patch.object(health, '_rows', return_value=[['back_log', '151']]), \
                mock.patch.object(health, 'take_sample', side_effect=samples):
            finish = ui._report_host(conn, self._conn_dict(), self.workspace)
            result = finish({})
        blob = json.dumps(result)
        self.assertNotIn(SSH_SECRET, blob)
        self.assertNotIn(SQL_SECRET, blob)
        self.assertIs(result['family']['diagnostics'][0]['count'], 5)
        self.assertIs(result['family']['diagnostics'][0]['ok'], False)

        # Error during finish redacts both secrets.
        self.metrics.take_sample.side_effect = [{'t': 10}, ValueError('sample error %s %s' % (SSH_SECRET, SQL_SECRET))]
        with mock.patch.object(health, 'read_variables', return_value={'max_connections': '100'}), \
                mock.patch.object(health, '_rows', return_value=[['back_log', '151']]), \
                mock.patch.object(health, 'take_sample', side_effect=samples):
            finish = ui._report_host(conn, self._conn_dict(), self.workspace)
            failed = finish({})
        self.assertEqual(failed['state'], 'no_session')
        self.assertNotIn(SSH_SECRET, failed['reason'])
        self.assertNotIn(SQL_SECRET, failed['reason'])

    def test_s3_http_host_and_plan_refusals_redact_both_secrets(self):
        self.sftp_files['/etc/hostname'] = ('host-%s-%s\n' % (SSH_SECRET, SQL_SECRET)).encode('utf-8')
        self.default_sql['identity'][0][1] = 'sql-%s-%s' % (SSH_SECRET, SQL_SECRET)
        # self.post already asserts neither secret appears in the raw HTTP response body.
        status, body, _wait = self.read_host(open_session=True)
        self.assertEqual(status, 400, body)
        self.assertEqual(body.get('code'), 'unproved')

        status, body = self.post('/api/remote/trace/plan', {
            'connection': self._conn_dict(), 'catalog_id': 'cpu_profile', 'options': {'seconds': 5},
        })
        self.assertEqual(status, 400, body)
        self.assertEqual(body.get('code'), 'unproved')


if __name__ == '__main__':
    unittest.main()
