"""Host/recording POST allowlists and Health's no-new-SSH boundary."""
import copy
import io
import json
import unittest
from email.message import Message
from unittest import mock

from myflames import health, remote_trace, ui
from test_remote_trace import TraceHarness


class HostApiTests(TraceHarness):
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
        head, body = handler.wfile.getvalue().split(b'\r\n\r\n', 1)
        status = int(head.split(b' ', 2)[1])
        self.assertNotIn(b'ssh-secret-value-99', body)
        self.assertNotIn(b'db-secret-value-42', body)
        return status, json.loads(body)

    def test_all_routes_require_exact_keys_before_dispatch_and_auth(self):
        for path, fields in remote_trace.FIELDS.items():
            payload = {k: None for k in fields}
            with self.subTest(path=path), mock.patch.object(remote_trace, 'response') as dispatch:
                for bad in (dict(payload, extra=True), {}):
                    status, response = self.post(path, bad)
                    self.assertEqual(status, 400, response)
                for headers in ({'Origin': 'https://attacker.test'}, {'Cookie': None},
                                {'X-Myflames-Token': None}, {'Content-Type': 'text/plain'}):
                    status, _ = self.post(path, payload, headers)
                    self.assertIn(status, (403, 415))
                dispatch.assert_not_called()
                dispatch.return_value = {'ok': True}
                self.assertEqual(self.post(path, payload)[0], 200)
                dispatch.assert_called_once()
        self.assertIn('/api/remote/trace/run', ui._WRITE_PATHS)
        self.assertIn('/api/remote/trace/cancel', ui._SQL_OUTCOME_PATHS)
        for path in remote_trace.PATHS:
            self.assertNotIn(path, ui._CONNECTION_PATHS)

    def test_plan_run_get_save_delete_and_replay_through_http(self):
        payload = {'connection': self._conn_dict(), 'catalog_id': 'cpu_profile', 'options': {'seconds': 5}}
        status, plan = self.post('/api/remote/trace/plan', payload)
        self.assertEqual(status, 200, plan)
        status, started = self.post('/api/remote/trace/run', {'token': plan['token']})
        self.assertEqual(status, 200, started)
        self.assertEqual(self.finish(started)['state'], 'done')
        status, result = self.post('/api/remote/trace/get', {'recording_id': started['recording_id']})
        self.assertEqual(status, 200, result)
        self.assertEqual(result['state'], 'done')
        self.assertIsNotNone(result['result'])
        self.assertIn('context', result)
        self.assertEqual(self.post('/api/remote/trace/run', {'token': plan['token']})[0], 400)
        for action in ('save', 'delete'):
            status, result = self.post('/api/remote/trace/' + action, {'recording_id': started['recording_id']})
            self.assertEqual(status, 200, result)

    def test_health_without_session_returns_reason_and_never_opens_ssh(self):
        self.metrics.cached_session.return_value = None
        with mock.patch.object(health, 'health_report', return_value={'schema_version': 'health-1.0'}) as report:
            status, result = self.post('/api/live/health', {'connection': self._conn_dict(), 'interval': 5})
        self.assertEqual(status, 200, result)
        self.assertEqual(result['host']['state'], 'no_session')
        self.assertIn('Read host', result['host']['reason'])
        self.assertEqual(result['host']['link'], 'remote-management')
        self.session_opener.assert_not_called()
        self.assertFalse(self.ro_cmds)
        self.assertFalse(self.trace_commands)
        report.assert_called_once()

    def _establish_session_proof(self):
        ready = remote_trace.readiness({'connection': self._conn_dict()}, self.workspace)
        self.assertEqual(ready['state'], 'ready')
        self.ro_cmds.clear()
        self.session_opener.reset_mock()

    def test_health_with_session_samples_own_window_and_passes_sql_rates(self):
        self._record_proof()
        self._establish_session_proof()
        conn = mock.Mock()
        def rows(sql):
            if 'THREAD_OS_ID' in sql:
                return [['104']]
            if 'SHOW GLOBAL VARIABLES WHERE' in sql:
                return [['datadir', '/var/lib/mysql']]
            raise AssertionError(sql)
        conn.query_rows.side_effect = rows
        samples = [{'t': 100.0, 'status': {'Questions': '10', 'Uptime': '10'}},
                   {'t': 105.0, 'status': {'Questions': '30', 'Uptime': '15'}}]
        with mock.patch.object(health, 'read_variables', return_value={'max_connections': '100'}), \
                mock.patch.object(health, '_rows', return_value=[['back_log', '151']]), \
                mock.patch.object(health, 'take_sample', side_effect=samples), \
                mock.patch.object(health, 'compute_health', return_value={'notes': []}), \
                mock.patch.object(ui.time, 'monotonic', return_value=100.0), \
                mock.patch.object(ui.read_cancel, 'wait') as wait:
            result = ui._health_host_response(conn, {'connection': self._conn_dict(), 'interval': 5}, self.workspace)
        self.assertEqual(result['host'], {'family': 'host', 'status': 'ok'})
        self.assertEqual(self.metrics.take_sample.call_count, 2)
        wait.assert_called_once_with(5.0)
        args = self.rules.host_family.call_args[0]
        self.assertEqual(args[1]['status_rates']['Questions'], 4)
        self.assertEqual(args[1]['variables']['max_connections'], '100')
        self.session_opener.assert_not_called()
        self.assertFalse(self.ro_cmds)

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

    def test_second_host_sample_rechecks_identity_before_reading(self):
        self._establish_session_proof()
        conn = self._report_conn()
        connection = self._conn_dict()
        attached = ui._host_attach(conn, connection, self.workspace)
        for changed in ('link', 'pid', 'start_time'):
            with self.subTest(changed=changed):
                self.metrics.take_sample.reset_mock(side_effect=True)
                self.metrics.take_sample.return_value = {'t': 15}
                with mock.patch.object(remote_trace, '_current',
                                       side_effect=ValueError('Link changed') if changed == 'link' else None), \
                        mock.patch.object(remote_trace, '_refresh_pid',
                                          return_value=999 if changed == 'pid' else attached[1]), \
                        mock.patch.object(remote_trace, '_start_time',
                                          return_value=999 if changed == 'start_time' else attached[3]):
                    with self.assertRaises(ValueError):
                        ui._host_second_sample(conn, self.workspace, attached, connection['profile_id'])
                self.metrics.take_sample.assert_not_called()

    def test_second_host_sample_keeps_the_post_read_identity_check(self):
        self._establish_session_proof()
        conn = self._report_conn()
        connection = self._conn_dict()
        attached = ui._host_attach(conn, connection, self.workspace)
        for changed in ('link', 'pid', 'start_time'):
            with self.subTest(changed=changed):
                self.metrics.take_sample.reset_mock(side_effect=True)
                self.metrics.take_sample.return_value = {'t': 15}
                with mock.patch.object(remote_trace, '_current',
                                       side_effect=[None, ValueError('Link changed')] if changed == 'link' else None), \
                        mock.patch.object(remote_trace, '_refresh_pid',
                                          side_effect=[attached[1], 999] if changed == 'pid' else None,
                                          return_value=attached[1]), \
                        mock.patch.object(remote_trace, '_start_time',
                                          side_effect=[attached[3], 999] if changed == 'start_time' else None,
                                          return_value=attached[3]):
                    with self.assertRaises(ValueError):
                        ui._host_second_sample(conn, self.workspace, attached, connection['profile_id'])
                self.metrics.take_sample.assert_called_once()

    def _status_secret_family(self, secret):
        # Fixed status codes survive; the same spelling in host text does not.
        from test_report_host import DIAGNOSTIC
        family = {'family': 'host', 'status': secret,
                  'diagnostics': [dict(DIAGNOSTIC, status=secret,
                                       verdict='Host path /mnt/secret-%s/end' % secret)], 'metrics': []}
        self.rules.host_family.return_value = family
        self.metrics.take_sample.reset_mock(side_effect=True)
        self.metrics.take_sample.side_effect = [{'t': 100}, {'t': 105}]
        conn = self._report_conn()
        conn.password = secret
        return conn

    def test_health_status_word_password_keeps_codes_and_redacts_host_text(self):
        self._establish_session_proof()
        for secret in ('ok', 'watch', 'problem'):
            with self.subTest(secret=secret):
                conn = self._status_secret_family(secret)
                samples = [{'t': 100.0, 'status': {}}, {'t': 105.0, 'status': {}}]
                with mock.patch.object(health, 'read_variables', return_value={}), \
                        mock.patch.object(health, '_rows', return_value=[]), \
                        mock.patch.object(health, 'take_sample', side_effect=samples), \
                        mock.patch.object(health, 'compute_health', return_value={'notes': []}), \
                        mock.patch.object(ui.time, 'monotonic', return_value=105.0):
                    result = ui._health_host_response(conn, {'connection': self._conn_dict(), 'interval': 5},
                                                     self.workspace)
                self.assertEqual(result['host']['status'], secret)
                self.assertEqual(result['host']['diagnostics'][0]['status'], secret)
                self.assertNotIn('/mnt/secret-%s/end' % secret, json.dumps(result))

    def test_report_status_word_password_survives_every_export(self):
        from myflames import report
        from test_report_host import _report
        self._establish_session_proof()
        for secret in ('ok', 'watch', 'problem'):
            with self.subTest(secret=secret):
                conn = self._status_secret_family(secret)
                samples = [{'t': 100.0, 'status': {}}, {'t': 105.0, 'status': {}}]
                with mock.patch.object(health, 'read_variables', return_value={}), \
                        mock.patch.object(health, '_rows', return_value=[]), \
                        mock.patch.object(health, 'take_sample', side_effect=samples):
                    finish = ui._report_host(conn, self._conn_dict(), self.workspace)
                    host = finish({})
                result = _report(host)
                for fmt in ('text', 'markdown', 'html', 'digest', 'json'):
                    with self.subTest(fmt=fmt):
                        output = report.export(result, fmt)
                        self.assertTrue(output)
                        self.assertNotIn('/mnt/secret-%s/end' % secret, output)
                self.assertEqual(host['family']['status'], secret)
                finding = next(f for f in result['findings'] if f['id'] == 'host.memory_pressure')
                self.assertEqual(finding['status'], secret)

    def test_report_host_without_a_link_adds_no_host_section(self):
        with mock.patch.object(self.store, 'remote_access_effective', return_value=None):
            self.assertIsNone(ui._report_host(mock.Mock(), self._conn_dict(), self.workspace))
        self.assertIsNone(ui._report_host(mock.Mock(), {'host': 'db'}, self.workspace))
        self.session_opener.assert_not_called()

    def test_report_host_without_an_open_session_never_signs_in(self):
        self.metrics.cached_session.return_value = None
        result = ui._report_host(mock.Mock(), self._conn_dict(), self.workspace)
        self.assertEqual(result['state'], 'no_session')
        self.session_opener.assert_not_called()
        self.metrics.take_sample.assert_not_called()

    def test_report_host_spans_the_report_and_passes_sql_rates(self):
        self._record_proof()
        self._establish_session_proof()
        conn = self._report_conn()
        samples = [{'t': 100.0, 'status': {'Questions': '10'}}, {'t': 110.0, 'status': {'Questions': '60'}}]
        with mock.patch.object(health, 'read_variables', return_value={'max_connections': '100'}), \
                mock.patch.object(health, '_rows', return_value=[['back_log', '151']]), \
                mock.patch.object(health, 'take_sample', side_effect=samples):
            finish = ui._report_host(conn, self._conn_dict(), self.workspace)
            self.assertTrue(callable(finish))
            # The first host sample is taken before the report's views run.
            self.assertEqual(self.metrics.take_sample.call_count, 1)
            result = finish({})
        self.assertEqual(result, {'family': {'family': 'host', 'status': 'ok'}})
        self.assertEqual(self.metrics.take_sample.call_count, 2)
        sql = self.rules.host_family.call_args[0][1]
        self.assertEqual(sql['status_rates']['Questions'], 5)
        self.assertEqual(sql['variables']['max_connections'], '100')
        self.session_opener.assert_not_called()

    def test_report_host_session_closing_mid_report_is_unknown_not_an_error(self):
        self._record_proof()
        self._establish_session_proof()
        conn = self._report_conn()
        samples = [{'t': 100.0, 'status': {}}, {'t': 110.0, 'status': {}}]
        with mock.patch.object(health, 'read_variables', return_value={}), \
                mock.patch.object(health, '_rows', return_value=[['back_log', '151']]), \
                mock.patch.object(health, 'take_sample', side_effect=samples):
            finish = ui._report_host(conn, self._conn_dict(), self.workspace)
            self.metrics.cached_session.return_value = None
            result = finish({})
        self.assertEqual(result['state'], 'no_session')
        self.assertIn('SSH session closed', result['reason'])
        self.session_opener.assert_not_called()

    def test_health_missing_saved_proof_retains_sql_health(self):
        with mock.patch.object(health, 'health_report', return_value={'schema_version': 'health-1.0'}):
            result = ui._health_host_response(mock.Mock(), {'connection': self._conn_dict(), 'interval': 5}, self.workspace)
        self.assertEqual(result['host']['state'], 'no_session')
        self.assertIn('Read host', result['host']['reason'])
        self.session_opener.assert_not_called()
        self.assertFalse(self.ro_cmds)

    def read_host(self, open_session=True, sql=None):
        """POST /api/remote/host with the SQL readers and the wait patched."""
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

    def test_explicit_host_read_opens_session_and_returns_family_and_readiness(self):
        # No session open yet: Read host is the click that opens it.
        self.metrics.cached_session.return_value = None
        status, result, wait = self.read_host()
        self.assertEqual(status, 200, result)
        self.session_opener.assert_called_once_with(self.store, self.ssh['id'])
        self.assertEqual(set(result), {'host', 'family', 'readiness'})
        # Two samples, each under its own lease; the wait holds none.
        self.assertEqual([c[0][1] for c in self.metrics.take_sample.call_args_list], [104, 104])
        self.assertEqual([c[1].get('open_new', False) for c in self.metrics.session_for.call_args_list[-2:]],
                         [True, False])
        wait.assert_called_once()
        self.assertEqual(result['host']['ebpf'], result['readiness']['ebpf'])
        # The Host view gets Health's SQL cross-checks over the same window.
        sql = self.rules.host_family.call_args[0][1]
        self.assertEqual(sql['status_rates']['Questions'], 4)
        self.assertEqual(sql['variables']['max_connections'], '100')
        # Topped up beyond Health's own few variables (host_rules.SQL_VARIABLES).
        self.assertEqual(sql['variables']['back_log'], '151')

    def test_refresh_all_read_never_signs_in(self):
        self.metrics.cached_session.return_value = None
        status, result, _wait = self.read_host(open_session=False)
        self.assertEqual(status, 400, result)
        self.assertEqual(result.get('code'), 'no_session', result)
        self.session_opener.assert_not_called()
        self.metrics.take_sample.assert_not_called()

    def test_open_must_be_a_boolean(self):
        for value in ('true', 1, None):
            with self.subTest(value=value):
                status, result, _wait = self.read_host(open_session=value)
                self.assertEqual(status, 400, result)
        self.session_opener.assert_not_called()

    def test_host_read_needs_no_bpftrace_or_sudo(self):
        self.ebpf = {'bpftrace': None, 'btf': False, 'sudo': {'status': 'denied'}, 'root_login': False}
        status, result, _wait = self.read_host()
        self.assertEqual(status, 200, result)
        self.assertEqual(result['readiness']['state'], 'unavailable')
        self.assertEqual(self.metrics.take_sample.call_count, 2)

    def test_host_read_reuses_an_open_session(self):
        for open_session in (True, False):
            with self.subTest(open=open_session):
                self.metrics.take_sample.side_effect = [{'t': 10}, {'t': 15}]
                status, result, _wait = self.read_host(open_session=open_session)
                self.assertEqual(status, 200, result)
        self.session_opener.assert_not_called()


class HostFamilyRestoreMetricsTests(unittest.TestCase):
    """A saved password equal to a status word leaves metric codes intact."""

    def test_metric_status_and_group_survive_redaction(self):
        from myflames import remote_trace
        family = {"family": "host", "status": "ok",
                  "diagnostics": [{"key": "cpu_steal", "status": "ok", "verdict": "ok here"}],
                  "metrics": [{"key": "cpu_busy", "group": "host", "status": "ok", "label": "CPU ok"},
                              {"key": "swap", "group": "host", "status": "info", "label": "Swap"}]}
        shown = remote_trace._redact_value(family, ["ok", "host", "info"])
        remote_trace._restore_host_family_facts(shown, family)
        self.assertEqual([m["status"] for m in shown["metrics"]], ["ok", "info"])
        self.assertEqual([m["group"] for m in shown["metrics"]], ["host", "host"])
        self.assertNotIn("ok", shown["metrics"][0]["label"].split())
        self.assertNotIn("ok", shown["diagnostics"][0]["verdict"].split())
