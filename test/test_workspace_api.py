"""Authenticated workspace persistence and capture routes over real HTTP."""
import http.client
import io
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import MagicMock, patch

from myflames.connector import ConnectorError
from myflames.ui import ASSET_DIR, WorkspaceServer, api_response

PLAN = (Path(__file__).parent / 'mysql-explain-json-sample.json').read_text(encoding="utf-8")


class TestUnexpectedErrorSecretAccess(unittest.TestCase):
    """Diagnostics have no authority to retrieve a connection's password."""

    def post(self, path, payload, store):
        from email.message import Message
        from myflames import ui
        handler = object.__new__(ui.WorkspaceHandler)
        handler.path = path
        handler.server = types.SimpleNamespace(store=store, token='test-token')
        handler.headers = Message()
        body = json.dumps(payload).encode('utf-8')
        handler.headers['Content-Type'] = 'application/json'
        handler.headers['Content-Length'] = str(len(body))
        handler.headers['X-Myflames-Token'] = handler.server.token
        handler._local_request = lambda: True
        handler._authenticated = lambda: True
        handler._read_body = lambda size: body
        handler._send = MagicMock()
        handler.do_POST()
        return handler._send.call_args[0][:2]

    def test_error_paths_never_read_saved_secrets_or_group_members(self):
        from myflames import ui
        typed = 'typed-error-path-password'
        payload = {'connection': {'profile_id': 'unopened', 'group_name': 'G'},
                   'nested': [{'password': typed}], 'group_name': 'G'}
        paths = ('/api/profiles/list', '/api/live/topology') + tuple(ui._SQL_OUTCOME_PATHS)
        for path in paths:
            for error_type in (KeyError, RuntimeError):
                with self.subTest(path=path, error_type=error_type.__name__):
                    store = MagicMock()
                    store.connection_with_saved_password.side_effect = AssertionError(
                        'diagnostics must never look up a secret')
                    store.list.side_effect = AssertionError(
                        'diagnostics must never enumerate group members')
                    log = io.StringIO()
                    with patch.object(ui, 'api_response', side_effect=error_type(typed)), \
                            patch.object(ui.sys, 'stderr', log):
                        status, response = self.post(path, payload, store)
                    self.assertEqual(status, 400 if error_type is KeyError
                                     and path not in ui._SQL_OUTCOME_PATHS else 500)
                    self.assertIn('[redacted]', log.getvalue())
                    self.assertNotIn(typed, log.getvalue())
                    self.assertNotIn(typed, json.dumps(response))
                    store.connection_with_saved_password.assert_not_called()
                    store.list.assert_not_called()

    def test_removed_peer_and_unopened_member_are_not_read_during_error_logging(self):
        from myflames import secret_store, ui
        from myflames.workspace_store import WorkspaceStore
        with tempfile.TemporaryDirectory() as home, \
                patch.dict(os.environ, {'HOME': home, 'USERPROFILE': home,
                                       'MYFLAMES_SECRET_BACKEND': 'vault'}):
            store = WorkspaceStore()
            saved = 'used-saved-peer-password'
            typed = "typed-'password\\with-newline\nvalue"
            peer = store.save('profile', {'name': 'peer', 'host': 'peer.example',
                             'port': 3306, 'user': 'dba', 'group': 'G'},
                             'peer', password=saved, remember=True)
            store.save('profile', {'name': 'never opened', 'host': 'unused.example',
                       'port': 3306, 'user': 'dba', 'group': 'G'},
                       'unused', password='never-read-secret', remember=True)
            route = {'profile_id': peer['id'], 'host': peer['host'], 'port': 3306,
                     'user': 'dba', 'group_name': 'G'}
            payload = {'connection': route, 'group_name': 'G',
                       'donor': {'host': 'typed.example', 'user': 'dba', 'password': typed}}
            obtained = []

            def used_then_failed(path, request, workspace):
                obtained.append(store.connection_with_saved_password(request['connection'])['password'])
                obtained.append(store.connection_with_saved_password(request['donor'])['password'])
                # The error arrives after consent changed. Nothing here
                # authorizes rereading this peer or opening another member.
                store.assign_profile_group(['peer'], '')
                request['donor'].pop('password')
                lookup.reset_mock()
                members.reset_mock()
                secrets.reset_mock()
                raise RuntimeError('used %s and %s' % tuple(obtained))

            log = io.StringIO()
            with patch.object(store, 'connection_with_saved_password',
                              wraps=store.connection_with_saved_password) as lookup, \
                    patch.object(store, 'list', wraps=store.list) as members, \
                    patch.object(secret_store, 'get_secret', wraps=secret_store.get_secret) as secrets, \
                    patch.object(ui, 'api_response', side_effect=used_then_failed), \
                    patch.object(ui.sys, 'stderr', log):
                status, response = self.post('/api/connect', payload, store)
            self.assertEqual(obtained, [saved, typed])
            self.assertEqual(status, 500)
            lookup.assert_not_called()
            members.assert_not_called()
            secrets.assert_not_called()
            self.assertIn('RuntimeError', log.getvalue())
            self.assertIn('[redacted]', log.getvalue())
            for password in (saved, typed):
                for variant in (password, repr(password)[1:-1], json.dumps(password)[1:-1]):
                    self.assertNotIn(variant, log.getvalue())
                self.assertNotIn(password, json.dumps(response))


class TestWorkspaceAPI(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        env = patch.dict(os.environ, {'HOME': self.temp.name, 'USERPROFILE': self.temp.name,
                                     'MYFLAMES_SECRET_BACKEND': 'vault'})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE', None)
        self.path = Path(self.temp.name) / 'private' / 'workspace.sqlite3'
        self.server = WorkspaceServer(0, store_path=self.path)
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={'poll_interval': 0.01}, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def request(self, path, payload=None, headers=None, method='POST', raw_body=None):
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=5)
        default = {'Content-Type': 'application/json', 'X-Myflames-Token': self.server.token,
                    'Origin': self.server.origin,
                    'Cookie': self.server.cookie_name + '=' + self.server.session_secret}
        default.update(headers or {})
        try:
            body = raw_body if raw_body is not None else json.dumps(payload or {}) if method == 'POST' else None
            conn.request(method, path, body, default)
            response = conn.getresponse()
            raw = response.read()
            body = json.loads(raw) if response.getheader('Content-Type').startswith('application/json') else raw
            return response.status, body, dict(response.getheaders())
        finally:
            conn.close()

    def test_empty_lists_do_not_create_storage(self):
        for kind in ('investigations', 'profiles'):
            status, body, headers = self.request('/api/' + kind + '/list')
            self.assertEqual(status, 200)
            self.assertEqual(body['items'], [])
            if kind == 'profiles':
                # Where a remembered password would go; never a secret.
                self.assertEqual(set(body['secret_store']) - {'error'}, {'backend', 'label', 'available'})
            self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertFalse(self.path.exists())

    def test_request_shape_errors_are_logged_redacted_400s(self):
        from myflames import ui
        secret = 'request-password-for-redaction'
        for error_type in (TypeError, KeyError, AttributeError, RecursionError, OverflowError):
            with self.subTest(error_type=error_type.__name__):
                log = io.StringIO()
                with patch.object(ui, 'api_response', side_effect=error_type('bug with ' + secret)), \
                        patch.object(ui.sys, 'stderr', log):
                    status, body, unused = self.request('/api/profiles/list',
                        {'connection': {'password': secret}})
                self.assertEqual(status, 400)
                self.assertEqual(body, {'error': ui._unexpected_error_message('/api/profiles/list')})
                self.assertIn('unexpected error in POST /api/profiles/list', log.getvalue())
                self.assertIn(error_type.__name__, log.getvalue())
                self.assertIn('[redacted]', log.getvalue())
                self.assertNotIn(secret, log.getvalue())
                self.assertNotIn(secret, json.dumps(body))

    def test_other_backend_errors_remain_logged_redacted_500s(self):
        from myflames import ui
        secret = 'unexpected-request-password'
        log = io.StringIO()
        with patch.object(ui, 'api_response', side_effect=RuntimeError(secret)), \
                patch.object(ui.sys, 'stderr', log):
            status, body, unused = self.request('/api/profiles/list',
                {'connection': {'password': secret}})
        self.assertEqual(status, 500)
        self.assertEqual(body, {'error': ui._unexpected_error_message('/api/profiles/list')})
        self.assertIn('RuntimeError', log.getvalue())
        self.assertIn('[redacted]', log.getvalue())
        self.assertNotIn(secret, log.getvalue())
        self.assertNotIn(secret, json.dumps(body))

    def test_write_internal_errors_after_send_are_logged_redacted_500s(self):
        from myflames import ui
        secret = 'write-readback-redaction-secret'
        # Exercise every SQL-sending route, including reviewed actions, kill,
        # editor, lifecycle and topology changes. A read-back bug cannot prove
        # that the statement which preceded it was refused.
        paths = ui._WRITE_PATHS + ('/api/table-data/apply', '/api/table-data/cancel', '/api/table-data/close',
                                  '/api/editor/rollback', '/api/editor/stop', '/api/editor/close', '/api/editor/use',
                                  '/api/lifecycle/cancel', '/api/live/cancel',
                                  # Cancelling a host command cannot prove that it did not run.
                                  '/api/live/cluster/recovery/cancel', '/api/remote/action/cancel',
                                  '/api/remote/trace/cancel',
                                  '/api/import/csv/stop')
        self.assertEqual(set(paths), set(ui._SQL_OUTCOME_PATHS))
        for path in paths:
            for error_type in (TypeError, KeyError, AttributeError, RecursionError,
                               OverflowError, RuntimeError, OSError):
                with self.subTest(path=path, error_type=error_type.__name__):
                    sent = []
                    def execute_then_read_back(*args):
                        sent.append(path)
                        raise error_type('read-back failed with ' + secret)
                    log = io.StringIO()
                    with patch.object(ui, 'api_response', side_effect=execute_then_read_back), \
                            patch.object(ui.sys, 'stderr', log):
                        status, body, unused = self.request(path, {'connection': {'password': secret}})
                    self.assertEqual(sent, [path])
                    self.assertEqual(status, 500)
                    self.assertEqual(body, {'error': ui._unexpected_error_message(path)})
                    self.assertIn('outcome is unknown', body['error'])
                    self.assertIn(error_type.__name__, log.getvalue())
                    self.assertIn('[redacted]', log.getvalue())
                    self.assertNotIn(secret, log.getvalue())
                    self.assertNotIn(secret, json.dumps(body))

    def test_reviewed_executor_readback_error_after_transport_send_is_500(self):
        from myflames import reviewed_writes, ui
        secret = 'reviewed-readback-redaction-secret'
        sent = []
        transport = types.SimpleNamespace(run_write=lambda sql, **kwargs: sent.append(sql))
        plan = {'action': 'servers_load', 'statements': ['LOAD MYSQL SERVERS TO RUNTIME;'],
                'expect': {'engine': 'proxysql'}}

        def read_back():
            self.assertTrue(sent, 'the transport has already sent SQL')
            raise KeyError(secret)

        def handle(*args):
            return reviewed_writes.execute(transport, plan, lambda: plan, 'proxysql-action-1.0',
                                           read_after=read_back)

        log = io.StringIO()
        with patch.object(ui, 'api_response', side_effect=handle), patch.object(ui.sys, 'stderr', log):
            status, body, unused = self.request('/api/live/proxysql/action',
                {'connection': {'password': secret}})
        self.assertEqual(sent, plan['statements'])
        self.assertEqual(status, 500)
        self.assertIn('outcome is unknown', body['error'])
        self.assertIn('KeyError', log.getvalue())
        self.assertNotIn(secret, log.getvalue())
        self.assertNotIn(secret, json.dumps(body))

    def test_read_with_malformed_field_keeps_logged_400(self):
        from myflames import ui
        log = io.StringIO()
        with patch.object(ui.sys, 'stderr', log):
            status, body, unused = self.request('/api/report/export',
                {'report': {'schema_version': 'report-1.0'}, 'format': 'text'})
        self.assertEqual(status, 400)
        self.assertIn('error', body)
        self.assertIn('KeyError', log.getvalue())
    def test_handler_error_log_redacts_sql_and_url_credentials(self):
        from myflames import ui
        messages = (
            "ALTER USER app IDENTIFIED BY 'secret1'",
            'failed to read mysql://app:secret2@db.example/schema',
            "IDENTIFIED BY 'secret1'; mysql://app:secret2@db.example/schema",
        )
        for message in messages:
            with self.subTest(message=message):
                log = io.StringIO()
                with patch.object(ui, 'api_response', side_effect=KeyError(message)), \
                        patch.object(ui.sys, 'stderr', log):
                    status, body, unused = self.request('/api/profiles/list')
                self.assertIn(status, (400, 500))
                self.assertEqual(body, {'error': ui._unexpected_error_message('/api/profiles/list')})
                logged = log.getvalue()
                self.assertIn('KeyError', logged)
                self.assertIn('[redacted]', logged)
                for secret in ('secret1', 'secret2'):
                    self.assertNotIn(secret, logged)
                    self.assertNotIn(secret, json.dumps(body))

    def test_handler_error_traceback_is_bounded_after_redaction(self):
        from myflames import ui
        messages = (
            "IDENTIFIED BY 'secret1'; " + 'x' * (128 * 1024),
            # The credential begins before the cap and ends well beyond it.
            # Truncating first would leave an open literal with secret bytes.
            'x' * 62000 + " IDENTIFIED BY '" + 'boundary-secret' * 1000 + "'",
        )
        for message in messages:
            with self.subTest(length=len(message)):
                log = io.StringIO()
                with patch.object(ui, 'api_response', side_effect=KeyError(message)), \
                        patch.object(ui.sys, 'stderr', log):
                    unused, body, unused_headers = self.request('/api/profiles/list')
                logged = log.getvalue()
                self.assertTrue('secret1' not in logged and 'boundary-secret' not in logged,
                                'the complete secret must be redacted before truncating the log')
                self.assertIn('[redacted]', logged)
                self.assertLessEqual(len(logged), 64 * 1024 + 128)

    def test_incomplete_report_and_wrong_plan_field_types_are_400s(self):
        from myflames import ui
        cases = (
            ('/api/report/export', {'report': {'schema_version': 'report-1.0'}, 'format': 'text'}),
            ('/api/report/export', {'report': {'schema_version': 'report-1.0', 'summary': {}},
                                    'format': 'text'}),
            ('/api/analyze', {'plan': json.dumps({'operation': 'Table scan on t',
                                                'actual_last_row_ms': 1,
                                                'actual_loops': {'invalid': 1}})}),
        )
        for path, payload in cases:
            with self.subTest(path=path, payload=payload), patch.object(ui.sys, 'stderr', io.StringIO()):
                status, body, unused = self.request(path, payload)
                self.assertEqual(status, 400)
                if path == '/api/report/export':
                    self.assertEqual(body, {'error': ui._unexpected_error_message(path)})
                else:
                    # The parser already validates numeric plan fields and
                    # keeps its useful ValueError message at this boundary.
                    self.assertIn('actual_loops', body['error'])

    def test_malformed_and_overdeep_request_json_stay_400(self):
        from myflames import ui
        for raw in ('{"broken":', '[' * 1000):
            with self.subTest(raw_length=len(raw)):
                log = io.StringIO()
                with patch.object(ui, 'api_response') as endpoint, patch.object(ui.sys, 'stderr', log):
                    status, body, unused = self.request('/api/profiles/list', raw_body=raw)
                self.assertEqual(status, 400)
                self.assertIn('error', body)
                endpoint.assert_not_called()
                self.assertEqual(log.getvalue(), '')

        loads = json.loads
        def decode(raw):
            if raw == '{"deep":true}':
                raise RecursionError('decoder stack exhausted')
            return loads(raw)

        with patch.object(ui.json, 'loads', side_effect=decode), patch.object(ui, 'api_response') as endpoint:
            status, body, unused = self.request('/api/profiles/list', raw_body='{"deep":true}')
        self.assertEqual(status, 400)
        self.assertIn('too deeply nested', body['error'])
        endpoint.assert_not_called()

    def test_overdeep_plan_text_stays_a_validation_400(self):
        plan = ('{"operation":"Filter","inputs":[' * 1000 +
                '{"operation":"Table scan on t"}' + ']}' * 1000)
        status, body, unused = self.request('/api/analyze', {'plan': plan})
        self.assertEqual(status, 400)
        self.assertIn('maximum 80 levels', body['error'])

    def test_lifecycle_add_prunes_all_owners_without_jobs_polling(self):
        from myflames import ui
        for number in range(60):
            job = types.SimpleNamespace(id='finished-%d' % number, state='done', thread=None,
                created=time.monotonic(), start=lambda: None, snapshot=lambda: {}, close=lambda: None)
            ui._lifecycle_add(self.server, job, 'target',
                {'host': 'host-%d' % (number % 6), 'port': 3306, 'user': 'app'})
            self.assertLessEqual(len(self.server.lifecycle_owners), self.server.lifecycle.KEEP)
        self.assertEqual(set(self.server.lifecycle_owners), set(self.server.lifecycle.jobs))
        self.assertEqual(len(self.server.lifecycle_owners), self.server.lifecycle.KEEP)

    def test_client_settings_internal_key_error_reaches_logged_400(self):
        from myflames import client_tools, lifecycle, ui
        secret = 'client-settings-redaction-secret'
        discovered = {'installations': [], 'shells': [], 'skipped': []}
        log = io.StringIO()
        with patch.object(client_tools, 'discover_choices', return_value=discovered), \
                patch.object(client_tools, 'choice_keys', return_value=(
                    {'mysql': None, 'mariadb': None}, {'mysql': None, 'mariadb': None})), \
                patch.object(lifecycle, '_connect'), \
                patch.object(lifecycle, 'read_server', side_effect=KeyError(secret)), \
                patch.object(ui.sys, 'stderr', log):
            # The sign-in only runs for a click that sends read_server: true.
            status, body, unused = self.request('/api/client/tools',
                {'connection': {'host': 'db', 'port': 3306, 'user': 'app', 'password': secret},
                 'read_server': True})
        self.assertEqual(status, 400)
        self.assertEqual(body, {'error': ui._unexpected_error_message('/api/client/tools')})
        self.assertIn('KeyError', log.getvalue())
        self.assertIn('[redacted]', log.getvalue())
        self.assertNotIn(secret, log.getvalue())
        self.assertNotIn('server-read', json.dumps(body))

    def test_group_probe_and_topology_member_internal_errors_mark_only_that_member_failed(self):
        from myflames import topology_group, ui
        from myflames.workspace_store import ENDPOINT_FIELDS
        secret = 'saved-group-redaction-secret'
        first_uuid = '11111111-1111-4111-8111-111111111111'
        for name in ('first', 'second'):
            self.server.store.save('profile',
                {'name': name, 'host': name + '.example', 'port': 3306, 'user': 'app'},
                name, password=secret if name == 'second' else 'first-member-password', remember=True)
        self.server.store.save_connection_group('G', ['first', 'second'])
        active = self.server.store.get('profile', 'first')
        connection = dict({key: active.get(key) for key in ENDPOINT_FIELDS},
                          profile_id='first', group_name='G')

        def fake_identity(_conn, member, read_position=True):
            if member['profile_id'] == 'second':
                raise KeyError(secret)
            member.update(engine='mysql', product='MySQL', version='8.0.36',
                          role='primary', state='ONLINE', server_uuid=first_uuid)
            return {}, 'first member read'

        for path, payload, fault in (
                ('/api/connect', {'group_name': 'G', 'active_member_profile_id': 'first',
                                 'probe_members': True},
                 patch.object(ui, '_member_live_facts', side_effect=[
                     {'server_uuid': first_uuid, 'role': 'PRIMARY', 'state': 'ONLINE'},
                     KeyError(secret)])),
                ('/api/live/topology', {'connection': connection, 'section': 'members'},
                 patch.object(topology_group, '_identity', side_effect=fake_identity))):
            with self.subTest(path=path):
                log = io.StringIO()
                with fault, patch.object(ui, '_connection_test_report', return_value={}), \
                        patch.object(ui.sys, 'stderr', log):
                    status, body, unused = self.request(path, payload)
                self.assertEqual(status, 200)
                if path == '/api/connect':
                    members = {m['profile_id']: m for m in body['group_connection']['members']}
                    self.assertTrue(members['first']['reachable'])
                    self.assertEqual(members['first']['server_uuid'], first_uuid)
                    self.assertFalse(members['second']['reachable'])
                    self.assertIsNone(members['second']['server_uuid'])
                else:
                    members = {m['profile_id']: m for m in body['members']}
                    self.assertEqual(members['first']['outcome'], 'read')
                    self.assertEqual(members['first']['server_uuid'], first_uuid)
                    self.assertEqual(members['second']['outcome'], 'failed')
                    self.assertIsNone(members['second']['server_uuid'])
                    self.assertEqual(body['summary']['read'], 1)
                    self.assertEqual(body['summary']['failed'], 1)
                logged = log.getvalue()
                self.assertEqual(logged.count('myflames: unexpected error'), 1)
                self.assertIn('KeyError', logged)
                self.assertIn('[redacted]', logged)
                self.assertNotIn(secret, logged)
                self.assertNotIn(secret, json.dumps(body))

    def test_cancel_routes_unexpected_error_after_cancel_returns_500_outcome_unknown(self):
        from myflames import csv_import_api, dbops, ui
        secret = 'cancel-outcome-secret'
        connection = {'host': 'db.example', 'port': 3306, 'user': 'dba', 'password': secret}
        cancelled = []

        def fail_snapshot():
            raise KeyError('post-cancel snapshot error ' + secret)

        def lc_cancel():
            lc_job.state = 'cancelled'
            cancelled.append('/api/lifecycle/cancel')

        def lc_snapshot():
            if '/api/lifecycle/cancel' in cancelled:
                fail_snapshot()
            return {'id': 'lc-cancel-outcome', 'state': lc_job.state}

        lc_job = types.SimpleNamespace(
            id='lc-cancel-outcome', state='running', thread=None, created=time.monotonic(),
            lock=threading.Lock(), connection_id=None, cancelled=threading.Event(),
            passwords=(secret,),
            start=lambda: None, cancel=lc_cancel, snapshot=lc_snapshot, close=lambda: None)
        ui._lifecycle_add(self.server, lc_job, 'target', connection)

        identity = dbops.identity_endpoint(dbops.connection_identity(connection))
        live_job = types.SimpleNamespace(
            id='live-cancel-outcome', identity=identity, created=time.monotonic(), state='running',
            options={'password': secret},
            cancel=lambda: cancelled.append('/api/live/cancel'),
            snapshot=fail_snapshot, _request_cancel=lambda: None)
        with self.server.jobs.lock:
            self.server.jobs.jobs[live_job.id] = live_job

        progress = csv_import_api.registry(self.server).start_progress('csv-stop-outcome-0001', 'apply')
        def stop_then_fail():
            cancelled.append('/api/import/csv/stop')
            raise RuntimeError('post-kill stop error ' + secret)
        progress.killer(stop_then_fail)

        cases = (
            ('/api/lifecycle/cancel', {'id': lc_job.id, 'connection': connection}, 'KeyError'),
            ('/api/live/cancel', {'id': live_job.id, 'connection': connection}, 'KeyError'),
            ('/api/import/csv/stop', {'progress_id': 'csv-stop-outcome-0001', 'connection': connection}, 'RuntimeError'),
        )
        for path, payload, error_name in cases:
            with self.subTest(path=path):
                log = io.StringIO()
                with patch.object(ui.sys, 'stderr', log):
                    status, body, _ = self.request(path, payload)
                self.assertIn(path, cancelled)
                self.assertEqual(status, 500)
                self.assertEqual(body, {'error': ui._unexpected_error_message(path)})
                self.assertIn('outcome is unknown', body['error'])
                self.assertIn(error_name, log.getvalue())
                self.assertIn('[redacted]', log.getvalue())
                self.assertNotIn(secret, log.getvalue())
                self.assertNotIn(secret, json.dumps(body))

    def test_sql_outcome_path_disconnect_during_200_send_and_error_before_send(self):
        from myflames import ui
        secret = 'editor-send-disconnect-secret'
        orig_send = ui.WorkspaceHandler._send

        for error_type in (BrokenPipeError, ConnectionResetError, TimeoutError):
            with self.subTest(phase='during_200_send', error_type=error_type.__name__):
                sends = []
                handlers = []
                def send_with_body_disconnect(handler, status, body, *args, **kwargs):
                    sends.append(status)
                    handlers.append(handler)
                    if status == 200:
                        orig_write = handler.wfile.write
                        writes = [0]
                        def failing_write(data):
                            writes[0] += 1
                            if writes[0] == 1:
                                return orig_write(data)
                            raise error_type('client closed mid-reply')
                        handler.wfile.write = failing_write
                    return orig_send(handler, status, body, *args, **kwargs)

                log = io.StringIO()
                with patch.object(ui, 'api_response', return_value={'ok': True}), \
                        patch.object(ui.WorkspaceHandler, '_send', new=send_with_body_disconnect), \
                        patch.object(ui.sys, 'stderr', log):
                    with self.assertRaises((http.client.HTTPException, OSError)):
                        self.request('/api/editor/run', {'connection': {'password': secret}})
                self.assertEqual(sends, [200])
                self.assertEqual(log.getvalue(), '')
                self.assertTrue(handlers[-1].close_connection)

        for error_type in (BrokenPipeError, ConnectionResetError, TimeoutError, RuntimeError):
            with self.subTest(phase='before_send', error_type=error_type.__name__):
                sends = []
                def spy_send(handler, status, body, *args, **kwargs):
                    sends.append(status)
                    return orig_send(handler, status, body, *args, **kwargs)

                log = io.StringIO()
                with patch.object(ui, 'api_response', side_effect=error_type('failed before send ' + secret)), \
                        patch.object(ui.WorkspaceHandler, '_send', new=spy_send), \
                        patch.object(ui.sys, 'stderr', log):
                    status, body, _ = self.request('/api/editor/run', {'connection': {'password': secret}})
                self.assertEqual(sends, [500])
                self.assertEqual(status, 500)
                self.assertEqual(body, {'error': ui._unexpected_error_message('/api/editor/run')})
                self.assertIn('outcome is unknown', body['error'])
                self.assertIn(error_type.__name__, log.getvalue())
                self.assertIn('[redacted]', log.getvalue())
                self.assertNotIn(secret, log.getvalue())
                self.assertNotIn(secret, json.dumps(body))

        with self.subTest(phase='json_encode_error_in_200_send'):
            log = io.StringIO()
            with patch.object(ui, 'api_response', return_value={'bad': object()}), \
                    patch.object(ui.sys, 'stderr', log):
                status, body, _ = self.request('/api/editor/run', {'connection': {'password': secret}})
            self.assertEqual(status, 500)
            self.assertEqual(body, {'error': ui._unexpected_error_message('/api/editor/run')})
            self.assertIn('TypeError', log.getvalue())
            self.assertNotIn(secret, log.getvalue())

    def test_body_read_disconnect_on_sql_outcome_path_is_quiet(self):
        from myflames import ui
        orig_send = ui.WorkspaceHandler._send
        # socket.timeout is an alias of TimeoutError on newer Python; keep one of each.
        error_types = tuple(dict.fromkeys((BrokenPipeError, ConnectionResetError, ConnectionAbortedError,
                                           TimeoutError, socket.timeout)))
        for error_type in error_types:
            with self.subTest(error_type=error_type.__name__):
                sends = []

                def spy_send(handler, status, body, *args, **kwargs):
                    sends.append(status)
                    return orig_send(handler, status, body, *args, **kwargs)

                log = io.StringIO()
                # The client goes away while its body is read: payload stays
                # None, api_response never runs, nothing was sent to any server.
                with patch.object(ui.WorkspaceHandler, '_read_body',
                                  side_effect=error_type('client gone mid-body')), \
                        patch.object(ui.WorkspaceHandler, '_send', new=spy_send), \
                        patch.object(ui.sys, 'stderr', log), \
                        patch.object(ui, 'api_response',
                                     side_effect=AssertionError('api_response must not run')):
                    with self.assertRaises((http.client.HTTPException, OSError)):
                        self.request('/api/editor/run', {'connection': {'host': 'db.example'}})
                self.assertEqual(sends, [], 'no response is sent on the dead socket')
                self.assertEqual(log.getvalue(), '')

    def test_error_answer_to_a_reset_client_writes_no_traceback(self):
        import struct
        from myflames import ui
        secret = 'reset-client-password-a91c'
        sql_secret = 'reset-client-sql-literal-77f0'

        def fail(path, payload, workspace=None):
            time.sleep(0.4)  # the client resets while the request is worked on
            try:
                raise ConnectorError("client exited 1: ERROR 1064 near 'IDENTIFIED BY '%s'' "
                                     "; option file password=%s" % (sql_secret, secret))
            except ConnectorError as exc:
                ui._reraise_redacted(exc, secret)

        log = io.StringIO()
        with patch.object(ui, 'api_response', side_effect=fail), \
                patch.object(ui.sys, 'stderr', log):
            conn = http.client.HTTPConnection(*self.server.server_address)
            try:
                conn.request('POST', '/api/connection/test',
                             json.dumps({'connection': {'host': 'db.example', 'password': secret}}),
                             {'Content-Type': 'application/json', 'X-Myflames-Token': self.server.token,
                              'Origin': self.server.origin,
                              'Cookie': self.server.cookie_name + '=' + self.server.session_secret})
                # An aborted fetch: reset before the error answer is written.
                conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            finally:
                conn.close()
            deadline = time.monotonic() + 5
            while (self.server._worker_slots._value != self.server.MAX_REQUEST_WORKERS
                   and time.monotonic() < deadline):
                time.sleep(0.01)
        self.assertEqual(self.server._worker_slots._value, self.server.MAX_REQUEST_WORKERS,
                         'the reset request never released its worker')
        text = log.getvalue()
        self.assertNotIn('Exception occurred during processing', text)
        self.assertNotIn(secret, text)
        self.assertNotIn(sql_secret, text)

    def test_handle_error_logs_the_error_without_its_chained_traceback(self):
        from myflames import ui
        secret = 'handle-error-chain-secret-52e7'
        log = io.StringIO()
        try:
            try:
                raise ValueError('original text with ' + secret)
            except ValueError:
                raise BrokenPipeError('client closed the socket')
        except BrokenPipeError:
            with patch.object(ui.sys, 'stderr', log):
                self.server.handle_error(object(), ('127.0.0.1', 1))
        text = log.getvalue()
        self.assertNotIn('Exception occurred during processing', text)
        self.assertNotIn(secret, text)
        self.assertNotIn('ValueError', text)
        self.assertIn('BrokenPipeError', text)

    def test_error_inside_api_response_on_lifecycle_cancel_keeps_500(self):
        from myflames import ui
        log = io.StringIO()
        with patch.object(ui, 'api_response', side_effect=RuntimeError('post-cancel read-back bug')), \
                patch.object(ui.sys, 'stderr', log):
            status, body, _ = self.request('/api/lifecycle/cancel',
                                           {'id': 'job-1', 'connection': {'host': 'db.example'}})
        self.assertEqual(status, 500)
        self.assertEqual(body, {'error': ui._unexpected_error_message('/api/lifecycle/cancel')})
        self.assertIn('outcome is unknown', body['error'])
        self.assertIn('RuntimeError', log.getvalue())

    def test_investigation_save_update_list_and_delete(self):
        value = {'schema_version': 'investigation-1.0', 'name': 'Before index',
                 'plans': [{'id': 'base', 'name': 'Original', 'raw': PLAN}], 'baseline_id': 'base'}
        status, first, _ = self.request('/api/investigations/save', {'value': value})
        self.assertEqual(status, 200)
        self.assertTrue(first['id'])
        value['name'] = 'After index'
        status, changed, _ = self.request('/api/investigations/save', {'id': first['id'], 'value': value})
        self.assertEqual(status, 200)
        status, listed, _ = self.request('/api/investigations/list')
        self.assertEqual(status, 200)
        # A summary page; the complete bundle comes from investigations/get.
        self.assertEqual(listed, {'schema_version': 'investigation-list-1.0', 'next_cursor': None, 'items': [{
            'id': first['id'], 'updated_at': changed['updated_at'], 'schema_version': 'investigation-summary-1.0',
            'name': 'After index', 'notes': '', 'tags': [], 'baseline_id': 'base',
            'plans': [{'id': 'base', 'name': 'Original'}]}]})
        status, bundle, _ = self.request('/api/investigations/get', {'id': first['id']})
        self.assertEqual((status, bundle), (200, changed))
        self.assertEqual(changed['name'], 'After index')
        status, body, _ = self.request('/api/investigations/delete', {'id': first['id']})
        self.assertEqual((status, body), (200, {'deleted': True}))
        self.assertEqual(self.request('/api/investigations/list')[1],
                         {'schema_version': 'investigation-list-1.0', 'items': [], 'next_cursor': None})
        status, body, _ = self.request('/api/investigations/get', {'id': first['id']})
        self.assertEqual(status, 400)
        self.assertIn('no longer exists', body['error'])

    def test_profile_save_drops_secrets_and_kind_isolation_holds(self):
        value = {'name': 'Reporting', 'host': 'db.example', 'port': '3307', 'user': 'reader',
                 'password': 'secret-for-test', 'connection': {'password': 'secret-for-test'}}
        status, saved, _ = self.request('/api/profiles/save', {'value': value})
        self.assertEqual(status, 200)
        self.assertNotIn('secret-for-test', json.dumps(saved))
        self.assertNotIn('password', saved)
        self.assertEqual(saved['port'], 3307)
        self.assertNotIn(b'secret-for-test', self.path.read_bytes())
        self.request('/api/investigations/delete', {'id': saved['id']})
        self.assertEqual(self.request('/api/profiles/list')[1]['items'], [saved])
        self.request('/api/profiles/delete', {'id': saved['id']})
        self.assertEqual(self.request('/api/profiles/list')[1]['items'], [])

    def test_workspace_routes_require_current_token_and_same_origin(self):
        routes = ('/api/investigations/list', '/api/investigations/get', '/api/investigations/save', '/api/profiles/save',
                  '/api/live/start', '/api/live/status', '/api/live/cancel', '/api/connection/test')
        with patch.object(self.server.jobs, 'start') as start, \
                patch('myflames.connector.MySQLConnection') as connect:
            for route in routes:
                for headers in ({'X-Myflames-Token': ''}, {'Origin': 'https://example.com'}, {'Host': 'evil.test'}):
                    with self.subTest(route=route, headers=headers):
                        self.assertEqual(self.request(route, headers=headers)[0], 403)
            start.assert_not_called()
            connect.assert_not_called()
        self.assertFalse(self.path.exists())

    def test_live_start_status_and_cancel_share_server_job_manager(self):
        job = MagicMock()
        job.snapshot.return_value = {'id': 'job-1', 'state': 'running', 'progress': 1}
        value = {'connection': {'host': 'localhost'}, 'query': 'SELECT 1'}
        with patch.object(self.server.jobs, 'start', return_value={'id': 'job-1', 'state': 'queued'}) as start, \
                patch.object(self.server.jobs, 'get', return_value=job) as get:
            status, body, _ = self.request('/api/live/start', value)
            self.assertEqual((status, body), (200, {'id': 'job-1', 'state': 'queued'}))
            start.assert_called_once_with(value)
            status, body, _ = self.request('/api/live/status', {'id': 'job-1'})
            self.assertEqual((status, body['state']), (200, 'running'))
            job.cancel.side_effect = lambda: setattr(job.snapshot, 'return_value', {'id': 'job-1', 'state': 'cancelled'})
            status, body, _ = self.request('/api/live/cancel', {'id': 'job-1'})
            self.assertEqual((status, body['state']), (200, 'cancelled'))
            job.cancel.assert_called_once_with()
            self.assertEqual(get.call_count, 2)
        self.assertFalse(self.path.exists())

    def test_invalid_live_parameters_and_missing_jobs_return_400(self):
        values = ({}, {'connection': {}, 'query': 'DELETE FROM t'},
                  {'connection': {}, 'query': 'SELECT 1', 'repeat': 0},
                  {'connection': {}, 'query': 'SELECT 1', 'parameters': []},
                  {'connection': {'port': 0}, 'query': 'SELECT 1'},
                  {'connection': {}, 'query': 'SELECT 1', 'timeout': 301})
        with patch('myflames.live.MySQLConnection') as connection:
            for value in values:
                with self.subTest(value=value):
                    status, body, _ = self.request('/api/live/start', value)
                    self.assertEqual(status, 400)
                    self.assertIn('error', body)
            connection.assert_not_called()
        for route in ('/api/live/status', '/api/live/cancel'):
            self.assertEqual(self.request(route, {'id': 'unknown'})[0], 400)

    def test_connection_test_uses_validated_options_and_returns_schemas(self):
        with patch('myflames.connector.MySQLConnection') as connection:
            conn = connection.return_value.__enter__.return_value
            conn.server_version.return_value = '9.7.0'
            conn.is_mariadb.return_value = False
            conn.server_version_comment.return_value = 'MySQL Community Server - GPL'
            conn.duckdb_facet.return_value = None
            conn.query_rows.return_value = [['inventory'], [], ['reporting']]
            status, body, _ = self.request('/api/connection/test', {'connection': {
                'host': 'localhost', 'port': '3307', 'password': 'secret-for-test'}})
            self.assertNotIn('duckdb', body)
            self.assertEqual((status, body), (200, {'version': '9.7.0', 'engine': 'mysql', 'flavor': 'mysql',
                                                    'product': 'MySQL', 'schemas': ['inventory', 'reporting'],
                                                    'databases': ['inventory', 'reporting'],
                                                    'databases_truncated': False}))
            self.assertEqual(connection.call_args[1]['port'], 3307)
            self.assertEqual(connection.call_args[1]['password'], 'secret-for-test')
            conn.query_rows.assert_called_once_with('SHOW DATABASES')
            connection.return_value.__exit__.assert_called_once()
        self.assertFalse(self.path.exists())

    def test_connection_errors_are_json_client_errors(self):
        with patch('myflames.connector.MySQLConnection', side_effect=ConnectorError('Connection refused')):
            status, body, _ = self.request('/api/connection/test', {'connection': {}})
        self.assertEqual(status, 400)
        self.assertIn('Connection refused', body['error'])

    def test_invalid_saved_records_return_400(self):
        for path, value in (('/api/investigations/save', {}),
                            ('/api/investigations/save', {'schema_version': 'investigation-1.0', 'plans': [{}]}),
                            ('/api/profiles/save', {'host': 'a\npassword=b'})):
            with self.subTest(path=path, value=value):
                status, body, _ = self.request(path, {'value': value})
                self.assertEqual(status, 400)
                self.assertIn('error', body)
        self.assertFalse(self.path.exists())

    @unittest.skipUnless((ASSET_DIR / 'index.html').is_file(),
                         'Workspace assets are not built; run `npm ci` and `npm run build` in apps/workspace')
    def test_bundled_project_logo_is_served_as_png(self):
        logos = list((ASSET_DIR / 'assets').glob('myflames-logo.png'))
        self.assertEqual(len(logos), 1)
        status, body, headers = self.request('/assets/' + logos[0].name, method='GET')
        self.assertEqual(status, 200)
        self.assertEqual(headers['Content-Type'].split(';')[0], 'image/png')
        self.assertEqual(body, logos[0].read_bytes())
        self.assertEqual(body, (Path(__file__).resolve().parents[1] / 'docs/brand/myflames-app-logo.png').read_bytes())
        self.assertTrue(body.startswith(b'\x89PNG\r\n\x1a\n'))
        self.assertEqual(headers['X-Content-Type-Options'], 'nosniff')

    def test_earlier_hashed_logo_urls_are_gone(self):
        # The workspace is not GA: logo URLs of earlier bundles are not kept.
        for name in ('myflames-BpuTIrWf.jpeg', 'logo-BpuTIrWf.jpeg',
                     'myflames-icon-v2-CFba5YPm.png'):
            with self.subTest(name=name):
                status, unused, unused_headers = self.request('/assets/' + name, method='GET')
                self.assertEqual(status, 404)

    @unittest.skipUnless((ASSET_DIR / 'index.html').is_file(),
                         'Workspace assets are not built; run `npm ci` and `npm run build` in apps/workspace')
    def test_page_favicon_versions_stable_logo_url(self):
        status, body, _ = self.request('/', method='GET')
        self.assertEqual(status, 200)
        self.assertIn(b'href="/assets/myflames-logo.png?v=4"', body)
        status, icon, headers = self.request('/assets/myflames-logo.png?v=2', method='GET')
        self.assertEqual(status, 200)
        self.assertEqual(icon, (ASSET_DIR / 'assets' / 'myflames-logo.png').read_bytes())
        self.assertEqual(headers['Content-Type'].split(';')[0], 'image/png')

    def test_asset_names_stay_inside_the_assets_folder(self):
        # Drive-qualified names, alternate data streams and device names are
        # refused before any filesystem lookup, on every OS (SA1-2).
        calls = []
        is_file, read_bytes = Path.is_file, Path.read_bytes

        def recorded_is_file(path):
            calls.append(path)
            return is_file(path)

        def recorded_read_bytes(path):
            calls.append(path)
            return read_bytes(path)

        folder = (ASSET_DIR / 'assets').resolve()
        with patch.object(Path, 'is_file', recorded_is_file), \
                patch.object(Path, 'read_bytes', recorded_read_bytes):
            for name in ('D:x.js', 'C:x.js', 'app.js:s.js', 'CON.js'):
                with self.subTest(name=name):
                    status, body, headers = self.request('/assets/' + name, method='GET')
                    self.assertEqual(status, 404)
                    self.assertEqual(headers['Cross-Origin-Resource-Policy'], 'same-origin')
        for touched in calls:
            resolved = Path(touched).resolve()
            self.assertTrue(resolved == folder or folder in resolved.parents,
                            'asset lookup touched %s outside %s' % (resolved, folder))

    def test_every_answer_carries_resource_policy_without_a_server_banner(self):
        fixtures = Path(__file__).parent / 'fixtures' / 'workspace'
        with patch('myflames.ui.ASSET_DIR', fixtures):
            checks = (
                (200, self.request('/', method='GET')),
                (404, self.request('/assets/missing.js', method='GET')),
                (403, self.request('/', method='GET', headers={'Host': 'evil.example'})),
            )
        for expected, (status, unused, headers) in checks:
            self.assertEqual(status, expected)
            self.assertEqual(headers['Cross-Origin-Resource-Policy'], 'same-origin')
            self.assertEqual(headers['X-Content-Type-Options'], 'nosniff')
            self.assertEqual(headers['X-Frame-Options'], 'DENY')
            self.assertEqual(headers['Cache-Control'], 'no-store')
            self.assertNotIn('Server', headers)
        # The HTML page keeps its policy; non-HTML answers never grow one.
        from myflames.ui import CONTENT_SECURITY_POLICY
        with patch('myflames.ui.ASSET_DIR', fixtures):
            self.assertEqual(self.request('/', method='GET')[2]['Content-Security-Policy'],
                             CONTENT_SECURITY_POLICY)
            self.assertIsNone(self.request('/assets/missing.js', method='GET')[2].get('Content-Security-Policy'))

    def test_stdlib_error_answers_carry_security_headers(self):
        # A request line beyond the stdlib limit is refused by send_error,
        # which bypasses _send; it still gets the security headers (H-a).
        connection = socket.create_connection(self.server.server_address, timeout=5)
        try:
            connection.sendall(b'GET /' + b'x' * 70000 + b' HTTP/1.1\r\nHost: x\r\n\r\n')
            raw = connection.recv(65536)
        finally:
            connection.close()
        lines = raw.split(b'\r\n\r\n', 1)[0].decode('latin-1').split('\r\n')
        self.assertEqual(lines[0].split()[1], '414')
        headers = dict(line.split(': ', 1) for line in lines[1:] if ': ' in line)
        self.assertEqual(headers['Cross-Origin-Resource-Policy'], 'same-origin')
        self.assertEqual(headers['X-Content-Type-Options'], 'nosniff')
        self.assertEqual(headers['X-Frame-Options'], 'DENY')
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertNotIn('Server', headers)

    def test_sec_fetch_site_refuses_cross_site_gets(self):
        # A web page on another origin must learn nothing (SA1-3). The
        # desktop shell's own loads are same-origin and keep working.
        fixtures = Path(__file__).parent / 'fixtures' / 'workspace'
        with patch('myflames.ui.ASSET_DIR', fixtures):
            for site in ('same-origin', 'none'):
                with self.subTest(site=site):
                    status, unused, headers = self.request('/', method='GET',
                                                           headers={'Sec-Fetch-Site': site})
                    self.assertEqual(status, 200)
                    self.assertEqual(headers['Cross-Origin-Resource-Policy'], 'same-origin')
            for site in ('cross-site', 'same-site'):
                for path in ('/', '/assets/missing.js'):
                    with self.subTest(site=site, path=path):
                        status, body, headers = self.request(path, method='GET',
                                                             headers={'Sec-Fetch-Site': site})
                        self.assertEqual(status, 403)
                        self.assertEqual(body, {'error': 'Cross-site requests are not allowed.'})
                        self.assertEqual(headers['Cross-Origin-Resource-Policy'], 'same-origin')
            # Without the header (older shells, direct fetches) nothing changes.
            self.assertEqual(self.request('/', method='GET')[0], 200)

    def test_direct_workspace_routes_require_workspace_context(self):
        with self.assertRaisesRegex(ValueError, 'running workspace'):
            api_response('/api/investigations/list', {})

    def test_analysis_returns_normalized_imported_capture(self):
        status, body, _ = self.request('/api/analyze', {'plan': PLAN, 'capture': {
            'mode': 'analyze', 'password': 'secret-for-test', 'connection': {'password': 'secret-for-test'}}})
        self.assertEqual(status, 200)
        self.assertEqual(body['capture']['runs'], [])
        self.assertEqual(body['capture']['warnings'], [])
        self.assertEqual(body['capture']['measurements']['count'], 0)
        self.assertNotIn('secret-for-test', json.dumps(body))

    def test_bad_imported_capture_returns_400_for_analysis_and_save(self):
        for capture in ([], {'runs': 1}, {'runs': [None]}, {'variables': []},
                        {'runs': [{'total_time_ms': float('nan')}]},
                        {'runs': [{'plan': '{}'}]}, {'warnings': 'warning'}):
            with self.subTest(capture=capture):
                status, body, _ = self.request('/api/analyze', {'plan': PLAN, 'capture': capture})
                self.assertEqual(status, 400)
                self.assertIn('error', body)
                value = {'schema_version': 'investigation-1.0', 'plans': [
                    {'id': 'plan', 'raw': PLAN, 'capture': capture}]}
                status, body, _ = self.request('/api/investigations/save', {'value': value})
                self.assertEqual(status, 400)
                self.assertIn('error', body)
        self.assertFalse(self.path.exists())
