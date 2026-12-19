"""Local workspace API, isolation, and lifecycle regressions."""
import http.client
import json
import os
import tempfile
from pathlib import Path
import re
import socket
import threading
import unittest
from unittest import mock

from myflames.parser import parse_explain, analyze_plan
from myflames.output_sidecar import build_sidecar
from myflames.output_compare_sidecar import build_compare_sidecar
from myflames.ui import api_response, WorkspaceHandler, WorkspaceServer, MAX_BODY, VIEWS

TEST_DIR = Path(__file__).resolve().parent
PLAN = (TEST_DIR / 'mysql-explain-json-sample.json').read_text(encoding="utf-8")
MARIA = (TEST_DIR / 'mariadb-explain-join.json').read_text(encoding="utf-8")


class TestBackendReadLimits(unittest.TestCase):
    """HTTP projections preserve the collectors' paging and opt-in limits."""

    def test_gate351_error_text_redacts_federated_slash_password(self):
        from myflames import ui
        from myflames.connector import ConnectorError
        sql = ("CREATE TABLE t (a int) ENGINE=FEDERATED "
               "CONNECTION='mysql://fed:Zq9/S3cr3t@remote:3306/db/t'")
        with self.assertRaises(ConnectorError) as caught:
            ui._reraise_redacted(ConnectorError('ERROR near ' + sql), None)
        self.assertNotIn('Zq9/S3cr3t', str(caught.exception))
        self.assertIn('mysql://fed:[redacted]@remote:3306/db/t', str(caught.exception))

    def test_reraise_redacted_keeps_classification_attributes_on_a_rebuild(self):
        from myflames import ui
        from myflames.connector import ConnectorError
        # A one-character password still forces a rebuild of the exception.
        error = ConnectorError("ERROR 1045 (28000): Access denied for user 'reader'@'h' (password R)")
        error.server_error_code = 1045
        error.read_failure = ConnectorError('ERROR 1045 (28000): denied')
        with self.assertRaises(ConnectorError) as caught:
            ui._reraise_redacted(error, 'R')
        rebuilt = caught.exception
        self.assertIsNot(rebuilt, error)
        self.assertNotIn('password R', str(rebuilt))
        self.assertEqual(rebuilt.server_error_code, 1045)
        self.assertIs(rebuilt.read_failure, error.read_failure)
        # An unchanged text raises the original object, attributes and all.
        plain = ConnectorError('ERROR 1045 (28000): Access denied')
        with self.assertRaises(ConnectorError) as caught:
            ui._reraise_redacted(plain, 'a password that does not appear')
        self.assertIs(caught.exception, plain)

    def call(self, path, payload, target):
        from myflames import ui
        with mock.patch('myflames.connector.MySQLConnection') as factory, mock.patch(target) as collect:
            collect.return_value = {'result': 'read'}
            result = ui.api_response(path, dict(payload, connection={'host': 'localhost'}), workspace=object())
            self.assertEqual(result, collect.return_value)
            self.assertEqual(collect.call_args[0][0], factory.return_value.__enter__.return_value)
            return collect.call_args

    def test_session_history_route_is_bounded_and_fills_saved_password(self):
        from myflames import ui
        workspace = mock.Mock()
        workspace.store.connection_with_saved_password.side_effect = lambda c: dict(c, password='private-fixture')
        with mock.patch('myflames.connector.MySQLConnection') as factory, \
                mock.patch('myflames.sessions.sessions_history', return_value={'id': 42, 'statements': []}) as collect:
            result = api_response('/api/live/sessions/history',
                                  {'connection': {'profile_id': 'saved', 'host': 'localhost'}, 'id': 42}, workspace)
        self.assertEqual(result, {'id': 42, 'statements': []})
        self.assertEqual(collect.call_args[0][1], 42)
        self.assertEqual(factory.call_args[1]['query_timeout'], 5)
        self.assertEqual(factory.call_args[1]['password'], 'private-fixture')
        self.assertIn('/api/live/sessions/history', ui._SERVER_VIEW_PATHS)
        import inspect
        self.assertIn('"/api/live/sessions/history"', inspect.getsource(WorkspaceHandler.do_POST))

    def test_session_history_rejects_sql_in_id_before_connection(self):
        with mock.patch('myflames.connector.MySQLConnection') as factory:
            with self.assertRaises(ValueError):
                api_response('/api/live/sessions/history', {'connection': {}, 'id': '1; KILL 2'})
            factory.assert_not_called()

    def test_catalog_prefix_and_keyset_are_forwarded_literally(self):
        args, kwargs = self.call('/api/live/catalog', {'schema': 'shop', 'prefix': 'a%_', 'after': 'a%_Z'},
                                 'myflames.schema_browser.catalog_report')
        self.assertEqual(args[1:], ('shop', None))
        self.assertEqual(kwargs, {'prefix': 'a%_', 'after': 'a%_Z', 'stats': False, 'group': None})
        _, kwargs = self.call('/api/live/catalog', {'schema': 'shop'}, 'myflames.schema_browser.catalog_report')
        self.assertEqual(kwargs, {'prefix': None, 'after': None, 'stats': False, 'group': None})
        # The schema browser's Routines, Triggers and Events folders pass a group.
        _, kwargs = self.call('/api/live/catalog', {'schema': 'shop', 'group': 'triggers'},
                              'myflames.schema_browser.catalog_report')
        self.assertEqual(kwargs['group'], 'triggers')
        # Maintenance > Dump asks for engine, rows and size; only a literal true does.
        for value, expected in ((True, True), ('true', False), (1, False), (None, False)):
            _, kwargs = self.call('/api/live/catalog', {'schema': 'shop', 'stats': value},
                                  'myflames.schema_browser.catalog_report')
            self.assertIs(kwargs['stats'], expected, value)

    def test_catalog_rejects_invalid_paging_before_opening_a_connection(self):
        for key in ('prefix', 'after'):
            for value in ('x' * 65, ' ', 'a\x00b', 'a\nb', 'a\rb', True, 1, [], {}):
                with self.subTest(key=key, value=value), mock.patch('myflames.connector.MySQLConnection') as factory:
                    with self.assertRaisesRegex(ValueError, '1 to 64 characters'):
                        api_response('/api/live/catalog', {'connection': {'host': 'localhost'}, 'schema': 'shop',
                                                          key: value}, workspace=object())
                    factory.assert_not_called()

    def test_catalog_paging_accepts_the_module_boundary_and_empty_values(self):
        for value, expected in (('é' * 64, 'é' * 64), ('', None), (None, None)):
            with self.subTest(value=value):
                _, kwargs = self.call('/api/live/catalog', {'schema': 'shop', 'prefix': value, 'after': value},
                                      'myflames.schema_browser.catalog_report')
                self.assertEqual(kwargs, {'prefix': expected, 'after': expected, 'stats': False, 'group': None})

    def test_selected_and_global_schema_limits_require_a_boolean_override(self):
        for route, target in (('tables', 'myflames.schema_health.table_report'),
                              ('indexes', 'myflames.indexes.index_report')):
            for selected in ([], ['shop']):
                for override, limit in ((None, 2000), (False, 2000), (True, None), ('true', 2000), (1, 2000)):
                    with self.subTest(route=route, schemas=selected, override=override):
                        payload = {'schemas': selected}
                        if override is not None:
                            payload['all_schemas'] = override
                        args, kwargs = self.call('/api/live/' + route, payload, target)
                        self.assertEqual(kwargs['require_choice_above'], limit)
                        scope = args[1] if route == 'tables' else kwargs['schemas']
                        self.assertEqual(scope, tuple(selected) if selected else None)

    def test_workspace_table_and_index_lists_are_complete_by_default(self):
        for route, target in (('tables', 'myflames.schema_health.table_report'),
                              ('indexes', 'myflames.indexes.index_report')):
            for payload, expected in (({}, None), ({'limit': 17}, 17)):
                args, kwargs = self.call('/api/live/' + route, payload, target)
                self.assertEqual(args[3] if route == 'tables' else kwargs['limit'], expected)
                self.assertEqual(kwargs['require_choice_above'], 2000)

    def test_io_instance_override_and_scope(self):
        for override in (False, True):
            args, kwargs = self.call('/api/live/io', {'schema': 'shop', 'interval': 3, 'limit': 12,
                                                    'all_instances': override}, 'myflames.io_stats.io_report')
            self.assertEqual(args[1:], (3, 'shop', 12))
            self.assertEqual(kwargs, {'all_instances': override})
        _, kwargs = self.call('/api/live/io', {}, 'myflames.io_stats.io_report')
        self.assertEqual(kwargs, {'all_instances': False})

    def test_io_rejects_a_non_boolean_override_before_reading(self):
        with mock.patch('myflames.connector.MySQLConnection') as factory:
            for value in ('true', 1, None):
                with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'all_instances as true or false'):
                    api_response('/api/live/io', {'connection': {'host': 'localhost'}, 'all_instances': value},
                                 workspace=object())
            factory.return_value.__enter__.return_value.run.assert_not_called()

    def test_report_override_reaches_the_analysis(self):
        for override, limit in ((False, 2000), (True, None)):
            _, kwargs = self.call('/api/live/report', {'schemas': ['shop'], 'all_schemas': override},
                                  'myflames.report.analysis_report')
            # host: None without a Remote management link (ui._report_host).
        self.assertEqual(kwargs, {'schemas': ('shop',), 'require_choice_above': limit, 'host': None})


class TestWorkspaceRequestLimits(unittest.TestCase):
    """Exercise admission and cleanup without opening sockets or starting threads."""

    def server(self):
        server = object.__new__(WorkspaceServer)
        server._worker_slots = threading.BoundedSemaphore(server.MAX_REQUEST_WORKERS)
        server._refusal_drain_slots = threading.BoundedSemaphore(server.MAX_REFUSAL_DRAINS)
        return server

    def test_server_close_stops_lifecycle_before_bounded_shell_shutdown(self):
        from myflames import managed_shell, ui
        server = self.server()
        server.lifecycle, server.jobs, server.editor = mock.Mock(), mock.Mock(), mock.Mock()
        calls = mock.Mock()
        calls.attach_mock(server.lifecycle.shutdown, 'lifecycle')
        with mock.patch.object(managed_shell, 'shutdown') as shutdown, \
                mock.patch.object(ui.ThreadingHTTPServer, 'server_close'):
            calls.attach_mock(shutdown, 'shell')
            server.server_close()
        self.assertEqual(calls.mock_calls, [mock.call.lifecycle(), mock.call.shell(timeout=1.0)])

    def test_server_close_still_closes_editor_when_recovery_shutdown_raises(self):
        import sqlite3
        from myflames import cluster_recovery, managed_shell, ui
        server = self.server()
        server.lifecycle, server.jobs, server.editor = mock.Mock(), mock.Mock(), mock.Mock()
        with mock.patch.object(cluster_recovery, 'shutdown',
                               side_effect=sqlite3.OperationalError('database is locked')), \
                mock.patch.object(managed_shell, 'shutdown') as shell_shutdown, \
                mock.patch.object(ui.ThreadingHTTPServer, 'server_close') as super_close:
            server.server_close()
        shell_shutdown.assert_called_once_with(timeout=1.0)
        server.jobs.close.assert_called_once_with()
        server.editor.close.assert_called_once_with()
        server.lifecycle.close.assert_called_once_with()
        super_close.assert_called_once_with()

    @staticmethod
    def immediate_thread(**kwargs):
        # Run the mocked socket's drain deterministically, without a thread.
        thread = mock.Mock()
        thread.start.side_effect = lambda: kwargs['target'](*kwargs['args'])
        return thread

    def test_handler_socket_has_timeout(self):
        self.assertEqual(WorkspaceHandler.timeout, 5)
        request = mock.Mock()
        # BaseHTTPRequestHandler's inherited setup applies the class timeout.
        handler = object.__new__(WorkspaceHandler)
        handler.request = request
        handler.setup()
        request.settimeout.assert_called_with(WorkspaceHandler.timeout)
        handler.rfile.close()
        handler.wfile.close()

    def test_header_deadline_expires_even_while_bytes_keep_arriving(self):
        import io
        from myflames import ui
        raw, connection = mock.Mock(), mock.Mock()
        def trickle(buffer):
            buffer[0] = ord('X')
            return 1
        raw.readinto.side_effect = trickle
        # Four reads arrive 12 seconds apart; an inactivity timeout would
        # never expire. The absolute 30-second header budget does expire.
        stream = io.BufferedReader(ui._HeaderDeadlineReader(raw, connection, lambda: 30))
        try:
            with mock.patch.object(ui.time, 'monotonic', side_effect=(0, 12, 24, 36)):
                with self.assertRaisesRegex(socket.timeout, 'headers timed out'):
                    stream.readline()
            self.assertEqual(raw.readinto.call_count, 3)
            self.assertEqual(connection.settimeout.call_args_list,
                             [mock.call(30), mock.call(18), mock.call(6)])
        finally:
            stream.close()
        raw.close.assert_called_once()

    def test_header_deadline_is_reset_per_request_and_disabled_before_endpoint_work(self):
        from http.server import BaseHTTPRequestHandler
        from myflames import ui
        handler = object.__new__(WorkspaceHandler)
        handler.connection = mock.Mock()
        def headers():
            self.assertEqual(handler._header_deadline, 100 + WorkspaceHandler.timeout)
            with mock.patch.object(BaseHTTPRequestHandler, 'parse_request', return_value=True):
                self.assertTrue(handler.parse_request())
            self.assertIsNone(handler._header_deadline)
        with mock.patch.object(ui.time, 'monotonic', return_value=100), \
                mock.patch.object(BaseHTTPRequestHandler, 'handle_one_request', side_effect=headers):
            handler.handle_one_request()
            handler.handle_one_request()
        self.assertEqual(handler.connection.settimeout.call_args_list,
                         [mock.call(WorkspaceHandler.timeout), mock.call(WorkspaceHandler.timeout)])

    def test_admission_is_bounded_and_rejected_sockets_are_closed(self):
        from http.server import ThreadingHTTPServer
        server = self.server()
        with mock.patch.object(ThreadingHTTPServer, 'process_request') as dispatch, \
                mock.patch.object(server, 'shutdown_request') as shutdown, \
                mock.patch('myflames.ui.threading.Thread', side_effect=self.immediate_thread):
            for unused in range(server.MAX_REQUEST_WORKERS):
                server.process_request(mock.Mock(), ('127.0.0.1', 1234))
            self.assertEqual(dispatch.call_count, server.MAX_REQUEST_WORKERS)
            for error in (False, True):
                request = mock.Mock()
                request.recv.return_value = b''
                if error:
                    request.sendall.side_effect = OSError('peer closed')
                server.process_request(request, ('127.0.0.1', 1234))
                shutdown.assert_called_with(request)
                self.assertEqual(request.settimeout.call_args_list[0], mock.call(0))
                if not error:
                    request.shutdown.assert_called_once_with(socket.SHUT_WR)
            self.assertEqual(dispatch.call_count, server.MAX_REQUEST_WORKERS)
        # Complete one admitted handler; the next request can now be admitted.
        with mock.patch.object(ThreadingHTTPServer, 'process_request_thread'):
            server.process_request_thread(mock.Mock(), ('127.0.0.1', 1234))
        with mock.patch.object(ThreadingHTTPServer, 'process_request') as dispatch:
            server.process_request(mock.Mock(), ('127.0.0.1', 1234))
            dispatch.assert_called_once()

    def test_worker_permit_is_returned_after_spawn_and_handler_errors(self):
        from http.server import ThreadingHTTPServer
        server = self.server()
        with mock.patch.object(ThreadingHTTPServer, 'process_request', side_effect=RuntimeError('spawn failed')):
            with self.assertRaisesRegex(RuntimeError, 'spawn failed'):
                server.process_request(mock.Mock(), ('127.0.0.1', 1234))
        with mock.patch.object(ThreadingHTTPServer, 'process_request'):
            server.process_request(mock.Mock(), ('127.0.0.1', 1234))
        with mock.patch.object(ThreadingHTTPServer, 'process_request_thread', side_effect=RuntimeError('handler failed')):
            with self.assertRaisesRegex(RuntimeError, 'handler failed'):
                server.process_request_thread(mock.Mock(), ('127.0.0.1', 1234))
        # Both failure paths restore every permit, with no double release.
        for unused in range(server.MAX_REQUEST_WORKERS):
            self.assertTrue(server._worker_slots.acquire(blocking=False))
        self.assertFalse(server._worker_slots.acquire(blocking=False))

    def test_idle_requests_never_start_more_than_the_worker_cap(self):
        server = self.server()
        # Isolate request-worker admission from the separate drain pool,
        # whose thread cap is exercised in test_ui_backlog.py.
        for unused in range(server.MAX_REFUSAL_DRAINS):
            server._refusal_drain_slots.acquire()
        release, full = threading.Event(), threading.Event()
        workers, lock = [], threading.Lock()
        def handle(request, address):
            with lock:
                workers.append(threading.current_thread())
                if len(workers) == server.MAX_REQUEST_WORKERS:
                    full.set()
            release.wait(5)
        requests = [mock.Mock() for unused in range(200)]
        for request in requests:
            request.recv.return_value = b''
        with mock.patch.object(server, 'finish_request', side_effect=handle), \
                mock.patch.object(server, 'shutdown_request') as shutdown:
            try:
                for request in requests:
                    server.process_request(request, ('127.0.0.1', 1234))
                self.assertTrue(full.wait(5), 'admitted handlers did not start')
                self.assertEqual(len(workers), server.MAX_REQUEST_WORKERS)
                self.assertEqual(sum(request.sendall.called for request in requests),
                                 len(requests) - server.MAX_REQUEST_WORKERS)
            finally:
                release.set()
                for worker in workers:
                    worker.join(5)
                    self.assertFalse(worker.is_alive())
            self.assertEqual(shutdown.call_count, len(requests))


class TestLiveJobOwnership(unittest.TestCase):
    def test_status_and_cancel_require_the_starting_connection(self):
        from types import SimpleNamespace
        from myflames.live import LiveJobs
        connection = {'host': 'localhost', 'port': 3306, 'user': 'app', 'ssl_mode': 'REQUIRED',
                      'ssl_ca': 'ca.pem', 'password': 'secret'}
        workspace = SimpleNamespace(jobs=LiveJobs())
        with mock.patch('myflames.live.threading.Thread'):
            started = api_response('/api/live/start', {'connection': connection, 'query': 'SELECT 1'}, workspace)
        job = workspace.jobs.jobs[started['id']]
        strangers = [None, dict(connection, host='other'), dict(connection, port=3307),
                     dict(connection, user='other'), dict(connection, profile_id='other'),
                     dict(connection, ssl_mode='DISABLED'), dict(connection, ssl_ca='other.pem')]
        for path in ('/api/live/status', '/api/live/cancel'):
            with self.assertRaisesRegex(ValueError, 'not found') as unknown:
                api_response(path, {'id': 'missing', 'connection': connection}, workspace)
            for other in strangers:
                with self.subTest(path=path, connection=other):
                    request = {'id': job.id}
                    if other is not None:
                        request['connection'] = other
                    with mock.patch.object(job, 'cancel', wraps=job.cancel) as cancel:
                        with self.assertRaises(ValueError) as caught:
                            api_response(path, request, workspace)
                        self.assertEqual(str(caught.exception), str(unknown.exception))
                        cancel.assert_not_called()
                    self.assertFalse(job.cancelled.is_set())
        # Policy, password and default schema can change without cutting off a job.
        same = dict(connection, password='changed', database='shop', type='development', read_only=True)
        self.assertEqual(api_response('/api/live/status', {'id': job.id, 'connection': same}, workspace),
                         job.snapshot())
        self.assertEqual(api_response('/api/live/cancel', {'id': job.id, 'connection': same}, workspace),
                         job.snapshot())
        self.assertTrue(job.cancelled.is_set())


class TestLifecycleToolsAPI(unittest.TestCase):
    """Exercise lifecycle dispatch directly, without binding a loopback socket."""

    def setUp(self):
        import types
        from myflames import client_tools, connector
        from myflames.workspace_store import WorkspaceStore
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workspace = types.SimpleNamespace(
            store=WorkspaceStore(Path(self.temp.name) / 'workspace.sqlite3'))
        # Keep discovery deterministic while using the real schema, selector,
        # capability descriptors and connection policy in these route tests.
        discovered = dict(installations=[], shells=[], skipped=[], copies=[])
        for patch in (mock.patch.object(client_tools, 'discover_lifecycle', return_value=discovered),
                      mock.patch.object(connector, 'client_choices', return_value=dict(mysql=None, mariadb=None))):
            patch.start()
            self.addCleanup(patch.stop)

    def test_lifecycle_tools_without_connection_publishes_inventory_schema(self):
        from myflames import lifecycle
        with mock.patch.object(lifecycle, '_connect') as connect, \
                mock.patch.object(lifecycle, 'read_server') as read:
            result = api_response('/api/lifecycle/tools', {}, self.workspace)
        self.assertEqual(result['schema_version'], 'lifecycle-tools-2.0')
        self.assertEqual(set(result), {'schema_version', 'tools', 'copies', 'default_dump_parent'})
        self.assertTrue(result['default_dump_parent'].endswith('myflames dumps'))
        self.assertEqual(set(result['tools']), set(lifecycle.TOOLS))
        self.assertEqual(result['copies'], [])
        self.assertTrue(all(not entry['available'] for entry in result['tools'].values()))
        connect.assert_not_called()
        read.assert_not_called()

    def test_lifecycle_tools_reads_server_before_detecting_for_that_server(self):
        from myflames import lifecycle
        server = dict(engine='mysql', version='8.4.13', product='MySQL', identity={'server_uuid': 'test'})
        events = []
        real_detect = lifecycle.detect_tools

        def read_server(conn, options):
            events.append('read')
            self.assertEqual(options['host'], 'db.example')
            return server

        def detect_tools(*args, **kwargs):
            events.append('detect')
            self.assertIs(kwargs['server'], server)
            self.assertFalse(kwargs['check_updates'])
            return real_detect(*args, **kwargs)

        with mock.patch.object(lifecycle, '_connect') as connect, \
                mock.patch.object(lifecycle, 'read_server', side_effect=read_server) as read, \
                mock.patch.object(lifecycle, 'detect_tools', side_effect=detect_tools) as detect:
            result = api_response('/api/lifecycle/tools', {'connection': {'host': 'db.example'}}, self.workspace)
        self.assertEqual(events, ['read', 'detect'])
        read.assert_called_once()
        self.assertIs(read.call_args[0][0], connect.return_value.__enter__.return_value)
        detect.assert_called_once_with(server=server, check_updates=False)
        self.assertEqual(result['schema_version'], 'lifecycle-tools-2.0')
        self.assertEqual(result['server'], dict(engine='mysql', version='8.4.13'))
        self.assertEqual(result['copies'], [])
        self.assertEqual(set(result['used']), {'client', 'dump', 'load', 'backup', 'shell', 'missing', 'notes'})
        self.assertEqual(result['offered']['dump'], [])
        self.assertTrue(all(result['used'][role] is None for role in ('client', 'dump', 'load', 'backup', 'shell')))

    def test_dump_capabilities_use_selected_entry_version_for_both_scopes(self):
        from myflames import dump_options, ui
        # First in discovery order can be a different Shell than the one the
        # server selector picked. Compression levels follow the selected one.
        for selected, first, has_levels in (('8.0.40', '8.4.13', False), ('8.4.13', '8.0.40', True)):
            with self.subTest(selected=selected):
                copies = [dict(name='mysqlsh', version=first, path='/first/mysqlsh')]
                report = dict(schema_version='lifecycle-tools-2.0', copies=copies,
                              tools={'mysqlsh': dict(available=True, version=selected, path='/chosen/mysqlsh'),
                                     'mysqldump': dict(available=True, version='8.4.13'),
                                     'mariadb-dump': dict(available=True, version='11.4.5'),
                                     'mysql': dict(available=True, version='8.4.13')})
                with mock.patch.object(dump_options, 'capability_catalog', wraps=dump_options.capability_catalog) as catalog:
                    result = ui._dump_tool_capabilities(report)
                self.assertIs(result, report)
                self.assertEqual(catalog.call_count, 6)
                for name in ('mysqlsh', 'mysqldump', 'mariadb-dump'):
                    version = report['tools'][name]['version']
                    self.assertIn(mock.call(name, tool_version=version), catalog.call_args_list)
                    self.assertIn(mock.call(name, table_scope=True, tool_version=version), catalog.call_args_list)
                for scope in ('dump_capabilities', 'dump_table_capabilities'):
                    keys = {option['key'] for option in result['tools']['mysqlsh'][scope]['options']}
                    self.assertEqual('compression_level' in keys, has_levels)
                self.assertEqual(copies, [dict(name='mysqlsh', version=first, path='/first/mysqlsh')])
                self.assertNotIn('dump_capabilities', result['tools']['mysql'])


class TestClientToolsAPI(unittest.TestCase):
    """Dispatch through the real handler without requiring a loopback socket."""

    def setUp(self):
        import types
        from myflames import client_tools, connector
        from myflames.workspace_store import WorkspaceStore
        from myflames.editor_session import EditorSessions
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        env = mock.patch.dict(os.environ, {'HOME': self.temp.name, 'USERPROFILE': self.temp.name,
                                         'PATH': '', 'MYFLAMES_SECRET_BACKEND': 'vault'})
        env.start()
        self.addCleanup(env.stop)
        folders = mock.patch.object(client_tools, 'COMMON_BIN_DIRS', ())
        folders.start()
        self.addCleanup(folders.stop)
        previous = connector.client_choices()
        connector.set_client_choices({})
        self.addCleanup(connector.set_client_choices, previous)
        # The remembered server facts are process wide: every test starts with none.
        import collections
        facts = mock.patch.object(client_tools, '_FACTS', collections.OrderedDict())
        facts.start()
        self.addCleanup(facts.stop)
        self.workspace = types.SimpleNamespace(store=WorkspaceStore(Path(self.temp.name) / '.myflames' / 'workspace.sqlite3'),
                                               token='test-token', editor=EditorSessions())
        self.addCleanup(self.workspace.editor.close)

    def binary(self, body='print("mysql Ver 8.4.0")', name='mysql', folder='bin'):
        import sys
        # The real temp path (macOS /var is a link): a chosen client runs by its real path.
        directory = Path(os.path.realpath(self.temp.name)) / folder
        directory.mkdir(exist_ok=True)
        path = directory / name
        path.write_text('#!' + sys.executable + '\n' + body + '\n')
        path.chmod(0o700)
        return str(path)

    def post(self, path, payload, authenticated=True):
        from email.message import Message
        handler = object.__new__(WorkspaceHandler)
        handler.path, handler.server = path, self.workspace
        handler.headers = Message()
        body = json.dumps(payload).encode('utf-8')
        handler.headers['Content-Type'] = 'application/json'
        handler.headers['Content-Length'] = str(len(body))
        handler.headers['X-Myflames-Token'] = self.workspace.token
        handler._local_request = lambda: True
        handler._authenticated = lambda: authenticated
        handler._read_body = lambda size: body
        handler._send = mock.Mock()
        handler.do_POST()
        return handler._send.call_args[0][:2]

    def test_missing_client_code_through_direct_health_and_editor_paths(self):
        from myflames.connector import ClientMissingError
        for route, extra in (('/api/connection/test', {}), ('/api/live/health', {'interval': 1}),
                             ('/api/editor/open', {'tab_id': 'client-recovery'})):
            with self.subTest(route=route):
                status, body = self.post(route, dict(extra, connection={'host': 'localhost'}))
                self.assertEqual(status, 400, body)
                self.assertEqual(body['code'], 'client-missing')
                self.assertIn(ClientMissingError.MESSAGE, body['error'])
                self.assertNotIn('--mysql-binary', body['error'])
                self.assertEqual(body['error'], ClientMissingError.MESSAGE)
        self.assertEqual(self.workspace.editor.sessions, {})

    def test_client_missing_wrappers_return_only_the_typed_cause(self):
        from myflames import ui
        from myflames.connector import ClientMissingError, ConnectorError
        # myflames' redaction wrappers keep the typed cause; other types never inherit it.
        for error_type in (ConnectorError, ValueError, TypeError, KeyError, AttributeError, RecursionError,
                           OverflowError):
            with self.subTest(error_type=error_type.__name__):
                try:
                    try:
                        raise ClientMissingError('The chosen database client is unavailable.')
                    except ClientMissingError:
                        raise error_type('wrapper details must not reach the response') from None
                except error_type as error:
                    with mock.patch.object(ui, 'api_response', side_effect=error):
                        status, body = self.post('/api/connection/test', {})
                    if error_type in (ConnectorError, ValueError):
                        self.assertEqual((status, body), (400, {'error': 'The chosen database client is unavailable.',
                                                                'code': 'client-missing'}))
                    else:
                        self.assertNotIn('code', body)

    def test_unexpected_errors_with_client_missing_context_stay_generic_500(self):
        import io
        from myflames import ui
        from myflames.connector import ClientMissingError
        for error_type in (RuntimeError, OSError):
            with self.subTest(error_type=error_type.__name__):
                try:
                    try:
                        raise ClientMissingError()
                    except ClientMissingError:
                        raise error_type('internal detail with secret-password')
                except error_type as error:
                    stderr = io.StringIO()
                    with mock.patch.object(ui, 'api_response', side_effect=error), \
                            mock.patch.object(ui.sys, 'stderr', stderr):
                        status, body = self.post('/api/connection/test',
                                                 {'connection': {'password': 'secret-password'}})
                self.assertEqual(status, 500)
                self.assertEqual(body, {'error': ui._unexpected_error_message('/api/connection/test')})
                self.assertNotIn('internal detail', body['error'])
                self.assertNotIn('client-missing', body)
                self.assertIn('Traceback (most recent call last)', stderr.getvalue())
                self.assertIn(error_type.__name__ + ': internal detail with [redacted]', stderr.getvalue())
                self.assertNotIn('secret-password', stderr.getvalue())

    def test_other_refused_error_payloads_stay_unchanged(self):
        from myflames import ui
        from myflames.connector import ConnectorError, ClientMissingError
        from myflames.editor_session import EditorError
        for error, expected in ((ValueError('bad input'), {'error': 'Could not complete the request: bad input'}),
                                (ConnectorError('client error'), {'error': 'client error'}),
                                (ValueError(ClientMissingError.MESSAGE),
                                 {'error': 'Could not complete the request: ' + ClientMissingError.MESSAGE}),
                                (EditorError('busy message', 'busy'), {'error': 'busy message', 'code': 'busy'})):
            with self.subTest(error=error), mock.patch.object(ui, 'api_response', side_effect=error):
                status, body = self.post('/api/connection/test', {})
                self.assertEqual(body, expected)
                self.assertEqual(status, 409 if isinstance(error, EditorError) else 400)
        ssh = ConnectorError('SSH failed')
        ssh.reason = 'ssh-failed'
        with mock.patch.object(ui, 'api_response', side_effect=ssh):
            self.assertEqual(self.post('/api/connection/test', {}),
                             (400, {'error': 'SSH failed', 'code': 'ssh-failed'}))

    def test_session_capture_error_exposes_bound_query_only_on_capture_route(self):
        from myflames import ui, live
        from myflames.editor_session import EditorError
        error = EditorError(live.ALISQL_DUCKDB_PLAN_ERROR, 'plan_failed')
        error.capture_query = 'SELECT * FROM events WHERE id = 42'
        with mock.patch.object(ui, 'api_response', side_effect=error):
            status, body = self.post('/api/live/start', {})
            self.assertEqual(status, 400)
            self.assertEqual(body['query'], error.capture_query)
            _, other = self.post('/api/connection/test', {})
            self.assertNotIn('query', other)

    def test_lifecycle_tools_reports_the_product_flavor(self):
        # Review rr-b1: the workspace withholds MySQL fallback upgrade targets
        # from VillageSQL and AliSQL using this flavor while targets load.
        from myflames import lifecycle
        for flavor in ('alisql', 'villagesql', 'mysql'):
            with self.subTest(flavor=flavor):
                server = dict(engine='mysql', flavor=flavor, version='8.0.44-3-alisql-dev', product='x',
                              identity={'server_uuid': 'test'})
                with mock.patch.object(lifecycle, '_connect'), \
                        mock.patch.object(lifecycle, 'read_server', return_value=server):
                    result = api_response('/api/lifecycle/tools', {'connection': {'host': 'db.example'}},
                                          self.workspace)
                self.assertEqual(result['server'], dict(engine='mysql', version='8.0.44-3-alisql-dev', flavor=flavor))

    def test_tools_without_clients_shape_and_no_localhost_connection(self):
        from myflames import connector
        expected = {'schema_version': 'client-tools-1.0', 'installations': [], 'shells': [], 'skipped': [],
                    'choice': {'mysql': {'path': None, 'installation': None, 'error': None},
                               'mariadb': {'path': None, 'installation': None, 'error': None}}}
        with mock.patch.object(connector, 'MySQLConnection', side_effect=AssertionError('localhost read')):
            self.assertEqual(self.post('/api/client/tools', {}), (200, expected))
        self.assertFalse(self.workspace.store.path.exists())
        # The report includes this exact response as the contract example.
        self.assertEqual(json.loads(json.dumps(expected)), expected)

    def test_old_client_endpoints_are_404(self):
        for route in ('/api/client/settings', '/api/client/detect'):
            self.assertEqual(self.post(route, {})[0], 404)

    def test_choose_round_trip_per_engine_and_clear(self):
        from myflames import connector
        mysql = self.binary(folder='mysql')
        maria = self.binary(body='print("mariadb Ver 11.4.2-MariaDB")', name='mariadb', folder='maria')
        for engine, path in (('mysql', mysql), ('mariadb', maria)):
            status, result = self.post('/api/client/tools/choose', dict(engine=engine, path=path))
            self.assertEqual(status, 200, result)
            choice = result['choice'][engine]
            self.assertEqual(choice['path'], path)
            self.assertIsNone(choice['error'])
            group = next(g for g in result['installations'] if g['key'] == choice['installation'])
            self.assertEqual(group['chosen_for'], [engine])
            self.assertEqual(connector.client_choices()[engine], path)
        status, result = self.post('/api/client/tools/choose', dict(engine='mysql', path=None))
        self.assertEqual(status, 200, result)
        self.assertIsNone(result['choice']['mysql']['path'])
        self.assertEqual(result['choice']['mariadb']['path'], maria)
        self.assertIsNone(connector.client_choices()['mysql'])

    def test_choose_refuses_path_and_wrong_engine_with_plain_sentence(self):
        good = self.binary(folder='good')
        self.assertEqual(self.post('/api/client/tools/choose', dict(engine='mysql', path=good))[0], 200)
        for engine, path in (('mysql', 'relative/mysql'), ('mariadb', good),
                             ('mysql', '/missing/mysql'), ('other', good)):
            status, result = self.post('/api/client/tools/choose', dict(engine=engine, path=path))
            self.assertEqual(status, 400, result)
            self.assertEqual(set(result), {'error'})
            self.assertTrue(result['error'].endswith('.'))
            self.assertFalse(result['error'].startswith('Could not complete'))
            self.assertEqual(self.workspace.store.client_choice('mysql'), good)

    def test_tools_and_choose_require_authentication_and_tools_cannot_write(self):
        for route in ('/api/client/tools', '/api/client/tools/choose'):
            self.assertEqual(self.post(route, {}, authenticated=False)[0], 403)
        self.assertEqual(self.post('/api/client/tools', {'path': None})[0], 400)
        self.assertEqual(self.post('/api/client/tools/choose', {})[0], 400)
        self.assertFalse(self.workspace.store.path.exists())

    def test_stored_broken_choice_is_kept_with_its_error(self):
        missing = str(Path(self.temp.name) / 'gone' / 'mysql')
        self.workspace.store.set_client_choice('mysql', missing)
        status, result = self.post('/api/client/tools', {})
        self.assertEqual(status, 200, result)
        self.assertEqual(result['choice']['mysql'], dict(path=missing, installation=None,
            error='The client tools chosen in Settings > Client tools are no longer at ' + missing + '.'))

    def test_tools_connection_reads_server_and_reports_used_roles(self):
        from myflames import lifecycle
        binary = self.binary()
        with mock.patch.dict(os.environ, {'PATH': str(Path(binary).parent)}), \
                mock.patch.object(lifecycle, 'read_server', return_value=dict(
                    engine='mysql', version='8.4.13', product='MySQL')) as read:
            status, result = self.post('/api/client/tools', {'connection': {'host': 'db'}, 'read_server': True})
        self.assertEqual(status, 200, result)
        read.assert_called_once()
        self.assertEqual(result['server'], dict(engine='mysql', version='8.4.13', product='MySQL'))
        self.assertEqual(result['server_read'], 'read')
        self.assertIsNone(result['server_error'])
        self.assertEqual(result['used']['client']['path'], binary)
        self.assertEqual(result['used']['client']['reason'], 'series')
        self.assertEqual(set(result['used']), {'client', 'dump', 'load', 'backup', 'shell', 'missing', 'notes'})

    def no_login(self):
        """Patch every way this route could sign in; any call fails the test."""
        from myflames import connector, lifecycle
        from myflames.workspace_store import WorkspaceStore
        patches = [mock.patch.object(lifecycle, '_connect', side_effect=AssertionError('login attempted')),
                   mock.patch.object(lifecycle, 'read_server', side_effect=AssertionError('server read')),
                   mock.patch.object(connector, 'MySQLConnection', side_effect=AssertionError('connector login')),
                   mock.patch.object(WorkspaceStore, 'connection_with_saved_password',
                                     side_effect=AssertionError('saved password read'))]
        mocks = [patch.start() for patch in patches]
        for patch in patches:
            self.addCleanup(patch.stop)
        return mocks

    def test_tools_connection_without_read_server_never_connects(self):
        # A first start: the untouched default form is handed to the route and
        # nothing has been read. The dialog must not log in by itself.
        connect, read, _, _ = self.no_login()
        binary = self.binary()
        for connection in ({'host': '127.0.0.1', 'port': 3306, 'name': 'Local MySQL'},
                           {'host': 'db', 'profile_id': 'saved-profile'}):
            with self.subTest(connection=connection), mock.patch.dict(os.environ, {'PATH': str(Path(binary).parent)}):
                status, result = self.post('/api/client/tools', {'connection': connection})
                self.assertEqual(status, 200, result)
                self.assertEqual(result['server_read'], 'not-read')
                self.assertIsNone(result['server'])
                self.assertIsNone(result['server_error'])
                # The roles are still chosen, without server facts.
                self.assertEqual(set(result['used']), {'client', 'dump', 'load', 'backup', 'shell', 'missing', 'notes'})
                self.assertEqual(result['used']['client']['path'], binary)
        connect.assert_not_called()
        read.assert_not_called()

    def test_tools_connection_uses_remembered_server_without_connecting(self):
        from myflames import client_tools
        connect, read, _, _ = self.no_login()
        binary = self.binary()
        client_tools.remember_server(client_tools.endpoint_key({'host': 'db'}), 'mysql', '8.4.13')
        with mock.patch.dict(os.environ, {'PATH': str(Path(binary).parent)}):
            status, result = self.post('/api/client/tools', {'connection': {'host': 'db', 'profile_id': 'saved-profile'}})
        self.assertEqual(status, 200, result)
        self.assertEqual(result['server_read'], 'remembered')
        self.assertEqual(result['server'], dict(engine='mysql', version='8.4.13'))
        self.assertIsNone(result['server_error'])
        self.assertEqual(result['used']['client']['path'], binary)
        self.assertEqual(result['used']['client']['reason'], 'series')
        connect.assert_not_called()
        read.assert_not_called()
        # Another endpoint (another port) is not that server.
        with mock.patch.dict(os.environ, {'PATH': str(Path(binary).parent)}):
            status, other = self.post('/api/client/tools', {'connection': {'host': 'db', 'port': 3307}})
        self.assertEqual((status, other['server_read'], other['server']), (200, 'not-read', None))

    def test_tools_connection_unidentified_endpoint_counts_as_not_known(self):
        from myflames import client_tools
        connect, read, _, _ = self.no_login()
        client_tools.remember_unidentified_server(client_tools.endpoint_key({'host': 'proxy', 'port': 6032}))
        status, result = self.post('/api/client/tools', {'connection': {'host': 'proxy', 'port': 6032}})
        self.assertEqual(status, 200, result)
        self.assertEqual(result['server_read'], 'not-read')
        self.assertIsNone(result['server'])
        connect.assert_not_called()
        read.assert_not_called()

    def test_tools_read_server_true_signs_in_and_remembers_the_server(self):
        from myflames import client_tools, lifecycle
        with mock.patch.object(lifecycle, '_connect') as connect, \
                mock.patch.object(lifecycle, 'read_server', return_value=dict(
                    engine='mariadb', version='11.4.5-MariaDB', product='MariaDB')) as read:
            status, result = self.post('/api/client/tools', {'connection': {'host': 'db'}, 'read_server': True})
        self.assertEqual(status, 200, result)
        connect.assert_called_once()
        read.assert_called_once()
        self.assertEqual(result['server_read'], 'read')
        self.assertEqual(result['server'], dict(engine='mariadb', version='11.4.5-MariaDB', product='MariaDB'))
        # What the click read is what the next plain request answers, with no login.
        self.assertEqual(client_tools.known_server({'host': 'db'}), dict(engine='mariadb', version='11.4.5-MariaDB'))
        connect.reset_mock()
        read.reset_mock()
        status, again = self.post('/api/client/tools', {'connection': {'host': 'db'}})
        self.assertEqual((status, again['server_read'], again['server']),
                         (200, 'remembered', dict(engine='mariadb', version='11.4.5-MariaDB')))
        connect.assert_not_called()
        read.assert_not_called()

    def test_tools_read_server_false_is_not_a_read(self):
        connect, read, _, _ = self.no_login()
        status, result = self.post('/api/client/tools', {'connection': {'host': 'db'}, 'read_server': False})
        self.assertEqual((status, result['server_read']), (200, 'not-read'))
        connect.assert_not_called()
        read.assert_not_called()

    def test_choose_connection_follows_the_same_read_rules(self):
        from myflames import client_tools, lifecycle
        connect, read, _, _ = self.no_login()
        mysql = self.binary(folder='mysql')
        for body, expected in (({}, 'not-read'), ({'read_server': False}, 'not-read')):
            with self.subTest(body=body):
                status, result = self.post('/api/client/tools/choose', dict(
                    engine='mysql', path=mysql, connection={'host': 'db'}, **body))
                self.assertEqual(status, 200, result)
                self.assertEqual((result['server_read'], result['server']), (expected, None))
        client_tools.remember_server(client_tools.endpoint_key({'host': 'db'}), 'mysql', '8.4.13')
        status, result = self.post('/api/client/tools/choose', dict(engine='mysql', path=mysql, connection={'host': 'db'}))
        self.assertEqual((status, result['server_read'], result['server']),
                         (200, 'remembered', dict(engine='mysql', version='8.4.13')))
        self.assertEqual(result['used']['client']['path'], mysql)
        self.assertEqual(result['used']['client']['reason'], 'chosen')
        connect.assert_not_called()
        read.assert_not_called()
        # Only read_server: true signs in, here as well.
        with mock.patch.object(lifecycle, '_connect') as connect2, \
                mock.patch.object(lifecycle, 'read_server', return_value=dict(
                    engine='mysql', version='8.4.14', product='MySQL')) as read2:
            status, result = self.post('/api/client/tools/choose', dict(
                engine='mysql', path=mysql, connection={'host': 'db2'}, read_server=True))
        self.assertEqual((status, result['server_read']), (200, 'read'))
        connect2.assert_called_once()
        read2.assert_called_once()

    def test_tools_and_choose_refuse_unexpected_and_malformed_fields(self):
        connect, read, _, _ = self.no_login()
        mysql = self.binary(folder='mysql')
        for route, body in (('/api/client/tools', {'connection': {'host': 'db'}, 'read': True}),
                            ('/api/client/tools', {'connection': {'host': 'db'}, 'readServer': True}),
                            ('/api/client/tools/choose', {'engine': 'mysql', 'path': mysql, 'read': True}),
                            ('/api/client/tools/choose', {'engine': 'mysql', 'path': mysql, 'refresh': True}),
                            ('/api/client/tools', {'connection': {'host': 'db'}, 'read_server': 'yes'}),
                            ('/api/client/tools', {'connection': {'host': 'db'}, 'read_server': 1}),
                            ('/api/client/tools/choose', {'engine': 'mysql', 'path': mysql, 'read_server': None})):
            with self.subTest(route=route, body=body):
                status, result = self.post(route, body)
                self.assertEqual(status, 400, result)
                self.assertEqual(set(result), {'error'})
        self.assertIsNone(self.workspace.store.client_choice('mysql'), 'a refused request chose nothing')
        connect.assert_not_called()
        read.assert_not_called()

    def test_tools_ssh_fields_never_reach_the_tunnel_without_read_server(self):
        # A connection through SSH, even with refresh: true, signs in nowhere and
        # opens no tunnel: acquire, lease and spawn all fail the test.
        from myflames import ssh_tunnel
        connect, read, _, _ = self.no_login()
        tunnel = AssertionError('an SSH tunnel was touched')
        patches = [mock.patch.object(ssh_tunnel.TunnelManager, name, side_effect=tunnel)
                   for name in ('acquire', 'lease', '_spawn')]
        patches.append(mock.patch.object(ssh_tunnel, 'find_ssh', side_effect=tunnel))
        mocks = [patch.start() for patch in patches]
        for patch in patches:
            self.addCleanup(patch.stop)
        mysql = self.binary(folder='mysql')
        connection = {'host': '127.0.0.1', 'port': 3306, 'ssh_host': 'bastion', 'ssh_user': 'deploy', 'ssh_port': 2222}
        for route, body in (('/api/client/tools', {'connection': connection, 'refresh': True}),
                            ('/api/client/tools', {'connection': connection, 'refresh': True, 'read_server': False}),
                            ('/api/client/tools/choose', {'engine': 'mysql', 'path': mysql, 'connection': connection})):
            with self.subTest(route=route, body=body):
                status, result = self.post(route, body)
                self.assertEqual(status, 200, result)
                self.assertEqual((result['server_read'], result['server']), ('not-read', None))
        for mock_ in [connect, read] + mocks:
            mock_.assert_not_called()

    def test_tools_read_server_with_a_profile_of_another_endpoint_is_refused(self):
        # A saved password goes only to its own endpoint: a request that names the
        # profile but another host answers 400 and signs in nowhere.
        from myflames import connector, lifecycle
        saved = self.workspace.store.save('profile', {'name': 'prod', 'host': 'db.prod', 'port': 3306, 'user': 'app'},
                                          password='not-a-real-secret', remember=True)
        with mock.patch.object(lifecycle, '_connect', side_effect=AssertionError('login attempted')) as connect, \
                mock.patch.object(lifecycle, 'read_server', side_effect=AssertionError('server read')) as read, \
                mock.patch.object(connector, 'MySQLConnection', side_effect=AssertionError('connector login')) as client:
            mysql = self.binary(folder='mysql')
            for route, body in (('/api/client/tools', {}), ('/api/client/tools/choose', {'engine': 'mysql', 'path': mysql})):
                for other in ({'host': 'other.host', 'port': 3306, 'user': 'app'},
                              {'host': 'db.prod', 'port': 3307, 'user': 'app'},
                              {'host': 'db.prod', 'port': 3306, 'user': 'someone-else'}):
                    with self.subTest(route=route, other=other):
                        status, result = self.post(route, dict(
                            body, read_server=True, connection=dict(other, profile_id=saved['id'])))
                        self.assertEqual(status, 400, result)
                        self.assertIn('only sent to its own host', result['error'])
                        self.assertNotIn('not-a-real-secret', json.dumps(result))
            for mock_ in (connect, read, client):
                mock_.assert_not_called()

    def test_choose_with_read_server_changes_nothing_when_the_request_is_refused(self):
        # /choose stores the client the user picked and then reads the server. A
        # read that is refused (a saved password for another endpoint, or fields
        # that are not a connection) must refuse before the choice is written, so a
        # refused request leaves the stored choice, and the clients in use, as they were.
        from myflames import connector, lifecycle
        saved = self.workspace.store.save('profile', {'name': 'prod', 'host': 'db.prod', 'port': 3306, 'user': 'app'},
                                          password='not-a-real-secret', remember=True)
        kept = self.binary(folder='kept')
        self.workspace.store.set_client_choice('mysql', kept)
        connector.set_client_choices({'mysql': kept, 'mariadb': None})
        chosen = self.binary(folder='chosen')
        with mock.patch.object(lifecycle, '_connect', side_effect=AssertionError('login attempted')) as connect:
            for name, connection in (
                    ('another host', {'host': 'other.host', 'port': 3306, 'user': 'app', 'profile_id': saved['id']}),
                    ('another port', {'host': 'db.prod', 'port': 3307, 'user': 'app', 'profile_id': saved['id']}),
                    ('not a connection', {'host': 'db.prod', 'port': 'not-a-port', 'user': 'app'})):
                with self.subTest(name):
                    status, result = self.post('/api/client/tools/choose', dict(
                        engine='mysql', path=chosen, read_server=True, connection=connection))
                    self.assertEqual(status, 400, result)
                    self.assertEqual(self.workspace.store.client_choice('mysql'), kept,
                                     'the stored choice is unchanged')
                    self.assertEqual(connector.client_choices()['mysql'], kept,
                                     'the client in use is unchanged')
            connect.assert_not_called()

    def test_the_dialog_finds_a_fact_remembered_under_the_connectors_key(self):
        # The connector, editor sessions and lifecycle reads remember facts under
        # MySQLConnection._endpoint_key(); the dialog looks them up through
        # ui._lifecycle_connection. The two must name the same endpoint.
        from myflames import client_tools, connector, ui
        from myflames.live import connection_options

        def produced(connection):
            options = connection_options(connection)
            return connector.MySQLConnection(
                host=options.get('host'), port=options.get('port'), user=options.get('user'),
                password=options.get('password'), ssl_mode=options.get('ssl_mode'),
                ssh_host=options.get('ssh_host'), ssh_user=options.get('ssh_user'),
                ssh_port=options.get('ssh_port'))._endpoint_key()

        def looked_up(connection):
            return client_tools.endpoint_key(ui._lifecycle_connection(connection))

        direct = {'host': '127.0.0.1', 'port': 3306, 'user': '', 'ssl_mode': 'PREFERRED'}
        through = dict(direct, ssh_host='bastion', ssh_user='deploy', ssh_port=2222)
        other = dict(direct, ssh_host='other-bastion', ssh_user='deploy', ssh_port=2222)
        for name, connection in (('direct', direct), ('through SSH', through), ('another SSH host', other),
                                 ('pasted spaces', {'host': ' db1 ', 'port': 3306}),
                                 ('localhost', {'host': 'localhost', 'port': 3306})):
            with self.subTest(connection=name):
                self.assertEqual(produced(connection), looked_up(connection))
        client_tools.remember_server(produced(through), 'mariadb', '11.4.5-MariaDB')
        known = client_tools.known_server(ui._lifecycle_connection(through))
        self.assertEqual(known, dict(engine='mariadb', version='11.4.5-MariaDB'))
        # Not for the same server reached another way, nor through another SSH target.
        for name, connection in (('direct', direct), ('another SSH host', other),
                                 ('another SSH port', dict(through, ssh_port=2223)),
                                 ('another SSH user', dict(through, ssh_user='root'))):
            with self.subTest(not_found=name):
                self.assertIsNone(client_tools.known_server(ui._lifecycle_connection(connection)))
        self.no_login()
        status, result = self.post('/api/client/tools', {'connection': other})
        self.assertEqual((status, result['server_read'], result['server']), (200, 'not-read', None))

    def test_untrusted_path_copy_is_skipped_with_a_plain_reason(self):
        marker = str(Path(self.temp.name) / 'ran')
        binary = self.binary(body='open(%r, "w").close(); print("mysql Ver 99.0.0")' % marker)
        Path(binary).parent.chmod(0o777)
        with mock.patch.dict(os.environ, {'PATH': str(Path(binary).parent)}):
            status, result = self.post('/api/client/tools', {})
        self.assertEqual(status, 200)
        self.assertEqual(result['installations'], [])
        self.assertEqual(len(result['skipped']), 1)
        self.assertEqual(result['skipped'][0]['reason'],
                         'Other users can change %s, so myflames does not run programs from it.' % binary)
        self.assertFalse(Path(marker).exists())

    def test_tools_refresh_reprobes(self):
        from myflames import client_tools
        path = self.binary()
        with mock.patch.dict(os.environ, {'PATH': str(Path(path).parent)}), \
                mock.patch.object(client_tools, 'probe', wraps=client_tools.probe) as probe:
            self.assertEqual(self.post('/api/client/tools', {'refresh': True})[0], 200)
        self.assertTrue(all(c[1]['refresh'] for c in probe.call_args_list))

    def test_auth_plugin_code_survives_the_shared_wrapper_path(self):
        from myflames import ui, connector
        error = connector.ClientAuthPluginError('mysql 8.4.13 (Bundled with myflames) cannot sign in: plugin.')
        try:
            raise error
        except connector.ClientAuthPluginError:
            try:
                raise ValueError('redacted wrapper') from None
            except ValueError as wrapped:
                with mock.patch.object(ui, 'api_response', side_effect=wrapped):
                    self.assertEqual(self.post('/api/connection/test', {}),
                                     (400, {'error': str(error), 'code': 'client-auth-plugin'}))

    def test_tools_server_error_preserves_client_code(self):
        from myflames import lifecycle, connector
        for kind in (connector.ClientMissingError, connector.ClientAuthPluginError):
            with mock.patch.object(lifecycle, 'read_server', side_effect=kind('client unavailable')):
                status, result = self.post('/api/client/tools', {'connection': {'host': 'db'}, 'read_server': True})
            self.assertEqual(status, 200, result)
            self.assertEqual(result['server_read'], 'read')
            self.assertIsNone(result['server'])
            self.assertEqual(result['server_error'], dict(code=kind.code, error='client unavailable'))
            self.assertIsNone(result['used']['client'])

    def test_server_start_migrates_and_publishes_without_blocking_recovery(self):
        from myflames import connector, ui
        self.workspace.store.set_client_choice('mysql', '/gone/mysql')
        server = object.__new__(WorkspaceServer)
        try:
            with mock.patch.object(ui.ThreadingHTTPServer, '__init__', side_effect=OSError('test bind boundary')):
                with self.assertRaisesRegex(OSError, 'test bind boundary'):
                    server.__init__(store_path=self.workspace.store.path)
        finally:
            with mock.patch.object(ui.ThreadingHTTPServer, 'server_close'):
                server.server_close()
        self.assertEqual(connector.client_choices()['mysql'], '/gone/mysql')



class TestWorkspaceAnalysis(unittest.TestCase):
    def test_analysis_uses_canonical_engine_and_node_ids(self):
        for raw, engine in ((PLAN, 'mysql'), (MARIA, 'mariadb')):
            with self.subTest(engine=engine):
                result = api_response('/api/analyze', {'plan': raw})
                root = parse_explain(raw)
                expected = build_sidecar(root, analyze_plan(root))
                for key in ('plan_summary', 'warnings', 'suggestions', 'plan_tree'):
                    self.assertEqual(result['analysis'][key], expected[key])
                self.assertEqual(result['analysis']['source']['engine'], engine)
                self.assertEqual(result['operators'][0]['node_id'], root['node_id'])
                self.assertEqual(result['operators'][0]['total_time_ms'], root['total_time'])
                self.assertEqual(len(result['operators']), expected['plan_summary']['operator_count'])

    def test_analysis_carries_full_tree_chart_data(self):
        from myflames.chart_data import build_chart_data
        from myflames.teach_hooks import build_teach_index_maps
        for raw, engine in ((PLAN, 'mysql'), (MARIA, 'mariadb')):
            with self.subTest(engine=engine):
                result = api_response('/api/analyze', {'plan': raw})
                data = result['chart_data']
                root = parse_explain(raw)
                self.assertEqual(data['schema_version'], 'chart-data-2.0')
                self.assertEqual(data['engine'], engine)
                # Full canonical tree in pre-order, same IDs as the operator
                # table; the browser applies focus/collapse as a projection.
                self.assertEqual([n['id'] for n in data['nodes']],
                                 [op['node_id'] for op in result['operators']])
                self.assertEqual(data['root_id'], root['node_id'])
                self.assertEqual(data['projection'], {
                    'focus_id': '', 'collapsed_ids': [], 'selected_id': '', 'metric': 'self_time'})
                by_folded = build_teach_index_maps(result['teach_hooks'])['by_folded_label']
                expected = build_chart_data(root, title='Query plan', engine=engine,
                                            teach_index_by_folded=by_folded, analysis=analyze_plan(root), compact=True)
                self.assertEqual(data, expected)
                if by_folded:
                    self.assertTrue(any(n['teach_index'] is not None for n in data['nodes']))
                # The JSON response must stay strict (no NaN/Infinity).
                json.dumps(result, allow_nan=False)

    def test_wrapped_mysql_preserves_query(self):
        result = api_response('/api/analyze', {'plan': json.dumps({'query_plan': json.loads(PLAN)})})
        self.assertIn('select', result['query'].lower())
        self.assertEqual(result['analysis']['query']['raw'], result['query'])

    def test_each_existing_view_renders_both_engines(self):
        for raw in (PLAN, MARIA):
            for view in VIEWS:
                with self.subTest(view=view):
                    html = api_response('/api/render', {'plan': raw, 'view': view})['html']
                    # Charts are drawn in the browser by the inlined bundle:
                    # the page carries the mount, its chart data, and the
                    # mount call instead of a server-rendered <svg>.
                    expected = 'workbench' if view == 'diagram' else view
                    self.assertIn('class="mfc-mount" data-mfc-view="%s"' % expected, html)
                    match = re.search(r'<script type="application/json" class="mfc-data">(.*?)</script>', html)
                    self.assertIsNotNone(match)
                    data = json.loads(match.group(1))
                    self.assertEqual(data['schema_version'], 'chart-data-1.0')
                    self.assertEqual(data['root_id'], parse_explain(raw)['node_id'])
                    self.assertIn('MyflamesCharts.mountAll(document)', html)
                    self.assertNotIn('%% n', html)
                    self.assertIn('<!DOCTYPE html>', html)

    def test_diagram_api_alias_keeps_the_shared_visual_explain_view(self):
        for raw in (PLAN, MARIA):
            with self.subTest(engine=raw[:40]):
                self.assertEqual(
                    api_response('/api/render', {'plan': raw, 'view': 'diagram'}),
                    api_response('/api/render', {'plan': raw, 'view': 'workbench'}))

    def test_exports_contain_canonical_analysis(self):
        html = api_response('/api/report', {'plan': PLAN, 'view': 'tree'})['html']
        self.assertIn('application/ld+json', html)
        self.assertIn('Export Analysis JSON', html)
        before = json.loads(PLAN)
        before['actual_last_row_ms'] *= 2
        before = json.dumps(before)
        result = api_response('/api/compare', {'before': before, 'after': PLAN})
        expected = build_compare_sidecar(before, PLAN)
        self.assertEqual(result['analysis']['summary'], expected['summary'])
        self.assertLess(result['analysis']['summary']['time_delta_ms'], 0)
        self.assertIn('<!DOCTYPE html>', result['html'])

    def test_malformed_and_unsupported_inputs(self):
        for raw in ('', '{}', '[]', 'null', '{bad', '{"query_plan":42}', '{"query_block":null}'):
            with self.subTest(raw=raw):
                with self.assertRaises((ValueError, TypeError, AttributeError)):
                    api_response('/api/analyze', {'plan': raw})
        with self.assertRaises(ValueError):
            api_response('/api/render', {'plan': PLAN, 'view': 'invalid'})

    def test_rejects_nonfinite_numbers_and_deep_metadata(self):
        plan = json.loads(PLAN)
        plan['actual_last_row_ms'] = float('nan')
        with self.assertRaisesRegex(ValueError, 'finite'):
            api_response('/api/analyze', {'plan': json.dumps(plan)})
        plan = json.loads(PLAN)
        nested = {}
        plan['metadata'] = nested
        for _ in range(90):
            nested['child'] = {}
            nested = nested['child']
        with self.assertRaisesRegex(ValueError, 'nested'):
            api_response('/api/analyze', {'plan': json.dumps(plan)})


class TestWorkspaceLaunchGuidance(unittest.TestCase):
    """Run the real GET handler without a listening socket or credentials."""

    def request(self, method, path, headers=None):
        from types import SimpleNamespace
        from myflames.ui import WorkspaceHandler
        self.server = SimpleNamespace(token='test-api-secret-unique',
                                      session_secret='test-cookie-secret-unique',
                                      bootstrap_secret='test-launch-secret-unique')
        handler = WorkspaceHandler.__new__(WorkspaceHandler)
        from myflames.workspace_store import WorkspaceStore
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.server.store = WorkspaceStore(Path(temp.name) / 'workspace.sqlite3')
        handler.server = self.server
        handler.path = path
        handler._local_request = lambda: True
        sent = []
        handler._send = lambda status, body, content_type: sent.append(
            (status, body.encode('utf-8'), {'Content-Type': content_type}))
        handler.do_GET()
        self.assertEqual(len(sent), 1)
        return sent[0]

    @mock.patch('myflames.ui.ASSET_DIR', TEST_DIR / 'fixtures' / 'workspace')
    def test_public_shell_has_static_themed_launch_guidance_without_authority(self):
        # This body is useful with JavaScript disabled; authentication still
        # requires the one-use launch URL and never appears in the public HTML.
        status, body, headers = self.request('GET', '/', headers={
            'Cookie': '', 'X-Myflames-Token': '',
        })
        self.assertEqual(status, 200)
        self.assertIn('text/html', headers['Content-Type'])
        page = body.decode('utf-8')
        refusal = re.search(r'<main class="launch-refusal" role="alert">(.*?)</main>', page, re.S)
        self.assertIsNotNone(refusal)
        self.assertIn('Open your workspace', refusal.group(1))
        self.assertIn('Open the launch URL printed by myflames ui.', refusal.group(1))
        self.assertIn('restart myflames ui', refusal.group(1))
        self.assertIn('src="/assets/myflames-logo.png"', refusal.group(1))
        self.assertNotIn('<script', refusal.group(1))
        style = re.search(r'<style id="launch-refusal-style">(.*?)</style>', page, re.S)
        self.assertIsNotNone(style)
        for rule in ('prefers-color-scheme: dark', '--font-sans:', 'max-width: 480px',
                     'width: 100%', 'box-sizing: border-box', 'overflow-wrap: anywhere'):
            self.assertIn(rule, style.group(1))
        # The server fallback and React error share the same scoped rules.
        app_css = (TEST_DIR.parent / 'apps/workspace/src/style.css').read_text(encoding="utf-8")
        self.assertIn(style.group(1).strip(), app_css)
        for secret in (self.server.token, self.server.session_secret, self.server.bootstrap_secret):
            self.assertNotIn(secret, page)
        self.assertNotIn('myflames-token', page)


class TestAppUpdateRoutes(unittest.TestCase):
    """Exercise dispatch and persistence without opening a listening socket."""

    def setUp(self):
        from types import SimpleNamespace
        from myflames.workspace_store import WorkspaceStore
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = mock.patch.dict(os.environ, {'HOME': temp.name, 'USERPROFILE': temp.name,
                                          'MYFLAMES_SECRET_BACKEND': 'vault', 'MYFLAMES_UPDATES_DIR': ''})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE', None)
        self.workspace = SimpleNamespace(store=WorkspaceStore(Path(temp.name) / 'store' / 'workspace.sqlite3'))
        net = mock.patch('myflames.app_update._opener', side_effect=AssertionError('network'))
        self.net = net.start()
        self.addCleanup(net.stop)
        browser = mock.patch('webbrowser.open', side_effect=AssertionError('browser'))
        browser.start()
        self.addCleanup(browser.stop)

    def test_update_status_reports_auto_check_and_stage_snapshots_without_network(self):
        staging = {'schema_version': 'app-update-stage-1.0', 'state': 'running', 'version': '99.0.0',
                   'received': 12, 'total': 24, 'reason': None}
        staged = {'version': '98.0.0', 'file': 'myflames-98.0.0-macos-arm64.zip', 'size': 24, 'sha256': 'a' * 64}
        with mock.patch('myflames.app_update.staging_state', return_value=staging), \
                mock.patch('myflames.app_update.staged_update', return_value=staged):
            for workspace in (None, self.workspace):
                status = api_response('/api/app/update/status', {}, workspace)
                self.assertIs(status['auto_check'], True)
                self.assertEqual(status['staging'], staging)
                self.assertEqual(status['staged'], staged)
                self.assertIsNone(status['last_check'])
        self.assertFalse(self.workspace.store.path.exists())
        self.net.assert_not_called()

    def test_update_status_names_running_lifecycle_operations(self):
        # Restart to update warns first: quitting stops dumps, restores and clones.
        from types import SimpleNamespace
        jobs = SimpleNamespace(active_operations=lambda: ['dump', 'clone'])
        workspace = SimpleNamespace(store=self.workspace.store, lifecycle=jobs)
        self.assertEqual(api_response('/api/app/update/status', {}, workspace)['active_operations'], ['dump', 'clone'])
        self.assertEqual(api_response('/api/app/update/status', {}, self.workspace)['active_operations'], [])
        self.assertEqual(api_response('/api/app/update/status', {})['active_operations'], [])
        self.net.assert_not_called()

    def test_update_settings_round_trip_and_strict_boolean(self):
        from myflames.workspace_store import WorkspaceStore
        expected = {'schema_version': 'app-update-settings-1.0', 'auto_check': True}
        self.assertEqual(api_response('/api/app/update/settings', {}, self.workspace), expected)
        self.assertFalse(self.workspace.store.path.exists())
        for enabled in (False, True):
            expected['auto_check'] = enabled
            self.assertEqual(api_response('/api/app/update/settings', {'auto_check': enabled}, self.workspace), expected)
            self.workspace.store = WorkspaceStore(self.workspace.store.path)
            self.assertEqual(api_response('/api/app/update/settings', {}, self.workspace), expected)
            self.assertIs(api_response('/api/app/update/status', {}, self.workspace)['auto_check'], enabled)
        for invalid in (None, 0, 1, 'false', [], {}):
            with self.subTest(value=invalid), self.assertRaisesRegex(ValueError, 'true or false'):
                api_response('/api/app/update/settings', {'auto_check': invalid}, self.workspace)
        with self.assertRaisesRegex(ValueError, 'running workspace'):
            api_response('/api/app/update/settings', {'auto_check': False})
        self.net.assert_not_called()

    def test_update_stage_dispatch_and_post_allowlist(self):
        from myflames.ui import _APP_UPDATE_PATHS
        state = {'schema_version': 'app-update-stage-1.0', 'state': 'running'}
        with mock.patch('myflames.app_update.stage_update', return_value=state) as stage:
            self.assertEqual(api_response('/api/app/update/stage', {}, self.workspace), state)
            stage.assert_called_once_with()
        for path in ('/api/app/update/stage', '/api/app/update/settings'):
            self.assertIn(path, _APP_UPDATE_PATHS)

    def test_update_post_authentication_and_json_dispatch_without_listening_socket(self):
        import io
        from email.message import Message
        self.workspace.origin = 'http://127.0.0.1:12345'
        self.workspace.token = 'update-api-token'
        self.workspace.cookie_name = 'session'
        self.workspace.session_secret = 'update-session-secret'

        def request(path, overrides):
            handler = object.__new__(WorkspaceHandler)
            handler.server, handler.command, handler.path = self.workspace, 'POST', path
            headers = {'Host': '127.0.0.1:12345', 'Origin': self.workspace.origin,
                       'Cookie': 'session=update-session-secret', 'X-Myflames-Token': self.workspace.token,
                       'Content-Type': 'application/json', 'Content-Length': '2'}
            headers.update(overrides)
            handler.headers = Message()
            for key, value in headers.items():
                handler.headers[key] = value
            handler.rfile, handler.connection = io.BytesIO(b'{}'), mock.Mock()
            sent = []
            handler._send = lambda status, body: sent.append((status, body))
            handler.do_POST()
            self.assertEqual(len(sent), 1)
            return sent[0]

        with mock.patch('myflames.app_update.stage_update', return_value={'state': 'running'}) as stage:
            for path in ('/api/app/update/stage', '/api/app/update/settings'):
                for headers in ({'Host': 'evil.test'}, {'Origin': 'https://evil.test'}, {'Origin': ''},
                                {'Cookie': ''}, {'X-Myflames-Token': 'wrong'}):
                    with self.subTest(path=path, headers=headers):
                        self.assertEqual(request(path, headers)[0], 403)
                self.assertEqual(request(path, {'Content-Type': 'text/plain'})[0], 415)
            stage.assert_not_called()
            self.assertEqual(request('/api/app/update/stage', {}), (200, {'state': 'running'}))
            self.assertEqual(request('/api/app/update/settings', {}),
                             (200, {'schema_version': 'app-update-settings-1.0', 'auto_check': True}))
        self.assertFalse(self.workspace.store.path.exists())


class TestEditorSettingsRoutes(unittest.TestCase):
    """The Query editor settings endpoint: the local store only, no connection."""

    def setUp(self):
        from types import SimpleNamespace
        from myflames.workspace_store import WorkspaceStore
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = mock.patch.dict(os.environ, {'HOME': temp.name, 'USERPROFILE': temp.name,
                                          'MYFLAMES_SECRET_BACKEND': 'vault'})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE', None)
        self.workspace = SimpleNamespace(store=WorkspaceStore(Path(temp.name) / 'store' / 'workspace.sqlite3'))

    def test_editor_settings_read_defaults_without_creating_storage(self):
        from myflames.workspace_store import EDITOR_SETTING_DEFAULTS
        expected = {'schema_version': 'editor-settings-1.0',
                    'settings': dict(EDITOR_SETTING_DEFAULTS), 'defaults': dict(EDITOR_SETTING_DEFAULTS)}
        self.assertEqual(api_response('/api/settings/editor', {}, self.workspace), expected)
        self.assertFalse(self.workspace.store.path.exists())

    def test_editor_settings_round_trip(self):
        from myflames.workspace_store import EDITOR_SETTING_DEFAULTS, WorkspaceStore
        changed = dict(EDITOR_SETTING_DEFAULTS, soft_wrap=True, hover_info=False)
        expected = {'schema_version': 'editor-settings-1.0',
                    'settings': changed, 'defaults': dict(EDITOR_SETTING_DEFAULTS)}
        result = api_response('/api/settings/editor', {'set': {'soft_wrap': True, 'hover_info': False}}, self.workspace)
        self.assertEqual(result, expected)
        self.workspace.store = WorkspaceStore(self.workspace.store.path)
        self.assertEqual(api_response('/api/settings/editor', {}, self.workspace), expected)

    def test_editor_settings_bad_payloads_raise_value_error(self):
        for payload in ({'set': {'unknown_key': True}}, {'set': {'soft_wrap': 'on'}},
                        {'set': {'soft_wrap': None}}, {'set': {'soft_wrap': 1}},
                        {'set': ['soft_wrap']}, {'other': True}, {'set': {}, 'extra': 1}):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                api_response('/api/settings/editor', payload, self.workspace)
        self.assertFalse(self.workspace.store.path.exists())
        with self.assertRaisesRegex(ValueError, 'running workspace'):
            api_response('/api/settings/editor', {'set': {'soft_wrap': True}})

    def test_editor_settings_path_is_local_only_and_allowed_for_post(self):
        from myflames.ui import _CONNECTION_PATHS, _SERVER_VIEW_PATHS, _SETTINGS_PATHS
        self.assertIn('/api/settings/editor', _SETTINGS_PATHS)
        self.assertNotIn('/api/settings/editor', _SERVER_VIEW_PATHS)
        self.assertNotIn('/api/settings/editor', _CONNECTION_PATHS)


class TestUiPreferencesRoutes(unittest.TestCase):
    setUp = TestEditorSettingsRoutes.setUp

    def test_diagram_zoom_speed_round_trip_and_validation(self):
        from myflames.workspace_store import WorkspaceStore
        self.assertEqual(api_response('/api/settings/ui', {}, self.workspace)['preferences']['diagram_zoom_speed'], 100)
        for speed in (25, 50, 100, 150, 200):
            result = api_response('/api/settings/ui', {'set': {'diagram_zoom_speed': speed}}, self.workspace)
            self.assertEqual(result['preferences']['diagram_zoom_speed'], speed)
            self.workspace.store = WorkspaceStore(self.workspace.store.path)
            self.assertEqual(api_response('/api/settings/ui', {}, self.workspace), result)
        for value in (0, 300, '100', True, False, 100.0, None, [], {}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                api_response('/api/settings/ui', {'set': {'diagram_zoom_speed': value}}, self.workspace)
            self.assertEqual(api_response('/api/settings/ui', {}, self.workspace), result)

    def test_ui_read_and_round_trip(self):
        from myflames.workspace_store import UI_PREFERENCE_DEFAULTS, WorkspaceStore
        expected = {'schema_version': 'ui-preferences-1.0',
                    'preferences': dict(UI_PREFERENCE_DEFAULTS), 'defaults': dict(UI_PREFERENCE_DEFAULTS)}
        self.assertEqual(api_response('/api/settings/ui', {}, self.workspace), expected)
        self.assertFalse(self.workspace.store.path.exists())
        self.assertEqual(api_response('/api/settings/ui', {'set': {}}, self.workspace), expected)
        self.assertFalse(self.workspace.store.path.exists())
        result = api_response('/api/settings/ui', {'set': {'theme': 'fire', 'health_auto_production': 0, 'health_auto_development': 30}}, self.workspace)
        expected['preferences'].update(theme='fire', health_auto_production=0, health_auto_development=30)
        self.assertEqual(result, expected)
        self.workspace.store = WorkspaceStore(self.workspace.store.path)
        self.assertEqual(api_response('/api/settings/ui', {}, self.workspace), expected)

    def test_ui_inspector_explain_and_file_choices_round_trip(self):
        from myflames.workspace_store import WorkspaceStore
        changes = {'inspector_width': 560, 'explain_format': 'tree',
                   'files_show_hidden': True, 'files_transfers_open': False}
        result = api_response('/api/settings/ui', {'set': changes}, self.workspace)
        self.workspace.store = WorkspaceStore(self.workspace.store.path)
        self.assertEqual(api_response('/api/settings/ui', {}, self.workspace), result)
        for key, value in changes.items():
            self.assertEqual(result['preferences'][key], value)
        for key, value in (('inspector_width', 279), ('inspector_width', True),
                           ('inspector_width', 560.0), ('explain_format', 'analyze'),
                           ('explain_format', {}), ('files_show_hidden', 1), ('files_transfers_open', 0)):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                api_response('/api/settings/ui', {'set': {key: value}}, self.workspace)
        self.assertEqual(api_response('/api/settings/ui', {}, self.workspace), result)

    def test_ui_rejects_invalid_and_unknown_fields(self):
        for payload in ({'set': None}, {'set': []}, {'set': {'extra': 1}}, {'extra': 1},
                        {'set': {'theme': 'unknown'}}, {'set': {'sidebar_width': False}},
                        {'set': {'server_nav_collapsed': 0}}, {'set': {'health_auto_production': 5}},
                        {'set': {'health_auto_development': 5}}, {'set': {'health_auto': 30}}):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                api_response('/api/settings/ui', payload, self.workspace)
        self.assertFalse(self.workspace.store.path.exists())
        with self.assertRaisesRegex(ValueError, 'running workspace'):
            api_response('/api/settings/ui', {})

    def test_ui_handler_returns_400_without_listening_socket(self):
        from email.message import Message
        from myflames.ui import WorkspaceHandler
        self.workspace.token = 'test-token'
        for payload in ({'set': None}, {'set': {'theme': 'evil'}}, {'set': {'sidebar_width': True}},
                        *({'set': {'diagram_zoom_speed': value}} for value in (0, 300, '100', True)),
                        {'set': {'health_auto_production': 5}}, {'unknown': True},
                        *({'set': {key: value}} for key in ('theme', 'sidebar_width', 'server_nav_collapsed', 'health_auto_production', 'health_auto_development',
                                                                    'inspector_width', 'explain_format', 'files_show_hidden', 'files_transfers_open', 'diagram_zoom_speed')
                          for value in ({}, [], 10**400, 0.5)),
                        {'set': {'server_nav_collapsed': 1}}):
            handler = WorkspaceHandler.__new__(WorkspaceHandler)
            handler.server = self.workspace
            handler.path = '/api/settings/ui'
            handler.headers = Message()
            body = json.dumps(payload).encode('utf-8')
            handler.headers['Content-Type'] = 'application/json'
            handler.headers['Content-Length'] = str(len(body))
            handler.headers['X-Myflames-Token'] = self.workspace.token
            handler._local_request = lambda: True
            handler._authenticated = lambda: True
            handler._read_body = lambda size: body
            sent = []
            handler._send = lambda status, reply: sent.append((status, reply))
            handler.do_POST()
            self.assertEqual(sent[0][0], 400, payload)
        self.assertFalse(self.workspace.store.path.exists())

    @mock.patch('myflames.ui.ASSET_DIR', TEST_DIR / 'fixtures' / 'workspace')
    def _read_index(self):
        from myflames.ui import WorkspaceHandler
        handler = WorkspaceHandler.__new__(WorkspaceHandler)
        handler.server = self.workspace
        handler.path = '/'
        handler._local_request = lambda: True
        sent = []
        handler._send = lambda status, body, content_type: sent.append((status, body))
        handler.do_GET()
        self.assertEqual(sent[0][0], 200)
        return re.search(r'<html[^>]*>', sent[0][1]).group(0)

    def test_index_theme_injection_without_listening_socket(self):
        from myflames.workspace_store import UI_THEME_IDS
        import contextlib
        self.assertNotIn('data-theme=', self._read_index())
        self.assertFalse(self.workspace.store.path.exists())
        for theme in UI_THEME_IDS:
            self.workspace.store.set_ui_preferences({'theme': theme})
            if theme == 'system':
                self.assertNotIn('data-theme=', self._read_index())
            else:
                self.assertIn('data-theme="%s"' % theme, self._read_index())
        for bad in ('<script>alert(1)</script>', 'dark" onload="alert(1)', 'unknown'):
            with contextlib.closing(self.workspace.store._connect()) as conn, conn:
                conn.execute("INSERT OR REPLACE INTO settings VALUES ('ui.theme', ?)", (json.dumps(bad),))
            self.assertNotIn('data-theme=', self._read_index())

    def test_index_preference_failures_without_listening_socket(self):
        import contextlib
        self.workspace.store.path.parent.mkdir(parents=True, exist_ok=True)
        self.workspace.store.path.write_bytes(b'not a SQLite database\x00\xff')
        self.assertNotIn('data-theme=', self._read_index())
        self.workspace.store.path.unlink()
        self.workspace.store.set_ui_preferences({'theme': 'dark'})
        with contextlib.closing(self.workspace.store._connect()) as conn, conn:
            conn.execute("UPDATE settings SET value = 'dark' WHERE key = 'ui.theme'")
        self.assertNotIn('data-theme=', self._read_index())
        for error in (RuntimeError('future schema'), PermissionError('private path'), OSError('locked')):
            with self.subTest(error=type(error).__name__), \
                    mock.patch.object(self.workspace.store, 'ui_theme_for_index', side_effect=error):
                self.assertNotIn('data-theme=', self._read_index())

    def test_ui_read_ignores_case_variant_stored_keys(self):
        import contextlib
        from myflames.workspace_store import UI_PREFERENCE_DEFAULTS
        with contextlib.closing(self.workspace.store._connect()) as conn, conn:
            conn.execute("INSERT INTO settings VALUES ('UI.theme', '\"dark\"')")
        self.assertEqual(api_response('/api/settings/ui', {}, self.workspace)['preferences'], UI_PREFERENCE_DEFAULTS)
        self.assertNotIn('data-theme=', self._read_index())

    def test_index_refuses_symlink_store_without_listening_socket(self):
        store = self.workspace.store
        store.set_ui_preferences({'theme': 'dark'})
        target = store.path.with_name('target.sqlite3')
        store.path.rename(target)
        store.path.symlink_to(target)
        self.assertNotIn('data-theme=', self._read_index())
        self.assertTrue(store.path.is_symlink())

    def test_index_has_short_lock_timeout_without_listening_socket(self):
        import sqlite3
        import time
        store = self.workspace.store
        store.set_ui_preferences({'theme': 'dark'})
        conn = sqlite3.connect(str(store.path))
        try:
            conn.execute('BEGIN EXCLUSIVE')
            started = time.monotonic()
            self.assertNotIn('data-theme=', self._read_index())
            self.assertLess(time.monotonic() - started, 1.2)
            self.assertTrue(conn.in_transaction, 'the index must not release the writer lock')
        finally:
            conn.rollback()
            conn.close()
        self.assertIn('data-theme="dark"', self._read_index())

    def test_ui_route_is_local_only(self):
        from myflames.ui import _CONNECTION_PATHS, _SERVER_VIEW_PATHS, _SETTINGS_PATHS
        self.assertIn('/api/settings/ui', _SETTINGS_PATHS)
        self.assertNotIn('/api/settings/ui', _SERVER_VIEW_PATHS)
        self.assertNotIn('/api/settings/ui', _CONNECTION_PATHS)


class TestWorkspaceListenerPort(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.server = WorkspaceServer(store_path=str(Path(tmp.name) / 'workspace.db'))
        self.addCleanup(self.server.server_close)

    def test_second_socket_cannot_bind_the_workspace_port(self):
        other = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(other.close)
        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        with self.assertRaises(OSError):
            other.bind(self.server.server_address)

    def test_port_options_match_the_platform(self):
        listener = self.server.socket
        if os.name == "nt":
            self.assertNotEqual(listener.getsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE), 0)
            self.assertEqual(listener.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR), 0)
        else:
            # POSIX keeps SO_REUSEADDR so a restart can reuse a port in TIME_WAIT.
            self.assertNotEqual(listener.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR), 0)


class TestWorkspaceHTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = tempfile.TemporaryDirectory()
        cls.env = mock.patch.dict(os.environ, {'HOME': cls.home.name, 'USERPROFILE': cls.home.name,
                                              'MYFLAMES_SECRET_BACKEND': 'vault'})
        cls.env.start()
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE', None)
        try:
            cls.server = WorkspaceServer()
            cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
            cls.thread.start()
        except Exception:
            cls.env.stop()
            cls.home.cleanup()
            raise

    @classmethod
    def tearDownClass(cls):
        try:
            cls.server.shutdown()
            cls.server.server_close()
            cls.thread.join(timeout=5)
        finally:
            cls.env.stop()
            cls.home.cleanup()

    def request(self, method, path, payload=None, headers=None):
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=10)
        defaults = {'Content-Type': 'application/json', 'X-Myflames-Token': self.server.token,
                    'Origin': self.server.origin,
                    'Cookie': self.server.cookie_name + '=' + self.server.session_secret}
        defaults.update(headers or {})
        body = json.dumps(payload) if payload is not None else None
        try:
            conn.request(method, path, body=body, headers=defaults)
            response = conn.getresponse()
            return response.status, response.read(), dict(response.getheaders())
        finally:
            conn.close()

    def test_app_update_status_needs_the_session_and_reads_no_network(self):
        with mock.patch('myflames.app_update.urllib.request.build_opener', side_effect=AssertionError('network')) as net:
            status, body, _ = self.request('POST', '/api/app/update/status', {},
                                           headers={'Cookie': self.server.cookie_name + '=wrong'})
            self.assertEqual(status, 403)
            status, body, _ = self.request('POST', '/api/app/update/status', {}, headers={'X-Myflames-Token': 'wrong'})
            self.assertEqual(status, 403)
            status, body, _ = self.request('POST', '/api/app/update/status', {})
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['schema_version'], 'app-update-status-1.0')
            net.assert_not_called()
        with mock.patch.dict(os.environ, {'MYFLAMES_TEST_UPDATE': '99.0.0'}), \
                mock.patch.dict('myflames.app_update._CACHE', clear=True):
            status, body, _ = self.request('POST', '/api/app/update/check', {'force': True})
        self.assertEqual(status, 200)
        checked = json.loads(body)
        status, body, _ = self.request('POST', '/api/app/update/status', {})
        self.assertEqual(json.loads(body)['last_check'], checked['last_check'])
        self.assertEqual(checked['last_check']['latest_version'], '99.0.0')

    def test_app_update_stage_and_settings_require_session_authentication(self):
        with mock.patch('myflames.app_update.stage_update', return_value={'state': 'running'}) as stage:
            for path in ('/api/app/update/stage', '/api/app/update/settings'):
                for headers in ({'Cookie': self.server.cookie_name + '=wrong'}, {'X-Myflames-Token': 'wrong'},
                                {'Origin': 'https://example.com'}):
                    with self.subTest(path=path, headers=headers):
                        status, _, _ = self.request('POST', path, {}, headers=headers)
                        self.assertEqual(status, 403)
            stage.assert_not_called()
            status, body, _ = self.request('POST', '/api/app/update/stage', {})
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body), {'state': 'running'})
        try:
            status, body, _ = self.request('POST', '/api/app/update/settings', {'auto_check': False})
            self.assertEqual(status, 200)
            self.assertIs(json.loads(body)['auto_check'], False)
            status, body, _ = self.request('POST', '/api/app/update/status', {})
            self.assertEqual(status, 200)
            result = json.loads(body)
            self.assertIs(result['auto_check'], False)
            self.assertIn('staging', result)
            self.assertIn('staged', result)
        finally:
            self.server.store.set_app_update_auto(True)

    def test_unexpected_error_is_neutral_for_live_reads_and_logged_to_stderr(self):
        import io
        from myflames import ui
        secret = 'hunter2-Pa55'
        cases = (
            ('/api/live/sessions', 'Could not read this from the server. Try Refresh.'),
            ('/api/live/replication', 'Could not read this from the server. Try Refresh.'),
            ('/api/analyze', 'Could not render this plan. Try another view.'),
            ('/api/profiles/list', 'Could not complete the request. Try again.'),
        )
        for path, message in cases:
            with self.subTest(path=path):
                err = io.StringIO()
                with mock.patch.object(ui, 'api_response', side_effect=NameError('boom with ' + secret)), \
                        mock.patch.object(ui.sys, 'stderr', err):
                    status, body, _ = self.request('POST', path, {'connection': {'host': 'h', 'password': secret}})
                self.assertEqual(status, 500)
                self.assertEqual(json.loads(body), {'error': message})
                self.assertNotIn('boom', body.decode())
                logged = err.getvalue()
                self.assertIn('unexpected error in POST ' + path, logged)
                self.assertIn('Traceback (most recent call last)', logged)
                self.assertIn('NameError: boom with [redacted]', logged)
                self.assertNotIn(secret, logged)

    def test_unexpected_error_log_redacts_every_password_form(self):
        import io
        from myflames import ui
        saved = 'saved-Pa55"quote\\slash'
        typed = "typed-Pa55'quote"
        current = 'current-Pa55'
        profile = self.server.store.save('profile', {'name': 'redact', 'host': 'db.internal', 'port': 3306,
                                                     'user': 'app', 'ssl_mode': 'PREFERRED'},
                                         password=saved, remember=True)
        self.addCleanup(self.server.store.delete, 'profile', profile['id'])
        payload = {'connection': {'host': 'db.internal', 'port': 3306, 'user': 'app', 'ssl_mode': 'PREFERRED',
                                  'profile_id': profile['id']},
                   'other': {'password': typed}, 'current_password': current}
        err = io.StringIO()
        message = 'saved=%s typed=%r json=%s current=%s' % (saved, typed, json.dumps(saved), current)

        def used_then_failed(path, request, workspace):
            # Only the ordinary request path may retrieve this password.
            workspace.store.connection_with_saved_password(request['connection'])
            raise RuntimeError(message)

        with mock.patch.object(ui, 'api_response', side_effect=used_then_failed), \
                mock.patch.object(ui.sys, 'stderr', err):
            status, body, _ = self.request('POST', '/api/live/sessions', payload)
        self.assertEqual(status, 500)
        logged = err.getvalue()
        self.assertIn('RuntimeError: saved=[redacted] typed=', logged)
        for secret in (saved, typed, current, repr(saved)[1:-1], repr(typed)[1:-1], json.dumps(saved)[1:-1]):
            self.assertNotIn(secret, logged)
            self.assertNotIn(secret, body.decode())

    def test_ui_preferences_http_validation_and_auth(self):
        for headers in ({'X-Myflames-Token': 'wrong'},
                        {'Cookie': self.server.cookie_name + '=wrong'}, {'Origin': 'https://example.com'}):
            self.assertEqual(self.request('POST', '/api/settings/ui', {}, headers=headers)[0], 403)
        for changes in ({'theme': 'unknown'}, {'sidebar_width': 321}, {'server_nav_collapsed': 1},
                        {'health_auto_production': '30'}, {'health_auto_development': True}, {'health_auto': 30}, {'theme': '<img src=x onerror=alert(1)>'}, {'extra': True}):
            self.assertEqual(self.request('POST', '/api/settings/ui', {'set': changes})[0], 400)
        status, body, _ = self.request('POST', '/api/settings/ui', {})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)['schema_version'], 'ui-preferences-1.0')

    def test_diagram_zoom_speed_http_validation_and_persistence(self):
        try:
            for speed in (25, 50, 100, 150, 200):
                with self.subTest(speed=speed):
                    status, body, _ = self.request('POST', '/api/settings/ui', {'set': {'diagram_zoom_speed': speed}})
                    self.assertEqual(status, 200)
                    self.assertEqual(json.loads(body)['preferences']['diagram_zoom_speed'], speed)
                    status, body, _ = self.request('POST', '/api/settings/ui', {})
                    self.assertEqual(status, 200)
                    self.assertEqual(json.loads(body)['preferences']['diagram_zoom_speed'], speed)
                    self.assertEqual(json.loads(body)['defaults']['diagram_zoom_speed'], 100)
            for value in (0, 300, '100', True, False, 100.0, None, [], {}):
                with self.subTest(value=value):
                    status, _, _ = self.request('POST', '/api/settings/ui', {'set': {'diagram_zoom_speed': value}})
                    self.assertEqual(status, 400)
                    self.assertEqual(self.server.store.ui_preferences()['diagram_zoom_speed'], 200)
        finally:
            self.server.store.set_ui_preferences({'diagram_zoom_speed': 100})

    @mock.patch('myflames.ui.ASSET_DIR', TEST_DIR / 'fixtures' / 'workspace')
    def test_index_injects_only_valid_stored_theme(self):
        from myflames.workspace_store import UI_THEME_IDS
        import contextlib
        try:
            for theme in UI_THEME_IDS:
                self.server.store.set_ui_preferences({'theme': theme})
                status, body, _ = self.request('GET', '/')
                self.assertEqual(status, 200)
                opening = re.search(r'<html[^>]*>', body.decode()).group(0)
                if theme == 'system':
                    self.assertNotIn('data-theme=', opening)
                else:
                    self.assertIn('data-theme="%s"' % theme, opening)
            for bad in ('<script>alert(1)</script>', 'dark" onload="alert(1)', 'unknown'):
                with contextlib.closing(self.server.store._connect()) as conn, conn:
                    conn.execute("INSERT OR REPLACE INTO settings VALUES ('ui.theme', ?)", (json.dumps(bad),))
                status, body, _ = self.request('GET', '/')
                self.assertEqual(status, 200)
                self.assertNotIn('data-theme=', re.search(r'<html[^>]*>', body.decode()).group(0))
        finally:
            self.server.store.set_ui_preferences({'theme': 'system'})

    @mock.patch('myflames.ui.ASSET_DIR', TEST_DIR / 'fixtures' / 'workspace')
    def test_index_survives_unreadable_or_malformed_preferences(self):
        import contextlib
        from pathlib import Path
        from myflames.workspace_store import WorkspaceStore

        def assert_unthemed_index():
            status, body, _ = self.request('GET', '/')
            self.assertEqual(status, 200)
            self.assertNotIn('data-theme=', re.search(r'<html[^>]*>', body.decode()).group(0))

        with tempfile.TemporaryDirectory() as directory:
            store = WorkspaceStore(Path(directory) / 'workspace.sqlite3')
            with mock.patch.object(self.server, 'store', store):
                store.path.write_bytes(b'not a SQLite database\x00\xff')
                assert_unthemed_index()
                store.path.unlink()
                store.set_ui_preferences({'theme': 'dark'})
                with contextlib.closing(store._connect()) as conn, conn:
                    # _loads returns garbage text unchanged, including a bare
                    # theme id. UI preferences must require valid JSON.
                    conn.execute("UPDATE settings SET value = 'dark' WHERE key = 'ui.theme'")
                assert_unthemed_index()
                for error in (RuntimeError('future schema'), PermissionError('private path'),
                              OSError('locked store')):
                    with self.subTest(error=type(error).__name__), \
                            mock.patch.object(store, 'ui_theme_for_index', side_effect=error):
                        assert_unthemed_index()

    def test_packaged_index_and_bundles(self):
        from myflames.ui import ASSET_DIR
        if not (ASSET_DIR / 'index.html').is_file():
            self.skipTest('Workspace assets are not built; run `npm ci` and `npm run build` in apps/workspace')
        status, body, headers = self.request('GET', '/')
        self.assertEqual(status, 200)
        self.assertNotIn(self.server.token.encode(), body)
        self.assertNotIn(self.server.session_secret.encode(), body)
        self.assertNotIn(self.server.bootstrap_secret.encode(), body)
        self.assertNotIn(b'__MYFLAMES_TOKEN__', body)
        self.assertEqual(headers['Cache-Control'], 'no-store')
        for asset in re.findall(r'(?:src|href)="(/assets/[^\"]+)"', body.decode()):
            status, content, _ = self.request('GET', asset)
            self.assertEqual(status, 200, asset)
            self.assertGreater(len(content), 0)

    @mock.patch('myflames.ui.ASSET_DIR', TEST_DIR / 'fixtures' / 'workspace')
    def test_index_carries_package_version_for_about(self):
        # About myflames reads the version from this meta tag, not a constant
        # in the bundle, so it always matches the installed package.
        from myflames import __version__
        status, body, _ = self.request('GET', '/')
        self.assertEqual(status, 200)
        page = body.decode()
        self.assertNotIn('__MYFLAMES_VERSION__', page)
        match = re.search(r'<meta name="myflames-version" content="([^"]*)"', page)
        self.assertIsNotNone(match, 'the page has a myflames-version meta tag')
        self.assertEqual(match.group(1), __version__)
        self.assertRegex(match.group(1), r'^\d+\.\d+')

    @mock.patch('myflames.ui.ASSET_DIR', TEST_DIR / 'fixtures' / 'workspace')
    def test_index_sends_strict_content_security_policy(self):
        from myflames.ui import CONTENT_SECURITY_POLICY
        expected = (
            "default-src 'none'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "frame-src 'self'; "
            "worker-src 'self'; "
            "object-src 'none'; "
            "base-uri 'none'; "
            "frame-ancestors 'none'; "
            "form-action 'none'"
        )
        self.assertEqual(CONTENT_SECURITY_POLICY, expected)
        directives = dict(part.strip().split(' ', 1) for part in CONTENT_SECURITY_POLICY.split(';'))
        self.assertEqual(directives['default-src'], "'none'")
        self.assertEqual(directives['script-src'], "'self'")
        self.assertNotIn('unsafe-inline', directives['script-src'])
        self.assertNotIn('unsafe-eval', directives['script-src'])
        self.assertEqual(directives['connect-src'], "'self'")
        self.assertEqual(directives['object-src'], "'none'")
        self.assertEqual(directives['base-uri'], "'none'")
        self.assertEqual(directives['frame-ancestors'], "'none'")
        self.assertEqual(directives['form-action'], "'none'")
        status, body, headers = self.request('GET', '/')
        self.assertEqual(status, 200)
        self.assertEqual(headers['Content-Security-Policy'], CONTENT_SECURITY_POLICY)
        self.assertEqual(headers['X-Frame-Options'], 'DENY')
        # The policy is only for HTML pages; API and asset answers stay unchanged.
        status, body, headers = self.request('GET', '/assets/missing.js')
        self.assertEqual(status, 404)
        self.assertIsNone(headers.get('Content-Security-Policy'))

    def test_preview_endpoint_serves_sandboxed_html_with_isolated_csp(self):
        from myflames.ui import MAX_PREVIEWS, MAX_PREVIEW_BYTES, PREVIEW_CSP_MODES
        # Registration requires authentication and valid inputs.
        self.assertEqual(self.request('POST', '/api/preview', {'html': '<p>x</p>'},
                                      headers={'X-Myflames-Token': ''})[0], 403)
        self.assertEqual(self.request('POST', '/api/preview', {'html': ''})[0], 400)
        self.assertEqual(self.request('POST', '/api/preview', {'html': '<p>x</p>', 'mode': 'bogus'})[0], 400)
        with mock.patch('myflames.ui.MAX_PREVIEW_BYTES', 32):
            self.assertEqual(self.request('POST', '/api/preview', {'html': 'x' * 33})[0], 400)
        self.assertGreater(MAX_PREVIEW_BYTES, 1024 * 1024)

        frame_headers = {'Sec-Fetch-Dest': 'iframe', 'Sec-Fetch-Site': 'same-origin'}
        for mode in ('comparison', 'interactive'):
            with self.subTest(mode=mode):
                doc = '<!doctype html><html><body><p>preview-%s</p></body></html>' % mode
                status, body, _ = self.request('POST', '/api/preview', {'html': doc, 'mode': mode})
                self.assertEqual(status, 200)
                url = json.loads(body)['url']
                self.assertRegex(url, r'^/preview/[A-Za-z0-9_-]{32,64}$')
                # Non-iframe destinations and non-same-origin sites are refused (403).
                for bad_dest in ('document', '', 'script', None):
                    hdrs = {'Sec-Fetch-Site': 'same-origin'}
                    if bad_dest is not None:
                        hdrs['Sec-Fetch-Dest'] = bad_dest
                    self.assertEqual(self.request('GET', url, headers=hdrs)[0], 403, f'dest={bad_dest!r}')
                for bad_site in ('cross-site', 'same-site', 'none', '', None):
                    hdrs = {'Sec-Fetch-Dest': 'iframe'}
                    if bad_site is not None:
                        hdrs['Sec-Fetch-Site'] = bad_site
                    self.assertEqual(self.request('GET', url, headers=hdrs)[0], 403, f'site={bad_site!r}')
                # Only iframe + same-origin serves the preview (token-only GET exception).
                status, served, headers = self.request(
                    'GET', url, headers={**frame_headers, 'Cookie': '', 'X-Myflames-Token': ''})
                self.assertEqual(status, 200)
                self.assertEqual(served.decode('utf-8'), doc)
                self.assertEqual(headers['Content-Type'], 'text/html; charset=utf-8')
                self.assertEqual(headers['Content-Security-Policy'], PREVIEW_CSP_MODES[mode])
                self.assertIn('sandbox allow-scripts', headers['Content-Security-Policy'])
                self.assertNotIn('allow-same-origin', headers['Content-Security-Policy'])
                self.assertIn("frame-ancestors 'self'", headers['Content-Security-Policy'])
                self.assertEqual(headers['X-Frame-Options'], 'SAMEORIGIN')
                self.assertEqual(headers['Cache-Control'], 'no-store')
                self.assertEqual(headers['X-Content-Type-Options'], 'nosniff')
                self.assertEqual(headers['Referrer-Policy'], 'no-referrer')
                self.assertEqual(headers['Cross-Origin-Resource-Policy'], 'same-origin')
                # Wrong Host is refused even with iframe + same-origin metadata.
                self.assertEqual(self.request('GET', url, headers={**frame_headers, 'Host': 'evil.example'})[0], 403)

        # Unknown or malformed tokens return 404 for iframe + same-origin, 403 without.
        for bad in ('/preview/', '/preview/short', '/preview/../index.html', '/preview/' + 'a' * 43):
            self.assertEqual(self.request('GET', bad)[0], 403)
            self.assertEqual(self.request('GET', bad, headers=frame_headers)[0], 404)

        # Bounded ring evicts the oldest preview once MAX_PREVIEWS is exceeded.
        urls = []
        for idx in range(MAX_PREVIEWS + 2):
            status, body, _ = self.request('POST', '/api/preview', {'html': '<p>%d</p>' % idx})
            self.assertEqual(status, 200)
            urls.append(json.loads(body)['url'])
        self.assertEqual(self.request('GET', urls[0], headers=frame_headers)[0], 404)
        self.assertEqual(self.request('GET', urls[1], headers=frame_headers)[0], 404)
        self.assertEqual(self.request('GET', urls[-1], headers=frame_headers)[0], 200)

    def test_find_worker_asset_serves_strict_csp(self):
        from myflames.ui import WORKER_CONTENT_SECURITY_POLICY
        self.assertEqual(WORKER_CONTENT_SECURITY_POLICY, "default-src 'none'")
        with tempfile.TemporaryDirectory() as tmp:
            assets = Path(tmp) / 'assets'
            assets.mkdir()
            (assets / 'find-worker.js').write_text('self.onmessage = () => {};\n', encoding='utf-8')
            (assets / 'theme-boot.js').write_text('/* boot */\n', encoding='utf-8')
            with mock.patch('myflames.ui.ASSET_DIR', Path(tmp)):
                status, _, headers = self.request('GET', '/assets/find-worker.js')
                self.assertEqual(status, 200)
                self.assertEqual(headers['Content-Security-Policy'], "default-src 'none'")
                status, _, headers = self.request('GET', '/assets/theme-boot.js')
                self.assertEqual(status, 200)
                self.assertIsNone(headers.get('Content-Security-Policy'))

    def test_built_workspace_has_no_inline_scripts_and_serves_worker(self):
        from myflames.ui import ASSET_DIR
        index_path = ASSET_DIR / 'index.html'
        if not index_path.is_file():
            self.skipTest('Workspace assets are not built; run `npm ci` and `npm run build` in apps/workspace')
        status, body, _ = self.request('GET', '/')
        self.assertEqual(status, 200)
        page = body.decode('utf-8')
        # Every <script> tag in the served workspace index must carry src= (no inline scripts).
        scripts = re.findall(r'<script\b[^>]*>', page, re.I)
        self.assertTrue(scripts)
        for tag in scripts:
            self.assertRegex(tag, r'\bsrc="/assets/[^"]+\.js"', 'inline script found: ' + tag)
        self.assertIn('<script src="/assets/theme-boot.js"></script>', page)
        for asset in ('/assets/theme-boot.js', '/assets/find-worker.js'):
            status, content, headers = self.request('GET', asset)
            self.assertEqual(status, 200, asset)
            self.assertTrue(headers['Content-Type'].startswith('text/javascript'))
            self.assertGreater(len(content), 20)
            if asset == '/assets/find-worker.js':
                self.assertEqual(headers.get('Content-Security-Policy'), "default-src 'none'")
            else:
                self.assertIsNone(headers.get('Content-Security-Policy'))

    def test_missing_index_returns_plain_503_with_build_command_and_security_headers(self):
        with tempfile.TemporaryDirectory() as missing, mock.patch('myflames.ui.ASSET_DIR', Path(missing)):
            status, body, headers = self.request('GET', '/')
            self.assertEqual(status, 503)
            self.assertEqual(headers['Content-Type'], 'text/plain; charset=utf-8')
            self.assertIn(b'`npm ci` and `npm run build` in apps/workspace', body)
            for name, value in (('Cache-Control', 'no-store'), ('X-Content-Type-Options', 'nosniff'),
                                ('X-Frame-Options', 'DENY'), ('Referrer-Policy', 'no-referrer')):
                self.assertEqual(headers[name], value)
            self.assertEqual(int(headers['Content-Length']), len(body))
            for secret in (self.server.token, self.server.session_secret, self.server.bootstrap_secret):
                self.assertNotIn(secret.encode(), body)
            for headers in ({'Host': 'evil.example'}, {'Origin': 'https://evil.example'}):
                self.assertEqual(self.request('GET', '/', headers=headers)[0], 403)
            self.assertEqual(self.request('POST', '/api/session/load', {},
                                          headers={'X-Myflames-Token': 'wrong'})[0], 403)

    def test_analyze_and_bad_input_return_json(self):
        status, body, _ = self.request('POST', '/api/analyze', {'plan': PLAN})
        self.assertEqual(status, 200)
        self.assertIn('analysis', json.loads(body))
        status, body, _ = self.request('POST', '/api/analyze', {'plan': 'invalid'})
        self.assertEqual(status, 400)
        self.assertIn('error', json.loads(body))

    def test_cross_origin_missing_token_and_rebinding_denied(self):
        for headers in ({'Origin': 'https://example.com'}, {'X-Myflames-Token': ''}, {'Host': 'evil.example'}):
            with self.subTest(headers=headers):
                self.assertEqual(self.request('POST', '/api/analyze', {'plan': PLAN}, headers)[0], 403)
        self.assertEqual(self.request('GET', '/', headers={'Host': 'evil.example'})[0], 403)

    def test_teach_endpoints_use_the_local_session(self):
        status, body, _ = self.request('POST', '/api/teach/catalog', {})
        self.assertEqual(status, 200)
        self.assertIn('full_scan', json.loads(body)['curriculum'])
        status, body, _ = self.request('POST', '/api/teach/lesson', {'lesson': 'full_scan'})
        self.assertEqual(status, 200)
        self.assertIn('btn-play', json.loads(body)['html'])
        self.assertEqual(self.request('POST', '/api/teach/lesson', {'lesson': 'missing'})[0], 400)
        self.assertEqual(self.request('POST', '/api/teach/catalog', {}, {'X-Myflames-Token': ''})[0], 403)

    def test_teach_lesson_rejects_unavailable_views_over_http(self):
        for lesson in ('btree', 'full_scan'):
            for view in ('3d', '4d', '3D', '', None, [], {}, 3):
                with self.subTest(lesson=lesson, view=view):
                    status, body, _ = self.request('POST', '/api/teach/lesson',
                                                   {'lesson': lesson, 'view': view})
                    self.assertEqual(status, 400)
                    self.assertIn('Only the 2D lesson view is available.', json.loads(body)['error'])
        for payload in ({'lesson': 'btree'}, {'lesson': 'btree', 'view': '2d'}):
            with self.subTest(payload=payload):
                status, body, _ = self.request('POST', '/api/teach/lesson', payload)
                self.assertEqual(status, 200)
                self.assertIn('btn-play', json.loads(body)['html'])

    def test_limits_content_type_and_paths(self):
        self.assertEqual(self.request('POST', '/api/analyze', {}, {'Content-Type': 'text/plain'})[0], 415)
        self.assertEqual(self.request('POST', '/api/analyze', {}, {'Content-Length': str(MAX_BODY + 1)})[0], 413)
        for path in ('/../pyproject.toml', '/assets/../ui.py', '/assets/%2e%2e/ui.py', '/api/unknown'):
            self.assertEqual(self.request('GET', path)[0], 404)
        self.assertEqual(self.request('POST', '/api/unknown', {})[0], 404)


class TestWorkspaceTeach(unittest.TestCase):
    def test_catalog_tracks_registry_and_curriculum(self):
        from myflames.teach import LESSONS, CURRICULUM, LESSON_FAMILIES
        result = api_response('/api/teach/catalog', {})
        keys = [lesson['key'] for lesson in result['lessons']]
        self.assertEqual(set(keys), set(LESSONS))
        self.assertEqual(len(keys), len(LESSONS))
        self.assertEqual(result['curriculum'], [key for key in CURRICULUM if key in LESSONS])
        self.assertEqual(keys[:len(result['curriculum'])], result['curriculum'])
        self.assertEqual({family['key'] for family in result['families']}, set(LESSON_FAMILIES))
        for lesson in result['lessons']:
            self.assertEqual(lesson['title'], LESSONS[lesson['key']]['title'])
            self.assertEqual(lesson['summary'], LESSONS[lesson['key']]['summary'])

    def test_all_registered_lessons_render_without_plan_input(self):
        from myflames.teach import LESSONS, render_lesson
        for key in LESSONS:
            with self.subTest(lesson=key):
                html = api_response('/api/teach/lesson', {'lesson': key})['html']
                self.assertEqual(html, render_lesson(key))
                self.assertIn('<html', html.lower())
                self.assertIn('<script', html)

    def test_unknown_lesson_and_paths_are_rejected(self):
        for key in (None, '', '../ui.py', 'missing', [], 1):
            with self.subTest(lesson=key):
                with self.assertRaisesRegex(ValueError, 'Teach catalog'):
                    api_response('/api/teach/lesson', {'lesson': key})

    def test_catalog_contains_only_lesson_metadata(self):
        for lesson in api_response('/api/teach/catalog', {})['lessons']:
            with self.subTest(lesson=lesson['key']):
                self.assertEqual(set(lesson), {'key', 'title', 'summary', 'family'})

    def test_lesson_2d_view_is_the_default(self):
        from myflames.teach import render_lesson
        expected = render_lesson('btree')
        self.assertEqual(api_response('/api/teach/lesson', {'lesson': 'btree'})['html'], expected)
        self.assertEqual(api_response('/api/teach/lesson', {'lesson': 'btree', 'view': '2d'})['html'],
                         expected)
        self.assertEqual(api_response('/api/teach/lesson', {'lesson': 'full_scan', 'view': '2d'})['html'],
                         render_lesson('full_scan'))

    def test_unavailable_views_are_rejected(self):
        cases = [(key, view) for key in ('btree', 'full_scan')
                 for view in ('3d', '4d', '3D', '', None, [], {}, 3)]
        for key, view in cases:
            with self.subTest(lesson=key, view=view):
                with self.assertRaisesRegex(ValueError, 'Only the 2D lesson view is available'):
                    api_response('/api/teach/lesson', {'lesson': key, 'view': view})


class _FakeDB(object):
    """Stands in for MySQLConnection in connection/test; records the options."""

    def __init__(self, error=None, version='8.4.3', comment='MySQL Community Server - GPL'):
        self.error = error
        self.options = None
        self.version, self.comment = version, comment

    def __call__(self, **options):
        self.options = options
        return self

    def __enter__(self):
        if self.error:
            raise self.error
        return self

    def __exit__(self, *exc):
        return False

    def server_version(self):
        return self.version

    def server_version_comment(self):
        return self.comment

    def is_mariadb(self):
        return 'mariadb' in (self.version + self.comment).lower()

    def query_rows(self, sql):
        return [['shop']]


class _FakeJobs(object):
    def __init__(self):
        self.payloads = []

    def start(self, payload):
        self.payloads.append(payload)
        return {'id': 'job', 'state': 'queued'}


class TestProfilePasswordAPI(unittest.TestCase):
    """Remembered passwords: saved outside SQLite, filled per request by profile_id."""
    PASSWORD = 'remembered-Pa55'

    def setUp(self):
        import os
        import tempfile
        import types
        from unittest import mock
        from myflames.workspace_store import WorkspaceStore
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        patcher = mock.patch.dict(os.environ, {'HOME': self.temp.name, 'USERPROFILE': self.temp.name,
                                               'MYFLAMES_SECRET_BACKEND': 'vault'})
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE', None)
        self.db = Path(self.temp.name) / 'workspace.sqlite3'
        self.workspace = types.SimpleNamespace(store=WorkspaceStore(self.db), jobs=_FakeJobs())
        self.settings = {'name': 'prod', 'host': 'db.internal', 'port': 3306, 'user': 'app'}

    def call(self, path, payload):
        return api_response(path, payload, self.workspace)

    def test_clone_recipient_tls_is_checked_before_donor_secret_lookup(self):
        from myflames import lifecycle as lc, ui
        for donor_mode in (None, 'REQUIRED', 'VERIFY_CA', 'VERIFY_IDENTITY'):
            profile = self.workspace.store.save('profile', dict(self.settings, ssl_mode=donor_mode),
                                                password=self.PASSWORD, remember=True)
            donor = dict(self.settings, profile_id=profile['id'], ssl_mode=donor_mode)
            recipients = [{'host': '127.0.0.1', 'ssl_mode': mode} for mode in ('DISABLED', 'PREFERRED')]
            recipients.append({'host': 'recipient.internal'})
            for recipient in recipients:
                with self.subTest(donor_mode=donor_mode, recipient=recipient), \
                        mock.patch.object(self.workspace.store, 'connection_with_saved_password') as secret:
                    with self.assertRaisesRegex(lc.Refused, 'recipient'):
                        ui._lifecycle_donor({'donor': donor, 'connection': recipient}, self.workspace, [])
                    secret.assert_not_called()
            for mode in ('REQUIRED', 'VERIFY_CA', 'VERIFY_IDENTITY'):
                options = ui._lifecycle_donor({'donor': donor, 'connection': {
                    'host': 'recipient.internal', 'ssl_mode': mode}}, self.workspace, [])
                self.assertEqual(options['password'], self.PASSWORD)

    def test_clone_recipient_saved_explicit_non_tls_policy_is_checked(self):
        from myflames import lifecycle as lc, ui
        donor_profile = self.workspace.store.save('profile', dict(self.settings, ssl_mode='REQUIRED'),
                                                  password=self.PASSWORD, remember=True)
        donor = dict(self.settings, profile_id=donor_profile['id'], ssl_mode='REQUIRED')
        for mode in ('DISABLED', 'PREFERRED'):
            profile = self.workspace.store.save('profile', dict(self.settings, host='127.0.0.1', ssl_mode=mode))
            recipient = dict(self.settings, host='127.0.0.1', profile_id=profile['id'])
            with self.subTest(mode=mode), mock.patch.object(self.workspace.store, 'connection_with_saved_password') as secret:
                with self.assertRaisesRegex(lc.Refused, 'recipient.*TLS|TLS.*recipient'):
                    ui._lifecycle_donor({'donor': donor, 'connection': recipient}, self.workspace, [])
                secret.assert_not_called()

    def save(self):
        return self.call('/api/profiles/save', {'value': dict(self.settings, password='ignored'),
                                                'password': self.PASSWORD, 'remember_password': True})

    def test_profile_changes_stop_only_matching_replication_loops(self):
        from myflames import dbops, replication, ui
        profile = self.save()
        registry = ui._replication_loops(self.workspace)
        loops = []
        for profile_id in (profile['id'], 'other'):
            identity = dbops.connection_identity(dict(self.settings, profile_id=profile_id))
            loop = replication.SkipLoop(object(), '', [1062], 1)
            loops.append(loop)
            with mock.patch.object(loop, 'prepare', return_value=True), mock.patch.object(loop, 'start'):
                registry.start(identity, loop)
        self.call('/api/profiles/save', {'id': profile['id'], 'value': dict(self.settings, read_only=True)})
        self.assertEqual(loops[0]._stop_requested, 'policy_changed')
        self.assertIsNone(loops[1]._stop_requested)
        # A real loop consumes the event on its next iteration and remains visible.
        loops[0].run()
        key = dbops.connection_identity(dict(self.settings, profile_id=profile['id'], read_only=True))
        self.assertEqual(registry.status(key, loops[0].job_id)['stop_reason'], 'policy_changed')
        self.assertEqual(registry.stop(key, loops[0].job_id)['state'], 'stopped')
        # Delete also stops a read-write profile; no profile lookup is needed for Stop.
        profile2 = self.workspace.store.save('profile', dict(self.settings, name='second'))
        identity2 = dbops.connection_identity(dict(self.settings, profile_id=profile2['id']))
        loop2 = replication.SkipLoop(object(), '', [1062], 1)
        with mock.patch.object(loop2, 'prepare', return_value=True), mock.patch.object(loop2, 'start'):
            registry.start(identity2, loop2)
        self.call('/api/profiles/delete', {'id': profile2['id']})
        self.assertEqual(loop2._stop_requested, 'policy_changed')
        loop2.run()
        self.assertEqual(registry.status(identity2, loop2.job_id)['stop_reason'], 'policy_changed')
        self.assertIsNone(loops[1]._stop_requested)
        registry.stop_all()

    def test_replication_loop_decision_reader_keeps_running_after_leaving_group(self):
        from myflames import dbops, replication, ui
        store = self.workspace.store
        p1 = store.save('profile', dict(self.settings, name='db-1', host='10.0.2.11', ssl_mode='PREFERRED',
                                        type='production'))
        p2 = store.save('profile', dict(self.settings, name='db-2', host='10.0.2.12', ssl_mode='PREFERRED',
                                        type='production'))
        store.save_connection_group('mf-loop', [p1['id'], p2['id']])
        conn = {'profile_id': p2['id'], 'host': '10.0.2.12', 'port': 3306, 'user': 'app',
                'ssl_mode': 'PREFERRED', 'ssl_ca': '', 'group_name': 'mf-loop'}
        profile = store.get('profile', p2['id'])
        safety = dbops.connection_safety(profile, conn, store=store)
        decision = dbops.decide(dbops.classify('START REPLICA SQL_THREAD'),
                                safety['type'], safety['read_only'], safety['profile_name'])
        self.assertEqual(replication._policy_key(decision), ('production', False))
        _factory, state = ui._replication_audit(self.workspace, replication.OPERATION_LOOP, conn, safety, decision)

        # Leaving the group keeps the saved connection's own policy, so the loop keeps running.
        store.assign_profile_group([p2['id']], '')
        after_leave = state['decision_reader']()
        self.assertEqual(replication._policy_key(after_leave), ('production', False))
        self.assertIsNone(dbops.gate(after_leave, True))

        # Deleting the group also keeps the saved connections and their loop running.
        store.save_connection_group('mf-loop', [p1['id'], p2['id']], previous_name='mf-loop')
        store.delete_connection_group('mf-loop')
        after_delete_group = state['decision_reader']()
        self.assertEqual(replication._policy_key(after_delete_group), ('production', False))
        self.assertIsNone(dbops.gate(after_delete_group, True))

        # Control: deleting the saved connection flips read_only to True so the loop stops.
        store.delete('profile', p2['id'])
        after_delete_profile = state['decision_reader']()
        self.assertEqual(replication._policy_key(after_delete_profile), ('production', True))
        self.assertIsNotNone(dbops.gate(after_delete_profile, True))

    def test_server_close_stops_and_joins_replication_loops(self):
        from myflames import replication
        server = object.__new__(WorkspaceServer)
        server.jobs, server.editor, server.lifecycle = mock.Mock(), mock.Mock(), mock.Mock()
        server.replication_loops = replication.SkipLoopRegistry()
        loop = replication.SkipLoop(object(), '', [1062], 1)
        with mock.patch.object(loop, 'prepare', return_value=True), mock.patch.object(loop, 'start'):
            server.replication_loops.start('endpoint', loop)
        with mock.patch.object(loop, 'stop', wraps=loop.stop) as stop, \
                mock.patch.object(loop, 'join') as join, \
                mock.patch('http.server.ThreadingHTTPServer.server_close'):
            server.server_close()
        stop.assert_called_once_with()
        join.assert_called_once_with()
        self.assertTrue(loop._stop_event.is_set())

    def connect(self, profile_id, **changes):
        connection = dict(self.settings, profile_id=profile_id, password='')
        connection.update(changes)
        return connection

    def test_save_with_remember_and_list_never_return_the_password(self):
        saved = self.save()
        self.assertNotIn('password', saved)
        self.assertTrue(saved['has_saved_password'])
        self.assertEqual(saved['secret_backend_label'], 'encrypted file')
        listed = self.call('/api/profiles/list', {})
        self.assertEqual(listed['secret_store'], {'backend': 'vault', 'label': 'encrypted file', 'available': True})
        self.assertEqual(listed['items'], [saved])
        for blob in (json.dumps(saved), json.dumps(listed), self.db.read_bytes().decode('latin-1')):
            self.assertNotIn(self.PASSWORD, blob)
            self.assertNotIn('ignored', blob)
        with self.assertRaisesRegex(ValueError, 'true or false'):
            self.call('/api/profiles/save', {'value': self.settings, 'remember_password': 'yes'})

    def test_connection_test_preserves_version_comment_product_identity(self):
        """Use the real metadata cache; only client execution is doubled."""
        cases = (
            ('11.4.13', 'MariaDB Server', ('mariadb', 'mariadb', 'MariaDB')),
            ('11.4.13-MariaDB', 'MariaDB Server', ('mariadb', 'mariadb', 'MariaDB')),
            ('8.4.11', 'MySQL Community Server - GPL', ('mysql', 'mysql', 'MySQL')),
            ('8.4.11-11', 'Percona Server (GPL)', ('mysql', 'percona', 'Percona Server')),
            ('8.4.11-11.1', 'Percona XtraDB Cluster (GPL)', ('mysql', 'percona', 'Percona XtraDB Cluster')),
        )
        for version, comment, identity in cases:
            with self.subTest(version=version, comment=comment):
                answers = {'SELECT @@version': version + '\n',
                           'SELECT @@version_comment': comment + '\n',
                           'SHOW DATABASES': 'shop\n',
                           # MariaDB reports whether the DuckDB plugin runs; no row means it does not.
                           "SHOW GLOBAL STATUS LIKE 'Duckdb_version'": ''}
                with mock.patch('myflames.connector.MySQLConnection.run',
                                side_effect=lambda sql, **kwargs: answers[sql]) as run:
                    result = self.call('/api/connection/test', {'connection': self.settings})
                self.assertEqual((result['engine'], result['flavor'], result['product']), identity)
                if identity[0] == 'mariadb':
                    self.assertEqual(result['duckdb'], {'route': 'mariadb-plugin', 'enabled': False,
                                                        'duckdb_version': None})
                else:
                    self.assertNotIn('duckdb', result)
                self.assertEqual(result['version'], version)
                self.assertEqual(result['schemas'], ['shop'])
                self.assertEqual(result['databases'], ['shop'])
                self.assertFalse(result['databases_truncated'])
                self.assertNotIn('databases_error', result)
                self.assertEqual(sum(call[0][0] == 'SELECT @@version_comment'
                                     for call in run.call_args_list), 1)

    def test_connection_test_and_group_open_share_conditional_client_guidance(self):
        from myflames import proxysql
        from myflames.connector import ConnectorError

        profile = self.workspace.store.save('profile', dict(self.settings, group='admin'),
                                            password=self.PASSWORD, remember=True)
        routes = (
            ('/api/connection/test', {'connection': self.connect(profile['id'])}),
            ('/api/connect', {'group_name': 'admin', 'active_member_profile_id': profile['id']}),
        )
        raw = ('mysql client exited 1: ERROR 2014 (HY000) at line 1: Commands out of sync; '
               + self.PASSWORD)
        # Either metadata read may be the first failed invocation. Neither
        # failure identifies the server, and reporting it must not retry SQL.
        for failed_sql in ('SELECT @@version', 'SELECT @@version_comment'):
            for route, payload in routes:
                with self.subTest(route=route, failed_sql=failed_sql):
                    def run(sql, **kwargs):
                        if sql == failed_sql:
                            raise ConnectorError(raw)
                        self.assertEqual(sql, 'SELECT @@version_comment')
                        return 'ProxySQL\n'

                    with mock.patch('myflames.connector.MySQLConnection.run', side_effect=run) as execute, \
                            mock.patch('myflames.client_tools.probe') as probe, \
                            self.assertRaises(ConnectorError) as caught:
                        self.call(route, payload)
                    message = str(caught.exception)
                    self.assertEqual(execute.call_count, 1 if failed_sql == 'SELECT @@version_comment' else 2)
                    probe.assert_not_called()
                    self.assertNotIn(self.PASSWORD, message)
                    self.assertIn('If this is a ProxySQL Admin connection', message)
                    self.assertIn('set the MySQL client to Automatic', message)
                    self.assertEqual(message, proxysql._DOLLAR_QUOTE_SYNC_MESSAGE)

    def test_connection_test_and_group_open_preserve_other_client_errors(self):
        from myflames.connector import ClientAuthPluginError, ClientMissingError, ConnectorError

        profile = self.workspace.store.save('profile', dict(self.settings, group='admin'),
                                            password=self.PASSWORD, remember=True)
        routes = (
            ('/api/connection/test', {'connection': self.connect(profile['id'])}),
            ('/api/connect', {'group_name': 'admin', 'active_member_profile_id': profile['id']}),
        )
        startup = 'mysql client exited 1: ERROR 2014 (HY000) at line 1: Commands out of sync'
        cases = (
            (ConnectorError, startup, {'engine': 'mariadb', 'version_tuple': (11, 4, 13)}),
            (ConnectorError, startup, {'engine': 'mysql', 'version_tuple': (8, 0, 45)}),
            (ConnectorError, startup.replace('line 1', 'line 2'), None),
            (ConnectorError, 'mysql client exited 1: --------------\nSELECT 1\n--------------\n' + startup, None),
            (ConnectorError, 'ERROR 1045 (28000): Access denied for ' + self.PASSWORD, None),
            (ConnectorError, 'ERROR 2026 (HY000): TLS/SSL error', None),
            (ClientMissingError, 'The chosen client is unavailable for ' + self.PASSWORD, None),
            (ClientAuthPluginError, 'ERROR 2059 (HY000): Authentication plugin cannot be loaded', None),
        )
        for error_type, raw, used in cases:
            for route, payload in routes:
                with self.subTest(route=route, error=raw, client=used):
                    def run(conn, sql, **kwargs):
                        conn._client_use = used
                        raise error_type(raw)

                    with mock.patch('myflames.connector.MySQLConnection.run', autospec=True, side_effect=run), \
                            mock.patch('myflames.client_tools.probe') as probe, \
                            self.assertRaises(error_type) as caught:
                        self.call(route, payload)
                    expected = raw.replace(self.PASSWORD, '[redacted]')
                    self.assertIs(type(caught.exception), error_type)
                    self.assertEqual(str(caught.exception), expected)
                    probe.assert_not_called()

    def test_connection_test_databases_bounded_and_error_path(self):
        from unittest import mock
        from myflames.connector import ConnectorError
        # Bounded at 1,000 database names.
        many = '\n'.join('db_%04d' % i for i in range(1, 1006)) + '\n'
        answers = {
            'SELECT @@version': '8.4.11\n',
            'SELECT @@version_comment': 'MySQL Community Server - GPL\n',
            'SHOW DATABASES': many,
        }
        with mock.patch('myflames.connector.MySQLConnection.run',
                        side_effect=lambda sql, **kwargs: answers[sql]):
            result = self.call('/api/connection/test', {'connection': self.settings})
        self.assertEqual(len(result['databases']), 1000)
        self.assertEqual(result['databases'][0], 'db_0001')
        self.assertEqual(result['databases'][-1], 'db_1000')
        self.assertEqual(result['schemas'], result['databases'])
        self.assertTrue(result['databases_truncated'])
        self.assertNotIn('databases_error', result)

        # Error path: when SHOW DATABASES fails (e.g. privilege denied), the test
        # still succeeds and returns databases_error with any password redacted.
        profile_id = self.save()['id']
        def run_with_show_error(sql, **kwargs):
            if sql == 'SHOW DATABASES':
                raise ConnectorError('ERROR 1227 (42000): Access denied for ' + self.PASSWORD)
            return answers[sql]

        with mock.patch('myflames.connector.MySQLConnection.run', side_effect=run_with_show_error):
            result = self.call('/api/connection/test', {'connection': self.connect(profile_id)})
        self.assertEqual(result['version'], '8.4.11')
        self.assertEqual(result['databases'], [])
        self.assertEqual(result['schemas'], [])
        self.assertFalse(result['databases_truncated'])
        self.assertIn('Access denied', result['databases_error'])
        self.assertNotIn(self.PASSWORD, result['databases_error'])
        self.assertIn('[redacted]', result['databases_error'])

    def test_connection_endpoints_fill_the_saved_password(self):
        from unittest import mock
        from myflames import ui
        profile_id = self.save()['id']
        fake = _FakeDB()
        with mock.patch('myflames.connector.MySQLConnection', fake):
            result = self.call('/api/connection/test', {'connection': self.connect(profile_id)})
        self.assertEqual(result['version'], '8.4.3')
        self.assertEqual((result['engine'], result['flavor'], result['product']), ('mysql', 'mysql', 'MySQL'))
        self.assertEqual(fake.options['password'], self.PASSWORD)
        self.call('/api/live/start', {'connection': self.connect(profile_id), 'query': 'SELECT 1'})
        self.assertEqual(self.workspace.jobs.payloads[-1]['connection']['password'], self.PASSWORD)
        self.assertEqual(self.workspace.jobs.payloads[-1]['query'], 'SELECT 1')
        for path in ('/api/live/top', '/api/live/running', '/api/live/explain-connection'):
            with self.subTest(path=path), mock.patch.object(ui, '_discover_response',
                                                            side_effect=lambda p, payload, **kwargs: payload) as discover:
                payload = self.call(path, {'connection': self.connect(profile_id), 'limit': 5})
                self.assertEqual(payload['connection']['password'], self.PASSWORD)
                self.assertEqual(payload['limit'], 5)
                self.assertEqual(discover.call_count, 1)
        # A typed password wins for the session.
        with mock.patch('myflames.connector.MySQLConnection', fake):
            self.call('/api/connection/test', {'connection': self.connect(profile_id, password='typed')})
        self.assertEqual(fake.options['password'], 'typed')
        # The saved password is never sent to another host, port, or user.
        with self.assertRaisesRegex(ValueError, 'own host, port, user, and TLS settings'):
            self.call('/api/connection/test', {'connection': self.connect(profile_id, host='evil.example')})


    def test_connection_test_names_percona_server(self):
        """Percona names itself only in @@version_comment (read live on 8.4.11-11)."""
        from unittest import mock
        profile_id = self.save()['id']
        fake = _FakeDB(version='8.4.11-11', comment='Percona Server (GPL), Release 11, Revision 57878ff8')
        with mock.patch('myflames.connector.MySQLConnection', fake):
            result = self.call('/api/connection/test', {'connection': self.connect(profile_id)})
        self.assertEqual((result['version'], result['engine'], result['flavor'], result['product']),
                         ('8.4.11-11', 'mysql', 'percona', 'Percona Server'))
    def test_saved_password_binds_to_the_exact_tls_mode(self):
        # A profile saved without ssl_mode means "the client's own default",
        # which is not PREFERRED for every client (MariaDB 11.4+ verifies by
        # default), so an explicit PREFERRED never receives its password, and
        # a saved PREFERRED is never filled into a request that names none.
        from unittest import mock
        fake = _FakeDB()
        no_mode = self.save()['id']
        explicit = self.call('/api/profiles/save', {
            'value': dict(self.settings, name='explicit', ssl_mode='PREFERRED'),
            'password': self.PASSWORD, 'remember_password': True})['id']
        with mock.patch('myflames.connector.MySQLConnection', fake):
            for profile_id, mode in ((no_mode, ''), (no_mode, None), (explicit, 'PREFERRED')):
                with self.subTest(profile=profile_id, ssl_mode=mode):
                    self.call('/api/connection/test', {'connection': self.connect(profile_id, ssl_mode=mode)})
                    self.assertEqual(fake.options['password'], self.PASSWORD)
            for profile_id, mode in ((no_mode, 'PREFERRED'), (explicit, ''), (explicit, None), (explicit, 'REQUIRED')):
                with self.subTest(profile=profile_id, refused=mode):
                    with self.assertRaisesRegex(ValueError, 'own host, port, user, and TLS settings'):
                        self.call('/api/connection/test', {'connection': self.connect(profile_id, ssl_mode=mode)})

    def test_connection_errors_redact_the_saved_password(self):
        from unittest import mock
        from myflames.connector import ConnectorError
        profile_id = self.save()['id']
        fake = _FakeDB(ConnectorError('Access denied using password ' + self.PASSWORD))
        with mock.patch('myflames.connector.MySQLConnection', fake):
            with self.assertRaises(ConnectorError) as caught:
                self.call('/api/connection/test', {'connection': self.connect(profile_id)})
        self.assertNotIn(self.PASSWORD, str(caught.exception))
        self.assertIn('[redacted]', str(caught.exception))

    def test_forget_and_delete_remove_the_secret(self):
        from unittest import mock
        from test_secret_store import saved_vault_password
        profile_id = self.save()['id']
        forgotten = self.call('/api/profiles/forget-password', {'id': profile_id})
        self.assertFalse(forgotten['has_saved_password'])
        self.assertIsNone(saved_vault_password(profile_id))
        fake = _FakeDB()
        with mock.patch('myflames.connector.MySQLConnection', fake):
            self.call('/api/connection/test', {'connection': self.connect(profile_id)})
        self.assertNotIn('password', fake.options)
        self.save()
        self.call('/api/profiles/save', {'id': profile_id, 'value': self.settings, 'password': self.PASSWORD,
                                         'remember_password': True})
        self.assertEqual(saved_vault_password(profile_id), self.PASSWORD)
        self.assertEqual(self.call('/api/profiles/delete', {'id': profile_id}), {'deleted': True})
        self.assertIsNone(saved_vault_password(profile_id))
        with self.assertRaisesRegex(ValueError, 'no longer exists'):
            self.call('/api/connection/test', {'connection': self.connect(profile_id)})

    def test_start_up_never_resolves_the_host_name(self):
        # HTTPServer.server_bind calls socket.getfqdn, a reverse DNS lookup
        # that can stall the backend start for many seconds on some Macs.
        with mock.patch('socket.getfqdn', side_effect=AssertionError('socket.getfqdn was called')):
            server = WorkspaceServer(store_path=str(self.db))
        self.addCleanup(server.server_close)
        self.assertEqual(server.server_name, '127.0.0.1')
        self.assertEqual(server.server_port, server.server_address[1])

    def test_http_round_trip_and_allowlist(self):
        import inspect
        from myflames.ui import WorkspaceHandler
        source = inspect.getsource(WorkspaceHandler.do_POST)
        self.assertIn('"/api/profiles/forget-password"', source)
        server = WorkspaceServer(store_path=str(self.db))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def post(path, payload):
            conn = http.client.HTTPConnection(*server.server_address, timeout=10)
            try:
                conn.request('POST', path, body=json.dumps(payload),
                             headers={'Content-Type': 'application/json', 'X-Myflames-Token': server.token,
                                      'Origin': server.origin,
                                      'Cookie': server.cookie_name + '=' + server.session_secret})
                response = conn.getresponse()
                return response.status, response.read().decode('utf-8')
            finally:
                conn.close()

        status, body = post('/api/profiles/save', {'value': self.settings, 'password': self.PASSWORD,
                                                   'remember_password': True})
        self.assertEqual(status, 200)
        self.assertNotIn(self.PASSWORD, body)
        profile_id = json.loads(body)['id']
        status, body = post('/api/profiles/group', {'profile_ids': [profile_id, 'missing'], 'group': 'G'})
        self.assertEqual(status, 400)
        self.assertIn('missing', json.loads(body)['error'])
        self.assertEqual(server.store.get('profile', profile_id)['group'], '')
        status, body = post('/api/profiles/group', {'profile_ids': [profile_id], 'group': ' G '})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {'updated': [profile_id], 'group': 'G'})
        status, body = post('/api/profiles/groups/save',
                            {'name': 'H', 'previous_name': 'G', 'profile_ids': [profile_id]})
        self.assertEqual(status, 200)
        self.assertNotIn(self.PASSWORD, body)
        self.assertEqual([g['name'] for g in json.loads(body)['groups']], ['H'])
        status, body = post('/api/profiles/groups/delete', {'name': 'H', 'id': profile_id})
        self.assertEqual(status, 400)
        self.assertEqual(server.store.get('profile', profile_id)['group'], 'H')
        status, body = post('/api/profiles/groups/delete', {'name': 'H'})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)['groups'], [])
        self.assertEqual(server.store.get('profile', profile_id)['group'], '')
        self.assertTrue(server.store.get('profile', profile_id)['has_saved_password'])
        status, _ = post('/api/profiles/groups/other', {'name': 'H'})
        self.assertEqual(status, 404)
        status, body = post('/api/profiles/forget-password', {'id': profile_id})
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(body)['has_saved_password'])
        status, body = post('/api/profiles/save', {'value': self.settings, 'remember_password': True})
        self.assertEqual(status, 400)
        self.assertIn('Enter the password', json.loads(body)['error'])


class TestLiveBulkKillAndTableColumns(unittest.TestCase):
    def setUp(self):
        from myflames.workspace_store import WorkspaceStore
        from myflames.live import LiveJobs
        self.temp_dir = tempfile.TemporaryDirectory()
        self.store = WorkspaceStore(os.path.join(self.temp_dir.name, 'workspace.db'))
        self.workspace = mock.Mock()
        self.workspace.store = self.store
        self.workspace.jobs = LiveJobs()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_bulk_kill_validation(self):
        conn = {'host': 'localhost', 'port': 3306, 'user': 'root'}
        # targets missing or not a list
        with self.assertRaisesRegex(ValueError, 'Choose between 1 and 200'):
            api_response('/api/live/kill/bulk', {'connection': conn, 'targets': None}, self.workspace)
        with self.assertRaisesRegex(ValueError, 'Choose between 1 and 200'):
            api_response('/api/live/kill/bulk', {'connection': conn, 'targets': []}, self.workspace)
        with self.assertRaisesRegex(ValueError, 'Choose between 1 and 200'):
            api_response('/api/live/kill/bulk', {'connection': conn, 'targets': [{'connection_id': i} for i in range(201)]}, self.workspace)
        # invalid mode
        with self.assertRaisesRegex(ValueError, "mode must be 'connection' or 'query'"):
            api_response('/api/live/kill/bulk', {'connection': conn, 'targets': [{'connection_id': 1}], 'mode': 'invalid'}, self.workspace)

    def test_bulk_kill_unconfirmed_gate(self):
        conn = {'host': 'localhost', 'port': 3306, 'user': 'root'}
        targets = [{'connection_id': 42, 'expect': {'connection_id': 42, 'command': 'Sleep', 'user': 'test', 'host': 'localhost'}}]
        res = api_response('/api/live/kill/bulk', {'connection': conn, 'targets': targets, 'confirmed': False}, self.workspace)
        self.assertEqual(res['schema_version'], 'kill-bulk-1.0')
        self.assertEqual(res['total'], 1)
        self.assertEqual(res['killed'], 0)
        self.assertEqual(res['refused'], 1)
        records = self.store.audit_records()
        self.assertEqual(len(records), 1)
        self.assertEqual((records[0]['status'], records[0]['outcome']), ('refused', 'needs_confirmation'))

    def test_bulk_kill_prepare_and_execute(self):
        from myflames.review_tokens import ReviewTokens
        from myflames import ui
        self.workspace.review_tokens = ReviewTokens()
        conn = {'host': 'localhost', 'port': 3306, 'user': 'root'}
        identity = ui._review_identity(conn, self.workspace)
        targets = [
            {'connection_id': 10, 'expect': {'connection_id': 10, 'command': 'Query', 'user': 'app', 'host': '127.0.0.1:1234', 'connection_identity': identity}},
            {'connection_id': 20, 'expect': {'connection_id': 20, 'command': 'Sleep', 'user': 'app', 'host': '127.0.0.1:1235', 'connection_identity': identity}}
        ]
        prep = api_response('/api/live/kill/bulk/prepare', {'connection': conn, 'targets': targets}, self.workspace)
        self.assertIn('review_token', prep)
        self.assertEqual(len(prep['statements']), 2)

        fake_conn = mock.MagicMock()
        fake_conn.__enter__.return_value = fake_conn
        fake_conn.__exit__.return_value = False

        with mock.patch('myflames.connector.MySQLConnection', return_value=fake_conn), \
             mock.patch('myflames.locks._kill_context', return_value=(('mysql', '8.4.6', (8, 4, 6), True), {})), \
             mock.patch('myflames.locks._kill_batch_after', return_value={}), \
             mock.patch('myflames.locks.kill_session') as mock_kill:
            mock_kill.side_effect = [
                {'status': 'killed', 'message': 'Killed connection 10.'},
                {'status': 'gone', 'message': 'Connection 20 was already gone.'}
            ]
            res = api_response('/api/live/kill/bulk', {
                'connection': conn,
                'targets': targets,
                'confirmed': True,
                'review_token': prep['review_token']
            }, self.workspace)
            self.assertEqual(res['schema_version'], 'kill-bulk-1.0')
            self.assertEqual(res['total'], 2)
            self.assertEqual(res['killed'], 1)
            self.assertEqual(res['gone'], 1)
            self.assertEqual(res['refused'], 0)
            self.assertEqual(len(res['results']), 2)
            self.assertEqual(res['message'], 'Kill sessions finished: 1 killed, 1 already gone')

    def test_table_columns_names_are_hex_encoded(self):
        conn = {'host': 'localhost', 'port': 3306, 'user': 'root'}
        fake_conn = mock.MagicMock()
        fake_conn.__enter__.return_value = fake_conn
        fake_conn.__exit__.return_value = False
        fake_conn.query_rows.return_value = []
        schema = "x\\'' ; DROP TABLE t; -- "
        with mock.patch('myflames.connector.MySQLConnection', return_value=fake_conn):
            api_response('/api/live/table-columns',
                         {'connection': conn, 'schema': schema, 'table': "t'\\"}, self.workspace)
            sql = fake_conn.query_rows.call_args[0][0]
            self.assertNotIn('DROP TABLE', sql)
            self.assertNotIn("t'", sql)
            self.assertNotIn(';', sql)
            self.assertIn("X'%s'" % schema.encode().hex(), sql)
            with self.assertRaisesRegex(ValueError, '1 to 64'):
                api_response('/api/live/table-columns',
                             {'connection': conn, 'schema': 'a' * 65, 'table': 't'}, self.workspace)

    def test_table_columns_response(self):
        conn = {'host': 'localhost', 'port': 3306, 'user': 'root'}
        with self.assertRaisesRegex(ValueError, 'schema and table are required'):
            api_response('/api/live/table-columns', {'connection': conn}, self.workspace)
        with self.assertRaisesRegex(ValueError, 'schema and table are required'):
            api_response('/api/live/table-columns', {'connection': conn, 'schema': 'shop'}, self.workspace)

        fake_conn = mock.MagicMock()
        fake_conn.__enter__.return_value = fake_conn
        fake_conn.__exit__.return_value = False
        fake_conn.query_rows.return_value = [
            ['id', 'bigint', 'NO', None, 'PRI', 'auto_increment'],
            ['username', 'varchar(255)', 'YES', 'NULL', '', ''],
        ]

        with mock.patch('myflames.connector.MySQLConnection', return_value=fake_conn):
            res = api_response('/api/live/table-columns', {'connection': conn, 'schema': 'shop', 'table': 'users'}, self.workspace)
            self.assertEqual(res['schema'], 'shop')
            self.assertEqual(res['table'], 'users')
            self.assertEqual(len(res['columns']), 2)
            self.assertEqual(res['columns'][0], {
                'name': 'id',
                'type': 'bigint',
                'nullable': False,
                'default': None,
                'key': 'PRI',
                'extra': 'auto_increment'
            })
            self.assertEqual(res['columns'][1]['nullable'], True)


class TestFilesEndpoints(unittest.TestCase):
    """The Files place's /api/files/* and /api/ssh/* routes (ui.py -> sftp_api.py, ssh_connections.py)."""

    SSH = 'a' * 32

    def setUp(self):
        self.workspace = mock.Mock()
        self.workspace.store = mock.sentinel.store

    def call(self, path, payload):
        return api_response(path, payload, workspace=self.workspace)

    def test_workspace_is_required(self):
        for path in ('/api/files/remote/list', '/api/files/jobs', '/api/ssh/connections/list'):
            with self.subTest(path=path):
                with self.assertRaisesRegex(ValueError, 'running workspace'):
                    api_response(path, {}, workspace=None)

    def test_remote_routes_pass_the_store_and_connection_id(self):
        listing = {'path': '/var/log', 'home': '/home/deploy', 'entries': []}
        with mock.patch('myflames.sftp_api.api_listdir', return_value=listing) as listdir:
            self.assertEqual(self.call('/api/files/remote/list', {'ssh': self.SSH, 'path': '/var/log'}), listing)
        self.assertEqual(listdir.call_args[0], (mock.sentinel.store, self.SSH, '/var/log'))
        with mock.patch('myflames.sftp_api.api_mkdir', return_value={'path': '/var/log/new'}) as mkdir:
            self.call('/api/files/remote/mkdir', {'ssh': self.SSH, 'path': '/var/log/new'})
        self.assertEqual(mkdir.call_args[0], (mock.sentinel.store, self.SSH, '/var/log/new'))
        with mock.patch('myflames.sftp_api.api_rename', return_value={'path': '/b'}) as rename:
            self.call('/api/files/remote/rename', {'ssh': self.SSH, 'from': '/a', 'to': '/b'})
        self.assertEqual(rename.call_args[0], (mock.sentinel.store, self.SSH, '/a', '/b'))
        with mock.patch('myflames.sftp_api.api_remove', return_value={'removed': 3}) as remove:
            self.assertEqual(self.call('/api/files/remote/remove', {'ssh': self.SSH, 'paths': ['/old']}),
                             {'removed': 3})
        self.assertEqual(remove.call_args[0], (mock.sentinel.store, self.SSH, ['/old']))
        with mock.patch('myflames.ssh_connections.list_connections', return_value={'connections': []}) as listed:
            self.assertEqual(self.call('/api/ssh/connections/list', {}), {'connections': []})
        self.assertEqual(listed.call_args[0], (mock.sentinel.store,))

    def test_local_list_opens_at_home_and_describes_entries(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, 'slow.log').write_text('x', encoding='utf-8')
            os.mkdir(os.path.join(folder, 'archive'))
            os.symlink(os.path.join(folder, 'archive'), os.path.join(folder, 'archive-link'))
            with mock.patch.dict(os.environ, {'MYFLAMES_SSH_HOME': folder}):
                result = self.call('/api/files/local/list', {'path': ''})
        self.assertEqual((result['path'], result['home']), (os.path.realpath(folder), os.path.realpath(folder)))
        by_name = {entry['name']: entry for entry in result['entries']}
        self.assertEqual(set(by_name), {'slow.log', 'archive', 'archive-link'})
        self.assertEqual((by_name['slow.log']['kind'], by_name['slow.log']['size']), ('file', 1))
        self.assertEqual((by_name['archive']['kind'], by_name['archive']['is_dir']), ('dir', True))
        self.assertEqual((by_name['archive-link']['kind'], by_name['archive-link']['is_dir']), ('link', True))

    def test_local_list_rejects_bad_paths_before_touching_disk(self):
        for value in (None, '  ', 'relative/path', 'a\x00b', 42, ['/tmp']):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.call('/api/files/local/list', {'path': value})
        with self.assertRaisesRegex(ValueError, 'no local folder'):
            self.call('/api/files/local/list', {'path': '/definitely/not/a/folder/myflames'})

    def test_local_list_skips_broken_entries_and_keeps_the_full_mode(self):
        from myflames import sftp_api
        broken = mock.MagicMock()
        broken.name = 'gone'
        broken.stat.side_effect = FileNotFoundError()
        kept = mock.MagicMock()
        kept.name = 'kept'
        kept.stat.return_value = os.stat_result((0o100644, 0, 0, 1, 0, 0, 5, 0, 0, 0))
        scan = mock.MagicMock()
        scan.__enter__.return_value = iter([broken, kept])
        with tempfile.TemporaryDirectory() as folder:
            with mock.patch('os.scandir', return_value=scan):
                result = sftp_api.api_local_list(folder)
        self.assertEqual([entry['name'] for entry in result['entries']], ['kept'])
        self.assertEqual(result['entries'][0]['mode'], 0o100644)

    def test_transfer_and_queue_shapes(self):
        job = {'id': 'b' * 32, 'state': 'queued'}
        for path, target in (('/api/files/upload', 'myflames.sftp_api.api_start_upload'),
                             ('/api/files/download', 'myflames.sftp_api.api_start_download')):
            with self.subTest(path=path), mock.patch(target, return_value=job) as start:
                payload = {'ssh': self.SSH, 'on_exists': 'fail', 'local_paths': ['/tmp/a.log'], 'remote_dir': '/var/log'}
                self.assertEqual(self.call(path, payload), {'job': job})
            self.assertEqual(start.call_args[0], (mock.sentinel.store, payload))
        with mock.patch('myflames.sftp_jobs.jobs', return_value=[job]) as jobs:
            self.assertEqual(self.call('/api/files/jobs', {'ssh': self.SSH}), {'jobs': [job]})
        self.assertEqual(jobs.call_args[1], {'ssh': self.SSH})
        with mock.patch('myflames.sftp_jobs.cancel', return_value=job) as cancel:
            self.assertEqual(self.call('/api/files/cancel', {'job_id': 'b' * 32}), {'job': job})
        self.assertEqual(cancel.call_args[0][0], 'b' * 32)
        with mock.patch('myflames.sftp_jobs.retry', return_value=job):
            self.assertEqual(self.call('/api/files/retry', {'job_id': 'b' * 32}), {'job': job})
        with mock.patch('myflames.sftp_jobs.clear', return_value=2):
            self.assertEqual(self.call('/api/files/clear', {}), {'cleared': 2})
        with self.assertRaises(ValueError):
            self.call('/api/files/cancel', {'job_id': '../x'})

    def test_files_paths_are_in_the_post_allowlist(self):
        import inspect
        from myflames import ui
        source = inspect.getsource(ui.WorkspaceHandler.do_POST)
        self.assertIn('_SSH_CONNECTION_PATHS + _FILES_PATHS', source)
        self.assertFalse(hasattr(ui, '_SFTP_PATHS'), 'the unreleased /api/live/sftp routes are gone')


class TestBaselineSamplingDispatch(unittest.TestCase):
    def test_identity_is_passed_to_collectors_without_a_later_client_read(self):
        from myflames import connector, ui
        for path, target, args in (
            ('/api/live/health', 'myflames.health.health_report', {'interval': 5}),
            ('/api/live/top', 'myflames.discover.top_report', {'limit': 50}),
        ):
            for flag in (None, False, True, 'true'):
                with self.subTest(path=path, flag=flag), mock.patch.object(connector, 'MySQLConnection') as factory, \
                        mock.patch(target, return_value={'reading_server': {'verified': False, 'error': 'unavailable'}}) as read:
                    result = ui._discover_response(path, dict(args, connection={'host': 'db'}, with_identity=flag))
                    self.assertEqual(read.call_args[1]['with_identity'], flag is True)
                    self.assertIs(result, read.return_value)
                    factory.return_value.__enter__.return_value.run.assert_not_called()
