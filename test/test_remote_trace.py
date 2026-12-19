"""Recording authorization with real tokens, saved links, host-key files and audit.

Only lane E1/E2/E3 and SQL/SSH transports are doubles. No server is opened.
"""
import contextlib
import copy
import hashlib
import json
import os
import sys
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import myflames
from myflames import galera_host, remote_actions, remote_service, remote_trace, sftp, sftp_api, ssh_connections
from test_remote_service_actions import RemoteActionsHarness, _FakeSqlConn, _fake_ssh_pubkey_line, _show_block


class TraceHarness(RemoteActionsHarness):
    def setUp(self):
        super().setUp()
        original_query_rows = _FakeSqlConn.query_rows

        def query_rows(conn, sql):
            # Optional thread context uses the same SQL transport as proof.
            # Older fixtures have no P_S rows; exercise the explicit fallback.
            if sql == ('SELECT THREAD_OS_ID, NAME, TYPE, PROCESSLIST_ID FROM performance_schema.threads '
                       'WHERE THREAD_OS_ID IS NOT NULL LIMIT 4096'):
                return []
            if sql == 'SELECT @@performance_schema':
                return [['0']]
            return original_query_rows(conn, sql)

        patch = mock.patch.object(_FakeSqlConn, 'query_rows', query_rows)
        patch.start()
        self.addCleanup(patch.stop)
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE', None)
        self.proc_pid, self.proc_start = 104, 333
        self.remote = types.SimpleNamespace(read_pseudo=self.read_pseudo, read_small=self.read_small)
        self.modules = {}
        for name in ('host_metrics', 'host_rules', 'ebpf_catalog'):
            module = types.ModuleType('myflames.' + name)
            self.modules[name] = module
            patch = mock.patch.dict(sys.modules, {'myflames.' + name: module})
            patch.start()
            self.addCleanup(patch.stop)
            patch = mock.patch.object(myflames, name, module, create=True)
            patch.start()
            self.addCleanup(patch.stop)
        self.metrics = self.modules['host_metrics']
        # cached_session: the session an earlier click left open (None: none).
        self.metrics.cached_session = mock.Mock(return_value=self.remote)

        @contextlib.contextmanager
        def session_for(store, profile_id, open_new=False):
            # host_metrics.session_for: a look-only lease unless open_new.
            remote = self.metrics.cached_session(store, profile_id)
            if remote is None and open_new:
                ssh_id = store.remote_access_effective(profile_id)['ssh_connection_id']
                with sftp_api._session(store, ssh_id) as opened:
                    # The cache keeps what a click opened, as sftp_api does.
                    self.metrics.cached_session.return_value = opened
                    yield opened
                return
            yield remote
        self.metrics.session_for = mock.Mock(side_effect=session_for)
        self.ebpf = {'bpftrace': {'path': '/usr/bin/bpftrace', 'version': '0.20.2'}, 'btf': True,
                     'sudo': {'status': 'allowed'}, 'root_login': False}
        self.metrics.readiness = mock.Mock(side_effect=lambda *args, **kwargs: copy.deepcopy(self.ebpf))
        self.metrics.host_report = mock.Mock(return_value={'schema': 'host-1.0'})
        self.metrics.take_sample = mock.Mock(side_effect=[{'t': 10}, {'t': 15}])
        self.metrics.compare = mock.Mock(return_value={'schema': 'host-1.0'})
        self.rules = self.modules['host_rules']
        self.rules.SQL_VARIABLES = ('max_connections', 'back_log')
        self.rules.host_family = mock.Mock(return_value={'family': 'host', 'status': 'ok'})
        self.catalog = self.modules['ebpf_catalog']
        self.catalog.CATALOG = (types.SimpleNamespace(id='cpu_profile'), types.SimpleNamespace(id='syscalls'))
        self.entries = [{'id': 'cpu_profile', 'enabled': True, 'why_not': None, 'overhead': 'low',
                         'options': {'seconds': {'min': 5, 'max': 120, 'default': 30}}},
                        {'id': 'syscalls', 'enabled': True, 'why_not': None, 'overhead': 'high',
                         'options': {'seconds': {'min': 5, 'max': 30, 'default': 10},
                                     'acknowledge_overhead': {'type': 'bool', 'required': True}}}]
        self.catalog.entries = mock.Mock(side_effect=lambda *args: copy.deepcopy(self.entries))
        self.catalog.program = mock.Mock(side_effect=lambda ident, opts, version, pid:
                                         'profile:hz:49 /pid == %d/ { @x = count(); }\n'
                                         'interval:s:%d { exit(); }\n' % (pid, opts['seconds']))
        self.catalog.kill_budget = mock.Mock(side_effect=lambda ident, opts, version: opts['seconds'] + 15)
        self.catalog.parse = mock.Mock(return_value={'kind': 'stacks', 'total': 5, 'stacks': [], 'truncated': False})
        self.trace_commands = []
        self.trace_handler = None
        self.spawn_change = None
        self.spawned = threading.Event()
        patch = mock.patch.object(galera_host, 'run', side_effect=self.transport)
        patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(sftp_api, '_session', side_effect=self.session)
        self.session_opener = patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(remote_trace, '_context_sample', side_effect=ValueError('unavailable'))
        self.context_reader = patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(sftp, 'SftpSession', side_effect=self.pinned_session)
        self.pinned_opener = patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(self.cleanup_traces)

    def cleanup_traces(self):
        remote_trace.shutdown(self.workspace)
        registry = getattr(self.workspace, 'remote_traces', {})
        for job in registry.get('jobs', {}).values():
            worker = job.get('worker')
            if worker:
                worker.join(5)
                self.assertFalse(worker.is_alive())
        with remote_trace._LOCK:
            remote_trace._BUSY.clear()

    @contextlib.contextmanager
    def session(self, store, key):
        yield self.remote

    @contextlib.contextmanager
    def pinned_session(self, **kwargs):
        self.assertTrue(kwargs['pin_known_hosts'])
        self.assertEqual(kwargs['host_key_alias'], kwargs['spec']['ssh_host'])
        kwargs['before_login']()
        yield self.remote

    def read_small(self, path, limit=65536):
        return self.sftp_files[path]

    def read_pseudo(self, path, limit=65536):
        self.sftp_reads.append((path, limit))
        # 22nd field, including a comm that cannot be split on whitespace.
        return ('%d (mysql worker ) x) S ' % self.proc_pid + ' '.join(['0'] * 18 + [str(self.proc_start)])).encode()

    def transport(self, argv, ssh, secret, timeout, **kwargs):
        galera_host._command(argv, trace=kwargs.get('trace', False), read_only=kwargs.get('read_only', False))
        if not kwargs.get('trace'):
            return self._fake_host_run(argv, ssh, secret, timeout, **kwargs)
        if self.spawn_change:
            self.spawn_change()
        kwargs['before_login']()
        self.trace_commands.append((copy.deepcopy(argv), kwargs))
        kwargs['on_spawn']()
        self.spawned.set()
        if self.trace_handler:
            return self.trace_handler(kwargs)
        return {'exit_code': 0, 'outcome': 'ok', 'output': '{}', 'truncated': False, 'reason': None}

    def planned(self, **extra):
        payload = dict(connection=self._conn_dict(), catalog_id='cpu_profile', options={'seconds': 5})
        payload.update(extra)
        return remote_trace.plan(payload, self.workspace)

    def start(self, planned=None):
        return remote_trace.run({'token': (planned or self.planned())['token']}, self.workspace)

    def finish(self, started):
        job = self.workspace.remote_traces['jobs'][started['recording_id']]
        job['worker'].join(5)
        self.assertFalse(job['worker'].is_alive(), 'the recording worker must finish')
        return remote_trace.get({'recording_id': started['recording_id']}, self.workspace)


class TraceTests(TraceHarness):
    def test_review_binds_exact_program_and_run_never_replans_and_replay_is_audited(self):
        plan = self.planned()
        stored = self.workspace.remote_traces['plans'][plan['token']]
        details = stored['details']
        self.assertEqual(details['pid'], 104)
        self.assertEqual(details['pid_start_time'], 333)
        self.assertEqual(details['host_key_fingerprint'], self.host_fp)
        self.assertEqual(details['link_revision'], self.link['revision'])
        self.assertEqual(details['program_sha256'], hashlib.sha256(plan['program'].encode()).hexdigest())
        self.catalog.program.side_effect = AssertionError('run must not regenerate the program')
        result = self.finish(self.start(plan))
        self.assertEqual(result['state'], 'done', result)
        args, kwargs = self.trace_commands[0]
        self.assertEqual(args, ['sudo', '-n', '--', '/usr/bin/bpftrace', '-f', 'json', '-'])
        self.assertEqual(kwargs['stdin_bytes'], plan['program'].encode())
        self.assertEqual(kwargs['cap'], 32 << 20)
        self.assertNotIn('output', result)
        with self.assertRaisesRegex(ValueError, 'already used'):
            self.start(plan)
        audits = self.store.audit_records()
        self.assertEqual(len(audits), 2)
        self.assertEqual({a['status'] for a in audits}, {'ok', 'refused'})
        self.assertEqual({a['operation'] for a in audits}, {'remote_trace'})

    def test_pid_and_start_time_drift_at_last_spawn_boundary(self):
        for change in ('pid', 'start'):
            with self.subTest(change=change):
                plan = self.planned()
                if change == 'pid':
                    def change_pid():
                        self.proc_pid = 105
                        self.default_sql['main_pid'] = [['105']]
                        self.show_text = _show_block(pid=105)
                    self.spawn_change = change_pid
                else:
                    self.spawn_change = lambda: setattr(self, 'proc_start', 999)
                result = self.finish(self.start(plan))
                self.assertEqual(result['state'], 'failed')
                self.assertIn('PID', result['message'])
                self.assertEqual(self.trace_commands, [])
                self.proc_pid, self.proc_start = 104, 333
                self.default_sql['main_pid'] = [['104']]
                self.show_text = _show_block(pid=104)
                self.spawn_change = None
        self.assertEqual({a['status'] for a in self.store.audit_records()}, {'refused'})

    def test_host_key_and_link_drift_at_last_boundary(self):
        plan = self.planned()
        self.spawn_change = lambda: self.kh_path.write_text(_fake_ssh_pubkey_line('db1.example', b'changed')[0])
        result = self.finish(self.start(plan))
        self.assertEqual(result['state'], 'failed')
        self.assertIn('host key changed', result['message'])
        self.assertFalse(self.trace_commands)
        self.kh_path.write_text(self.kh_line)
        plan = self.planned()
        self.spawn_change = lambda: self.store.remote_access_save('p1',
            {'ssh_connection_id': self.ssh['id'], 'unit': 'mysql.service'}, self.link['revision'])
        result = self.finish(self.start(plan))
        self.assertEqual(result['state'], 'failed')
        self.assertIn('link changed', result['message'])
        self.assertFalse(self.trace_commands)

    def test_unproved_link_refused_at_plan_and_again_at_spawn(self):
        self.show_text = _show_block(pid=200)
        with self.assertRaisesRegex(ValueError, 'must prove'):
            self.planned()
        self.show_text = _show_block(pid=104)
        plan = self.planned()
        self.spawn_change = lambda: setattr(self, 'show_text', _show_block(pid=200))
        result = self.finish(self.start(plan))
        self.assertEqual(result['state'], 'failed')
        self.assertFalse(self.trace_commands)

    def test_unknown_id_options_and_high_overhead_acknowledgement(self):
        with self.assertRaisesRegex(ValueError, 'catalog id'):
            self.planned(catalog_id='shell')
        self.assertFalse(self.sql_opens)
        for options in ({'seconds': 5, 'program': 'bad'}, {'seconds': True}, {'seconds': 4},
                        {'seconds': 121}, {'seconds': '5'}, {'seconds': 5.0}, []):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.planned(options=options)
        for options in ({'seconds': 5}, {'seconds': 5, 'acknowledge_overhead': 1},
                        {'seconds': 5, 'acknowledge_overhead': False}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.planned(catalog_id='syscalls', options=options)
        self.assertEqual(self.planned(catalog_id='syscalls', options={'seconds': 5, 'acknowledge_overhead': True})['overhead'], 'high')

    def test_root_and_sudo_gate_and_readiness_never_opens_session(self):
        self.metrics.cached_session.return_value = None
        result = remote_trace.readiness({'connection': self._conn_dict()}, self.workspace)
        self.assertEqual(result['state'], 'no_session')
        self.session_opener.assert_not_called()
        self.metrics.cached_session.return_value = self.remote
        self.ebpf['sudo']['status'] = 'denied'
        with self.assertRaises(ValueError):
            self.planned()
        self.ebpf['sudo']['status'] = 'allowed'
        self.assertEqual(remote_trace.readiness({'connection': self._conn_dict()}, self.workspace)['state'], 'ready')
        self.session_opener.assert_not_called()

    def test_bpftrace_error_text_explains_a_failed_recording(self):
        self.catalog.parse = mock.Mock(return_value={
            'error': 'bpftrace stopped: ERROR: tracepoint not found ssh-secret-value-99', 'retryable': False})
        self.trace_handler = lambda kw: {'exit_code': 1, 'outcome': 'error', 'truncated': False,
                                         'output': 'ERROR: tracepoint not found',
                                         'reason': 'The host command exited with status 1.'}
        ended = self.finish(self.start())
        self.assertEqual(ended['state'], 'failed')
        self.assertIn('tracepoint not found', ended['message'])
        self.assertNotIn('ssh-secret-value-99', ended['message'])
        self.assertIsNone(ended['result'])
        # Without output the transport's reason stays.
        with remote_trace._LOCK:
            remote_trace._BUSY.clear()
        self.trace_handler = lambda kw: {'exit_code': 1, 'outcome': 'error', 'truncated': False, 'output': '',
                                         'reason': 'The host command exited with status 1.'}
        ended = self.finish(self.start())
        self.assertEqual(ended['message'], 'The host command exited with status 1.')

    def test_output_cap_never_parses_or_saves_truncated_output(self):
        for result in ({'outcome': 'unknown', 'truncated': True, 'output': 'x'},
                       {'outcome': 'ok', 'truncated': False, 'output': 'x' * ((32 << 20) + 1)}):
            with self.subTest(truncated=result['truncated']):
                self.trace_handler = lambda kw: result
                ended = self.finish(self.start())
                self.assertEqual(ended['state'], 'failed')
                self.assertIn('32 MiB', ended['message'])
                self.assertIn('fewer seconds', ended['message'])
                self.catalog.parse.assert_not_called()
                with self.assertRaises(ValueError):
                    remote_trace.save({'recording_id': ended['recording_id']}, self.workspace)
                with remote_trace._LOCK:
                    remote_trace._BUSY.clear()
                # Advance the durable spawned lease too before the next case.
                row = self.store.audit_records(record_id=ended['audit_id'])[0]
                conn = self.store._transaction()
                try:
                    target = row['target']
                    target['spawned_at'] = '2000-01-01T00:00:00+00:00'
                    conn.execute('UPDATE audit SET attempted_at = ?, target = ? WHERE id = ?',
                                 (target['spawned_at'], json.dumps(target), ended['audit_id']))
                    conn.execute('COMMIT')
                finally:
                    conn.close()

    def test_cancel_truth_and_host_stays_busy_after_local_exit(self):
        first, second = self.planned(), self.planned()
        def block(kwargs):
            kwargs['cancel'].wait(5)
            return {'outcome': 'unknown', 'reason': 'cancelled', 'output': '', 'truncated': False}
        self.trace_handler = block
        started = self.start(first)
        self.assertTrue(self.spawned.wait(2))
        with self.assertRaisesRegex(ValueError, 'already active'):
            self.start(second)
        result = remote_trace.cancel({'recording_id': started['recording_id']}, self.workspace)
        self.assertEqual(result['state'], 'cancelled')
        self.assertEqual(result['message'], remote_trace.CANCEL_MESSAGE)
        with self.assertRaisesRegex(ValueError, 'already active'):
            self.start(second)
        host = ('db1.example', 22)
        self.assertIn(host, remote_trace._BUSY)
        with mock.patch.object(remote_trace.time, 'monotonic', return_value=remote_trace._BUSY[host]['until'] + 1):
            self.assertIsNone(remote_trace._busy_until(host))
        # Clearing process memory cannot bypass the durable cancellation lease.
        with self.assertRaisesRegex(ValueError, 'recording still holds'):
            self.start(second)
        target = self.store.audit_records(record_id=result['audit_id'])[0]['target']
        conn = self.store._transaction()
        try:
            target['spawned_at'] = '2000-01-01T00:00:00+00:00'
            conn.execute('UPDATE audit SET attempted_at = ?, target = ? WHERE id = ?',
                         (target['spawned_at'], json.dumps(target), result['audit_id']))
            conn.execute('COMMIT')
        finally:
            conn.close()
        self.trace_handler = None
        self.assertEqual(self.finish(self.start())['state'], 'done')

    def test_save_parsed_only_private_file_and_delete(self):
        result = self.finish(self.start())
        payload = {'recording_id': result['recording_id']}
        saved = remote_trace.save(payload, self.workspace)
        self.assertTrue(saved['saved'])
        path = self.store.path.parent / 'recordings' / (result['recording_id'] + '.json')
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        value = json.loads(path.read_text())
        self.assertEqual(set(value), {'recording_id', 'catalog_id', 'created_at', 'result', 'profile_id',
                                           'connection_identity', 'host_key_fingerprint'})
        self.assertEqual(value['result'], self.catalog.parse.return_value)
        self.assertNotIn('secret', path.read_text())
        self.assertEqual(len(remote_trace.list_recordings({'connection': self._conn_dict()}, self.workspace)['recordings']), 1)
        self.assertTrue(remote_trace.delete(payload, self.workspace)['deleted'])
        self.assertFalse(path.exists())
        with self.assertRaises(ValueError):
            remote_trace.get(payload, self.workspace)

    def test_save_refuses_existing_path_and_symlink(self):
        result = self.finish(self.start())
        path = remote_trace._save_path(self.workspace, result['recording_id'])
        victim = self.store.path.parent / 'kept.txt'
        victim.write_text('kept')
        path.symlink_to(victim)
        with self.assertRaises(FileExistsError):
            remote_trace.save({'recording_id': result['recording_id']}, self.workspace)
        self.assertEqual(victim.read_text(), 'kept')

    def test_failed_audit_prevents_worker_and_spawn(self):
        plan = self.planned()
        with mock.patch.object(type(self.store), 'audit_insert', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                self.start(plan)
        self.assertFalse(self.trace_commands)
        self.assertFalse(remote_trace._BUSY)

    def test_expired_review_and_connection_policy_drift(self):
        plan = self.planned()
        tokens = self.workspace.remote_traces['tokens']
        with mock.patch.object(tokens, 'clock', return_value=tokens.clock() + tokens.ttl + 1):
            with self.assertRaisesRegex(ValueError, 'expired'):
                self.start(plan)
        plan = self.planned()
        profile = dict(self.profile, read_only=True)
        self.store.save('profile', profile, 'p1')
        with self.assertRaisesRegex(ValueError, 'policy changed'):
            self.start(plan)
        self.assertFalse(self.trace_commands)

    def test_proc_stat_rejects_wrong_pid_or_missing_start_time(self):
        self.assertEqual(remote_trace._start_time(self.remote, 104), 333)
        for raw in (b'105 (mysql) S ' + b'0 ' * 20, b'104 (mysql) S', b'104 (mysql) S ' + b'x ' * 20):
            with self.subTest(raw=raw), mock.patch.object(self.remote, 'read_pseudo', return_value=raw):
                with self.assertRaises(ValueError):
                    remote_trace._start_time(self.remote, 104)

    def test_two_recordings_total_across_distinct_ssh_hosts(self):
        profiles = [self.profile]
        key_lines = self.kh_line
        for n in (2, 3):
            hostname = 'db%d.example' % n
            profile = self.store.save('profile', {'name': 'db%d' % n, 'host': hostname, 'port': 3306,
                                                  'user': 'ops', 'type': 'production'}, 'p%d' % n)
            ssh = ssh_connections.save(self.store, {'connection': {'name': hostname, 'host': hostname,
                                                                    'user': 'ops', 'auth': 'agent'}})['connection']
            self.store.remote_access_save(profile['id'], {'ssh_connection_id': ssh['id'], 'unit': 'mysql.service'})
            key_lines += _fake_ssh_pubkey_line(hostname, hostname.encode())[0]
            profiles.append(profile)
        self.kh_path.write_text(key_lines)
        plans = [self.planned(connection=self._conn_dict(p)) for p in profiles]
        def block(kwargs):
            kwargs['cancel'].wait(5)
            return {'outcome': 'unknown', 'output': '', 'truncated': False}
        self.trace_handler = block
        first = self.start(plans[0])
        self.assertTrue(self.spawned.wait(2))
        self.spawned.clear()
        second = self.start(plans[1])
        self.assertTrue(self.spawned.wait(2))
        with self.assertRaisesRegex(ValueError, 'two recordings'):
            self.start(plans[2])
        self.assertEqual(len(self.trace_commands), 2)
        for started in (first, second):
            remote_trace.cancel({'recording_id': started['recording_id']}, self.workspace)
            self.assertEqual(self.finish(started)['state'], 'cancelled')

    def test_same_ssh_host_blocks_another_profile(self):
        profile = self.store.save('profile', dict(self.profile, name='another database', port=3307), 'p2')
        self.store.remote_access_save('p2', {'ssh_connection_id': self.ssh['id'], 'unit': 'mysql.service'})
        first, second = self.planned(), self.planned(connection=self._conn_dict(profile))
        self.trace_handler = lambda kw: (kw['cancel'].wait(5) and None) or {'outcome': 'unknown', 'output': ''}
        started = self.start(first)
        self.assertTrue(self.spawned.wait(2))
        with self.assertRaisesRegex(ValueError, 'already active'):
            self.start(second)
        remote_trace.cancel({'recording_id': started['recording_id']}, self.workspace)
        self.finish(started)

    def test_resolving_is_visible_before_result_and_timer_is_joined(self):
        timer_calls, release = [], threading.Event()
        class Timer:
            def __init__(self, seconds, callback):
                self.callback = callback
                timer_calls.append(self)
            def start(self):
                pass
            def cancel(self):
                pass
            def join(self):
                pass
        def block(kwargs):
            release.wait(3)
            return {'outcome': 'ok', 'output': '{}', 'truncated': False}
        self.trace_handler = block
        with mock.patch.object(remote_trace.threading, 'Timer', Timer):
            started = self.start()
            self.assertTrue(self.spawned.wait(2))
            payload = {'recording_id': started['recording_id']}
            self.assertEqual(remote_trace.get(payload, self.workspace)['state'], 'running')
            timer_calls[0].callback()
            self.assertEqual(remote_trace.get(payload, self.workspace)['state'], 'resolving')
            release.set()
            self.assertEqual(self.finish(started)['state'], 'done')

    def test_parser_error_retryable_and_typed_values_survive_short_secret_redaction(self):
        self.catalog.parse.return_value = {'error': 'stack lookup failed', 'retryable': True}
        result = self.finish(self.start())
        self.assertEqual(result['state'], 'failed')
        self.assertTrue(result['result']['retryable'])
        self.assertEqual(self.store.audit_records()[0]['status'], 'error')
        parsed = remote_trace._safe_result({'kind': 'stacks', 'count': 42, 'frames': ['frame42\x1b']}, '42')
        self.assertEqual(parsed['count'], 42)
        self.assertNotIn('42', parsed['frames'][0])
        self.assertNotIn('\x1b', parsed['frames'][0])

    def test_top_context_deltas_ignore_missing_baselines_and_counter_resets(self):
        from myflames import waits
        identity = {'verified': True, 'server_key': 'mysql:uuid'}
        first = {'top': {'reading_server': identity, 'coverage': {'uptime_s': 100}, 'statements': [
            {'schema': 'app', 'digest': 'a', 'count': 10, 'total_ms': 20}]}, 'waits': {}, 'server': object()}
        second = {'top': {'reading_server': identity, 'coverage': {'uptime_s': 110}, 'statements': [
            {'schema': 'app', 'digest': 'a', 'count': 13, 'total_ms': 26},
            {'schema': 'app', 'digest': 'b', 'count': 900, 'total_ms': 1000}]}, 'waits': {}, 'server': object()}
        with mock.patch.object(waits, 'compute_waits', return_value={'window': {'events': []}}):
            result = remote_trace._context_compare(first, second, 10)
            self.assertEqual(result['top']['statements'], [{'schema': 'app', 'digest': 'a', 'count': 3, 'total_ms': 6}])
            second['top']['statements'][0]['count'] = 1
            result = remote_trace._context_compare(first, second, 10)
            self.assertEqual(result['top']['state'], 'reset')
            self.assertEqual(result['top']['statements'], [])
            second['top']['coverage']['uptime_s'] = 1
            self.assertEqual(remote_trace._context_compare(first, second, 10)['top']['state'], 'unknown')

    def test_saved_recording_survives_workspace_restart_without_opening_ssh(self):
        result = self.finish(self.start())
        payload = {'recording_id': result['recording_id']}
        remote_trace.save(payload, self.workspace)
        del self.workspace.remote_traces
        self.session_opener.reset_mock()
        self.pinned_opener.reset_mock()
        restored = remote_trace.get(payload, self.workspace)
        self.assertEqual(restored['result'], result['result'])
        self.assertTrue(restored['saved'])
        listed = remote_trace.list_recordings({'connection': self._conn_dict()}, self.workspace)
        self.assertEqual([r['recording_id'] for r in listed['recordings']], [result['recording_id']])
        self.assertNotIn('result', listed['recordings'][0])
        self.assertEqual(remote_trace.save(payload, self.workspace), restored)
        self.assertTrue(remote_trace.delete(payload, self.workspace)['deleted'])
        self.session_opener.assert_not_called()
        self.pinned_opener.assert_not_called()

    def test_saved_recording_read_refuses_symlink_and_path_traversal(self):
        path = remote_trace._save_path(self.workspace, 'a' * 32)
        path.symlink_to(self.kh_path)
        with self.assertRaises((OSError, ValueError)):
            remote_trace.get({'recording_id': 'a' * 32}, self.workspace)
        for key in ('../key', '/tmp/data', 'x' * 33, None, []):
            with self.subTest(key=key), self.assertRaises(ValueError):
                remote_trace.get({'recording_id': key}, self.workspace)

    def test_context_end_snapshot_precedes_symbol_resolution(self):
        from myflames import waits
        sample = {'top': {'reading_server': {'verified': True, 'server_key': 'x'},
                         'coverage': {'uptime_s': 100}, 'statements': []}, 'waits': {}, 'server': object()}
        timers = []
        class Timer:
            def __init__(self, seconds, callback):
                self.callback = callback
                timers.append(self)
            def start(self): pass
            def cancel(self): pass
            def join(self): pass
        self.context_reader.side_effect = [sample, sample]
        def finish_after_resolution(kwargs):
            self.assertEqual(self.context_reader.call_count, 1)
            timers[0].callback()
            self.assertEqual(self.context_reader.call_count, 2)
            return {'outcome': 'ok', 'output': '{}', 'truncated': False}
        self.trace_handler = finish_after_resolution
        with mock.patch.object(remote_trace.threading, 'Timer', Timer), \
                mock.patch.object(waits, 'compute_waits', return_value={'window': {}}):
            result = self.finish(self.start())
        self.assertEqual(result['state'], 'done')
        self.assertEqual(self.context_reader.call_count, 2)
        self.assertEqual(result['context']['top']['state'], 'partial')

    def test_explicit_record_review_may_open_session_but_readiness_does_not(self):
        self.metrics.cached_session.return_value = None
        self.assertEqual(remote_trace.readiness({'connection': self._conn_dict()}, self.workspace)['state'], 'no_session')
        self.session_opener.assert_not_called()
        plan = self.planned()
        self.assertIn('token', plan)
        self.session_opener.assert_called_once_with(self.store, self.ssh['id'])
        self.assertFalse(self.trace_commands)

    def test_every_review_detail_is_bound_and_program_tampering_refuses(self):
        plan = self.planned()
        pre = self.workspace.remote_traces['plans'][plan['token']]
        tokens = self.workspace.remote_traces['tokens']
        for field in pre['details']:
            modified = copy.deepcopy(pre['details'])
            modified[field] = 'changed'
            with self.subTest(field=field), self.assertRaises(ValueError):
                tokens.check(plan['token'], remote_trace.OPERATION, pre['target']['identity'], modified)
        with self.assertRaises(ValueError):
            tokens.check(plan['token'], remote_trace.OPERATION, 'changed identity', pre['details'])
        pre['program'] += 'changed'
        result = self.finish(self.start(plan))
        self.assertEqual(result['state'], 'failed')
        self.assertIn('reviewed program changed', result['message'])
        self.assertFalse(self.trace_commands)

    def test_mariadb_pid_file_fallback_uses_same_proof_and_start_binding(self):
        from myflames.connector import ConnectorError
        self.default_sql['identity'][0][3] = '11.4.5-MariaDB'
        self.default_sql['main_pid'] = ConnectorError('performance_schema unavailable')
        result = self.finish(self.start())
        self.assertEqual(result['state'], 'done', result)
        self.assertEqual(len(self.trace_commands), 1)
