"""Window-local P_S joins, using generic MariaDB comms and real result parsing."""
import copy
import json
import unittest
from pathlib import Path
from unittest import mock

import myflames
from myflames import ebpf_catalog, galera_host, host_metrics, remote_trace
from myflames.connector import ConnectorError
from test_remote_trace import TraceHarness
from test_remote_service_actions import _FakeSqlConn
import test_ui_host_api


FIXTURE = json.loads((Path(__file__).parent / 'fixtures/host/join-mariadb1011.json').read_text())
THREAD_SQL = ('SELECT THREAD_OS_ID, NAME, TYPE, PROCESSLIST_ID FROM performance_schema.threads '
              'WHERE THREAD_OS_ID IS NOT NULL LIMIT 4096')


class ThreadSnapshotTests(unittest.TestCase):
    def snapshot(self, rows=None, enabled='1'):
        conn = mock.Mock()
        conn.query_rows.side_effect = [copy.deepcopy(FIXTURE['sql_rows']) if rows is None else rows,
                                       [[enabled]]]
        result = remote_trace._thread_snapshot(conn, FIXTURE['pid'])
        self.assertEqual(conn.query_rows.call_args_list[0], mock.call(THREAD_SQL))
        return result, conn

    def test_fixture_map_is_keyed_by_os_id_and_normalizes_sql_null(self):
        result, conn = self.snapshot()
        self.assertEqual(set(result['threads']), {'104', '105', '106', '107'})
        self.assertIsNone(result['threads']['107']['PROCESSLIST_ID'])
        self.assertIsNone(result['note'])
        self.assertEqual(conn.query_rows.call_count, 1)

    def test_namespace_mismatch_and_missing_main_never_join(self):
        rows = copy.deepcopy(FIXTURE['sql_rows'])
        rows[0][0] = '1'
        for data, reason in ((rows, 'PID namespace differs'), (rows[1:], 'main thread')):
            with self.subTest(reason=reason):
                result, _ = self.snapshot(data)
                self.assertEqual(result['threads'], {})
                self.assertIn(reason, result['note'])

    def test_ps_off_and_read_failure_are_distinct(self):
        result, _ = self.snapshot([], '0')
        self.assertIn('Performance Schema is off', result['note'])
        self.assertEqual(result['threads'], {})
        conn = mock.Mock()
        conn.query_rows.side_effect = ConnectorError('private server detail')
        result = remote_trace._thread_snapshot(conn, 104)
        self.assertEqual(result['threads'], {})
        self.assertIn('read failed', result['note'])
        self.assertNotIn('private', result['note'])

    def test_cap_is_enforced_and_never_uses_main_beyond_the_cap(self):
        rows = copy.deepcopy(FIXTURE['sql_rows'][:1])
        rows += [[str(tid), 'thread/sql/one_connection', 'FOREGROUND', '1']
                 for tid in range(1000, 5096)]
        result, _ = self.snapshot(rows)
        self.assertEqual(len(result['threads']), 4096)
        self.assertIn('4096', result['note'])
        result, _ = self.snapshot(rows[1:] + rows[:1])
        self.assertEqual(result['threads'], {})

    def test_host_fixture_splits_generic_comms_and_retains_raw_names(self):
        snapshot, _ = self.snapshot()
        first, second = copy.deepcopy(FIXTURE['samples'])
        joined = host_metrics.compare(first, second, threads=snapshot['threads'], thread_note=snapshot['note'])
        self.assertEqual({g['name'] for g in joined['threads_by_name']},
                         {'server', 'connection', 'InnoDB I/O'})
        self.assertEqual({r['name'] for r in joined['threads']}, {'mariadbd'})
        self.assertEqual(sum(g['threads'] for g in joined['threads_by_name']), 4)
        self.assertEqual(sum(g['cpu_pct'] for g in joined['threads_by_name']), 8)
        fallback = host_metrics.compare(first, second, threads={}, thread_note='OS thread names only')
        self.assertEqual([g['name'] for g in fallback['threads_by_name']], ['mariadbd'])
        self.assertEqual(fallback['thread_kinds_note'], 'OS thread names only')
        self.assertIn('OS thread names only', fallback['notes'])

    def test_host_reused_tid_cannot_inherit_kind(self):
        snapshot, _ = self.snapshot()
        first, second = copy.deepcopy(FIXTURE['samples'])
        second['threads']['105']['starttime'] += 1
        joined = host_metrics.compare(first, second, threads=snapshot['threads'])
        self.assertNotIn('connection', {g['name'] for g in joined['threads_by_name']})
        self.assertNotIn(105, {r['tid'] for r in joined['threads']})


    def test_dict_map_lookup_never_rebuilds_the_index(self):
        # Parsers classify once per stack or event: a 4096-row map must be
        # looked up, not re-indexed on every call (quadratic parsing).
        snapshot, _ = self.snapshot()
        big = dict(snapshot['threads'])
        big.update({str(900000 + i): {'NAME': 'thread/sql/one_connection', 'TYPE': 'FOREGROUND',
                                      'PROCESSLIST_ID': str(i)} for i in range(4000)})
        expected = {tid: ebpf_catalog.thread_kind('mariadbd', tid, big) for tid in list(big)[:50]}
        with mock.patch.object(ebpf_catalog, '_index_threads', side_effect=AssertionError('re-indexed')):
            for tid, kind in expected.items():
                self.assertEqual(ebpf_catalog.thread_kind('mariadbd', tid, big), kind)
                self.assertEqual(ebpf_catalog.thread_kind('mariadbd', int(tid), big), kind)
        # A list of rows still works (indexed per call).
        rows = [dict(v, THREAD_OS_ID=k) for k, v in list(big.items())[:5]]
        for row in rows:
            self.assertEqual(ebpf_catalog.thread_kind('mariadbd', row['THREAD_OS_ID'], rows),
                             expected[row['THREAD_OS_ID']])


class RecordingJoinTests(TraceHarness):
    post = test_ui_host_api.HostApiTests.post
    read_host = test_ui_host_api.HostApiTests.read_host

    def setUp(self):
        super().setUp()
        self.thread_rows = copy.deepcopy(FIXTURE['sql_rows'])
        self.thread_reads = 0
        self.thread_connections = []
        original = _FakeSqlConn.query_rows

        def rows(conn, sql):
            if sql == THREAD_SQL:
                self.thread_reads += 1
                self.thread_connections.append(conn)
                if isinstance(self.thread_rows, Exception):
                    raise self.thread_rows
                return copy.deepcopy(self.thread_rows)
            if sql == 'SELECT @@performance_schema':
                return [['0']]
            return original(conn, sql)

        patch = mock.patch.object(_FakeSqlConn, 'query_rows', rows)
        patch.start()
        self.addCleanup(patch.stop)

    def recording(self, outcome='ok', during_trace=None):
        def trace(kw):
            if during_trace:
                during_trace()
            return {'outcome': outcome, 'output': FIXTURE['output'], 'truncated': False, 'reason': None}
        self.trace_handler = trace
        with mock.patch.object(myflames, 'ebpf_catalog', ebpf_catalog), \
                mock.patch.dict('sys.modules', {'myflames.ebpf_catalog': ebpf_catalog}), \
                mock.patch.object(ebpf_catalog, 'parse', wraps=ebpf_catalog.parse) as parse:
            result = self.finish(self.start(self.planned(catalog_id='syscalls',
                options={'seconds': 5, 'acknowledge_overhead': True})))
        return result, parse

    def test_production_parse_joins_fixture_and_never_caches_across_runs(self):
        result, parse = self.recording()
        self.assertEqual(result['state'], 'done', result)
        self.assertEqual({row['thread'] for row in result['result']['rows']},
                         {'connection', 'InnoDB I/O', 'server'})
        self.assertEqual(self.thread_reads, 1)
        self.assertTrue(parse.call_args[1]['threads'])
        self.thread_rows = []
        result, parse = self.recording()
        self.assertEqual(self.thread_reads, 2)
        self.assertEqual(parse.call_args[1]['threads'], {})
        self.assertEqual({row['thread'] for row in result['result']['rows']}, {'server'})
        self.assertIn('Performance Schema is off', result['result']['thread_kinds_note'])

    def test_error_parse_also_receives_current_map(self):
        result, parse = self.recording('error')
        self.assertEqual(result['state'], 'failed', result)
        self.assertTrue(parse.call_args[1]['threads'])
        self.assertEqual(self.thread_reads, 1)

    def test_join_explains_single_snapshot_and_tid_reuse(self):
        result, _ = self.recording()
        note = ("Thread kinds come from one Performance Schema read at the end of the window; "
                "a thread that ended and whose ID was reused during the window can show "
                "the newer thread's kind.")
        self.assertIn(note, result['result'].get('notes', []))
        self.assertIn(note, result['result']['thread_kinds_note'])
        self.assertEqual(self.thread_reads, 1)
        self.thread_rows = []
        result, _ = self.recording()
        self.assertNotIn(note, result['result']['notes'])

    def test_snapshot_precedes_symbol_resolution_and_uses_context_connection(self):
        timers = []

        class ManualTimer:
            def __init__(self, interval, callback):
                self.interval, self.callback = interval, callback
                timers.append(self)

            def start(self):
                pass

            def cancel(self):
                pass

            def join(self):
                pass

        def resolving():
            self.assertEqual(timers[0].interval, 5)
            timers[0].callback()
            self.assertEqual(self.thread_reads, 1)
            # During symbol resolution these OS IDs might disappear or be
            # reused. Parsing must use the snapshot from the recording window.
            self.thread_rows = []

        with mock.patch.object(remote_trace.threading, 'Timer', ManualTimer):
            result, parse = self.recording(during_trace=resolving)
        self.assertEqual(result['state'], 'done', result)
        self.assertTrue(parse.call_args[1]['threads'])
        self.assertEqual(self.thread_reads, 1)
        self.assertTrue(self.context_reader.call_args_list)
        for call in self.context_reader.call_args_list:
            self.assertIs(call[0][0], self.thread_connections[0])

    def test_fallback_notes_survive_recording_and_host_endpoints(self):
        for rows, reason in (([], 'Performance Schema is off'),
                             ([['1'] + FIXTURE['sql_rows'][0][1:]], 'PID namespace differs'),
                             (ConnectorError('secret'), 'read failed')):
            with self.subTest(reason=reason):
                self.thread_rows = rows
                result, _ = self.recording()
                self.assertEqual(result['state'], 'done', result)
                self.assertIn(reason, result['result']['thread_kinds_note'])
                self.assertIn(result['result']['thread_kinds_note'], result['result']['notes'])
                self.metrics.take_sample.side_effect = copy.deepcopy(FIXTURE['samples'])
                self.metrics.compare.side_effect = host_metrics.compare
                status, host, _ = self.read_host()
                self.assertEqual(status, 200, host)
                self.assertIn(reason, host['host']['thread_kinds_note'])
                self.assertEqual([g['name'] for g in host['host']['threads_by_name']], ['mariadbd'])

    def test_host_endpoint_uses_same_sql_window_and_real_grouping(self):
        samples = iter(copy.deepcopy(FIXTURE['samples']))

        def sample(*args, **kwargs):
            result = next(samples)
            # The SQL map must lie between proc snapshots, so matching
            # start times can exclude a TID reused around the SQL read.
            self.assertEqual(self.thread_reads, 0 if result['t'] == 10 else 1)
            return result

        self.metrics.take_sample.side_effect = sample
        self.metrics.compare.side_effect = host_metrics.compare
        status, result, _ = self.read_host()
        self.assertEqual(status, 200, result)
        self.assertEqual({g['name'] for g in result['host']['threads_by_name']},
                         {'server', 'connection', 'InnoDB I/O'})
        self.assertEqual(self.thread_reads, 1)


class RecordingCompletionTests(TraceHarness):
    """Transport completion is authoritative before optional SQL or timer cleanup."""

    def setUp(self):
        super().setUp()
        self.timers = []
        self.join_hook = None
        owner = self

        class ManualTimer:
            def __init__(self, interval, callback):
                self.callback = callback
                self.cancelled = False
                self.joined = False
                owner.timers.append(self)

            def start(self):
                pass

            def cancel(self):
                self.cancelled = True

            def join(self):
                self.joined = True
                if owner.join_hook:
                    owner.join_hook()

        patch = mock.patch.object(remote_trace.threading, 'Timer', ManualTimer)
        patch.start()
        self.addCleanup(patch.stop)

    def assert_released(self, result, audit_status):
        record, = self.store.audit_records(record_id=result['audit_id'])
        self.assertEqual(record['status'], audit_status, record)
        self.assertNotIn(('db1.example', 22), remote_trace._BUSY)

    def test_late_cancel_during_post_trace_sql_keeps_completed_recording(self):
        def sample(conn):
            if self.trace_commands:
                self.trace_commands[-1][1]['cancel'].set()
            raise ValueError('optional context unavailable')

        self.context_reader.side_effect = sample
        result = self.finish(self.start())
        self.assertEqual(self.context_reader.call_count, 2)
        self.assertEqual(result['state'], 'done', result)
        self.assertIsNotNone(result['result'])
        self.assert_released(result, 'ok')

    def test_late_cancel_while_joining_resolving_timer_keeps_completed_recording(self):
        def finish_sample():
            self.trace_commands[-1][1]['cancel'].set()

        self.join_hook = finish_sample
        result = self.finish(self.start())
        self.assertEqual(result['state'], 'done', result)
        self.assert_released(result, 'ok')

    def test_post_trace_sql_exception_releases_host_and_finishes_audit(self):
        self.context_reader.side_effect = [ValueError('no baseline'), RuntimeError('post-trace failure')]
        result = self.finish(self.start())
        self.assertEqual(result['state'], 'failed', result)
        self.assertIn('post-trace failure', result['message'])
        self.assert_released(result, 'error')

    def test_timer_join_exception_releases_host_and_finishes_audit(self):
        def fail_once():
            self.join_hook = None
            raise RuntimeError('join failure')

        self.join_hook = fail_once
        result = self.finish(self.start())
        self.assertEqual(result['state'], 'failed', result)
        self.assertIn('join failure', result['message'])
        self.assert_released(result, 'error')

    def assert_no_post_trace_sql(self, response, cancelled=False):
        def trace(kwargs):
            if cancelled:
                kwargs['cancel'].set()
            return response

        self.trace_handler = trace
        with mock.patch.object(remote_trace, '_thread_snapshot') as snapshot, \
                mock.patch.object(remote_trace, 'OUTPUT_CAP', 128):
            result = self.finish(self.start())
        self.assertEqual(result['state'], 'cancelled' if cancelled else 'failed', result)
        self.assertEqual(self.context_reader.call_count, 1, 'only the baseline may be read')
        snapshot.assert_not_called()
        self.catalog.parse.assert_not_called()

    def test_timeout_does_not_read_post_trace_sql(self):
        self.assert_no_post_trace_sql({'outcome': 'unknown', 'output': '', 'reason': 'SSH timed out.'})

    def test_cancel_does_not_read_post_trace_sql(self):
        self.assert_no_post_trace_sql({'outcome': 'unknown', 'output': ''}, cancelled=True)

    def test_empty_error_does_not_read_post_trace_sql(self):
        self.assert_no_post_trace_sql({'outcome': 'error', 'output': ''})

    def test_truncated_does_not_read_post_trace_sql(self):
        self.assert_no_post_trace_sql({'outcome': 'ok', 'output': '{}', 'truncated': True})

    def test_oversized_does_not_read_post_trace_sql(self):
        self.assert_no_post_trace_sql({'outcome': 'ok', 'output': 'x' * 129})

    def test_unspawned_run_does_not_read_post_trace_sql(self):
        plan = self.planned()

        def unspawned(argv, ssh, secret, timeout, **kwargs):
            if not kwargs.get('trace'):
                return self._fake_host_run(argv, ssh, secret, timeout, **kwargs)
            kwargs['before_login']()
            return {'outcome': 'error', 'output': '', 'reason': 'SSH did not start.'}

        with mock.patch.object(galera_host, 'run', side_effect=unspawned), \
                mock.patch.object(remote_trace, '_thread_snapshot') as snapshot:
            result = self.finish(self.start(plan))
        self.assertEqual(result['state'], 'failed', result)
        self.assertEqual(self.context_reader.call_count, 1)
        snapshot.assert_not_called()
        self.assertEqual(self.timers, [])
        self.assert_released(result, 'refused')

    def test_run_exception_joins_timer_before_sql_connection_closes(self):
        connections = []
        joined_while_open = []

        def sample(conn):
            connections.append(conn)
            raise ValueError('no context')

        self.context_reader.side_effect = sample
        self.join_hook = lambda: joined_while_open.append(not connections[-1].closed)
        self.trace_handler = mock.Mock(side_effect=RuntimeError('transport failure'))
        result = self.finish(self.start())
        self.assertEqual(result['state'], 'failed', result)
        self.assertIn('transport failure', result['message'])
        self.assertTrue(self.timers[0].cancelled)
        self.assertTrue(self.timers[0].joined)
        self.assertTrue(connections[-1].closed)
        self.assertEqual(joined_while_open, [True])

    def test_parse_text_exception_joins_timer_before_sql_connection_closes(self):
        plan = self.planned()
        connections = []
        joined_while_open = []
        original = galera_host.parse_text

        def sample(conn):
            connections.append(conn)
            raise ValueError('no context')

        def parse_text(result):
            if self.trace_commands:
                raise RuntimeError('parse text failure')
            return original(result)

        self.context_reader.side_effect = sample
        self.join_hook = lambda: joined_while_open.append(not connections[-1].closed)
        with mock.patch.object(galera_host, 'parse_text', side_effect=parse_text):
            result = self.finish(self.start(plan))
        self.assertEqual(result['state'], 'failed', result)
        self.assertIn('parse text failure', result['message'])
        self.assertTrue(self.timers[0].cancelled)
        self.assertTrue(self.timers[0].joined)
        self.assertTrue(connections[-1].closed)
        self.assertEqual(joined_while_open, [True])
        self.assert_released(result, 'error')


if __name__ == '__main__':
    unittest.main()


class StopReplyTruthTests(RecordingCompletionTests):
    """Stop never claims a cancellation the worker did not make."""

    def test_stop_during_post_trace_read_replies_with_the_finished_state(self):
        import threading
        entered, release = threading.Event(), threading.Event()
        calls = []

        def sample(conn):
            calls.append(1)
            if len(calls) == 2:
                entered.set()
                release.wait(5)
            raise ValueError('optional context unavailable')

        self.context_reader.side_effect = sample
        started = self.start()
        self.assertTrue(entered.wait(5))
        job = self.workspace.remote_traces['jobs'][started['recording_id']]
        replies = []
        stopper = threading.Thread(target=lambda: replies.append(
            remote_trace.cancel({'recording_id': started['recording_id']}, self.workspace)))
        stopper.start()
        self.assertTrue(job['event'].wait(5))
        release.set()
        stopper.join(5)
        reply, = replies
        self.assertEqual(reply['state'], 'done', reply)
        self.assertNotEqual(reply.get('message'), remote_trace.CANCEL_MESSAGE)
        self.assertIsNone(reply.get('busy_until'))

    def test_stop_before_ssh_started_says_nothing_was_run(self):
        plan = self.planned()

        def unspawned(argv, ssh, secret, timeout, **kwargs):
            if not kwargs.get('trace'):
                return self._fake_host_run(argv, ssh, secret, timeout, **kwargs)
            kwargs['before_login']()
            kwargs['cancel'].set()
            return {'outcome': 'unknown', 'output': '', 'reason': 'cancelled'}

        with mock.patch.object(galera_host, 'run', side_effect=unspawned):
            result = self.finish(self.start(plan))
        self.assertEqual(result['state'], 'cancelled', result)
        self.assertEqual(result['message'], 'Cancelled before SSH started; nothing was run.')
