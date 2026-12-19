"""Window-local P_S joins, using generic MariaDB comms and real result parsing."""
import copy
import json
import unittest
from pathlib import Path
from unittest import mock

import myflames
from myflames import ebpf_catalog, host_metrics, remote_trace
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


if __name__ == '__main__':
    unittest.main()
