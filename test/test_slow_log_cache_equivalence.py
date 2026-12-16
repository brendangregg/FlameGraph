"""Independent equivalence and robustness tests for the local slow log cache.

Verifies against the Query digest contract (not existing cache unit tests)
that:
1. File-source reports read from the local cache match fresh slowlog.read_file
   reports (and shown sample texts) across every fixture, ranking order, limit,
   user, database, and range shape.
2. Table-source reports built from the cache match fresh
   slow_queries.slow_log_table_report runs, honor coverage boundaries and
   capped-read oldest-row exclusion, and answer Rank by, Top N, User, and
   Database changes over the same resolved range with only the context SELECT.
3. Corrupt, truncated, empty, garbage, inflated-count, and huge-header-length
   cache files never raise to the caller, hang, or allocate memory proportional
   to declared sizes, falling back cleanly to a fresh read (or unavailable).
"""
import ast
import copy
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile
import threading
import time
import tracemalloc
from types import SimpleNamespace
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from myflames import slowlog, slowlog_api, slow_log_cache, slow_queries  # noqa: E402
from myflames.connector import ConnectorError  # noqa: E402
from myflames.workspace_store import WorkspaceStore  # noqa: E402

FIXTURES_DIR = Path(HERE) / 'fixtures' / 'slowlog'


def _strip_cache(report):
    cloned = copy.deepcopy(report)
    cloned.pop('cache', None)
    return cloned


def _make_table_row(start, user, query_time, text, db='shop', sent=1, examined=10,
                    lock_time='00:00:00.000100', thread_id=42):
    user_host = '%s[%s] @ app-host [10.0.0.10]' % (user, user)
    return (start, user_host, query_time, lock_time, sent, examined, db, thread_id,
            len(text), text)


class FakeTableConn(object):
    """Server-faithful fake connection modelled on test_slowlog.FakeConn.

    Unlike test_slowlog.FakeConn, this applies start_time range predicates,
    ORDER BY start_time DESC, LIMIT, dynamic MIN/MAX/COUNT span, and text
    length truncation as MySQL and MariaDB servers do.
    """

    def __init__(self, rows, engine='mysql', version=None, log_output='TABLE',
                 enabled='ON', long_query_time='1.000000',
                 now='2026-10-31 11:00:00.000000', host='equiv-db.invalid',
                 port=3306, server_uuid='equiv-uuid-0001',
                 hostname='equiv-db-host', server_port='3306', fail=None):
        self.rows = list(rows)
        self.engine = engine
        self.version = version
        self.log_output = log_output
        self.enabled = enabled
        self.long_query_time = long_query_time
        self.now = now
        self.host = host
        self.port = port
        self.uuid = server_uuid
        self.hostname = hostname
        self.server_port = server_port
        self.fail = fail
        self.sent = []

    def server_version(self):
        if self.version:
            return self.version
        return '8.4.13' if self.engine == 'mysql' else '11.4.13-MariaDB'

    def is_mariadb(self):
        return self.engine == 'mariadb'

    def server_version_comment(self):
        return 'MySQL Community Server - GPL' if self.engine == 'mysql' else 'mariadb.org binary distribution'

    @staticmethod
    def _escape_cell(value):
        if value is None:
            return 'NULL'
        return str(value).replace('\\', '\\\\').replace('\n', '\\n').replace('\t', '\\t')

    def run(self, sql, extra_flags=None, timeout=None):
        self.sent.append(sql)
        assert sql.startswith(slow_queries.TAG), sql
        body = sql[len(slow_queries.TAG):]
        if body.startswith('SELECT @@version'):
            return '%s\tON\n' % self.server_version()
        if 'NOW(6)' in body:
            ident = ('%s\t%s' % (self.hostname, self.server_port)) if self.engine == 'mariadb' else self.uuid
            return '%s\tSYSTEM\t-03\t-180\t%s\t%s\t%s\t%s\n' % (
                self.now, self.log_output, self.enabled, self.long_query_time, ident)
        if self.fail:
            raise ConnectorError(self.fail)
        if 'MIN(start_time)' in body:
            if not self.rows:
                return 'NULL\tNULL\t0\n'
            times = [row[0] for row in self.rows if row[0] is not None]
            if not times:
                return 'NULL\tNULL\t%d\n' % len(self.rows)
            return '%s\t%s\t%d\n' % (min(times), max(times), len(self.rows))
        low_match = re.search(r"start_time >= '([^']+)'", body)
        high_match = re.search(r"start_time <= '([^']+)'", body)
        low = low_match.group(1) if low_match else None
        high = high_match.group(1) if high_match else None
        selected = [
            row for row in self.rows
            if (low is None or (row[0] is not None and row[0] >= low))
            and (high is None or (row[0] is not None and row[0] <= high))
        ]
        selected.sort(key=lambda row: row[0] or '', reverse=True)
        limit_match = re.search(r'LIMIT (\d+)', body)
        if limit_match:
            selected = selected[:int(limit_match.group(1))]
        if 'OCTET_LENGTH(' in body:
            return ''.join(
                '%d\n' % len(str(row[-1])[:slow_queries.TEXT_CHARS].encode('utf-8'))
                for row in selected
            )
        lines = []
        for row in selected:
            cells = list(row)
            if cells[9] is not None:
                text = str(cells[9])
                cells[8] = len(text)
                cells[9] = text[:slow_queries.TEXT_CHARS]
            lines.append('\t'.join(self._escape_cell(cell) for cell in cells))
        return '\n'.join(lines) + ('\n' if lines else '')


class _EquivalenceCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = mock.patch.dict(os.environ, {
            'HOME': tmp.name,
            'USERPROFILE': tmp.name,
            'MYFLAMES_SECRET_BACKEND': 'vault',
        })
        env.start()
        self.addCleanup(env.stop)
        self.base = Path(tmp.name)
        self.store = WorkspaceStore(self.base / 'private' / 'workspace.sqlite3')
        self.cache = slow_log_cache.SlowLogCache(self.store)
        self.logs_dir = self.base / 'logs'
        self.logs_dir.mkdir(parents=True, exist_ok=True)

    def _assert_reports_equal(self, cached, fresh, msg=None):
        self.assertIn('cache', cached, msg)
        self.assertNotIn('cache', fresh, msg)
        self.assertEqual(_strip_cache(cached), fresh, msg)
        self.assertEqual(
            [stmt['sample'] for stmt in cached['statements']],
            [stmt['sample'] for stmt in fresh['statements']],
            msg,
        )
        self.assertEqual(
            [stmt['sample_text'] for stmt in cached['statements']],
            [stmt['sample_text'] for stmt in fresh['statements']],
            msg,
        )


class TestFileSourceEquivalence(_EquivalenceCase):
    def test_empty_or_truncated_admin_comment_is_normal_sql(self):
        secret = 'SUPER_SECRET_PASSWORD_998877'
        cases = ('', '   ', 'x' * slowlog.MAX_TEXT_CHARS,
                 'x' * (slowlog.MAX_LINE_BYTES + 100))
        for payload in cases:
            with self.subTest(payload_length=len(payload)):
                path = self.logs_dir / 'empty-admin-prefix.log'
                path.write_text('# Time: 2026-12-15T10:00:01Z\n'
                                '# Query_time: 0.01 Lock_time: 0 Rows_sent: 0 Rows_examined: 0\n'
                                '# administrator command: ' + payload + '\n'
                                "ALTER USER 'app'@'%' IDENTIFIED BY '" + secret + "';\n"
                                '# Time: 2026-12-15T10:00:02Z\n'
                                '# Query_time: 0.02 Lock_time: 0 Rows_sent: 0 Rows_examined: 0\n'
                                '# administrator command: Quit;\n', encoding='utf-8')
                entries = []
                fresh = slowlog.read_file(str(path), on_entry=entries.append)
                self.assertFalse(entries[0].admin)
                self.assertTrue(entries[0].text.startswith('# administrator command: '))
                self.assertTrue(entries[1].admin)
                self.assertEqual(entries[1].text, 'Quit')
                first = slowlog.read_file(str(path), cache=self.cache)
                self.assertIn(first['cache']['state'], ('read', 'rebuilt'))
                cache_path = self.cache._path('file', slow_log_cache.file_key(str(path)))
                self.assertNotIn(secret.encode('utf-8'), cache_path.read_bytes())
                hit = slowlog.read_file(str(path), cache=self.cache)
                self.assertEqual(hit['cache']['state'], 'hit')
                self._assert_reports_equal(first, fresh)
                self._assert_reports_equal(hit, fresh)

    def test_expanded_fingerprint_round_trips(self):
        path = self.logs_dir / 'dense-operators.log'
        text = 'SELECT ' + 'a+' * 300000 + 'a;'
        self.assertLess(len(text), slowlog.MAX_TEXT_CHARS)
        self.assertGreater(len(slowlog.fingerprint(text)), slowlog.MAX_TEXT_CHARS)
        path.write_text('# Time: 2026-12-15T10:00:01Z\n'
                        '# Query_time: 0.01 Lock_time: 0 Rows_sent: 1 Rows_examined: 1\n' + text + '\n',
                        encoding='utf-8')
        fresh = slowlog.read_file(str(path))
        first = slowlog.read_file(str(path), cache=self.cache)
        hit = slowlog.read_file(str(path), cache=self.cache)
        self.assertEqual(first['cache']['state'], 'read')
        self.assertEqual(hit['cache']['state'], 'hit')
        self._assert_reports_equal(first, fresh)
        self._assert_reports_equal(hit, fresh)

    def test_long_parser_database_user_and_host_round_trip(self):
        path = self.logs_dir / 'long-database.log'
        db, user, host = 'd' * 1500, 'u' * 1500, 'h' * 1500
        path.write_text('# Time: 2026-12-15T10:00:01Z\n'
                        '# User@Host: ' + user + '[' + user + '] @ ' + host + ' [127.0.0.1] Id: 7\n'
                        '# Query_time: 0.01 Lock_time: 0 Rows_sent: 1 Rows_examined: 1\n'
                        'use ' + db + ';\nSELECT 42;\n', encoding='utf-8')
        entries = []
        fresh = slowlog.read_file(str(path), on_entry=entries.append)
        self.assertEqual((entries[0].db, entries[0].user, entries[0].host), (db, user, host))
        first = slowlog.read_file(str(path), cache=self.cache)
        hit = slowlog.read_file(str(path), cache=self.cache)
        self.assertEqual(first['cache']['state'], 'read')
        self.assertEqual(hit['cache']['state'], 'hit')
        self._assert_reports_equal(first, fresh)
        self._assert_reports_equal(hit, fresh)

    def test_admin_prefix_followed_by_sql_never_persists_secret_and_replays_equally(self):
        secret = 'SUPER_SECRET_PASSWORD_998877'
        path = self.logs_dir / 'admin-prefix.log'
        path.write_text('# Time: 2026-12-15T10:00:01Z\n'
                        '# Query_time: 0.01 Lock_time: 0 Rows_sent: 0 Rows_examined: 0\n'
                        '# administrator command: comment\n'
                        "ALTER USER 'app'@'%' IDENTIFIED BY '" + secret + "';\n"
                        '# Time: 2026-12-15T10:00:02Z\n'
                        '# Query_time: 0.02 Lock_time: 0 Rows_sent: 0 Rows_examined: 0\n'
                        '# administrator command: Quit;\n', encoding='utf-8')
        fresh = slowlog.read_file(str(path))
        first = slowlog.read_file(str(path), cache=self.cache)
        cache_path = self.cache._path('file', slow_log_cache.file_key(str(path)))
        self.assertNotIn(secret.encode('utf-8'), cache_path.read_bytes())
        snapshot = self.cache.load('file', slow_log_cache.file_key(str(path)))
        for entry in snapshot.entries:
            if entry.admin:
                self.assertNotIn('\n', entry.text)
        hit = slowlog.read_file(str(path), cache=self.cache)
        self.assertEqual(hit['cache']['state'], 'hit')
        self._assert_reports_equal(first, fresh)
        self._assert_reports_equal(hit, fresh)

    def test_fixtures_orders_limits_users_databases_and_ranges(self):
        fixtures = sorted(FIXTURES_DIR.glob('*.log'))
        self.assertGreaterEqual(len(fixtures), 4)
        limits = (1, 5, 50, 1000)
        orders = list(slowlog.ORDERS)
        started = time.monotonic()

        for fixture in fixtures:
            log_path = self.logs_dir / fixture.name
            shutil.copyfile(str(fixture), str(log_path))
            entries = []
            slowlog.read_file(str(log_path), limit=1000, on_entry=entries.append)

            users = [None] + sorted({entry.user for entry in entries if entry.user is not None})
            if any(entry.user is None for entry in entries):
                users.append('')
            databases = [None] + sorted({entry.db for entry in entries if entry.db is not None})
            if any(entry.db is None for entry in entries):
                databases.append('')
            times = sorted({entry.time for entry in entries if entry.time})
            self.assertGreaterEqual(len(times), 2, fixture.name)

            if len(times) == 2:
                from_mid, to_mid = times[-1], times[0]
                both_low, both_high = times[0], times[1]
                exact_end_t, exact_start_t = times[0], times[-1]
            else:
                from_mid = times[len(times) // 3]
                to_mid = times[(2 * len(times)) // 3]
                both_low, both_high = times[1], times[-2]
                exact_end_t = times[len(times) // 2]
                exact_start_t = times[len(times) // 2]

            ranges = [
                ('none', None, None),
                ('from_only', from_mid, None),
                ('to_only', None, to_mid),
                ('both', both_low, both_high),
                ('end_exact', None, exact_end_t),
                ('start_exact', exact_start_t, None),
                ('empty', '2099-01-01 00:00:00', '2099-01-01 00:00:01'),
            ]

            # Build the cache with a filtered, limited first call so we verify
            # the whole log is still cached for subsequent arbitrary queries.
            seed_user = users[1] if len(users) > 1 else None
            seed_fresh = slowlog.read_file(
                str(log_path), range_from=times[0], range_to=times[-1],
                user=seed_user, order='avg', limit=1,
            )
            seed_cached = slowlog.read_file(
                str(log_path), range_from=times[0], range_to=times[-1],
                user=seed_user, order='avg', limit=1, cache=self.cache,
            )
            self.assertEqual(seed_cached['cache']['state'], 'read')
            self._assert_reports_equal(seed_cached, seed_fresh, ('seed', fixture.name))

            # Verify exact boundary ranges actually include the boundary entry
            # and exclude entries outside the bound.
            end_fresh = slowlog.read_file(str(log_path), range_to=exact_end_t, limit=1000)
            end_hit = slowlog.read_file(str(log_path), range_to=exact_end_t, limit=1000, cache=self.cache)
            self.assertEqual(end_hit['cache']['state'], 'hit')
            self.assertGreater(end_hit['totals']['in_range'], 0)
            self.assertGreater(end_hit['totals']['out_of_range'], 0)
            self._assert_reports_equal(end_hit, end_fresh, ('end_exact_check', fixture.name))

            start_fresh = slowlog.read_file(str(log_path), range_from=exact_start_t, limit=1000)
            start_hit = slowlog.read_file(str(log_path), range_from=exact_start_t, limit=1000, cache=self.cache)
            self.assertEqual(start_hit['cache']['state'], 'hit')
            self.assertGreater(start_hit['totals']['in_range'], 0)
            self.assertGreater(start_hit['totals']['out_of_range'], 0)
            self._assert_reports_equal(start_hit, start_fresh, ('start_exact_check', fixture.name))

            # Stride 5 is coprime to 8 orders, 4 limits, 3/4 users, 3/4 dbs,
            # and 7 ranges, covering every 1-4-way interaction deterministically
            # while keeping total runtime well under 60 s.
            index = 0
            for order in orders:
                for limit in limits:
                    for user in users:
                        for database in databases:
                            for range_name, r_from, r_to in ranges:
                                selected = (
                                    (index % 5 == 0)
                                    or (user is None and database is None)
                                    or (order == 'total' and limit == 50)
                                    or (limit == 1 and range_name in ('end_exact', 'start_exact', 'empty'))
                                )
                                index += 1
                                if not selected:
                                    continue
                                fresh = slowlog.read_file(
                                    str(log_path), range_from=r_from, range_to=r_to,
                                    user=user, database=database, order=order, limit=limit,
                                )
                                cached = slowlog.read_file(
                                    str(log_path), range_from=r_from, range_to=r_to,
                                    user=user, database=database, order=order, limit=limit,
                                    cache=self.cache,
                                )
                                self.assertEqual(cached['cache']['state'], 'hit')
                                self._assert_reports_equal(
                                    cached, fresh,
                                    (fixture.name, order, limit, user, database, range_name),
                                )
                                if range_name == 'empty':
                                    self.assertEqual(cached['totals']['executions'], 0)
                                    self.assertEqual(cached['statements'], [])

        self.assertLess(time.monotonic() - started, 50.0)

    def test_sample_ties_truncation_redaction_admin_and_untimed_entries(self):
        long_literal = 'x' * (slowlog.SAMPLE_CHARS + 200)
        secret_literal = 'SuperSecretPass_12345'
        text = (
            "# User@Host: root[root] @ localhost []\n"
            "# Query_time: 0.040000  Lock_time: 0.000000 Rows_sent: 1  Rows_examined: 0\n"
            "SELECT 999;\n"
            "# Time: 2026-10-31T10:00:01.000000Z\n"
            "# User@Host: app[app] @ web1 [10.0.0.5]\n"
            "# Query_time: 0.025000  Lock_time: 0.000100 Rows_sent: 1  Rows_examined: 10\n"
            "use shop;\n"
            "SELECT 'first_tie', PASSWORD('%s');\n"
            "# Time: 2026-10-31T10:00:02.000000Z\n"
            "# User@Host: app[app] @ web1 [10.0.0.5]\n"
            "# Query_time: 0.025000  Lock_time: 0.000200 Rows_sent: 2  Rows_examined: 20\n"
            "SELECT 'second_tie', PASSWORD('OtherSecret_67890');\n"
            "# Time: 2026-10-31T10:00:03.000000Z\n"
            "# User@Host: app[app] @ web1 [10.0.0.5]\n"
            "# Query_time: 0.050000  Lock_time: 0.000300 Rows_sent: 3  Rows_examined: 30\n"
            "SELECT 'slowest_winner', PASSWORD('ThirdSecret_00000');\n"
            "# Time: 2026-10-31T10:00:04.000000Z\n"
            "# User@Host: app[app] @ web1 [10.0.0.5]\n"
            "# Query_time: 0.015000  Lock_time: 0.000000 Rows_sent: 1  Rows_examined: 1\n"
            "SELECT '%s';\n"
            "# Time: 2026-10-31T10:00:05.000000Z\n"
            "# User@Host: root[root] @ localhost []\n"
            "# Query_time: 0.000500  Lock_time: 0.000000 Rows_sent: 0  Rows_examined: 0\n"
            "# administrator command: Ping;\n"
        ) % (secret_literal, long_literal)
        log_path = self.logs_dir / 'edge-cases.log'
        log_path.write_text(text, encoding='utf-8')

        first = slowlog.read_file(str(log_path), cache=self.cache)
        self.assertEqual(first['cache']['state'], 'read')

        ranges = [
            (None, None),
            ('2026-10-31 10:00:01.000000', '2026-10-31 10:00:02.000000'),
            ('2026-10-31 10:00:02.000000', None),
            (None, '2026-10-31 10:00:03.000000'),
        ]
        for r_from, r_to in ranges:
            for order in slowlog.ORDERS:
                for limit in (1, 5, 50):
                    for user in (None, 'app', 'root'):
                        fresh = slowlog.read_file(
                            str(log_path), range_from=r_from, range_to=r_to,
                            user=user, order=order, limit=limit,
                        )
                        cached = slowlog.read_file(
                            str(log_path), range_from=r_from, range_to=r_to,
                            user=user, order=order, limit=limit, cache=self.cache,
                        )
                        self.assertEqual(cached['cache']['state'], 'hit')
                        self._assert_reports_equal(cached, fresh, (r_from, r_to, order, limit, user))

        # Verify tie-break keeps 'first_tie' when 10:00:03 is excluded and
        # redacts PASSWORD('...') identically to fresh.
        tie_report = slowlog.read_file(
            str(log_path), range_from='2026-10-31 10:00:01', range_to='2026-10-31 10:00:02',
            user='app', cache=self.cache,
        )
        self.assertIn('first_tie', tie_report['statements'][0]['sample_text'])
        self.assertNotIn(secret_literal, tie_report['statements'][0]['sample_text'])
        self.assertIn('[redacted]', tie_report['statements'][0]['sample_text'])

    def test_slowlog_api_file_read_matches_uncached_across_options(self):
        log_path = self.logs_dir / 'mysql-8.4.13-slow.log'
        shutil.copyfile(str(FIXTURES_DIR / 'mysql-8.4.13-slow.log'), str(log_path))
        workspace = SimpleNamespace(store=self.store)
        opened = slowlog_api.response('/api/slow-log/open-path', {'path': str(log_path)}, workspace)
        file_id = opened['file_id']

        first = slowlog_api.response('/api/slow-log/read', {'file_id': file_id, 'cache': True}, workspace)
        self.assertEqual(first['cache']['state'], 'read')

        for order in ('total', 'count', 'max', 'examined'):
            for limit in (1, 5, 1000):
                for user, database in ((None, None), ('app', 'shop'), ('report', 'crm')):
                    payload = {
                        'file_id': file_id,
                        'order': order,
                        'limit': limit,
                        'user': user,
                        'database': database,
                        'from': '2026-10-31 09:54:07.720000',
                        'to': '2026-10-31 09:54:09.124320',
                    }
                    fresh = slowlog_api.response('/api/slow-log/read', dict(payload, cache=False), workspace)
                    cached = slowlog_api.response('/api/slow-log/read', dict(payload, cache=True), workspace)
                    self.assertEqual(cached['cache']['state'], 'hit')
                    self._assert_reports_equal(cached, fresh, payload)


class TestTableSourceEquivalence(_EquivalenceCase):
    def _sample_rows(self):
        return [
            _make_table_row('2026-10-31 10:05:00.000000', 'alice', '00:00:00.050000',
                            'SELECT id, total FROM orders WHERE id = 1;', db='shop', sent=1, examined=100,
                            lock_time='00:00:00.005000'),
            _make_table_row('2026-10-31 10:15:00.000000', 'alice', '00:00:00.250000',
                            'SELECT id, total FROM orders WHERE id = 2', db='shop', sent=1, examined=250,
                            lock_time='00:00:00.001000'),
            _make_table_row('2026-10-31 10:25:00.000000', 'bob', '00:00:00.250000',
                            'SELECT id, total FROM orders WHERE id = 3', db='shop', sent=3, examined=60,
                            lock_time='00:00:00.002000'),
            _make_table_row('2026-10-31 10:25:00.000000', 'bob', '00:00:00.120000',
                            'UPDATE items SET qty = 2 WHERE order_id = 9', db='shop', sent=0, examined=5,
                            lock_time='00:00:00.080000'),
            _make_table_row('2026-10-31 10:30:00.000000', 'report', '00:00:00.450000',
                            'SELECT city,\n       COUNT(*)\n  FROM customers\n GROUP BY city',
                            db='crm', sent=80, examined=4000, lock_time='00:00:00.000200'),
            _make_table_row('2026-10-31 10:35:00.000000', 'alice', '00:00:00.020000',
                            'DELETE FROM items WHERE order_id = 4', db='shop', sent=0, examined=4,
                            lock_time='00:00:00.000500'),
            _make_table_row('2026-10-31 10:40:00.000000', 'root', '00:00:00.005000',
                            'SELECT 1', db=None, sent=1, examined=0, lock_time='00:00:00.000000'),
            _make_table_row('2026-10-31 10:45:00.000000', 'alice', '00:00:00.600000',
                            "SELECT '%s'" % ('Z' * (slow_queries.TEXT_CHARS + 50)),
                            db='crm', sent=1, examined=1, lock_time='00:00:00.000100'),
            _make_table_row('2026-10-31 10:50:00.000000', 'bob', '00:00:00.030000',
                            'SELECT name FROM customers WHERE id = 10', db='crm', sent=1, examined=1,
                            lock_time='00:00:00.000100'),
            _make_table_row('2026-10-31 10:55:00.000000', 'report', '00:00:00.090000',
                            'SELECT name FROM customers WHERE id = 20', db='crm', sent=200, examined=500,
                            lock_time='00:00:00.000300'),
        ]

    @staticmethod
    def _assert_context_only(conn):
        assert len(conn.sent) == 1, conn.sent
        assert 'NOW(6)' in conn.sent[0], conn.sent
        assert 'FROM mysql.slow_log' not in conn.sent[0], conn.sent

    def test_covered_range_subranges_and_quick_equal_fresh(self):
        rows = self._sample_rows()
        full_low, full_high = '2026-10-31 10:00:00.000000', '2026-10-31 11:00:00.000000'
        for engine in ('mysql', 'mariadb'):
            with self.subTest(engine=engine):
                profile_id = 'saved-' + engine
                conn = FakeTableConn(rows, engine=engine, now=full_high)

                fresh_full = slow_queries.slow_log_table_report(conn, full_low, full_high)
                conn.sent.clear()
                read_full = slow_queries.slow_log_table_report(
                    conn, full_low, full_high, cache=self.cache, profile_id=profile_id,
                )
                self.assertEqual(read_full['cache']['state'], 'read')
                self._assert_reports_equal(read_full, fresh_full)

                subranges = [
                    (full_low, full_high, None),
                    ('2026-10-31 10:15:00.000000', '2026-10-31 10:45:00.000000', None),
                    ('2026-10-31 10:25:00.000000', '2026-10-31 10:35:00.000000', None),
                    ('2026-10-31 10:56:00.000000', '2026-10-31 10:59:00.000000', None),
                    (None, None, 'hour'),
                ]
                for r_from, r_to, quick in subranges:
                    conn.sent.clear()
                    cached = slow_queries.slow_log_table_report(
                        conn, r_from, r_to, quick=quick, cache=self.cache, profile_id=profile_id,
                    )
                    self.assertEqual(cached['cache']['state'], 'hit')
                    self._assert_context_only(conn)
                    fresh = slow_queries.slow_log_table_report(conn, r_from, r_to, quick=quick)
                    self._assert_reports_equal(cached, fresh, (engine, r_from, r_to, quick))

    def test_range_outside_coverage_reads_server(self):
        rows = self._sample_rows()
        conn = FakeTableConn(rows, now='2026-10-31 11:01:00.000000')
        profile_id = 'outside-coverage'
        covered_low, covered_high = '2026-10-31 10:20:00.000000', '2026-10-31 10:40:00.000000'

        outside_cases = [
            ('before', '2026-10-31 10:00:00.000000', '2026-10-31 10:19:59.999999', None),
            ('after', '2026-10-31 10:40:00.000001', '2026-10-31 11:00:00.000000', None),
            ('extends_below', '2026-10-31 10:00:00.000000', '2026-10-31 10:30:00.000000', None),
            ('extends_above', '2026-10-31 10:30:00.000000', '2026-10-31 11:00:00.000000', None),
            ('unbounded', None, None, None),
            ('quick_day', None, None, 'day'),
        ]
        for label, r_from, r_to, quick in outside_cases:
            with self.subTest(case=label):
                self.cache.clear_table(profile_id)
                seed = slow_queries.slow_log_table_report(
                    conn, covered_low, covered_high, cache=self.cache, profile_id=profile_id,
                )
                self.assertEqual(seed['cache']['state'], 'read')
                conn.sent.clear()
                report = slow_queries.slow_log_table_report(
                    conn, r_from, r_to, quick=quick, cache=self.cache, profile_id=profile_id,
                )
                self.assertEqual(report['cache']['state'], 'read')
                self.assertTrue(any('FROM mysql.slow_log' in sql for sql in conn.sent), conn.sent)
                fresh = slow_queries.slow_log_table_report(conn, r_from, r_to, quick=quick)
                self._assert_reports_equal(report, fresh, label)

        # Merging adjacent covered reads (when first read starts at or after
        # the table's oldest row) allows the full union to hit the cache.
        self.cache.clear_table(profile_id)
        slow_queries.slow_log_table_report(
            conn, '2026-10-31 10:05:00', '2026-10-31 10:25:00', cache=self.cache, profile_id=profile_id,
        )
        slow_queries.slow_log_table_report(
            conn, '2026-10-31 10:25:00', '2026-10-31 11:00:00', cache=self.cache, profile_id=profile_id,
        )
        conn.sent.clear()
        merged_hit = slow_queries.slow_log_table_report(
            conn, '2026-10-31 10:05:00', '2026-10-31 11:00:00', cache=self.cache, profile_id=profile_id,
        )
        self.assertEqual(merged_hit['cache']['state'], 'hit')
        self._assert_context_only(conn)
        self._assert_reports_equal(
            merged_hit,
            slow_queries.slow_log_table_report(conn, '2026-10-31 10:05:00', '2026-10-31 11:00:00'),
        )

    def test_table_merge_starting_before_oldest_row_falsely_discards_cache(self):
        # Bug: slow_log_cache.table_store() sets header['earliest'] = min(starts)
        # from requested coverage bounds rather than clamping to stats.first (the
        # table's actual MIN(start_time)). When a read starts before the table's
        # oldest row (e.g. 10:00 when MIN(start_time) is 10:05), any later
        # server read passes oldest='10:05:00' to _table_reason(), where
        # oldest > earliest ('10:05:00' > '10:00:00') falsely reports 'oldest'
        # ("emptied or rotated") and discards the previous cached interval.
        rows = self._sample_rows()
        conn = FakeTableConn(rows, now='2026-10-31 11:01:00.000000')
        profile_id = 'false-rotated'
        slow_queries.slow_log_table_report(
            conn, '2026-10-31 10:00:00', '2026-10-31 10:25:00', cache=self.cache, profile_id=profile_id,
        )
        second = slow_queries.slow_log_table_report(
            conn, '2026-10-31 10:25:00', '2026-10-31 11:00:00', cache=self.cache, profile_id=profile_id,
        )
        self.assertEqual(second['cache']['state'], 'read')
        conn.sent.clear()
        merged_hit = slow_queries.slow_log_table_report(
            conn, '2026-10-31 10:00:00', '2026-10-31 11:00:00', cache=self.cache, profile_id=profile_id,
        )
        self.assertEqual(merged_hit['cache']['state'], 'hit')
        self._assert_context_only(conn)

    def test_capped_read_never_answers_below_oldest_row_from_cache(self):
        rows = self._sample_rows()
        conn = FakeTableConn(rows)
        profile_id = 'capped-table'
        low, high = '2026-10-31 10:00:00.000000', '2026-10-31 11:00:00.000000'

        # 10 rows exist; max_rows=4 reads 10:55, 10:50, 10:45, 10:40.
        # Oldest read instant is 10:40:00.000000, so cache covers only >= 10:40:00.000001.
        first = slow_queries.slow_log_table_report(
            conn, low, high, max_rows=4, cache=self.cache, profile_id=profile_id,
        )
        self.assertTrue(first['source']['capped'])
        self.assertEqual(first['cache']['coverage'], [
            {'from': '2026-10-31 10:40:00.000001', 'to': high},
        ])

        # Any range reaching below or onto 10:40:00.000000 must hit the server.
        for r_from, r_to in (
            (low, high),
            ('2026-10-31 10:20:00.000000', high),
            ('2026-10-31 10:40:00.000000', high),
            (None, None),
        ):
            with self.subTest(uncovered_from=r_from, uncovered_to=r_to):
                self.cache.clear_table(profile_id)
                slow_queries.slow_log_table_report(
                    conn, low, high, max_rows=4, cache=self.cache, profile_id=profile_id,
                )
                conn.sent.clear()
                report = slow_queries.slow_log_table_report(
                    conn, r_from, r_to, max_rows=4, cache=self.cache, profile_id=profile_id,
                )
                self.assertEqual(report['cache']['state'], 'read')
                self.assertTrue(any('FROM mysql.slow_log' in sql for sql in conn.sent), conn.sent)
                fresh = slow_queries.slow_log_table_report(conn, r_from, r_to, max_rows=4)
                self._assert_reports_equal(report, fresh)

        # A range strictly newer than 10:40:00.000000 answers from cache and
        # matches a fresh read of that covered range.
        self.cache.clear_table(profile_id)
        slow_queries.slow_log_table_report(
            conn, low, high, max_rows=4, cache=self.cache, profile_id=profile_id,
        )
        for r_from in ('2026-10-31 10:40:00.000001', '2026-10-31 10:45:00.000000'):
            conn.sent.clear()
            hit = slow_queries.slow_log_table_report(
                conn, r_from, high, max_rows=4, cache=self.cache, profile_id=profile_id,
            )
            self.assertEqual(hit['cache']['state'], 'hit')
            self._assert_context_only(conn)
            fresh = slow_queries.slow_log_table_report(conn, r_from, high, max_rows=4)
            self._assert_reports_equal(hit, fresh, r_from)

        # Ties at the oldest read instant (e.g. 10:25:00.000000) are dropped
        # completely so partial tie sets are never served from cache.
        tie_rows = [row for row in rows if row[0] <= '2026-10-31 10:25:00.000000']
        tie_conn = FakeTableConn(tie_rows)
        self.cache.clear_table(profile_id)
        tie_capped = slow_queries.slow_log_table_report(
            tie_conn, low, high, max_rows=2, cache=self.cache, profile_id=profile_id,
        )
        self.assertTrue(tie_capped['source']['capped'])
        self.assertEqual(tie_capped['cache']['rows'], 0)
        tie_conn.sent.clear()
        tie_retry = slow_queries.slow_log_table_report(
            tie_conn, '2026-10-31 10:25:00.000000', high, max_rows=2, cache=self.cache, profile_id=profile_id,
        )
        self.assertEqual(tie_retry['cache']['state'], 'read')
        self.assertTrue(any('FROM mysql.slow_log' in sql for sql in tie_conn.sent))

        # Byte-budget capping (fit < max_rows) also excludes oldest_read and
        # everything below it from cache coverage.
        long_rows = [
            _make_table_row('2026-10-31 10:0%d:00.000000' % i, 'alice', '00:00:00.010000',
                            'SELECT %d, "%s"' % (i, 'a' * 120))
            for i in range(1, 6)
        ]
        budget_conn = FakeTableConn(long_rows)
        self.cache.clear_table(profile_id)
        budget = 2 * (slow_queries.ROW_BYTES + 135 * slow_queries.TEXT_GROWTH)
        with mock.patch.object(slow_queries, 'READ_BUDGET', budget), \
                mock.patch.object(budget_conn, 'rows', long_rows):
            # Force span_rows high enough to trigger the OCTET_LENGTH sizing read.
            orig_run = budget_conn.run

            def run_with_large_span(sql, extra_flags=None, timeout=None):
                if 'MIN(start_time)' in sql:
                    budget_conn.sent.append(sql)
                    return '2026-10-31 10:01:00.000000\t2026-10-31 10:05:00.000000\t100000\n'
                return orig_run(sql, extra_flags, timeout)

            with mock.patch.object(budget_conn, 'run', side_effect=run_with_large_span):
                capped = slow_queries.slow_log_table_report(
                    budget_conn, low, high, max_rows=50, cache=self.cache, profile_id=profile_id,
                )
                self.assertTrue(capped['source']['capped'])
                self.assertEqual(capped['source']['rows_read'], 2)
                self.assertEqual(capped['cache']['coverage'], [
                    {'from': '2026-10-31 10:04:00.000001', 'to': high},
                ])
                budget_conn.sent.clear()
                below = slow_queries.slow_log_table_report(
                    budget_conn, '2026-10-31 10:04:00.000000', high, max_rows=50,
                    cache=self.cache, profile_id=profile_id,
                )
                self.assertEqual(below['cache']['state'], 'read')
                self.assertTrue(any('FROM mysql.slow_log' in sql for sql in budget_conn.sent))

    def test_rank_limit_user_database_changes_use_cache_with_context_only(self):
        rows = self._sample_rows()
        conn = FakeTableConn(rows, now='2026-10-31 11:00:00.000000')
        profile_id = 'filter-hits'
        low, high = '2026-10-31 10:00:00.000000', '2026-10-31 11:00:00.000000'

        # Prime cache with a narrow user/limit/order query.
        seed = slow_queries.slow_log_table_report(
            conn, low, high, user='bob', order='count', limit=1, cache=self.cache, profile_id=profile_id,
        )
        self.assertEqual(seed['cache']['state'], 'read')

        users = (None, 'alice', 'bob', 'report', 'root', 'absent')
        databases = (None, 'shop', 'crm', '', 'absent')
        limits = (1, 2, 5, 50, 1000)

        for order in slowlog.ORDERS:
            for limit in limits:
                for user in users:
                    for database in databases:
                        conn.sent.clear()
                        cached = slow_queries.slow_log_table_report(
                            conn, low, high, user=user, database=database,
                            order=order, limit=limit, cache=self.cache, profile_id=profile_id,
                        )
                        self.assertEqual(cached['cache']['state'], 'hit')
                        self._assert_context_only(conn)
                        fresh = slow_queries.slow_log_table_report(
                            conn, low, high, user=user, database=database,
                            order=order, limit=limit,
                        )
                        self._assert_reports_equal(cached, fresh, (order, limit, user, database))

        # Verify quick='hour' (resolving to the exact same [10:00, 11:00] range)
        # also serves filter and rank changes with only the context SELECT.
        for order in ('total', 'max', 'examined', 'sent'):
            for user, database in ((None, None), ('alice', 'shop'), ('root', '')):
                conn.sent.clear()
                cached = slow_queries.slow_log_table_report(
                    conn, quick='hour', user=user, database=database,
                    order=order, limit=2, cache=self.cache, profile_id=profile_id,
                )
                self.assertEqual(cached['cache']['state'], 'hit')
                self._assert_context_only(conn)
                fresh = slow_queries.slow_log_table_report(
                    conn, quick='hour', user=user, database=database,
                    order=order, limit=2,
                )
                self._assert_reports_equal(cached, fresh, ('quick', order, user, database))


class TestCacheRobustness(_EquivalenceCase):
    @staticmethod
    def _mutate_header(raw, mutate):
        length = struct.unpack('<Q', raw[8:16])[0]
        header = json.loads(raw[16:16 + length].decode('utf-8'))
        mutate(header)
        encoded = json.dumps(header, separators=(',', ':')).encode('utf-8')
        return raw[:8] + struct.pack('<Q', len(encoded)) + encoded + raw[16 + length:]

    def test_nonfinite_header_constants_are_invalid_and_read_fresh(self):
        setup = self._setup_file_and_table()
        log_path, file_path, file_fresh, conn, low, high, profile_id, table_path, table_fresh = setup
        for source, path, key, fresh in (
                ('file', file_path, slow_log_cache.file_key(str(log_path)), file_fresh),
                ('table', table_path, profile_id, table_fresh)):
            raw = path.read_bytes()
            for token in ('NaN', 'Infinity', '-Infinity'):
                for field in ('source', 'clock'):
                    with self.subTest(source=source, token=token, field=field):
                        def mutate(header):
                            if field == 'source':
                                header['source']['size_bytes'] = float(token)
                            else:
                                header['metadata']['clock'] = {'corrupt': float(token)}
                        self._write_cache_bytes(path, self._mutate_header(raw, mutate))
                        self.assertEqual(self.cache._load(source, key), (None, 'invalid'))
                        if source == 'file':
                            report = slowlog.read_file(str(log_path), cache=self.cache)
                        else:
                            report = slow_queries.slow_log_table_report(
                                conn, low, high, cache=self.cache, profile_id=profile_id)
                        self.assertEqual(report['cache']['state'], 'rebuilt')
                        json.dumps(report, allow_nan=False)
                        self._assert_reports_equal(report, fresh)

    def test_large_values_dictionary_amplification_is_invalid_and_reads_fresh(self):
        (_, _, _, conn, low, high, profile_id, path, fresh) = self._setup_file_and_table()
        raw = path.read_bytes()
        length = struct.unpack('<Q', raw[8:16])[0]
        header = json.loads(raw[16:16 + length].decode('utf-8'))
        original_rows = header['rows']
        header['rows'] = 5000
        header['dictionaries'][slow_log_cache._INTERN.index('values')] = [
            {'attacker_%d' % index: 1 for index in range(1000)}
            for _ in header['dictionaries'][slow_log_cache._INTERN.index('values')]]
        encoded = json.dumps(header, separators=(',', ':')).encode('utf-8')
        body = raw[16 + length:]
        packed, offset = [], 0
        for field in slow_log_cache._FIELDS:
            width = 8 if field in slow_log_cache._NUMERIC else 4
            packed.append(body[offset:offset + width] * header['rows'])
            offset += width * original_rows
        self._write_cache_bytes(path, raw[:8] + struct.pack('<Q', len(encoded)) + encoded + b''.join(packed))
        loaded, reason = self._run_bounded(lambda: self.cache._load('table', profile_id))
        self.assertIsNone(loaded)
        self.assertEqual(reason, 'invalid')
        conn.sent.clear()
        report = self._run_bounded(lambda: slow_queries.slow_log_table_report(
            conn, low, high, cache=self.cache, profile_id=profile_id))
        self.assertEqual(report['cache']['state'], 'rebuilt')
        self.assertIn(slow_log_cache._REASONS['invalid'], report['cache']['line'])
        self.assertTrue(any('CHAR_LENGTH(sql_text)' in sql for sql in conn.sent))
        self._assert_reports_equal(report, fresh)

    def test_dictionary_key_string_and_integer_bounds_are_invalid(self):
        setup = self._setup_file_and_table()
        log_path, file_path, file_fresh, conn, low, high, profile_id, table_path, table_fresh = setup
        cases = [('values', {'invented': 1}), ('flags', {'invented': True}),
                 ('values', {'rows_sent': -1}), ('values', {'rows_sent': 2 ** 63}),
                 ('text', 'x' * (slow_log_cache._STRING_LIMITS['text'] + 1)),
                 ('time', 'x' * 33), ('zone', 'x' * 17),
                 ('user', 'x' * (slow_log_cache._STRING_LIMITS['user'] + 1)),
                 ('host', 'x' * (slow_log_cache._STRING_LIMITS['host'] + 1)),
                 ('db', 'x' * (slow_log_cache._STRING_LIMITS['db'] + 1))]
        for source, path, key in (('file', file_path, slow_log_cache.file_key(str(log_path))),
                                  ('table', table_path, profile_id)):
            raw = path.read_bytes()
            for name, value in cases:
                with self.subTest(source=source, field=name, length=len(value)):
                    def mutate(header):
                        dictionary = header['dictionaries'][slow_log_cache._INTERN.index(name)]
                        dictionary[:] = [value for _ in dictionary]
                    self._write_cache_bytes(path, self._mutate_header(raw, mutate))
                    self.assertEqual(self.cache._load(source, key)[1], 'invalid')

    def test_numeric_column_invariants_rebuild_instead_of_raising(self):
        setup = self._setup_file_and_table()
        log_path, file_path, file_fresh, conn, low, high, profile_id, table_path, table_fresh = setup
        for source, path, key in (('file', file_path, slow_log_cache.file_key(str(log_path))),
                                  ('table', table_path, profile_id)):
            raw = path.read_bytes()
            length = struct.unpack('<Q', raw[8:16])[0]
            header = json.loads(raw[16:16 + length].decode('utf-8'))
            cases = [('query_us', -1), ('query_us', -2), ('lock_us', -2),
                     ('timestamp', -2), ('thread_id', -2)]
            if source == 'file':
                cases += [('offset', -1), ('offset', -2), ('offset', header['signature'][2]),
                          ('line', -1), ('line', 0)]
            for name, value in cases:
                with self.subTest(source=source, column=name, value=value):
                    corrupt = bytearray(raw)
                    offset = 16 + length + slow_log_cache._NUMERIC.index(name) * 8 * header['rows']
                    struct.pack_into('<q', corrupt, offset, value)
                    self._write_cache_bytes(path, bytes(corrupt))
                    self.assertEqual(self.cache._load(source, key)[1], 'invalid')
                    if source == 'file':
                        report = slowlog.read_file(str(log_path), cache=self.cache)
                        fresh = file_fresh
                    else:
                        conn.sent.clear()
                        report = slow_queries.slow_log_table_report(
                            conn, low, high, cache=self.cache, profile_id=profile_id)
                        self.assertTrue(any('CHAR_LENGTH(sql_text)' in sql for sql in conn.sent))
                        fresh = table_fresh
                    self.assertEqual(report['cache']['state'], 'rebuilt')
                    self.assertIn(slow_log_cache._REASONS['invalid'], report['cache']['line'])
                    self._assert_reports_equal(report, fresh)

    def test_corrupt_table_snapshot_replay_falls_back_with_invalid_reason(self):
        setup = self._setup_file_and_table()
        _, _, _, conn, low, high, profile_id, _, fresh = setup
        original = slowlog.build_report
        for failure in (TypeError, OSError, KeyError, AttributeError, IndexError):
            with self.subTest(failure=failure):
                calls = [0]

                def broken_once(*args, **kwargs):
                    calls[0] += 1
                    if calls[0] == 1:
                        raise failure('corrupt snapshot')
                    return original(*args, **kwargs)

                with mock.patch.object(slowlog, 'build_report', side_effect=broken_once):
                    report = slow_queries.slow_log_table_report(
                        conn, low, high, cache=self.cache, profile_id=profile_id)
                self.assertEqual(report['cache']['state'], 'rebuilt')
                self.assertIn(slow_log_cache._REASONS['invalid'], report['cache']['line'])
                self._assert_reports_equal(report, fresh)

    def _run_bounded(self, fn, timeout_s=3.0, max_peak_bytes=16 * 1024 * 1024):
        outcome = {}
        done = threading.Event()

        def worker():
            try:
                outcome['value'] = fn()
            except BaseException as exc:  # noqa: BLE001
                outcome['error'] = exc
            finally:
                done.set()

        started_trace = not tracemalloc.is_tracing()
        if started_trace:
            tracemalloc.start()
        try:
            t0 = time.monotonic()
            thread = threading.Thread(target=worker, daemon=True)
            thread.start()
            finished = done.wait(timeout_s)
            elapsed = time.monotonic() - t0
            _, peak_bytes = tracemalloc.get_traced_memory()
        finally:
            if started_trace:
                tracemalloc.stop()

        self.assertTrue(finished, 'operation timed out after %.2fs' % timeout_s)
        thread.join(0.5)
        self.assertFalse(thread.is_alive(), 'worker thread did not terminate cleanly')
        if 'error' in outcome:
            raise outcome['error']
        self.assertLess(elapsed, timeout_s)
        self.assertLess(peak_bytes, max_peak_bytes, 'peak=%d bytes exceeded bound' % peak_bytes)
        return outcome['value']

    def _setup_file_and_table(self):
        log_path = self.logs_dir / 'mysql-5.7.44-slow.log'
        shutil.copyfile(str(FIXTURES_DIR / 'mysql-5.7.44-slow.log'), str(log_path))
        file_fresh = slowlog.read_file(str(log_path))
        slowlog.read_file(str(log_path), cache=self.cache)
        file_cache_path = self.cache._path('file', slow_log_cache.file_key(str(log_path)))

        rows = [
            _make_table_row('2026-10-31 10:10:00.000000', 'alice', '00:00:00.100000', 'SELECT 1 FROM t'),
            _make_table_row('2026-10-31 10:20:00.000000', 'bob', '00:00:00.200000', 'SELECT 2 FROM t'),
            _make_table_row('2026-10-31 10:30:00.000000', 'alice', '00:00:00.300000', 'SELECT 3 FROM u'),
        ]
        conn = FakeTableConn(rows)
        low, high = '2026-10-31 10:00:00.000000', '2026-10-31 11:00:00.000000'
        profile_id = 'robust-table'
        table_fresh = slow_queries.slow_log_table_report(conn, low, high)
        slow_queries.slow_log_table_report(conn, low, high, cache=self.cache, profile_id=profile_id)
        table_cache_path = self.cache._path('table', profile_id)
        return (
            log_path, file_cache_path, file_fresh,
            conn, low, high, profile_id, table_cache_path, table_fresh,
        )

    @staticmethod
    def _write_cache_bytes(cache_path, payload):
        cache_path.write_bytes(payload)
        os.chmod(str(cache_path), 0o600)

    def _assert_file_and_table_recover(self, corrupt_fn, label):
        (
            log_path, file_cache_path, file_fresh,
            conn, low, high, profile_id, table_cache_path, table_fresh,
        ) = self._setup_file_and_table()

        file_raw = file_cache_path.read_bytes()
        table_raw = table_cache_path.read_bytes()

        # File source recovery
        self._write_cache_bytes(file_cache_path, corrupt_fn(file_raw))
        status = self._run_bounded(lambda: self.cache.file_status(str(log_path)))
        self.assertIn(status['state'], ('empty', 'changed', 'unavailable'), label)
        report = self._run_bounded(lambda: slowlog.read_file(str(log_path), cache=self.cache))
        self.assertIn(report['cache']['state'], ('read', 'rebuilt', 'unavailable'), label)
        self._assert_reports_equal(report, file_fresh, ('file', label))
        if report['cache']['state'] != 'unavailable':
            hit = slowlog.read_file(str(log_path), cache=self.cache)
            self.assertEqual(hit['cache']['state'], 'hit', label)
            self._assert_reports_equal(hit, file_fresh, ('file_rehit', label))

        # Table source recovery
        self._write_cache_bytes(table_cache_path, corrupt_fn(table_raw))
        t_status = self._run_bounded(lambda: self.cache.table_status(profile_id, low, high))
        self.assertIn(t_status['state'], ('empty', 'changed', 'unavailable'), label)
        t_report = self._run_bounded(
            lambda: slow_queries.slow_log_table_report(
                conn, low, high, cache=self.cache, profile_id=profile_id,
            )
        )
        self.assertIn(t_report['cache']['state'], ('read', 'rebuilt', 'unavailable'), label)
        self._assert_reports_equal(t_report, table_fresh, ('table', label))
        if t_report['cache']['state'] != 'unavailable':
            t_hit = slow_queries.slow_log_table_report(
                conn, low, high, cache=self.cache, profile_id=profile_id,
            )
            self.assertEqual(t_hit['cache']['state'], 'hit', label)
            self._assert_reports_equal(t_hit, table_fresh, ('table_rehit', label))

    def test_empty_and_truncated_cache_files_fall_back_to_fresh_read(self):
        def cut_at(raw, mode):
            hdr_len = struct.unpack('<Q', raw[8:16])[0]
            if isinstance(mode, int):
                return raw[:mode]
            if mode == 'mid_header':
                return raw[:16 + hdr_len // 2]
            if mode == 'header_only':
                return raw[:16 + hdr_len]
            if mode == 'minus_one':
                return raw[:-1]
            raise AssertionError(mode)

        cut_modes = [0, 1, 4, 8, 12, 16, 'mid_header', 'header_only', 'minus_one']
        for mode in cut_modes:
            with self.subTest(cut=mode):
                self._assert_file_and_table_recover(lambda raw, m=mode: cut_at(raw, m), 'cut=%s' % mode)

    def test_garbage_cache_files_fall_back_to_fresh_read(self):
        noise = bytes((i * 73 + 19) % 256 for i in range(256))
        bad_utf8 = b'\xff\xfe\xfd\x80' * 16
        bad_json = b'{"format_version": 1, "broken": '
        non_dict = b'[1, 2, 3]'
        missing_kind = json.dumps({
            'format_version': slow_log_cache.FORMAT_VERSION,
            'app_version': slow_log_cache.APP_VERSION,
        }).encode('utf-8')

        def framed(payload):
            return slow_log_cache._MAGIC + struct.pack('<Q', len(payload)) + payload

        def corrupt_dict_index(raw):
            hdr_len = struct.unpack('<Q', raw[8:16])[0]
            body = bytearray(raw[16 + hdr_len:])
            # Overwrite last uint32 intern index with an out-of-range value.
            body[-4:] = struct.pack('<I', 999999)
            return raw[:16 + hdr_len] + bytes(body)

        variants = [
            ('random_bytes', lambda _: noise),
            ('invalid_utf8', lambda _: framed(bad_utf8)),
            ('invalid_json', lambda _: framed(bad_json)),
            ('json_array', lambda _: framed(non_dict)),
            ('missing_source_kind', lambda _: framed(missing_kind)),
            ('out_of_range_dict_index', corrupt_dict_index),
        ]
        for name, mutator in variants:
            with self.subTest(variant=name):
                self._assert_file_and_table_recover(mutator, name)

    def test_header_claiming_more_entries_than_held(self):
        def inflate_rows(raw, claimed):
            hdr_len = struct.unpack('<Q', raw[8:16])[0]
            header = json.loads(raw[16:16 + hdr_len].decode('utf-8'))
            header['rows'] = claimed(header['rows'])
            encoded = json.dumps(header, separators=(',', ':')).encode('utf-8')
            return slow_log_cache._MAGIC + struct.pack('<Q', len(encoded)) + encoded + raw[16 + hdr_len:]

        for label, fn in (
            ('plus_1', lambda r: r + 1),
            ('plus_1000', lambda r: r + 1000),
            ('one_billion', lambda _: 10 ** 9),
        ):
            with self.subTest(claimed=label):
                self._assert_file_and_table_recover(lambda raw, f=fn: inflate_rows(raw, f), label)

    def test_header_with_huge_declared_length(self):
        declared_lengths = [
            256 * 1024 * 1024 + 1,
            2 * 1024 ** 3,
            (1 << 63) - 1,
            (1 << 64) - 1,
        ]
        for declared in declared_lengths:
            with self.subTest(declared=declared):
                def mutate(raw, length=declared):
                    return slow_log_cache._MAGIC + struct.pack('<Q', length) + raw[16:256]

                self._assert_file_and_table_recover(mutate, 'declared_len=%d' % declared)

    def test_table_header_missing_coverage_key_falls_back_to_fresh_read(self):
        # Bug: slow_log_cache._read() validates source_kind/rows/dictionaries/stats
        # but does not validate header['coverage'] (presence or type). A corrupt
        # table cache file missing 'coverage' passes _load() and causes
        # table_report() / table_status() to crash with KeyError('coverage')
        # instead of treating the cache file as 'invalid' and doing a fresh read.
        (_, _, _, conn, low, high, profile_id, table_cache_path, table_fresh) = self._setup_file_and_table()
        raw = table_cache_path.read_bytes()
        hdr_len = struct.unpack('<Q', raw[8:16])[0]
        header = json.loads(raw[16:16 + hdr_len].decode('utf-8'))
        header.pop('coverage', None)
        encoded = json.dumps(header, separators=(',', ':')).encode('utf-8')
        self._write_cache_bytes(
            table_cache_path,
            slow_log_cache._MAGIC + struct.pack('<Q', len(encoded)) + encoded + raw[16 + hdr_len:],
        )
        report = self._run_bounded(
            lambda: slow_queries.slow_log_table_report(
                conn, low, high, cache=self.cache, profile_id=profile_id,
            )
        )
        self.assertIn(report['cache']['state'], ('read', 'rebuilt', 'unavailable'))
        self._assert_reports_equal(report, table_fresh)


class TestPython37SyntaxCompatibility(unittest.TestCase):
    def test_module_uses_python_37_compatible_syntax(self):
        source = Path(__file__).read_text(encoding='utf-8')
        tree = ast.parse(source)
        disallowed = tuple(
            node_type for name in ('NamedExpr', 'Match', 'TypeAlias')
            for node_type in (getattr(ast, name, None),) if node_type is not None
        )
        for node in ast.walk(tree):
            if disallowed and isinstance(node, disallowed):
                self.fail('Python 3.8+ AST node used: %s' % type(node).__name__)
            if isinstance(node, ast.arguments) and getattr(node, 'posonlyargs', ()):
                self.fail('Positional-only parameters (Python 3.8+) used')
            if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Index) is False:
                # ast.Index was deprecated in 3.9; ignore if not 3.7 check, check bitwise-or types
                pass
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
                # Ensure no PEP 604 union type annotations (only integer bitwise ops if any)
                self.assertFalse(
                    isinstance(node.left, ast.Name) and node.left.id in ('dict', 'list', 'str', 'int'),
                    'PEP 604 union syntax used',
                )



class TestTableReviewRegressions(_EquivalenceCase):
    def row(self, minute, **kwargs):
        return _make_table_row('2026-10-31 10:%02d:00.000000' % minute, 'alice',
                               kwargs.pop('query_time', '00:00:01'), 'SELECT 1', **kwargs)

    def run_report(self, conn, **kwargs):
        return slow_queries.slow_log_table_report(conn, cache=self.cache, profile_id='review', **kwargs)

    def test_zero_date_rows_and_problems_keep_fresh_subrange_counts(self):
        zero = '0000-00-00 00:00:00.000000'
        rows = [_make_table_row(zero, 'alice', '00:00:01', 'SELECT zero_date'),
                _make_table_row(zero, 'alice', 'bad', 'SELECT broken'), self.row(10), self.row(40)]
        conn = FakeTableConn(rows, engine='mariadb')
        bounds = dict(range_to=conn.now)
        self.run_report(conn, **bounds)
        self.assertEqual(self.cache.table_status('review')['state'], 'ready')
        for high in ('2026-10-31 10:20:00.000000', conn.now):
            with self.subTest(high=high):
                fresh = slow_queries.slow_log_table_report(conn, range_to=high)
                cached = self.run_report(conn, range_to=high)
                self.assertEqual(cached['cache']['state'], 'hit')
                self._assert_reports_equal(cached, fresh)

    def test_open_and_future_coverage_stop_at_context_now(self):
        for high in (None, '2026-10-31', '2026-11-01 12:00'):
            with self.subTest(high=high):
                self.cache.clear_table('review')
                conn = FakeTableConn([self.row(10), self.row(40)], now='2026-10-31 10:30:00.000000')
                report = self.run_report(conn, range_to=high)
                self.assertEqual(report['cache']['coverage'], [{'from': None, 'to': conn.now}])
                snapshot = self.cache.load('table', 'review')
                self.assertEqual(len(snapshot.entries), 1)
                conn.now = '2026-10-31 11:00:00.000000'
                conn.sent.clear()
                later = self.run_report(conn, quick='hour')
                self.assertEqual(later['cache']['state'], 'read')
                self.assertEqual(later['totals']['executions'], 2)
                self.assertTrue(any('CHAR_LENGTH(sql_text)' in sql for sql in conn.sent))

    def test_untimed_refresh_with_server_upper_bound_does_not_duplicate(self):
        row = list(self.row(10))
        row[0] = None
        conn = FakeTableConn([tuple(row)])
        for _ in range(3):
            report = self.run_report(conn, refresh=True)
            self.assertEqual(report['cache']['rows'], 1)

    def test_malformed_subranges_and_merged_ranges_equal_fresh(self):
        rows = [self.row(10), self.row(15, query_time='bad'), self.row(20),
                self.row(35, query_time='bad'), self.row(40)]
        conn = FakeTableConn(rows)
        self.run_report(conn, range_from='2026-10-31 10:00', range_to='2026-10-31 10:30')
        self.run_report(conn, range_from='2026-10-31 10:30', range_to='2026-10-31 10:50')
        for low, high in (('10:10', '10:20'), ('10:10', '10:40'), ('10:20', '10:30')):
            bounds = dict(range_from='2026-10-31 ' + low, range_to='2026-10-31 ' + high)
            with self.subTest(bounds=bounds):
                report = self.run_report(conn, **bounds)
                self.assertEqual(report['cache']['state'], 'hit')
                self._assert_reports_equal(report, slow_queries.slow_log_table_report(conn, **bounds))

    def test_capped_notes_are_not_saved_in_metadata(self):
        conn = FakeTableConn([self.row(10), self.row(20), self.row(30)])
        self.run_report(conn, range_from='2026-10-31 10:00', range_to=conn.now, max_rows=2)
        report = self.cache.table_report('review', '2026-10-31 10:21', conn.now)
        self.assertFalse(report['source']['capped'])
        self.assertFalse(any('Only the newest' in note for note in report['notes']))
        self.assertNotIn('extra_notes', self.cache.load('table', 'review').header['metadata'])

    def test_concurrent_table_runs_cannot_restore_rotated_rows(self):
        import threading
        entered, release, second_done = threading.Event(), threading.Event(), threading.Event()
        failures = []
        old = FakeTableConn([self.row(10)])
        new = FakeTableConn([self.row(50)])
        original = old.run

        def blocked(sql, *args, **kwargs):
            result = original(sql, *args, **kwargs)
            if 'CHAR_LENGTH(sql_text)' in sql:
                entered.set()
                if not release.wait(5):
                    raise AssertionError('old read not released')
            return result

        def run(conn, low, high, done=None):
            try:
                self.run_report(conn, range_from='2026-10-31 ' + low, range_to='2026-10-31 ' + high)
            except BaseException as exc:
                failures.append(exc)
            finally:
                if done:
                    done.set()

        old.run = blocked
        threads = [threading.Thread(target=run, args=(old, '10:00', '10:40')),
                   threading.Thread(target=run, args=(new, '10:45', '11:00', second_done))]
        try:
            threads[0].start()
            self.assertTrue(entered.wait(2))
            threads[1].start()
            second_done.wait(0.3)
        finally:
            release.set()
            for thread in threads:
                if thread.ident:
                    thread.join(6)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(failures, [])
        snapshot = self.cache.load('table', 'review')
        self.assertEqual([entry.time for entry in snapshot.entries], [self.row(50)[0]])

    def test_header_required_fields_and_types_are_rejected(self):
        conn = FakeTableConn([self.row(10)])
        bounds = dict(range_from='2026-10-31 10:00', range_to=conn.now)
        self.run_report(conn, **bounds)
        path = self.cache._path('table', 'review')
        raw = path.read_bytes()
        length = struct.unpack('<Q', raw[8:16])[0]
        header = json.loads(raw[16:16 + length].decode('utf-8'))
        for field in ('coverage', 'source', 'metadata', 'read_at', 'stats', 'dictionaries', 'rows', 'source_kind'):
            for mode in ('missing', 'wrong_type'):
                broken = dict(header)
                if mode == 'missing':
                    broken.pop(field)
                else:
                    broken[field] = 123.5
                encoded = json.dumps(broken).encode('utf-8')
                path.write_bytes(slow_log_cache._MAGIC + struct.pack('<Q', len(encoded)) + encoded + raw[16 + length:])
                with self.subTest(field=field, mode=mode):
                    self.assertEqual(self.cache._load('table', 'review')[1], 'invalid')
                    report = self.run_report(conn, **bounds)
                    self._assert_reports_equal(report, slow_queries.slow_log_table_report(conn, **bounds))

    def test_table_overflow_returns_the_same_source_report(self):
        for changes in ({'thread_id': 2 ** 63}, {'examined': 2 ** 63},
                        {'query_time': '%d:00:00' % (2 ** 63)}):
            with self.subTest(changes=changes):
                conn = FakeTableConn([self.row(10, **changes)])
                fresh = slow_queries.slow_log_table_report(conn)
                report = self.run_report(conn)
                self.assertEqual(report['cache']['state'], 'unavailable')
                self._assert_reports_equal(report, fresh)

    def test_malformed_boundary_caps_and_refresh_keep_fresh_counts(self):
        conn = FakeTableConn([self.row(10, query_time='bad'), self.row(20, query_time='bad'), self.row(30)])
        report = self.run_report(conn, range_to=conn.now, max_rows=2)
        self.assertEqual(report['cache']['coverage'][0]['from'], '2026-10-31 10:20:00.000001')
        for low in ('2026-10-31 10:21', '2026-10-31 10:31'):
            bounds = dict(range_from=low, range_to=conn.now)
            hit = self.run_report(conn, **bounds)
            self.assertEqual(hit['cache']['state'], 'hit')
            self._assert_reports_equal(hit, slow_queries.slow_log_table_report(conn, **bounds))
        self.run_report(conn, range_to=conn.now, refresh=True)
        self.run_report(conn, range_to=conn.now, refresh=True)
        bounds = dict(range_from='2026-10-31 10:00', range_to=conn.now)
        hit = self.run_report(conn, **bounds)
        self.assertEqual(hit['parse']['malformed'], 2)
        self._assert_reports_equal(hit, slow_queries.slow_log_table_report(conn, **bounds))

    def test_malformed_only_cache_rebuilds_after_truncate(self):
        conn = FakeTableConn([self.row(10, query_time='bad')])
        self.run_report(conn, range_to=conn.now)
        conn.rows = []
        result = self.run_report(conn, range_to=conn.now, refresh=True)
        self.assertEqual(result['cache']['state'], 'rebuilt')
        self.assertEqual(result['parse']['malformed'], 0)


if __name__ == '__main__':
    unittest.main()
