"""Slow log table quick ranges and server-side read interruption on GA servers.

Checks that quick ranges read the newest rows and that a tiny read_limit_ms
interrupts both the span read and the row read on already-running GA servers
with the expected limit message (skipping with a stated reason if a server
finishes a scan before the tiny limit expires).

Like live_writes_ga, this uses the GA matrix's saved profiles, throwaway
home and private credentials file. It never starts or stops a server.
Logging settings are restored after failures as well as successful tests;
existing slow-log rows are retained. Run through scripts/live-tests.sh ga.
"""
import os
import re
import sys
import unittest
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _lab import (Lab, LabError, conn_for, ga_passwords, ga_servers,
                  make_ga_home, redact, require_live)  # noqa: E402


def setUpModule():
    require_live()


class _FinishedTooFast(Exception):
    """Sentinel raised when a scan finishes before the tiny server limit."""


class _StageConn(object):
    """Forwards every call to a real MySQLConnection to isolate span vs row limits."""

    def __init__(self, conn, stop_after_span=False, limit_row_read_only=False):
        self._conn = conn
        self._stop_after_span = stop_after_span
        self._limit_row_read_only = limit_row_read_only
        self.span_sent = False
        self.row_read_sent = False

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def run(self, sql, extra_flags=None, **kwargs):
        is_span = 'MIN(start_time)' in sql
        is_size = 'OCTET_LENGTH(' in sql
        is_rows = 'CHAR_LENGTH(sql_text)' in sql
        if is_span:
            self.span_sent = True
        if is_rows:
            self.row_read_sent = True
        if self._limit_row_read_only and (is_span or is_size):
            sql = sql.replace('MAX_EXECUTION_TIME(1)', 'MAX_EXECUTION_TIME(120000)')
            sql = sql.replace('max_statement_time=0.001 ', 'max_statement_time=120 ')
        out = self._conn.run(sql, extra_flags=extra_flags, **kwargs)
        if self._stop_after_span and is_span:
            raise _FinishedTooFast()
        return out


class _GASlowLogBase(object):
    """One fixture per GA server, with cleanup even if fixture setup fails."""

    SERVER = None
    ROWS = 3000
    SETTINGS = ('log_output', 'slow_query_log', 'long_query_time')
    EXPECTED_1MS_LIMIT = (
        'The read stopped after 0.001 s. mysql.slow_log has no index, so each read scans '
        'the whole table: a narrower range shortens the sort, not the scan. '
        'For a large table, read the slow log file instead.'
    )

    @classmethod
    def _sql(cls, sql):
        from myflames.connector import MySQLConnection
        try:
            with MySQLConnection(**cls.options) as conn:
                return conn.run(sql, extra_flags=['--comments'])
        except Exception as exc:
            # A fixture error must obey the same credential redaction as Lab.api.
            raise LabError(redact(exc)) from None

    @classmethod
    def _restore_settings(cls):
        errors = []
        # Try every setting even when one restoration fails. These values are
        # the enum, boolean and numeric values read before any fixture writes.
        # log_output is a SET of words and takes a quoted string; long_query_time
        # (a number) and slow_query_log (a boolean read as 0 or 1) refuse one
        # (errors 1232 and 1231), so they are written bare after a format check.
        for name in ('log_output', 'long_query_time', 'slow_query_log'):
            try:
                value = str(cls.original[name]).strip()
                if name == 'log_output':
                    sql = "SET GLOBAL log_output='%s'" % value.replace("'", "''")
                elif re.match(r'^\d+(?:\.\d+)?$', value):
                    sql = 'SET GLOBAL %s=%s' % (name, value)
                else:
                    raise LabError('unexpected saved value %r' % value)
                cls._sql(sql)
            except Exception as exc:
                errors.append('%s: %s' % (name, redact(exc)))
        if errors:
            raise LabError('Could not restore slow-log settings: ' + '; '.join(errors))

    @classmethod
    def setUpClass(cls):
        from myflames.live import connection_options
        require_live()
        try:
            servers = ga_servers()
        except LabError as exc:
            raise unittest.SkipTest('the GA matrix is not available here: %s' % redact(exc))
        entry = servers.get(cls.SERVER)
        if not entry or not entry.get('up'):
            raise unittest.SkipTest('GA server %s is not running' % cls.SERVER)
        cls.home = make_ga_home('slow-log-ga')
        cls.lab = Lab()
        cls.conn = conn_for(cls.lab.profile('ga-' + cls.SERVER))
        cls.options = connection_options(cls.conn)
        cls.options.update(password=ga_passwords()['MF_ADMIN_PASSWORD'], query_timeout=130)
        values = cls._sql('SELECT @@global.log_output, @@global.slow_query_log, '
                          '@@global.long_query_time').strip().split('\t')
        if len(values) != len(cls.SETTINGS):
            raise LabError('Could not read the original slow-log settings.')
        cls.original = dict(zip(cls.SETTINGS, values))
        cls.marker = 'mf_slow_log_' + uuid.uuid4().hex
        try:
            cls._sql("SET GLOBAL log_output='TABLE'; SET GLOBAL slow_query_log=ON; "
                     'SET GLOBAL long_query_time=0')
            # All statements share one client session with a zero threshold.
            # The unique alias survives fingerprinting, so the API can prove
            # that the newest fixture rows reached its report.
            cls._sql('SET SESSION long_query_time=0;\n' + '\n'.join(
                'SELECT %d AS `%s`;' % (number, cls.marker) for number in range(cls.ROWS)))
        except Exception:
            cls._restore_settings()
            raise

    @classmethod
    def tearDownClass(cls):
        cls._restore_settings()

    def test_hour_reads_the_newest_fixture_rows(self):
        report = self.lab.api('/api/live/slow-log',
                              {'connection': dict(self.conn), 'quick': 'hour', 'order': 'count'})
        self.assertEqual(report['range']['quick'], 'hour')
        self.assertTrue(report['range']['applied'])
        self.assertEqual(report['range']['to'], report['anchor'])
        self.assertLess(report['range']['from'], report['range']['to'])
        groups = [item for item in report['statements'] if self.marker in (item.get('sample_text') or '')]
        self.assertTrue(groups, 'the newest fixture rows were not in the Last hour report')
        self.assertGreaterEqual(sum(item['count'] for item in groups), self.ROWS)

    def test_quick_and_from_are_refused(self):
        with self.assertRaisesRegex(LabError, 'Choose a quick range or From and To, not both'):
            self.lab.api('/api/live/slow-log', {'connection': dict(self.conn),
                                              'quick': 'hour', 'from': '2026-01-01'})

    def test_span_read_stops_at_one_millisecond_limit(self):
        """Verify server-side interruption of the span read at a 1 ms limit."""
        from myflames.connector import MySQLConnection
        from myflames.slow_queries import slow_log_table_report
        try:
            with MySQLConnection(**self.options) as conn:
                proxy = _StageConn(conn, stop_after_span=True)
                slow_log_table_report(proxy, quick='hour', read_limit_ms=1)
        except _FinishedTooFast:
            self.skipTest('The server finished the span read before the 1 ms limit; '
                          'span interruption could not be exercised.')
        except ValueError as exc:
            self.assertTrue(proxy.span_sent, 'the span read was not sent before failing')
            self.assertEqual(redact(exc), self.EXPECTED_1MS_LIMIT)
            return
        except Exception as exc:
            raise LabError(redact(exc)) from None
        self.skipTest('The server finished the span read before the 1 ms limit; '
                      'span interruption could not be exercised.')

    def test_row_read_stops_at_one_millisecond_limit(self):
        """Verify server-side interruption of the row read at a 1 ms limit."""
        from myflames.connector import MySQLConnection
        from myflames.slow_queries import slow_log_table_report
        try:
            with MySQLConnection(**self.options) as conn:
                proxy = _StageConn(conn, limit_row_read_only=True)
                slow_log_table_report(proxy, quick='hour', read_limit_ms=1)
        except ValueError as exc:
            self.assertTrue(proxy.row_read_sent, 'the row read was not reached before failing')
            self.assertEqual(redact(exc), self.EXPECTED_1MS_LIMIT)
            return
        except Exception as exc:
            raise LabError(redact(exc)) from None
        self.assertTrue(proxy.row_read_sent, 'the row read was not executed')
        self.skipTest('The server finished the row read before the 1 ms limit; '
                      'row-read interruption could not be exercised.')


class MySQL57SlowLogTest(_GASlowLogBase, unittest.TestCase):
    SERVER = 'mysql-5.7'


class MySQL80SlowLogTest(_GASlowLogBase, unittest.TestCase):
    SERVER = 'mysql-8.0'


class MySQL84SlowLogTest(_GASlowLogBase, unittest.TestCase):
    SERVER = 'mysql-8.4'


class MySQL97SlowLogTest(_GASlowLogBase, unittest.TestCase):
    SERVER = 'mysql-9.7'


class Percona80SlowLogTest(_GASlowLogBase, unittest.TestCase):
    SERVER = 'percona-8.0'


class Percona84SlowLogTest(_GASlowLogBase, unittest.TestCase):
    SERVER = 'percona-8.4'


class MariaDB1011SlowLogTest(_GASlowLogBase, unittest.TestCase):
    SERVER = 'mariadb-10.11'


class MariaDB114SlowLogTest(_GASlowLogBase, unittest.TestCase):
    SERVER = 'mariadb-11.4'


class MariaDB118SlowLogTest(_GASlowLogBase, unittest.TestCase):
    SERVER = 'mariadb-11.8'


class MariaDB123SlowLogTest(_GASlowLogBase, unittest.TestCase):
    SERVER = 'mariadb-12.3'


class MariaDB130SlowLogTest(_GASlowLogBase, unittest.TestCase):
    SERVER = 'mariadb-13.0'


if __name__ == '__main__':
    unittest.main()
