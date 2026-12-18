"""Deterministic query capture tests; no server or mysql client required."""
import copy
import io
import json
import os
from pathlib import Path
import random
import re
import signal
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from myflames.connector import ConnectorError, MySQLConnection
from myflames import dbops
from myflames import analysis_query, collectors, live
from myflames.live import (LiveJob, LiveJobs, bind_query, capture_problem, connection_options,
                           measurement_summary, _sections, _status)
from myflames.parser import parse_explain

PLAN = (Path(__file__).parent / 'mysql-explain-json-sample.json').read_text(encoding="utf-8")
MARIA = (Path(__file__).parent / 'mariadb-explain-join.json').read_text(encoding="utf-8")


# Frozen pre-linearization patterns. Do not derive these from the production
# scanner: malformed SQL and mode-specific quote boundaries are the contract.
_OLD_TOKEN = re.compile(
    r"/\*.*?\*/|--(?=[ \t\n\r\f\v]|$)[^\r\n]*|\#[^\r\n]*|"
    r"'(?:''|\\.|[^'\\])*'|\"(?:\"\"|\\.|[^\"\\])*\"|`(?:``|[^`])*`", re.S)
_OLD_TOKEN_NO_BACKSLASH = re.compile(
    r"/\*.*?\*/|--(?=[ \t\n\r\f\v]|$)[^\r\n]*|\#[^\r\n]*|"
    r"'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"|`(?:``|[^`])*`", re.S)
_OLD_COLLECTOR_TOKEN = re.compile(
    r"/\*.*?\*/|--(?=\s|$)[^\r\n]*|\#[^\r\n]*|"
    r"'(?:''|\\.|[^'\\])*'|\"(?:\"\"|\\.|[^\"\\])*\"|`(?:``|[^`])*`", re.S)


def _token_equivalence_corpus():
    """Repeatable fragments with every length 0..400, plus captured fixtures."""
    rng = random.Random(0x51A1C0DE)
    fragments = ("/*", "*/", "/*!50000", "--", "--\x01", "#", "'", '"', "`",
                 "\\", "''", '""', "``", ";", "\n", "\r", "\r\n", "\t", " ",
                 "\f", "\v", "\x00", "\x1c", "\xa0", "é", "漢", "SELECT", "FROM", "x",
                 "-", "/", "*")
    for case in range(20000):
        # Cycling lengths ensures empty and 400-character cases are present;
        # fragment choices and truncation points come from the fixed seed.
        length = case % 401
        parts, size = [], 0
        while size < length:
            part = rng.choice(fragments)
            parts.append(part)
            size += len(part)
        yield "random:%d" % case, ''.join(parts)[:length]

    # A failed -- candidate can overlap the next valid -- comment.
    for sql in ("---", "--- ", "----x---\n", "---\r'after'", "---\xa0'after'", "/*/", "/*/*/"):
        yield 'overlap:%r' % sql, sql

    # Greedy doubled quotes may backtrack to a closer before EOF. A failure
    # of one opener must not suppress later successful openers of other kinds.
    for quote in ("'", '"', "`"):
        for count in (1, 2, 3, 4, 7, 20, 99):
            for tail in ("", "x", "\\", "/*", " # 'closed'\n", " --\x01 \"closed\""):
                yield "quotes:%r:%d:%r" % (quote, count, tail), quote * count + tail
        for size in (1, 2, 7, 31):
            for sql in (quote + ("\\" + quote) * size,
                        quote * 3 + ("\\" + quote) * size,
                        "/* " * size + quote + "x" + quote,
                        quote + "/* " * size + "'ok'\n# done"):
                yield "opener:%r" % sql, sql

    root = Path(__file__).resolve().parent.parent
    text_suffixes = {'.json', '.html', '.txt', '.sql', '.xml', '.log', '.py', '.tsx', '.mjs'}
    paths = set()
    for folder in (root / 'test/fixtures', root / 'apps/workspace/test/fixtures'):
        paths.update(path for path in folder.rglob('*')
                     if path.is_file() and path.suffix in text_suffixes)
    paths.update(path for path in (root / 'test').iterdir()
                 if path.is_file() and path.suffix in {'.json', '.sql', '.txt', '.log'})
    for path in sorted(paths):
        # Treat plan JSON as opaque text here; plan parsing remains parser.py's
        # responsibility. This also covers non-SQL text arriving as a statement.
        yield str(path.relative_to(root)), path.read_text(encoding='utf-8')

    # Shared SQL fixtures also run decoded, so JSON escapes cannot alter the
    # quote/backslash boundaries that their real consumers receive.
    split = json.loads((root / 'apps/workspace/test/fixtures/sql-split.json').read_text(encoding='utf-8'))
    for group in ('statements', 'cursors'):
        for index, item in enumerate(split[group]):
            sql = item['sql'].replace('|', '', 1) if group == 'cursors' else item['sql']
            yield 'sql-split:%s:%d' % (group, index), sql
    export = json.loads((root / 'apps/workspace/test/fixtures/readyset-export-caches.json').read_text(encoding='utf-8'))
    yield 'readyset-export:sql', export['sql']
    for index, cache in enumerate(export['caches']):
        yield 'readyset-export:%d' % index, cache['statement']


class TestTokenScannerEquivalence(unittest.TestCase):
    @staticmethod
    def _matches(pattern, sql, *bounds):
        return [(match.span(), match.group(0)) for match in pattern.finditer(sql, *bounds)]

    @staticmethod
    def _mask(match):
        token = match.group(0)
        return token if token.startswith('`') else ' ' * len(token)

    def test_original_regex_spans_and_substitutions(self):
        scanners = ((_OLD_TOKEN, live.TOKEN),
                    (_OLD_TOKEN_NO_BACKSLASH, live.TOKEN_NO_BACKSLASH),
                    (_OLD_COLLECTOR_TOKEN, collectors._TOKENS))
        for label, sql in _token_equivalence_corpus():
            for old, new in scanners:
                with self.subTest(case=label, pattern=old.pattern):
                    self.assertEqual(self._matches(new, sql), self._matches(old, sql))
                    self.assertEqual(new.sub(' ', sql), old.sub(' ', sql))
                    self.assertEqual(new.sub(self._mask, sql), old.sub(self._mask, sql))
            with self.subTest(case=label, consumer='collectors'):
                self.assertEqual(collectors._strip_comments_and_literals(sql),
                                 _OLD_COLLECTOR_TOKEN.sub(self._mask, sql))

    def test_scan_bounds_counts_and_replacement_expansion(self):
        statements = ("'a' /*b*/ `c``d` -- end\r\n\"e\" #tail", "/* 'x' --\x01 \"y\"",
                      "'\\' AS x, '/* /*' FROM `t`", "--\xa0'quoted'\n'after'", "'''")
        for old, new in ((_OLD_TOKEN, live.TOKEN),
                         (_OLD_TOKEN_NO_BACKSLASH, live.TOKEN_NO_BACKSLASH),
                         (_OLD_COLLECTOR_TOKEN, collectors._TOKENS)):
            for sql in statements:
                for start in (-1, 0, 1, len(sql) // 2, len(sql), len(sql) + 1):
                    for end in (-1, 0, len(sql) // 2, len(sql), len(sql) + 1):
                        with self.subTest(sql=sql, pattern=old.pattern, start=start, end=end):
                            self.assertEqual(self._matches(new, sql, start, end),
                                             self._matches(old, sql, start, end))
                for count in (-1, 0, 1, 3):
                    for replacement in (' ', r'[\g<0>]', self._mask):
                        with self.subTest(sql=sql, pattern=old.pattern, count=count,
                                          replacement=replacement):
                            self.assertEqual(new.sub(replacement, sql, count=count),
                                             old.sub(replacement, sql, count=count))

    def test_interleaved_iterators_and_nested_substitutions_keep_local_state(self):
        statements = ("/* 'one' `two` 'three'", "' /* done */ `safe` /* again */")
        for old, new in ((_OLD_TOKEN, live.TOKEN),
                         (_OLD_TOKEN_NO_BACKSLASH, live.TOKEN_NO_BACKSLASH),
                         (_OLD_COLLECTOR_TOKEN, collectors._TOKENS)):
            with self.subTest(pattern=old.pattern):
                iterators = [new.finditer(sql) for sql in statements]
                actual = [[], []]
                # The first iterator has a dead /* opener, the second a
                # dead quote. Neither may suppress the other's later tokens.
                for index in (0, 1, 0, 1, 0, 1):
                    match = next(iterators[index])
                    actual[index].append((match.span(), match.group(0)))
                self.assertEqual(actual, [self._matches(old, sql) for sql in statements])
                for iterator in iterators:
                    with self.assertRaises(StopIteration):
                        next(iterator)

                nested = "' `nested` /* unfinished"
                outer = "'first' /* comment */ 'last' # end"

                def replacement(match):
                    # A callback can re-enter this same scanner and mark
                    # opener kinds dead while the outer iterator is paused.
                    self.assertEqual(new.sub(' ', nested), old.sub(' ', nested))
                    return match.group(0).upper()

                self.assertEqual(new.sub(replacement, outer),
                                 old.sub(lambda match: match.group(0).upper(), outer))

    def test_refusal_reasons_and_read_projections_match_old_scanners(self):
        statements = [
            "SELECT 1", "SELECT 'it''s', `a``b`, \"c\" FROM `t`", "SELECT SLEEP(1)",
            "SELECT 1 --\x01" + "/* " * 31,
            "SELECT '\\' AS a, '" + "/* " * 31 + "' FROM dual",
            "SELECT 1 " + "/* " * 31, "SELECT " + '\\"' * 31,
            "SELECT 1 --\xa0'not a comment'", "SELECT 'x\\'; DROP TABLE t; -- '",
            "SELECT 'unterminated", "SELECT `unterminated", "SELECT 1 /*!50000 ; DROP TABLE t */",
            "SELECT 1; SELECT 2", "SELECT /* 'comment' */ 1 # 'tail'",
            "UPDATE t SET v='where' WHERE id=1", "DELETE FROM t WHERE id=1",
            "INSERT INTO t SELECT id FROM source", "EXPLAIN FORMAT=JSON SELECT 1",
        ]
        for quote in ("'", '"', '`'):
            statements.extend('SELECT ' + quote * count + ' FROM t' for count in range(1, 10))
        for sql in statements:
            current = (live._select_problem(sql), analysis_query.prepare(sql))
            # Only substitute the historical token patterns. Classification,
            # review policies and SQL safety checks still execute normally.
            with patch.object(live, 'TOKEN', _OLD_TOKEN), \
                    patch.object(live, 'TOKEN_NO_BACKSLASH', _OLD_TOKEN_NO_BACKSLASH), \
                    patch.object(analysis_query, 'TOKEN', _OLD_TOKEN), \
                    patch.object(analysis_query, 'TOKEN_NO_BACKSLASH', _OLD_TOKEN_NO_BACKSLASH):
                old = (live._select_problem(sql), analysis_query.prepare(sql))
            with self.subTest(sql=sql):
                self.assertEqual(current, old)


def payload(**extra):
    value = {'connection': {'host': 'localhost', 'password': 'private-secret'},
             'query': 'SELECT * FROM test.joinit WHERE i > :minimum',
             'parameters': {'minimum': 50}, 'mode': 'analyze'}
    value.update(extra)
    return value


def captured(marker, raw=PLAN, statistics=True, trace=False):
    values = [('connection', '42'), ('before', 'Handler_read_next\t10\nSort_rows\t2'),
              ('plan', raw), ('after', 'Handler_read_next\t18\nSort_rows\t5\nNew_counter\t9'),
              ('statistics', json.dumps({'rows_examined': 8, 'rows_sent': 3}) if statistics else '')]
    if trace:
        values.append(('trace', '{\n "steps": [{"condition": "tab\\tvalue"}]\n}\t12\t0'))
    values.append(('done', ''))
    return ''.join(marker + ':' + key + '\n' + value + '\n' for key, value in values)


class TestQueryValidation(unittest.TestCase):
    def test_defaults_tls_and_credentials(self):
        options = connection_options({'port': '3307', 'password': 'new\nline',
                                      'ssl_mode': 'VERIFY_IDENTITY', 'ssl_ca': '/tmp/ca.pem'})
        self.assertEqual(options['host'], '127.0.0.1')
        self.assertEqual(options['port'], 3307)
        self.assertEqual(options['password'], 'new\nline')
        self.assertEqual(options['ssl_mode'], 'VERIFY_IDENTITY')
        self.assertNotIn('binary', connection_options({'binary': '/tmp/evil'}))
        for value in (None, [], {'port': 0}, {'port': 65536}, {'port': -1}, {'port': 'bad'},
                      {'port': True}, {'port': 3306.5}, {'port': float('inf')},
                      {'host': 'a\nuser=b'}, {'user': 123}, {'database': 'a\0b'},
                      {'ssl_mode': 'invalid'}, {'host': 'x' * 4097}):
            with self.subTest(value=value), self.assertRaises((ValueError, TypeError)):
                connection_options(value)

    def test_pasted_spaces_around_host_and_paths_are_dropped(self):
        # A pasted address often brings a space along, and the client then
        # fails with "Unknown MySQL server host '10.0.0.5 '" (error 2005).
        for host, clean in (('10.0.0.5 ', '10.0.0.5'), (' db.example.com', 'db.example.com'),
                            ('\tlocalhost ', 'localhost'), ('﻿db1.internal.​', 'db1.internal.'),
                            ('::1 ', '::1'), ('DB.Example.COM', 'DB.Example.COM')):
            with self.subTest(host=host):
                self.assertEqual(connection_options({'host': host})['host'], clean)
        self.assertEqual(connection_options({'host': '  '})['host'], '127.0.0.1')
        options = connection_options({'host': 'db', 'ssl_ca': ' /tmp/ca file.pem ', 'database': ' shop  ',
                                      'user': ' app ', 'password': ' secret '})
        self.assertEqual(options['ssl_ca'], '/tmp/ca file.pem')
        # A database name cannot end with a space, but may start with one.
        self.assertEqual(options['database'], ' shop')
        # User names and passwords are sent exactly as typed.
        self.assertEqual((options['user'], options['password']), (' app ', ' secret '))
        self.assertNotIn('database', connection_options({'database': '   '}))
        for host in ('10.0.0 .5', 'db example.com', 'db x', 'db​x'):
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, 'space'):
                connection_options({'host': host})
        # An IPv6 address loses the brackets a URL puts around it; a port or a
        # URL typed into Host is refused with what to do instead.
        self.assertEqual(connection_options({'host': '[::1]'})['host'], '::1')
        self.assertEqual(connection_options({'host': ' [fe80::1%en0] '})['host'], 'fe80::1%en0')
        self.assertEqual(connection_options({'host': 'fe80::1'})['host'], 'fe80::1')
        for host in ('10.0.0.5:3307', '[::1]:3306', '[fe80::1%en0]:3307'):
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, 'Port field'):
                connection_options({'host': host})
        for host in ('mysql://db.example.com/shop', 'db.example.com/shop'):
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, 'not a URL'):
                connection_options({'host': host})

    def test_connection_identity_ignores_pasted_spaces(self):
        # binding.ts connectionKey trims the same way, so a key built from the
        # text on screen matches the one the server builds from the request.
        plain = dbops.connection_identity({'host': '10.0.0.5', 'port': 3306, 'user': 'app', 'ssl_ca': '/ca.pem'})
        pasted = dbops.connection_identity({'host': ' 10.0.0.5 ', 'port': 3306, 'user': 'app', 'ssl_ca': '/ca.pem '})
        self.assertEqual(plain, pasted)
        self.assertNotEqual(plain, dbops.connection_identity({'host': '10.0.0.5', 'port': 3306, 'user': 'app '}))

    def test_named_parameters_are_typed_and_never_sql_fragments(self):
        sql = bind_query('SELECT :text, :n, :f, :yes, :no, :nil',
                         {'text': "a'; DROP TABLE users; -- ☃", 'n': 42, 'f': 1.5,
                          'yes': True, 'no': False, 'nil': None})
        self.assertIn("CONVERT(X'", sql)
        self.assertNotIn('DROP', sql)
        self.assertTrue(sql.endswith(', 42, 1.5, 1, 0, NULL'))
        for parameters in ({}, {'x': []}, {'x': {}}, {'x': float('nan')}, {'x': float('inf')}, {'x': 10 ** 400}):
            with self.subTest(parameters=parameters), self.assertRaises(ValueError):
                bind_query('SELECT :x', parameters)
        for parameters in ([], False, 0, 'text'):
            with self.subTest(parameters=parameters), self.assertRaises(ValueError):
                bind_query('SELECT 1', parameters)

    def test_quotes_identifiers_and_comments_are_not_parameterized(self):
        query = "SELECT ':missing', \"a;:missing\", `:missing`, :x /* :missing */ -- :missing\n# :missing\n"
        result = bind_query(query, {'x': 4})
        self.assertIn('`:missing`, 4', result)
        self.assertIn("':missing'", result)
        self.assertIn('/* :missing */', result)
        self.assertEqual(bind_query('WITH c AS (SELECT 1 n) SELECT n FROM c;'),
                         'WITH c AS (SELECT 1 n) SELECT n FROM c')

    def test_rejects_multiple_statements_and_write_capabilities(self):
        queries = ('DELETE FROM t', 'SELECT 1; SELECT 2', 'SELECT * FROM t FOR UPDATE',
                   "SELECT 1 INTO OUTFILE '/tmp/out'", 'WITH c AS (SELECT 1) DELETE FROM t',
                   'SELECT 1 /*! INTO OUTFILE "/tmp/out" */',
                   'SELECT 1 /*M! INTO OUTFILE "/tmp/out" */',
                   'SELECT @x := 1', 'SELECT 1\n\\! touch /tmp/out',
                   'SELECT 1\nDELIMITER $$\nSELECT 2', 'SELECT 1\x00')
        for query in queries:
            with self.subTest(query=query), self.assertRaises(ValueError):
                bind_query(query)

    def test_capture_rejects_function_side_effects_before_connecting(self):
        from myflames.live import capture_problem
        for query in (
                'SELECT group_replication_switch_to_multi_primary_mode()',
                'SELECT asynchronous_connection_failover_reset()',
                'SELECT unknown_function()', 'SELECT app.COUNT(1)',
                'SELECT `app`.`mutate_rows`()', 'SELECT "mutate_rows"()',
                'SELECT COALESCE(mutate_rows(),0)',
                'WITH c AS (SELECT mutate_rows()) SELECT * FROM c',
                'SELECT NEXTVAL(s)', 'SELECT SETVAL(s,42)', 'SELECT NEXT VALUE FOR s',
                'SELECT s.NEXTVAL', 'SELECT "s"."NEXTVAL"',
                "SELECT GET_LOCK('n',0)", "SELECT RELEASE_LOCK('n')", 'SELECT RELEASE_ALL_LOCKS()',
                'SELECT LAST_INSERT_ID(42)', 'SELECT COUNT /* comment */ (1)'):
            with self.subTest(query=query):
                self.assertIsNotNone(capture_problem(query))
                with self.assertRaises(ValueError):
                    bind_query(query)
                with patch('myflames.live.MySQLConnection') as connection:
                    with self.assertRaises(ValueError):
                        LiveJob(payload(query=query))
                    connection.assert_not_called()

    def test_capture_common_native_readers_and_ctes(self):
        from myflames.live import capture_problem
        for query in (
                'SELECT COUNT(*), COALESCE(SUM(x),0) FROM t',
                "SELECT JSON_EXTRACT(doc,'$.n'), ABS(n), DATE_FORMAT(NOW(),'%Y') FROM t",
                'WITH c(n) AS (SELECT 1) SELECT * FROM c WHERE n IN (1,2)',
                'WITH `c`(`n`) AS (SELECT 1) SELECT * FROM `c`',
                'SELECT CAST(n AS DECIMAL(10,2)) FROM t',
                "SELECT 'mutate_rows()', `mutate_rows` FROM t"):
            with self.subTest(query=query):
                self.assertIsNone(capture_problem(query))
                self.assertEqual(bind_query(query), query)
        # Window and hash names are native only with established engine and
        # version facts (dbops._native_read_functions): without facts the
        # intersection over all supported versions excludes them.
        for query in ('SELECT ROW_NUMBER() OVER (ORDER BY id) FROM t', "SELECT MD5('a')"):
            with self.subTest(query=query):
                self.assertIsNone(capture_problem(query, engine='mysql', server_version='8.4.0'))
                self.assertEqual(bind_query(query, engine='mysql', server_version='8.4.0'), query)
                self.assertIsNotNone(capture_problem(query))

    def test_backslash_quote_cannot_split_statements_under_no_backslash_escapes(self):
        """With sql_mode NO_BACKSLASH_ESCAPES the mysql client reads '\\' as a
        whole string, so the text below is five statements to it; with
        backslash escapes it is one. Text that the two readings split
        differently is refused before anything runs."""
        from myflames.live import capture_problem
        for query in ("SELECT '\\'; COMMIT; SET SESSION TRANSACTION READ WRITE; DROP TABLE victim; SELECT 'x'",
                      'SELECT "\\"; COMMIT; DROP TABLE victim; SELECT "x"',
                      "SELECT 'it\\'s'", "SELECT 'a\\''"):
            with self.subTest(query=query):
                problem = capture_problem(query)
                self.assertIn('NO_BACKSLASH_ESCAPES', problem)
                self.assertIn("doubling it ('it''s')", problem)
                with self.assertRaisesRegex(ValueError, 'NO_BACKSLASH_ESCAPES'):
                    bind_query(query)

    def test_escapes_that_mean_the_same_under_both_readings_are_accepted(self):
        from myflames.live import capture_problem
        for query in ("SELECT 'it''s'", 'SELECT "say ""hi"""', "SELECT 'a\\nb', 'C:\\\\dir'",
                      "SELECT * FROM t WHERE a = '\\\\'", "SELECT `odd``name` FROM t"):
            with self.subTest(query=query):
                self.assertIsNone(capture_problem(query))
                self.assertEqual(bind_query(query), query)

    def test_dash_comments_need_client_white_space(self):
        """The client reads "--" as a comment only before ASCII white space
        (my_isspace); Python's \\s also matches \\x1c-\\x1f and \\xa0. Before
        such a character the client sees code and splits at the ';', so the
        DROP TABLE below would run as its own statement. Before a control
        character the server sees a comment and the client code: refused."""
        from myflames.live import TOKEN, TOKEN_NO_BACKSLASH, capture_problem
        for dash in ('\x1c', '\x1d', '\x1e', '\x1f', '\x01', '\x7f'):
            query = 'SELECT 1 --%s; DROP TABLE victim' % dash
            with self.subTest(dash=repr(dash)):
                self.assertIn('space after the dashes', capture_problem(query))
                with self.assertRaises(ValueError):
                    bind_query(query)
                for token in (TOKEN, TOKEN_NO_BACKSLASH):
                    self.assertFalse(any(m.group().startswith('--') for m in token.finditer(query)))
        for query in ('SELECT 1 --\xa0; DROP TABLE victim', 'SELECT 1 --\u2028; DROP TABLE victim'):
            with self.subTest(query=repr(query)):
                self.assertIn('one SELECT', capture_problem(query))
        for space in (' ', '\t', '\n', '\r', '\f', '\v'):
            query = 'SELECT 1 --%sx\nFROM dual' % space
            with self.subTest(space=repr(space)):
                self.assertIsNone(capture_problem(query))
        self.assertIsNone(capture_problem('SELECT 1 --'))
        self.assertIsNone(capture_problem('SELECT 1--1'))

    def test_unclosed_strings_and_comments_are_refused(self):
        for query in ("SELECT 'abc", 'SELECT "abc', 'SELECT `abc', 'SELECT 1 /* open'):
            with self.subTest(query=query), self.assertRaisesRegex(ValueError, 'Close every'):
                bind_query(query)

    def test_query_and_job_limits(self):
        for query in (None, '', ' ', 'SELECT ' + 'x' * 200000):
            with self.subTest(query=str(query)[:30]), self.assertRaises(ValueError):
                bind_query(query)
        for extra in ({'repeat': 0}, {'repeat': 11}, {'repeat': 1.5}, {'repeat': True},
                      {'timeout': 0}, {'timeout': 301}, {'timeout': 1.2}, {'mode': 'execute'}):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                LiveJob(payload(**extra))
        self.assertEqual(LiveJob(payload(mode='explain', repeat=10)).repeat, 1)


class TestCaptureProtocol(unittest.TestCase):
    def setUp(self):
        self.connection_patch = patch('myflames.live.MySQLConnection')
        self.connection_type = self.connection_patch.start()
        self.addCleanup(self.connection_patch.stop)
        self.conn = self.connection_type.return_value.__enter__.return_value
        self.conn.server_version.return_value = '9.7.0'
        self.conn.is_mariadb.return_value = False
        for name in ('collect_schema', 'collect_stats', 'collect_session_variables'):
            patcher = patch('myflames.live.' + name, return_value={'collected': name})
            patcher.start()
            self.addCleanup(patcher.stop)

    def _script(self, code, marker='mk', sql='SELECT 1;', timeout=None):
        import sys
        job = LiveJob(payload())
        if timeout is not None:
            job.timeout = timeout
        conn = MagicMock()
        conn._build_argv.return_value = [sys.executable, '-c', code, 'x', 'y']
        procs = []
        real = __import__('subprocess').Popen
        def spawn(*args, **kwargs):
            procs.append(real(*args, **kwargs))
            return procs[-1]
        with patch('myflames.live.subprocess.Popen', side_effect=spawn):
            try:
                return job, procs, job._run_script_isolated(conn, sql, marker, dict(os.environ), None)
            except ConnectorError as exc:
                return job, procs, exc

    def test_empty_output_error_uses_capture_engine_and_mode(self):
        import sys
        job = LiveJob(payload(mode='analyze'))
        job._capture_version, job._capture_maria = '11.8.10-MariaDB', True
        conn = MagicMock()
        conn._build_argv.return_value = [sys.executable, '-c',
            "import sys; sys.stderr.write('ERROR 7501 (HY000): [DuckDB] Parser Error'); sys.exit(1)", 'x', 'y']
        with self.assertRaises(ConnectorError) as caught:
            job._run_script_isolated(conn, 'SELECT 1;', 'mk', dict(os.environ), None)
        self.assertIn('MySQL client failed:', str(caught.exception))
        self.assertNotIn('AliSQL sends', str(caught.exception))

    def test_script_output_over_the_byte_limit_is_refused_and_reaped(self):
        flood = "import sys\nwhile True: sys.stdout.buffer.write(b'x' * 4096)"
        with patch('myflames.live.MAX_STDOUT_BYTES', 100000):
            job, procs, result = self._script(flood)
        self.assertIsInstance(result, ConnectorError)
        self.assertIn('stdout response exceeds the 100000-byte limit', str(result))
        self.assertIsNotNone(procs[0].poll())
        noisy = "import sys\nwhile True: sys.stderr.write('e' * 4096)"
        with patch('myflames.live.MAX_STDERR_BYTES', 100000):
            job, procs, result = self._script(noisy)
        self.assertIn('stderr response exceeds', str(result))
        self.assertIsNotNone(procs[0].poll())

    def test_script_normal_output_still_works(self):
        code = ("import sys\nsys.stdin.read()\nprint('mk:connection'); print(42); print('plan')\n"
                "sys.stderr.write('warn')")
        job, procs, result = self._script(code, 'mk')
        self.assertEqual(result, ('mk:connection\n42\nplan\n', 'warn'))
        self.assertIsNone(job.process)

    @unittest.skipIf(os.name == 'nt', 'POSIX SIGTERM/SIGKILL behavior')
    def test_timeout_reaps_a_client_that_ignores_sigterm(self):
        code = ("import signal, sys, time\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                "print('mk:connection', flush=True); print(42, flush=True)\n"
                "time.sleep(5)\n")
        started = time.monotonic()
        job, procs, result = self._script(code, timeout=1)
        self.assertLess(time.monotonic() - started, 3)
        self.assertIsInstance(result, ConnectorError)
        self.assertIn('time limit', str(result))
        self.assertEqual(procs[0].returncode, -signal.SIGKILL)
        # Unbuffered stdout still supplies the target before cancellation.
        self.conn.run.assert_called_once_with('KILL QUERY 42', timeout=5)
        self.assertIsNone(job.process)
        self.assertIsNone(job.connection_id)
        self.assertFalse(job._cancel_thread.is_alive())

    def test_large_stdin_cannot_hold_the_calling_thread_past_its_deadline(self):
        # The child never reads stdin. The 256 KiB script fills any normal
        # pipe buffer, so writing it on the caller would defeat the timeout.
        code = 'import time\ntime.sleep(5)\n'
        started = time.monotonic()
        job, procs, result = self._script(code, sql='x' * (256 * 1024), timeout=0.3)
        self.assertLess(time.monotonic() - started, 2)
        self.assertIsInstance(result, ConnectorError)
        self.assertIn('time limit', str(result))
        self.assertIsNotNone(procs[0].poll())
        self.assertIsNone(job.process)

    def test_large_script_is_delivered_completely(self):
        code = "import sys\nprint(len(sys.stdin.buffer.read()))\n"
        job, procs, result = self._script(code, sql='x' * (256 * 1024), timeout=2)
        self.assertEqual(result, ('262144\n', ''))
        self.assertEqual(procs[0].returncode, 0)
        self.assertIsNone(job.process)

    def test_slow_kill_control_connection_cannot_extend_the_local_deadline(self):
        entered, release = threading.Event(), threading.Event()

        def slow_control(sql, timeout=None):
            entered.set()
            release.wait(5)

        self.conn.run.side_effect = slow_control
        code = ("import time\nprint('mk:connection', flush=True); print(42, flush=True)\n"
                "time.sleep(5)\n")
        job = None
        try:
            started = time.monotonic()
            job, procs, result = self._script(code, timeout=0.3)
            self.assertLess(time.monotonic() - started, 2)
            self.assertTrue(entered.is_set())
            self.assertIsInstance(result, ConnectorError)
            self.assertIsNotNone(procs[0].poll())
            self.assertIsNone(job.process)
            self.conn.run.assert_called_once_with('KILL QUERY 42', timeout=5)
        finally:
            release.set()
            if job is not None and job._cancel_thread is not None:
                job._cancel_thread.join(timeout=1)
        self.assertFalse(job._cancel_thread.is_alive())

    @unittest.skipIf(os.name == 'nt', 'POSIX SIGTERM/SIGKILL behavior')
    def test_manager_close_reaps_an_active_client_and_joins_its_worker(self):
        import sys
        manager = LiveJobs()
        code = ("import signal, time\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                "print('mk:connection', flush=True); print(42, flush=True)\n"
                "time.sleep(5)\n")
        conn = MagicMock()
        conn._build_argv.return_value = [sys.executable, '-c', code, 'x', 'y']
        procs, errors = [], []
        real = __import__('subprocess').Popen

        def spawn(*args, **kwargs):
            procs.append(real(*args, **kwargs))
            return procs[-1]

        def capture(job):
            job.state = 'running'
            try:
                job._run_script_isolated(conn, 'SELECT 1;', 'mk', dict(os.environ), None)
            except ConnectorError as exc:
                errors.append(str(exc))
                job.state = 'cancelled'

        worker = None
        try:
            with patch.object(LiveJob, 'run', capture), \
                    patch('myflames.live.subprocess.Popen', side_effect=spawn):
                result = manager.start(payload())
                job = manager.jobs[result['id']]
                worker = manager.threads[result['id']]
                deadline = time.monotonic() + 2
                while job.connection_id is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(job.connection_id, 42)
                started = time.monotonic()
                manager.close()
                self.assertLess(time.monotonic() - started, 2)
            self.assertFalse(worker.is_alive())
            self.assertFalse(job._cancel_thread.is_alive())
            self.assertEqual(procs[0].returncode, -signal.SIGKILL)
            self.assertTrue(errors)
            self.conn.run.assert_called_once_with('KILL QUERY 42', timeout=5)
        finally:
            for proc in procs:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=1)
            if worker is not None:
                worker.join(timeout=1)

    def test_sections_keep_multiline_raw_json_and_status_deltas(self):
        sections = _sections(captured('marker'), 'marker')
        self.assertEqual(json.loads(sections['plan']), json.loads(PLAN))
        self.assertEqual(_status('Rows\t3\nnon-numeric\tbad\nnoise'), {'Rows': 3})
        job = LiveJob(payload(trace=True, repeat=3))
        scripts = []
        def run(conn, script, marker):
            self.assertIs(conn, self.conn)
            scripts.append(script)
            return captured(marker, trace=True), ''
        with patch.object(job, '_run_script', side_effect=run):
            job.run()
        self.assertEqual(job.state, 'complete', job.error)
        self.assertEqual(job.progress, 3)
        self.assertEqual(len(scripts), 3)
        for script in scripts:
            self.assertIn('START TRANSACTION READ ONLY;', script)
            self.assertIn('EXPLAIN ANALYZE FORMAT=JSON SELECT', script)
            self.assertIn('SET SESSION explain_json_format_version=2;', script)
            self.assertIn('performance_schema.events_statements_history', script)
            self.assertIn('CONNECTION_ID()', script)
            self.assertIn('ROLLBACK;', script)
            self.assertNotIn('private-secret', script)
            statement = script.index('EXPLAIN ANALYZE FORMAT=JSON SELECT')
            disabled = script.index("/*myflames:capture*/ SET SESSION optimizer_trace='enabled=off';", statement)
            next_marker = script.index("SELECT '__myflames_", statement)
            self.assertLess(disabled, next_marker)
            self.assertEqual(script[statement:disabled].splitlines()[-1], ';')
        result = job.result
        self.assertEqual(result['runs'][0]['session_status_delta'], {'Handler_read_next': 8, 'Sort_rows': 3})
        self.assertEqual(result['runs'][0]['statistics']['rows_examined'], 8)
        self.assertEqual(result['trace']['missing_bytes'], 12)
        self.assertEqual(result['trace']['data']['steps'][0]['condition'], 'tab\tvalue')
        self.assertEqual(result['measurements']['median_ms'], parse_explain(PLAN)['total_time'])
        self.assertEqual(result['measurements']['stdev_ms'], 0)
        self.assertNotIn('private-secret', json.dumps(job.snapshot()))
        self.assertNotIn('password', job.options)

    def test_safety_statements_precede_the_query_and_json_version_needs_8_3(self):
        """Every statement before the query must succeed on a supported
        server, because the client now stops at the first error: the
        explain_json_format_version SET (added in MySQL 8.3.0) is sent only
        where it exists."""
        for version, expected in (('8.3.0', True), ('8.4.6-log', True), ('9.7.0', True)):
            self.conn.server_version.return_value = version
            job = LiveJob(payload())
            scripts = []
            def run(conn, script, marker):
                scripts.append(script)
                return captured(marker), ''
            with self.subTest(version=version), patch.object(job, '_run_script', side_effect=run):
                job.run()
                self.assertEqual(job.state, 'complete', job.error)
                script = scripts[0]
                self.assertEqual('explain_json_format_version' in script, expected)
                query = script.index('EXPLAIN ANALYZE FORMAT=JSON SELECT')
                self.assertLess(script.index('SET SESSION TRANSACTION READ ONLY;'), query)
                self.assertLess(script.index('START TRANSACTION READ ONLY;'), query)

    def test_missing_optional_statistics_and_trace_are_warnings(self):
        job = LiveJob(payload(trace=True))
        with patch.object(job, '_run_script', side_effect=lambda c, s, m: (captured(m, statistics=False), '')):
            job.run()
        self.assertEqual(job.state, 'complete', job.error)
        self.assertIsNone(job.result['runs'][0]['statistics'])
        self.assertIsNone(job.result['trace'])
        self.assertEqual(len(job.result['warnings']), 2)

    def test_diagnostic_warnings_do_not_expose_connection_password(self):
        job = LiveJob(payload())
        with patch.object(job, '_run_script', side_effect=lambda c, s, m: (captured(m), 'warning private-secret')):
            job.run()
        self.assertEqual(job.state, 'complete', job.error)
        self.assertNotIn('private-secret', json.dumps(job.snapshot()))

    def test_metadata_permission_error_does_not_discard_plan(self):
        job = LiveJob(payload())
        with patch.object(job, '_run_script', side_effect=lambda c, s, m: (captured(m), '')), \
                patch('myflames.live.collect_schema', side_effect=ConnectorError('Access denied')):
            job.run()
        self.assertEqual(job.state, 'complete', job.error)
        self.assertNotIn('schema', job.result)
        self.assertIn('table_stats', job.result)
        self.assertTrue(any('schema' in warning for warning in job.result['warnings']))

    def test_explain_has_no_fabricated_measurements(self):
        job = LiveJob(payload(mode='explain'))
        with patch.object(job, '_run_script', side_effect=lambda c, s, m: (captured(m), '')):
            job.run()
        self.assertEqual(job.state, 'complete', job.error)
        self.assertIsNone(job.result['runs'][0]['total_time_ms'])
        self.assertIsNone(job.result['measurements']['median_ms'])
        self.assertEqual(job.result['measurements']['count'], 0)

    def test_mariadb_uses_its_analyze_syntax(self):
        self.conn.is_mariadb.return_value = True
        job = LiveJob(payload())
        scripts = []
        def run(conn, script, marker):
            scripts.append(script)
            return captured(marker, MARIA), ''
        with patch.object(job, '_run_script', side_effect=run):
            job.run()
        self.assertEqual(job.state, 'complete', job.error)
        self.assertEqual(job.result['engine'], 'mariadb')
        self.assertIn(' ANALYZE FORMAT=JSON SELECT', scripts[0])
        self.assertNotIn('EXPLAIN ANALYZE', scripts[0])
        self.assertNotIn('explain_json_format_version', scripts[0])

    def test_invalid_plan_fails_and_error_redacts_password(self):
        job = LiveJob(payload())
        with patch.object(job, '_run_script', side_effect=lambda c, s, m: (captured(m, '{}'), 'denied private-secret')):
            job.run()
        self.assertEqual(job.state, 'failed')
        self.assertNotIn('private-secret', job.error)
        self.assertIn('[redacted]', job.error)
        self.assertIsNone(job.result)

    def test_analyze_json_on_old_mysql_gets_a_version_message(self):
        # MySQL 8.0 answers ERROR 1235 for EXPLAIN ANALYZE FORMAT=JSON: refused before sending.
        self.conn.server_version.return_value = '8.0.46'
        job = LiveJob(payload())
        with patch.object(job, '_run_script') as run:
            job.run()
        run.assert_not_called()
        self.assertEqual(job.state, 'failed')
        self.assertEqual(job.error, 'Run analysis needs EXPLAIN ANALYZE FORMAT=JSON, which MySQL has from 8.3 (8.4 LTS '
                                    'and later), and this server is MySQL 8.0.46; nothing was sent, so use Explain for '
                                    'the estimated plan.')

    def test_error_positions_from_the_wrapped_script_are_dropped(self):
        job = LiveJob(payload(mode='explain'))
        err = "ERROR 1146 (42S02) at line 8: Table 'testdb.nosuch' doesn't exist"
        with patch.object(job, '_run_script', side_effect=lambda c, s, m: ('', err)):
            job.run()
        self.assertNotIn('line 8', job.error)
        self.assertIn("ERROR 1146 (42S02): Table 'testdb.nosuch' doesn't exist", job.error)

    def test_capture_warns_below_the_supported_floor(self):
        for version, maria, expected in (('5.6.51', False, 'supports MySQL 5.7 or later'), ('5.7.44', False, None), ('8.0.46', False, None),
                                         ('10.6.28-MariaDB', True, 'supports MariaDB 10.11 or later'),
                                         ('11.8.2-MariaDB', True, None), ('9.7.0', False, None)):
            self.conn.server_version.return_value = version
            self.conn.is_mariadb.return_value = maria
            job = LiveJob(payload(mode='explain'))
            with self.subTest(version=version), patch.object(job, '_run_script', side_effect=lambda c, s, m: (captured(m), '')):
                job.run()
                notes = [w for w in job.result['warnings'] if 'myflames supports' in w]
                self.assertEqual(bool(notes), expected is not None)
                if expected:
                    self.assertIn(expected, notes[0])

    def test_cancel_before_running_never_launches_query(self):
        job = LiveJob(payload())
        job.cancel()
        with patch.object(job, '_run_script') as run:
            job.run()
        run.assert_not_called()
        self.assertEqual(job.state, 'cancelled')
        self.assertNotIn('password', job.options)

    def test_cancel_during_invocation_setup_never_launches_client_or_sends_sql(self):
        job = LiveJob(payload())
        self.conn._build_argv.return_value = ['mysql', '-e', '']
        self.conn._invocation_defaults.return_value.__enter__.side_effect = job.cancelled.set
        proc = MagicMock()
        proc.stdin.write.side_effect = len
        proc.stdout = io.BytesIO()
        proc.stderr = io.BytesIO()
        proc.poll.return_value = proc.returncode = 0
        with patch('myflames.live.subprocess.Popen', return_value=proc) as popen, \
                patch('myflames.live.threading.Thread', self._InlineThread), \
                patch('myflames.live.threading.Timer'):
            with self.assertRaisesRegex(ConnectorError, 'Capture cancelled or its time limit was reached'):
                job._run_script(self.conn, 'SELECT 1;', 'marker')
        popen.assert_not_called()
        proc.stdin.write.assert_not_called()
        self.assertIsNone(job.process)
        self.conn._invocation_defaults.return_value.__exit__.assert_called_once()

    def test_cleanup_leaves_each_live_pipe_worker_owning_its_stream(self):
        # Simulate one worker still blocked after its bounded join. No actual
        # thread or subprocess can outlive the test, and finished workers'
        # streams still need closing by the caller.
        for blocked_name in ('stdin', 'stdout', 'stderr'):
            with self.subTest(blocked=blocked_name):
                job = LiveJob(payload())
                self.conn._build_argv.return_value = ['mysql', '-e', '']
                proc = MagicMock()
                proc.poll.return_value = proc.returncode = 0
                blocked = getattr(proc, blocked_name)
                workers = []

                class PipeWorker:
                    def __init__(self, target, args=(), daemon=None):
                        self.pipe = args[0] if args else proc.stdin
                        self.started = False
                        self.join = MagicMock()
                        workers.append(self)

                    def start(self):
                        self.started = True

                    def is_alive(self):
                        return self.started and self.pipe is blocked

                timer = MagicMock()
                timer.start.side_effect = job.cancelled.set
                with patch('myflames.live.subprocess.Popen', return_value=proc), \
                        patch('myflames.live.threading.Thread', PipeWorker), \
                        patch('myflames.live.threading.Timer', return_value=timer):
                    with self.assertRaisesRegex(ConnectorError, 'cancelled|time limit'):
                        job._run_script(self.conn, 'SELECT 1;', 'marker')
                self.assertEqual(len(workers), 3)
                for worker in workers:
                    worker.join.assert_called_once()
                    if worker.pipe is blocked:
                        worker.pipe.close.assert_not_called()
                    else:
                        worker.pipe.close.assert_called_once_with()
                self.assertIsNone(job.process)
                timer.cancel.assert_called_once_with()

    def test_cancel_targets_only_owned_connection_and_process(self):
        job = LiveJob(payload())
        job.connection_id = 42
        job.process = MagicMock()
        job.process.poll.return_value = None
        job.cancel()
        self.conn.run.assert_called_once_with('KILL QUERY 42', timeout=5)
        job.process.terminate.assert_called_once_with()
        self.assertTrue(job.cancelled.is_set())

    def test_raw_stdin_capture_uses_binary_mode_and_timer_cleanup(self):
        job = LiveJob(payload())
        self.conn._build_argv.return_value = ['mysql', '--raw', '--binary-mode', '-e', '']
        proc = MagicMock()
        proc.stdin = MagicMock()
        proc.stdin.write.side_effect = len
        proc.stdout = io.BytesIO(captured('marker').encode())
        proc.stderr = io.BytesIO()
        proc.poll.return_value = 0
        proc.returncode = 0
        proc.wait.return_value = 0
        with patch('myflames.live.subprocess.Popen', return_value=proc) as popen, \
                patch('myflames.live.threading.Timer') as timer:
            output, diagnostics = job._run_script(self.conn, 'SELECT 1;', 'marker')
        self.assertIn(PLAN.strip(), output)
        self.assertEqual(diagnostics, '')
        self.assertNotIn('-e', popen.call_args[0][0])
        self.assertIn('--binary-mode', popen.call_args[0][0])
        flags = self.conn._build_argv.call_args[0][1]
        self.assertIn('--comments', flags)
        # Without --force the client stops at a failed SET SESSION TRANSACTION
        # READ ONLY / START TRANSACTION READ ONLY instead of running the query.
        self.assertNotIn('--force', flags)
        self.assertNotIn('-f', flags)
        self.assertNotIn('private-secret', str(popen.call_args))
        proc.stdin.write.assert_called_once_with(b'SELECT 1;')
        timer.assert_called_once_with(job.timeout, job.cancel)
        timer.return_value.cancel.assert_called_once_with()
        self.assertIsNone(job.process)
        self.assertIsNone(job.connection_id)

    def test_capture_isolates_client_environment_until_process_exits(self):
        import os
        job = LiveJob(payload())
        self.conn._build_argv.return_value = ['mysql', '-e', '']
        proc = MagicMock()
        proc.stdin.write.side_effect = len
        proc.stdout = io.BytesIO(captured('marker').encode())
        proc.stderr = io.BytesIO()
        proc.poll.return_value = proc.returncode = 0
        homes = []
        def launch(argv, **kwargs):
            env = kwargs['env']
            homes.append(env['HOME'])
            self.assertTrue(os.path.isdir(env['HOME']))
            self.assertEqual(env['USERPROFILE'], env['HOME'])
            self.assertFalse(os.path.exists(env['MYSQL_TEST_LOGIN_FILE']))
            for key in ('MYSQL_PWD', 'MYSQL_UNIX_PORT', 'LIBMYSQL_ENABLE_CLEARTEXT_PLUGIN',
                        'MYFLAMES_VAULT_PASSPHRASE'):
                self.assertNotIn(key, env)
            return proc
        with patch.dict(os.environ, {'MYSQL_PWD': 'ambient', 'MYSQL_UNIX_PORT': '/other.sock',
                                     'LIBMYSQL_ENABLE_CLEARTEXT_PLUGIN': '1',
                                     'MYFLAMES_VAULT_PASSPHRASE': 'vault-secret'}), \
                patch('myflames.live.subprocess.Popen', side_effect=launch), \
                patch('myflames.live.threading.Timer'):
            job._run_script(self.conn, 'SELECT 1;', 'marker')
        self.assertTrue(homes)
        self.assertTrue(all(not os.path.exists(home) for home in homes))

    def _interrupted_client(self, events, marker='marker'):
        """A client that printed its connection ID and is still running when
        Ctrl+C arrives (the stderr read raises KeyboardInterrupt)."""
        self.conn._build_argv.return_value = ['mysql', '-e', '']
        self.conn.run.side_effect = lambda sql, timeout=None: events.append(('server', sql))
        proc = MagicMock()
        proc.stdout = io.BytesIO((marker + ':connection\n42\n').encode())
        proc.stderr.read.side_effect = KeyboardInterrupt
        proc.poll.return_value = None
        proc.terminate.side_effect = lambda: events.append('terminate')
        proc.kill.side_effect = lambda: events.append('kill client')
        return proc

    class _InlineThread:
        """Runs the stdout reader to completion on start(), so the
        connection ID is known before the interrupt, without sleeping."""
        def __init__(self, target, args=(), daemon=None):
            self.target, self.args = target, args
        def start(self):
            self.target(*self.args)
        def join(self, timeout=None):
            pass
        def is_alive(self):
            return False

    def test_ctrl_c_sends_kill_query_before_the_client_is_ended(self):
        job = LiveJob(payload())
        events = []
        proc = self._interrupted_client(events)
        with patch('myflames.live.subprocess.Popen', return_value=proc), \
                patch('myflames.live.threading.Thread', self._InlineThread), \
                patch('myflames.live.threading.Timer'):
            with self.assertRaises(KeyboardInterrupt):
                job._run_script(self.conn, 'SELECT 1;', 'marker')
        self.assertEqual(events[0], ('server', 'KILL QUERY 42'))
        self.assertIn('terminate', events)
        self.assertGreater(events.index('terminate'), 0)
        # The control connection still had the password when KILL was sent.
        self.assertEqual(self.connection_type.call_args[1].get('password'), 'private-secret')
        self.assertTrue(job.cancelled.is_set())
        self.assertIsNone(job.process)
        self.assertIsNone(job.connection_id)

    def test_timeout_cancellation_prevents_partial_success(self):
        job = LiveJob(payload())
        self.conn._build_argv.return_value = ['mysql', '-e', '']
        proc = MagicMock()
        proc.stdin.write.side_effect = len
        proc.stdout = io.BytesIO(captured('marker').encode())
        proc.stderr = io.BytesIO()
        proc.poll.return_value = 0
        timer = MagicMock()
        timer.start.side_effect = job.cancelled.set
        with patch('myflames.live.subprocess.Popen', return_value=proc), \
                patch('myflames.live.threading.Timer', return_value=timer):
            with self.assertRaisesRegex(ConnectorError, 'cancelled|time limit'):
                job._run_script(self.conn, 'SELECT 1;', 'marker')
        timer.cancel.assert_called_once_with()
        self.assertIsNone(job.process)

    def test_client_failure_without_output_surfaces_diagnostic(self):
        job = LiveJob(payload())
        self.conn._build_argv.return_value = ['mysql', '-e', '']
        proc = MagicMock()
        proc.stdin.write.side_effect = len
        proc.stdout = io.BytesIO()
        proc.stderr = io.BytesIO(b'Unknown option: unsupported')
        proc.poll.return_value = 1
        proc.returncode = 1
        with patch('myflames.live.subprocess.Popen', return_value=proc), \
                patch('myflames.live.threading.Timer'):
            with self.assertRaisesRegex(ConnectorError, 'Unknown option'):
                job._run_script(self.conn, 'SELECT 1;', 'marker')
        self.assertIsNone(job.process)


class TestCaptureManager(unittest.TestCase):
    def test_close_has_one_bound_for_stuck_workers_and_refuses_new_jobs(self):
        from myflames import live
        manager = LiveJobs()
        release = threading.Event()
        entered = threading.Event()

        def stuck(job):
            job.state = 'running'
            entered.set()
            release.wait(5)

        worker = None
        try:
            with patch.object(LiveJob, 'run', stuck):
                result = manager.start(payload())
            worker = manager.threads[result['id']]
            self.assertTrue(entered.wait(1))
            started = time.monotonic()
            with patch.object(live, '_CLOSE_SECONDS', 0.1):
                manager.close()
            self.assertLess(time.monotonic() - started, 0.6)
            self.assertTrue(manager.jobs[result['id']].cancelled.is_set())
            self.assertTrue(worker.is_alive())
            with self.assertRaisesRegex(ValueError, 'closed'):
                manager.start(payload())
        finally:
            release.set()
            if worker is not None:
                worker.join(timeout=1)
        self.assertFalse(worker.is_alive())

    def test_repeat_statistics_do_not_treat_missing_as_zero(self):
        result = measurement_summary([{'total_time_ms': n} for n in (1, None, 9, 5)])
        self.assertEqual(result, {'count': 3, 'median_ms': 5, 'min_ms': 1, 'max_ms': 9, 'stdev_ms': 4})
        self.assertEqual(measurement_summary([])['median_ms'], None)
        self.assertEqual(measurement_summary([{'total_time_ms': 0}])['median_ms'], 0)

    def test_capacity_lookup_and_close(self):
        manager = LiveJobs()
        with patch('myflames.live.threading.Thread'):
            first = manager.start(payload())
            manager.start(payload())
            with self.assertRaisesRegex(ValueError, 'Two captures'):
                manager.start(payload())
        identity = dbops.identity_endpoint(dbops.connection_identity(payload()['connection']))
        self.assertEqual(manager.get(first['id'], identity).id, first['id'])
        with self.assertRaisesRegex(ValueError, 'not found'):
            manager.get('missing', identity)
        manager.close()
        self.assertTrue(all(job.cancelled.is_set() for job in manager.jobs.values()))

    def test_job_lookup_requires_the_starting_endpoint(self):
        manager = LiveJobs()
        request = payload(connection={'host': 'localhost', 'port': 3306, 'user': 'app', 'profile_id': 'saved',
                                      'ssl_mode': 'REQUIRED', 'ssl_ca': 'ca.pem', 'password': 'private-secret'})
        identity = dbops.identity_endpoint(dbops.connection_identity(request['connection']))
        with patch('myflames.live.threading.Thread'):
            started = manager.start(request)
        job = manager.jobs[started['id']]
        self.assertEqual(job.identity, identity)
        self.assertNotIn('private-secret', job.identity)
        with self.assertRaisesRegex(ValueError, 'not found') as unknown:
            manager.get('missing', identity)
        for other in (None, dbops.identity_endpoint(dbops.connection_identity({'host': 'other'}))):
            with self.subTest(identity=other), self.assertRaises(ValueError) as caught:
                manager.get(job.id, other)
            self.assertEqual(str(caught.exception), str(unknown.exception))
        with self.assertRaisesRegex(ValueError, 'not found'):
            manager.get(job.id)
        # The binding survives caller edits and the worker clearing its password.
        request['connection']['host'] = 'edited'
        job.options.pop('password', None)
        self.assertIs(manager.get(job.id, identity), job)
        self.assertNotIn('identity', job.snapshot())


class TestCaptureNormalization(unittest.TestCase):
    def normalize(self, value):
        from myflames.live import normalize_capture
        return normalize_capture(value)

    def test_incomplete_capture_has_renderable_defaults(self):
        value = {'mode': 'analyze'}
        result = self.normalize(value)
        self.assertEqual(value, {'mode': 'analyze'})
        self.assertEqual(result['mode'], 'analyze')
        self.assertEqual(result['runs'], [])
        self.assertEqual(result['warnings'], [])
        self.assertEqual(result['measurements'], {'count': 0, 'median_ms': None,
                         'min_ms': None, 'max_ms': None, 'stdev_ms': None})
        for key in ('schema', 'table_stats', 'variables'):
            self.assertEqual(result[key], {})
        self.assertIsNone(result['trace'])
        for key in ('raw', 'query', 'engine', 'server_version', 'captured_at', 'conditions'):
            self.assertIsInstance(result[key], str)

    def test_measurements_recomputed_and_credentials_filtered_without_mutation(self):
        value = {'mode': 'analyze', 'password': 'private-secret',
                 'connection': {'password': 'private-secret'},
                 'measurements': {'count': 900, 'median_ms': float('nan')},
                 'runs': [{'total_time_ms': time, 'plan': PLAN,
                           'password': 'private-secret', 'connection': {'password': 'private-secret'}}
                          for time in (1, 5, 9)]}
        original = copy.deepcopy(value)
        result = self.normalize(value)
        self.assertEqual(len(value['runs']), len(original['runs']))
        self.assertEqual(value['runs'][0], original['runs'][0])
        self.assertNotIn('private-secret', json.dumps(result))
        self.assertEqual(result['measurements'], {'count': 3, 'median_ms': 5,
                         'min_ms': 1, 'max_ms': 9, 'stdev_ms': 4})
        self.assertIsNone(result['runs'][0]['statistics'])
        self.assertEqual(result['runs'][0]['session_status_delta'], {})

    def test_wrong_capture_field_types_rejected(self):
        for value in ([], 'capture', {'runs': {}}, {'runs': [None]}, {'warnings': 'warning'},
                      {'warnings': [{}]}, {'schema': []}, {'table_stats': 'text'}, {'variables': []},
                      {'query': []}, {'mode': 'execute'}, {'trace': 'trace'}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.normalize(value)

    def test_invalid_run_measurements_and_plan_shapes_rejected(self):
        for time in ('4', True, -1, float('nan'), float('inf'), 10 ** 400):
            with self.subTest(time=time), self.assertRaises(ValueError):
                self.normalize({'mode': 'analyze', 'runs': [{'total_time_ms': time, 'plan': PLAN}]})
        for raw in ('{}', '[]', 'not json', '{"operation":"Scan","actual_rows":NaN}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.normalize({'raw': raw})
            with self.subTest(run_plan=raw), self.assertRaises(ValueError):
                self.normalize({'runs': [{'plan': raw}]})

    def test_zero_and_missing_measurements_remain_distinct(self):
        result = self.normalize({'mode': 'analyze', 'runs': [{'total_time_ms': 0}, {'total_time_ms': None}]})
        self.assertEqual(result['measurements']['count'], 1)
        self.assertEqual(result['measurements']['median_ms'], 0)
        self.assertIsNone(result['runs'][1]['total_time_ms'])

    def test_run_limits_counters_and_trace_availability_validated(self):
        bad_runs = ([{}] * 11, [{'statistics': []}], [{'session_status_delta': []}],
                    [{'statistics': {'rows_examined': 'many'}}],
                    [{'session_status_delta': {'Sort_rows': float('nan')}}])
        for runs in bad_runs:
            with self.subTest(runs=runs), self.assertRaises(ValueError):
                self.normalize({'runs': runs})
        for trace in ({}, {'data': {}, 'missing_bytes': -1},
                      {'data': {}, 'insufficient_privileges': 2}):
            with self.subTest(trace=trace), self.assertRaises(ValueError):
                self.normalize({'trace': trace})

    def test_explain_import_does_not_claim_measured_runtime(self):
        result = self.normalize({'mode': 'explain', 'runs': [{'total_time_ms': 12, 'plan': PLAN}]})
        self.assertIsNone(result['runs'][0]['total_time_ms'])
        self.assertEqual(result['measurements']['count'], 0)
