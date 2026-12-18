"""DuckDB preparation never executes the profile or bypasses editor policy."""
from email.message import Message
import io
import json
import os
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

from myflames import dbops, duckdb_profile as dp, live, parser, plan_duckdb, ui
from myflames.connector import ConnectorError
from myflames.server_info import product_identity
from myflames.workspace_store import WorkspaceStore
from _reviewed_replay import evidence_options, answer_evidence, UUID, SERVER_UID

FIXTURES = Path(__file__).parent / 'fixtures' / 'duckdb'
QUERY = 'SELECT kind, count(*) FROM events GROUP BY kind'


class FakeConnection:
    """Only transport is fake; grants, classifier and parser are real."""
    host, port, user = '127.0.0.1', 3306, 'root'
    ssl_mode = ssl_ca = ssl_cert = ssl_key = ssl_cipher = None
    def __init__(self, route='mariadb-plugin', engines=None):
        self.route = route
        self.database = 'original'
        self.password = 'fixture-secret'
        self.problem = None
        self.enabled = True
        self.variable = 'ON'
        self.no_backslash_escapes = False
        self.variable_rows = None
        self.grant = 'GRANT SUPER ON *.* TO `root`@`localhost`'
        self.engines = engines or [('duck_lab', 'events', 'DUCKDB')]
        self.plan_names = [row[1] for row in self.engines]
        self.explain = None
        self.note = ('/* select#1 */ select `duck_lab`.`events`.`kind` AS `kind` '
                     'from `duck_lab`.`events`')
        self.warning_rows = None
        self.note_failure = None
        self.catalog_failure = None
        self.failure = None
        self.sent = []
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def server_version(self):
        return '11.8.10-MariaDB' if self.route == 'mariadb-plugin' else '8.0.44-3-alisql-dev'

    def server_version_comment(self):
        return 'Source distribution'

    def duckdb_facet(self):
        return {'route': self.route, 'enabled': self.enabled}

    def is_mariadb(self):
        return self.route == 'mariadb-plugin'

    @evidence_options
    def run(self, sql, extra_flags=None, timeout=None):
        if sql.startswith('EXPLAIN '):
            from xml.sax.saxutils import escape
            self.sent.append((self.database, sql))
            if self.failure:
                raise ConnectorError(self.failure)
            rows = [['EXPLAIN FROM DUCKDB']] if self.explain is None else self.explain
            return '<resultset>' + ''.join('<row><field name="%s">physical_plan</field></row>' %
                                           escape(row[0], {'"': '&quot;'}) for row in rows if row) + '</resultset>'
        values = {'version': self.server_version(), 'server_id': '1', 'hostname': 'fixture-db', 'port': '3306'}
        values.update({'server_uid': SERVER_UID} if self.is_mariadb() else {'server_uuid': UUID})
        evidence = answer_evidence(sql, extra_flags, timeout,
                                   lambda body, flags, limit: self.run(body, extra_flags=flags, timeout=limit), values)
        if evidence is not None:
            return evidence
        self.sent.append((self.database, sql))
        if sql == 'SELECT @@version':
            return self.server_version() + '\n'
        if 'myflames_who' in sql:
            return ('myflames_who\troot@localhost\troot@localhost\tNULL\t' + self.server_version() + '\n' +
                    self.grant + '\npartial_revokes\tOFF\n')
        if 'APPLICABLE_ROLES' in sql:
            return ''
        raise AssertionError('Unexpected SQL: ' + sql)

    def query_rows(self, sql):
        self.sent.append((self.database, sql))
        if self.failure:
            raise ConnectorError(self.failure)
        if sql.startswith('SHOW GLOBAL VARIABLES'):
            if self.no_backslash_escapes and '\\' in sql:
                return []
            if self.variable_rows is not None:
                return self.variable_rows
            return [] if self.variable is None else [['duckdb_allow_run_in_duckdb', self.variable]]
        if sql.startswith('EXPLAIN EXTENDED '):
            if self.note_failure:
                raise ConnectorError(self.note_failure)
            if not sql.endswith('; SHOW WARNINGS'):
                raise AssertionError('The rewritten query must be read in the EXPLAIN session')
            if self.warning_rows is not None:
                return self.warning_rows
            # The same invocation emits the tabular plan and then warnings.
            return [['1', 'SIMPLE', 'events', 'ALL', 'NULL', 'NULL', 'NULL', 'NULL', '10', '100.00', '']] + [
                ['Note', '1003', self.note]]
        if sql.startswith('EXPLAIN'):
            if self.explain is not None:
                return self.explain
            if self.route == 'alisql':
                return [['EXPLAIN FROM DUCKDB'], ['physical_plan', 'plan']]
            return [[json.dumps({'query_block': {'nested_loop': [
                {'table': {'table_name': name, 'access_type': 'ALL', 'rows': 10}} for name in self.plan_names]}})]]
        if 'information_schema.TABLES' in sql:
            if self.catalog_failure:
                raise ConnectorError(self.catalog_failure)
            return self.engines
        raise AssertionError('Unexpected SQL: ' + sql)

    def identity(self):
        return product_identity(self.server_version(), self.server_version_comment())


class QueryTests(unittest.TestCase):
    def test_cte_main_statement_must_be_select(self):
        for main in ['UPDATE events SET kind=1', 'DELETE FROM events',
                     'INSERT INTO events VALUES (1)', '(SELECT * FROM c)']:
            for ctes in ['WITH c AS (SELECT 1)',
                         'WITH RECURSIVE c(n) AS NOT MATERIALIZED (SELECT 1), d AS (SELECT n FROM c)']:
                with self.subTest(main=main, ctes=ctes), self.assertRaisesRegex(ValueError, 'SELECT'):
                    dp.check_query(ctes + ' ' + main)

    def test_cte_scanner_handles_quotes_and_materialization(self):
        for query in [
                "WITH c AS (SELECT 'SELECT ) UPDATE', 'it''s )') SELECT * FROM c",
                'WITH "UPDATE)"("SELECT") AS (SELECT "a""b)") SELECT * FROM "UPDATE)"',
                'WITH `UPDATE)`(`SELECT`) AS (SELECT `a``b)`) SELECT * FROM `UPDATE)`',
                'WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n<3) SELECT * FROM c',
                'WITH c AS MATERIALIZED (SELECT (1)), d(n) AS NOT MATERIALIZED (SELECT 2) SELECT * FROM c, d']:
            with self.subTest(query=query):
                self.assertEqual(dp.check_query(query), query)
        for query in ['WITH c AS (SELECT 1 SELECT 2', 'WITH c SELECT 1',
                      'WITH c AS NOT (SELECT 1) SELECT 2', "WITH c AS (SELECT 'oops) SELECT 2",
                      'WITH c AS (SELECT 1), SELECT 2']:
            with self.subTest(query=query), self.assertRaises(ValueError):
                dp.check_query(query)

    def test_accepted_without_rewriting(self):
        for text in ['SELECT 1', 'select\t1', "SELECT 'café雪'", "SELECT 'it''s'", 'WITH t AS (SELECT 1) SELECT * FROM t']:
            self.assertEqual(dp.check_query(' \n' + text + '; \r\n'), text)
        self.assertEqual(dp.check_query('SELECT ' + 'x' * (65536 - 7)), 'SELECT ' + 'x' * (65536 - 7))

    def test_refusal_table(self):
        cases = [("SELECT 1; COPY t TO '/tmp/x'", "';'"),
                 ("SELECT 'a\\';COPY t TO '/tmp/x'", "';'"),
                 ('SELECT 1 # ; ATTACH', "';'"), ('/*!50000 SELECT 1*/', "'/*'"),
                 ('SELECT 1 /* comment */', "'/*'"), ('SELECT 1 -- comment', "'--'"),
                 ('SELECT 1#comment', "'#'"), ("SELECT 'a\\b'", "'\\'"),
                 ('SELECT 1\0', 'NUL'), ('\x01SELECT 1', 'U+0001'), ('SELECT 1\x7f', 'U+007F'),
                 ('SELECT 1\u0085', 'U+0085'), ('SELECT ' + 'x' * 65530, '64 KiB'),
                 ('SELECT ' + '雪' * 22000, '64 KiB'), ('SELECT \ud800', 'Unicode'),
                 ('SELECTED 1', 'SELECT or WITH'), ('SELECT$foo', 'SELECT or WITH'),
                 ('ſELECT 1', 'SELECT or WITH'), ('WİTH t AS (SELECT 1) SELECT * FROM t', 'SELECT or WITH'),
                 ('SELECTé 1', 'SELECT or WITH'),
                 ('DELETE FROM t', 'SELECT or WITH'), ('', 'SELECT or WITH'), (None, 'text'),
                 ('SELECT 1;;', "';'")]
        for text, reason in cases:
            with self.subTest(text=repr(text)[:90]), self.assertRaises(ValueError) as caught:
                dp.check_query(text)
            self.assertIn(reason, str(caught.exception))

    def test_schema_and_exact_build(self):
        for name in ['duck_lab', 'a_$1', 'x' * 64, '123']:
            self.assertTrue(dp.schema_name_ok(name))
        for name in ['', 'x' * 65, 'a.b', 'x\n', 'a"', "a'", '雪', None]:
            self.assertFalse(dp.schema_name_ok(name))
            with self.assertRaises(ValueError):
                dp.build_statement('mariadb-plugin', name, 'SELECT 1')
        self.assertEqual(dp.build_statement('mariadb-plugin', 'duck_lab', "SELECT 'it''s';"),
                         'SELECT run_in_duckdb(\'USE "duck_lab"; EXPLAIN (ANALYZE, FORMAT JSON) SELECT \'\'it\'\'\'\'s\'\'\')')
        self.assertEqual(dp.build_statement('alisql', 'duck_lab', 'SELECT 1'),
                         "CALL dbms_duckdb.query('SET schema=''duck_lab''; EXPLAIN (ANALYZE, FORMAT JSON) SELECT 1')")
        for schema in ['123', 'select', 'a_$1']:
            self.assertEqual(dp.build_statement('alisql', schema, "SELECT 'it''s'"),
                             "CALL dbms_duckdb.query('SET schema=''%s''; EXPLAIN (ANALYZE, FORMAT JSON) SELECT ''it''''s''')" % schema)
        with self.assertRaises(ValueError):
            dp.build_statement('unknown', 'duck_lab', 'SELECT 1')


class AvailabilityTests(unittest.TestCase):
    def test_no_backslash_escapes_variable_read(self):
        conn = FakeConnection()
        conn.no_backslash_escapes = True
        result = dp.availability(conn, conn.identity())
        self.assertTrue(result['available'], result)
        statements = [sql for _, sql in conn.sent if sql.startswith('SHOW GLOBAL VARIABLES')]
        self.assertEqual(statements, ["SHOW GLOBAL VARIABLES LIKE 'duckdb_allow_run_in_duckdb'"])
        self.assertNotIn('\\', statements[0])

    def test_variable_wildcard_matches_require_exact_name(self):
        conn = FakeConnection()
        conn.variable_rows = [['duckdbXallowXrunXinXduckdb', 'ON']]
        self.assertFalse(dp.availability(conn, conn.identity())['available'])
        conn.variable_rows += [['duckdb_allow_run_in_duckdb', 'OFF']]
        self.assertFalse(dp.availability(conn, conn.identity())['available'])
        conn.variable_rows[-1][1] = 'ON'
        self.assertTrue(dp.availability(conn, conn.identity())['available'])

    def test_effective_privileges_and_capabilities(self):
        for route in ['mariadb-plugin', 'alisql']:
            conn = FakeConnection(route)
            self.assertEqual(dp.availability(conn, conn.identity()), {'available': True, 'reason': None, 'route': route})
            conn.grant = 'GRANT SELECT ON *.* TO `root`@`localhost`'
            self.assertIn('SUPER', dp.availability(conn, conn.identity())['reason'])
            conn.grant = ''
            self.assertIn('unknown', dp.availability(conn, conn.identity())['reason'])
            conn.enabled = False
            self.assertFalse(dp.availability(conn, conn.identity())['available'])
            conn.enabled = None
            self.assertIn('unknown', dp.availability(conn, conn.identity())['reason'])
            self.assertFalse(any('EXPLAIN' in sql or 'CALL ' in sql for _, sql in conn.sent))
        conn = FakeConnection()
        for value in ['OFF', None, 'surprise']:
            conn.variable = value
            result = dp.availability(conn, conn.identity())
            self.assertFalse(result['available'])
            self.assertIn('duckdb_allow_run_in_duckdb', result['reason'])
        self.assertFalse(dp.availability(conn, product_identity('8.4.6', 'MySQL'))['available'])
        conn.failure = 'ERROR 1227 (42000): fixture-secret ' + 'x' * 500 + '\nsecond line'
        result = dp.availability(conn, conn.identity())
        self.assertIn('unknown', result['reason'])
        self.assertNotIn('fixture-secret', result['reason'])
        self.assertNotIn('second line', result['reason'])


class PreflightTests(unittest.TestCase):
    def test_select_into_refused_before_any_read(self):
        for route in ['mariadb-plugin', 'alisql']:
            for suffix in ["INTO OUTFILE '/tmp/x'", "INTO DUMPFILE '/tmp/x'", 'INTO @v']:
                with self.subTest(route=route, suffix=suffix):
                    query = 'SELECT * FROM events ' + suffix
                    # Plain EXPLAIN is a reader even when executing the
                    # profiled SELECT would write a file or session variable.
                    wrapper = ('EXPLAIN FORMAT=JSON ' if route == 'mariadb-plugin' else 'EXPLAIN ') + query
                    self.assertEqual(dbops.classify(wrapper)['kind'], 'read')
                    self.assertEqual(dbops.classify(query)['kind'], 'write')
                    conn = FakeConnection(route)
                    result = dp.preflight(conn, route, 'duck_lab', query)
                    self.assertFalse(result['available'], result)
                    self.assertIn('Cannot safely preflight', result['reason'])
                    self.assertEqual(conn.sent, [])

    def test_resolved_names_refuse_table_missed_after_index_hint(self):
        for quote in ['`', '"']:
            with self.subTest(quote=quote):
                conn = FakeConnection(engines=[('duck_lab', 'events', 'DUCKDB'), ('other', 'events', 'InnoDB')])
                conn.plan_names = ['e', 'events']
                query = 'SELECT * FROM events AS e USE INDEX FOR JOIN () JOIN other.events ON 1=1'
                conn.note = ('/* select#1 */ select `duck_lab`.`e`.`id` AS `id`,`other`.`events`.`id` AS `id` '
                             'from `duck_lab`.`events` `e` USE INDEX FOR JOIN () join `other`.`events` where 1')
                conn.note = conn.note.replace('`', quote)
                result = dp.preflight(conn, conn.route, 'duck_lab', query)
                self.assertFalse(result['available'], result)
                self.assertIn('other.events', result['reason'])
                self.assertEqual(result['tables'], ['duck_lab.events', 'other.events'])
                self.assertIn(('duck_lab', 'EXPLAIN EXTENDED ' + query + '; SHOW WARNINGS'), conn.sent)
                self.assertIn(dp.literal('other'), conn.sent[-1][1])
                self.assertIn('LIMIT 129', conn.sent[-1][1])
                self.assertEqual(conn.database, 'original')

    def test_note_only_catalog_case_differences_cannot_hide_non_duckdb(self):
        # The bounded catalog predicate matches these lower-case note names,
        # but TABLES preserves its own casing (including lower_case_table_names=2).
        for catalog_row in [('information_schema', 'TABLES', 'MEMORY'), ('other', 'Events', 'InnoDB')]:
            with self.subTest(catalog_row=catalog_row):
                schema, name, _ = catalog_row
                conn = FakeConnection(engines=[('duck_lab', 'events', 'DUCKDB'), catalog_row])
                conn.plan_names = ['e']
                query = 'SELECT * FROM events e USE INDEX FOR JOIN () JOIN %s.%s ON 1=1' % (schema, name.lower())
                conn.note = ('select 1 from `duck_lab`.`events` `e` USE INDEX FOR JOIN () '
                             'join `%s`.`%s` where 1') % (schema, name.lower())
                result = dp.preflight(conn, conn.route, 'duck_lab', query)
                self.assertFalse(result['available'], result)
                self.assertIn(schema + '.' + name, result['reason'])
                self.assertIn(schema + '.' + name, result['tables'])
                self.assertIn(dp.literal(name.lower()), conn.sent[-1][1])
                self.assertEqual(conn.database, 'original')

    def test_resolved_names_refuse_alias_reuse_inside_subquery(self):
        conn = FakeConnection(engines=[('duck_lab', 'events', 'DUCKDB'), ('other', 'events', 'InnoDB')])
        conn.plan_names = ['e', 'd', 'e']
        query = ('SELECT * FROM events e WHERE EXISTS (SELECT 1 FROM events d '
                 'USE INDEX FOR JOIN () JOIN other.events e ON d.id=e.id)')
        conn.note = ('/* select#1 */ select `duck_lab`.`e`.`id` AS `id` from `duck_lab`.`events` `e` '
                     'where exists(/* select#2 */ select 1 from `duck_lab`.`events` `d` '
                     'USE INDEX FOR JOIN () join `other`.`events` `e` '
                     'where `duck_lab`.`d`.`id` = `other`.`e`.`id` limit 1)')
        result = dp.preflight(conn, conn.route, 'duck_lab', query)
        self.assertFalse(result['available'], result)
        self.assertIn('other.events', result['reason'])

    def test_resolved_cte_body_checks_expanded_base_tables(self):
        conn = FakeConnection()
        query = 'WITH c AS (SELECT kind FROM events) SELECT * FROM c'
        self.assertTrue(dp.preflight(conn, conn.route, 'duck_lab', query)['available'])
        conn.engines.append(('other', 'events', 'InnoDB'))
        query = ('WITH c AS (SELECT e.kind FROM events e USE INDEX FOR JOIN () '
                 'JOIN other.events ON 1=1) SELECT * FROM c')
        conn.plan_names = ['e', 'events']
        conn.note = ('/* select#1 */ select `duck_lab`.`e`.`kind` AS `kind` '
                     'from `duck_lab`.`events` `e` USE INDEX FOR JOIN () join `other`.`events` where 1')
        result = dp.preflight(conn, conn.route, 'duck_lab', query)
        self.assertFalse(result['available'], result)
        self.assertIn('other.events', result['reason'])

    def test_resolved_derived_values_columns_are_not_base_tables(self):
        conn = FakeConnection()
        query = 'SELECT * FROM (SELECT id FROM events) d WHERE id IN (1,2,3)'
        conn.note = ('/* select#1 */ select `duck_lab`.`events`.`id` AS `id` from `duck_lab`.`events` '
                     'where <in_optimizer>(`duck_lab`.`events`.`id`,`duck_lab`.`events`.`id` in '
                     '(/* select#3 */ select `tvc_0`.`_col_1` from (values (1),(2),(3)) `tvc_0`))')
        result = dp.preflight(conn, conn.route, 'duck_lab', query)
        self.assertTrue(result['available'], result)
        self.assertEqual(result['tables'], ['duck_lab.events'])
        self.assertEqual(dp._resolved_table_pairs([['Note', '1003', conn.note]]),
                         {('duck_lab', 'events'), ('tvc_0', '_col_1')})
        self.assertIn(dp.literal('tvc_0'), conn.sent[-1][1])
        # A two-part name that DOES exist in TABLES cannot be dismissed as a
        # derived column, even when its spelling resembles a generated alias.
        conn.engines.append(('tvc_0', '_col_1', 'InnoDB'))
        result = dp.preflight(conn, conn.route, 'duck_lab', query)
        self.assertFalse(result['available'], result)
        self.assertIn('tvc_0._col_1', result['reason'])

    def test_resolved_view_with_null_engine_refuses(self):
        conn = FakeConnection(engines=[('duck_lab', 'events', 'DUCKDB'), ('other', 'events', None)])
        conn.plan_names = ['e', 'events']
        conn.note = ('/* select#1 */ select `duck_lab`.`e`.`id` AS `id` from '
                     '`duck_lab`.`events` `e` USE INDEX FOR JOIN () join `other`.`events` where 1')
        result = dp.preflight(conn, conn.route, 'duck_lab',
                              'SELECT * FROM events e USE INDEX FOR JOIN () JOIN other.events ON 1=1')
        self.assertFalse(result['available'], result)
        self.assertIn('other.events', result['reason'])

    def test_missing_or_duplicate_rewrite_note_refuses(self):
        conn = FakeConnection()
        for rows in [[], [['Warning', '1003', conn.note]], [['Note', '1004', conn.note]],
                     [['Note', '1003']], [['Note', '1003', conn.note]] * 2]:
            with self.subTest(rows=rows):
                conn.warning_rows = rows
                result = dp.preflight(conn, conn.route, 'duck_lab', QUERY)
                self.assertFalse(result['available'], result)
                self.assertIn('Note 1003', result['reason'])
                self.assertEqual(conn.database, 'original')
                self.assertFalse(any('information_schema.TABLES' in sql for _, sql in conn.sent))

    def test_malformed_rewrite_note_refuses(self):
        conn = FakeConnection()
        for note in [None, '', 'not a query', 'select', 'select * from `duck_lab`.`events',
                     'select * from `duck_lab`.', 'select * from ``.`events`',
                     "select 'unfinished from `duck_lab`.`events`", 'select (1',
                     'select 1 /* unfinished', 'select 1; select 2',
                     'select * from `' + 'x' * 65 + '`.`events`']:
            with self.subTest(note=note):
                conn.note = note
                result = dp.preflight(conn, conn.route, 'duck_lab', QUERY)
                self.assertFalse(result['available'], result)
                self.assertIn('malformed Note 1003', result['reason'])
                self.assertEqual(conn.database, 'original')

    def test_rewrite_pair_limit_refuses(self):
        conn = FakeConnection()
        conn.note = 'select 1 from ' + ','.join('`duck_lab`.`t%d`' % i for i in range(dp.MAX_TABLES + 1))
        result = dp.preflight(conn, conn.route, 'duck_lab', QUERY)
        self.assertFalse(result['available'], result)
        self.assertIn('at most 128', result['reason'])
        self.assertFalse(any('information_schema.TABLES' in sql for _, sql in conn.sent))

    def test_rewrite_size_limit_precedes_tokenization(self):
        limit = 1024 * 1024
        for note in ['select ' + 'x' * limit, "select '" + '雪' * (limit // 3) + "'"]:
            with self.subTest(bytes=len(note.encode('utf-8'))):
                conn = FakeConnection()
                conn.note = note
                # The ordinary query still uses the real scanner. Only a
                # rewritten note above the cap must never reach it.
                scan = dp._query_tokens

                def bounded_scan(text, *args, **kwargs):
                    self.assertFalse(kwargs.get('rewritten'), 'Oversized Note 1003 was tokenized')
                    return scan(text, *args, **kwargs)

                with mock.patch.object(dp, '_query_tokens', side_effect=bounded_scan):
                    result = dp.preflight(conn, conn.route, 'duck_lab', QUERY)
                self.assertFalse(result['available'], result)
                self.assertIn('1 MiB', result['reason'])
                self.assertEqual(conn.database, 'original')
                self.assertFalse(any('information_schema.TABLES' in sql for _, sql in conn.sent))

    def test_rewrite_size_limit_includes_boundary(self):
        prefix = "select '"
        suffix = "' from `duck_lab`.`events`"
        note = prefix + 'x' * (1024 * 1024 - len(prefix + suffix)) + suffix
        self.assertEqual(dp._resolved_table_pairs([['Note', '1003', note]]), {('duck_lab', 'events')})

    def test_rewrite_pair_scan_stops_at_limit(self):
        # Once the cap is crossed, a malformed name later in the note must
        # not turn the limit refusal into a different parsing outcome.
        note = ('select 1 from ' + ','.join('`duck_lab`.`t%d`' % i for i in range(dp.MAX_TABLES + 1)) +
                ', ``.`late_name`')
        with self.assertRaisesRegex(ValueError, 'at most 128 qualified names'):
            dp._resolved_table_pairs([['Note', '1003', note]])

    def test_rewrite_pair_limit_includes_boundary_and_counts_distinct_names(self):
        pairs = {('duck_lab', 't%d' % i) for i in range(dp.MAX_TABLES)}
        names = ','.join('`%s`.`%s`' % pair for pair in sorted(pairs))
        note = 'select 1 from ' + names + ',' + names
        self.assertEqual(dp._resolved_table_pairs([['Note', '1003', note]]), pairs)

    def test_rewrite_read_error_refuses_and_restores_database(self):
        conn = FakeConnection()
        conn.note_failure = 'ERROR 1227: fixture-secret ' + 'x' * 1000
        result = dp.preflight(conn, conn.route, 'duck_lab', QUERY)
        self.assertFalse(result['available'], result)
        self.assertTrue(result['reason'].startswith('ERROR 1227'))
        self.assertNotIn(conn.password, result['reason'])
        self.assertLessEqual(len(result['reason']), dp.ERROR_BOUND)
        self.assertEqual(conn.database, 'original')

    def test_catalog_error_or_incomplete_rows_refuse(self):
        conn = FakeConnection()
        conn.catalog_failure = 'ERROR 1142: fixture-secret catalog access denied'
        result = dp.preflight(conn, conn.route, 'duck_lab', QUERY)
        self.assertFalse(result['available'], result)
        self.assertIn('ERROR 1142', result['reason'])
        self.assertNotIn(conn.password, result['reason'])
        self.assertEqual(conn.database, 'original')
        conn.catalog_failure = None
        for rows in [[('duck_lab', 'events')], [('duck_lab', 'events', 'DUCKDB')] * (dp.MAX_TABLES + 1)]:
            with self.subTest(rows=len(rows)):
                conn.engines = rows
                result = dp.preflight(conn, conn.route, 'duck_lab', QUERY)
                self.assertFalse(result['available'], result)
                self.assertIn('catalog read was incomplete', result['reason'])

    def test_rewrite_quoted_identifiers_literals_comments_and_long_note(self):
        # Three-or-more-part columns must not produce a schema/alias pair.
        note = ("/* select#1 `ignored`.`comment` */ select `db`.`alias`.`id`,"
                "`db`.`a`.`b`.`c`,'`ignored`.`literal`',\"`ignored`.`double`\","
                "'it''s `ignored`.`doubled`' from `db``name` . `ta``ble`")
        self.assertEqual(dp._resolved_table_pairs([['Note', '1003', note]]), {('db`name', 'ta`ble')})
        for note in [r"select 'it\'s `ignored`.`literal`' from `db`.`table`",
                     r"select '\', `db`.`table`"]:
            self.assertEqual(dp._resolved_table_pairs([['Note', '1003', note]]), {('db', 'table')})
        conn = FakeConnection(engines=[('duck_lab', 'events', 'DUCKDB'), ('other', 'events', 'InnoDB')])
        conn.plan_names = ['e', 'events']
        # No arbitrary warning-text truncation can hide a late base table.
        conn.note = ("select '" + 'x' * 29000 + "' from `duck_lab`.`events` `e` "
                     'USE INDEX FOR JOIN () join `other`.`events` where 1')
        result = dp.preflight(conn, conn.route, 'duck_lab',
                              'SELECT * FROM events e USE INDEX FOR JOIN () JOIN other.events ON 1=1')
        self.assertFalse(result['available'], result)
        self.assertIn('other.events', result['reason'])

    def test_rewrite_both_identifier_quote_styles_unescape_and_exclude_chains(self):
        for quote in ['`', '"']:
            with self.subTest(quote=quote):
                note = ('/* select#1 `ignored`.`comment` */ select `db`.`alias`.`id`, '
                        '`db`.`a`.`b`.`c`, \'`ignored`.`literal`\' '
                        'from `db``name` . `ta``ble`').replace('`', quote)
                self.assertEqual(dp._resolved_table_pairs([['Note', '1003', note]]),
                                 {('db' + quote + 'name', 'ta' + quote + 'ble')})
        note = 'select 1 from `same`.`backtick`, "same"."double", `mixed`."quote", "mixed".`quote`'
        self.assertEqual(dp._resolved_table_pairs([['Note', '1003', note]]),
                         {('same', 'backtick'), ('same', 'double')})

    def test_odbc_escape_refused_before_any_read(self):
        query = 'SELECT e.kind FROM { OJ other.events e LEFT OUTER JOIN duck_lab.lookup d ON e.id=d.id }'
        for route in ['mariadb-plugin', 'alisql']:
            conn = FakeConnection(route, engines=[('duck_lab', 'lookup', 'DUCKDB')])
            conn.plan_names = ['e', 'd']
            result = dp.preflight(conn, route, 'duck_lab', query)
            self.assertFalse(result['available'], result)
            self.assertIn('ODBC', result['reason'])
            self.assertEqual(conn.sent, [])
        for query in ["SELECT '{ OJ }' FROM events", 'SELECT "{" FROM events',
                      'SELECT `}` FROM events']:
            self.assertEqual(dp.check_query(query), query)

    def test_unresolved_plan_alias_refuses(self):
        conn = FakeConnection()
        conn.plan_names = ['unresolved']
        result = dp.preflight(conn, conn.route, 'duck_lab', 'SELECT kind FROM events')
        self.assertFalse(result['available'], result)
        self.assertIn('unresolved', result['reason'])

    def test_aliases_resolve_to_verified_tables(self):
        for query in ['SELECT e.kind FROM events AS e JOIN lookup d ON e.id=d.id',
                      'SELECT e.kind FROM `duck_lab`.`events` `e`, `lookup` AS `d` WHERE e.id=d.id']:
            for engine in ['DUCKDB', 'InnoDB']:
                conn = FakeConnection(engines=[('duck_lab', 'events', 'DUCKDB'), ('duck_lab', 'lookup', engine)])
                conn.plan_names = ['e', 'd']
                result = dp.preflight(conn, conn.route, 'duck_lab', query)
                self.assertEqual(result['available'], engine == 'DUCKDB', result)
        # Text resembling an alias inside a string cannot resolve a plan name.
        conn = FakeConnection()
        conn.plan_names = ['e']
        result = dp.preflight(conn, conn.route, 'duck_lab', "SELECT 'FROM events e' FROM events")
        self.assertFalse(result['available'], result)

    def test_engines_and_no_execution(self):
        cases = [([('duck_lab', 'events', 'DUCKDB')], QUERY, True),
                 ([('duck_lab', 'customers', 'InnoDB')], 'SELECT * FROM customers', False),
                 ([('duck_lab', 'events', 'DUCKDB'), ('duck_lab', 'customers', 'InnoDB')],
                  'SELECT * FROM events JOIN customers ON events.id=customers.id', False)]
        for engines, query, accepted in cases:
            conn = FakeConnection(engines=engines)
            result = dp.preflight(conn, conn.route, 'duck_lab', query)
            self.assertEqual(result['available'], accepted, result)
            self.assertEqual(conn.database, 'original')
            self.assertEqual(result['tables'], sorted(db + '.' + name for db, name, _ in engines))
            if not accepted:
                self.assertIn('customers', result['reason'])
            self.assertEqual([sql for _, sql in conn.sent], [
                'EXPLAIN FORMAT=JSON ' + query, 'EXPLAIN EXTENDED ' + query + '; SHOW WARNINGS', conn.sent[-1][1]])
            self.assertTrue(conn.sent[-1][1].startswith('SELECT TABLE_SCHEMA'))
            self.assertTrue(all(db == 'duck_lab' for db, _ in conn.sent))
            self.assertIn('LIMIT 129', conn.sent[-1][1])
            self.assertNotIn("'duck_lab'", conn.sent[-1][1])  # hex literals

    def test_cross_schema_refuses(self):
        conn = FakeConnection()
        result = dp.preflight(conn, conn.route, 'duck_lab', 'SELECT * FROM other.events')
        self.assertFalse(result['available'])
        self.assertIn('other.events', result['reason'])

    def test_plan_aliases_are_not_tables(self):
        # MariaDB's plan names `events e` as `e`. Its text-proven target
        # must be verified as DuckDB (recorded behavior: duck-mdb118).
        conn = FakeConnection()
        conn.plan_names = ['e']
        result = dp.preflight(conn, conn.route, 'duck_lab', 'SELECT e.kind FROM events e')
        self.assertTrue(result['available'], result)
        self.assertEqual(result['tables'], ['duck_lab.events'])
        self.assertIn("TABLE_NAME=", conn.sent[-1][1])

    def test_system_schema_and_cross_schema_aliases_refuse(self):
        for query in ['SELECT t.TABLE_NAME FROM information_schema.TABLES t',
                      'SELECT e.kind FROM other.events e']:
            conn = FakeConnection()
            conn.plan_names = ['t' if 'TABLES' in query else 'e']
            result = dp.preflight(conn, conn.route, 'duck_lab', query)
            self.assertFalse(result['available'], result)
            self.assertIn('unverified', result['reason'])

    def test_plan_only_name_of_a_real_non_duckdb_table_refuses(self):
        # A table the text match missed still exists in the catalog.
        conn = FakeConnection(engines=[('duck_lab', 'events', 'DUCKDB'), ('duck_lab', 'customers', 'InnoDB')])
        conn.plan_names = ['customers']
        result = dp.preflight(conn, conn.route, 'duck_lab', 'SELECT kind FROM events')
        self.assertFalse(result['available'])
        self.assertIn('duck_lab.customers', result['reason'])

    def test_alisql_requires_first_row(self):
        conn = FakeConnection('alisql')
        self.assertTrue(dp.preflight(conn, conn.route, 'duck_lab', QUERY)['available'])
        self.assertEqual(conn.sent, [('duck_lab', 'EXPLAIN ' + QUERY)])
        for rows in [[], [['ordinary plan']], [['physical_plan'], ['EXPLAIN FROM DUCKDB']]]:
            conn.explain = rows
            self.assertFalse(dp.preflight(conn, conn.route, 'duck_lab', QUERY)['available'])
        conn.explain = [['EXPLAIN FROM DUCKDB\nphysical_plan']]
        self.assertFalse(dp.preflight(conn, conn.route, 'duck_lab', QUERY)['available'])
        conn.failure = 'ERROR 7501 (HY000): mixed-engine query cannot run in DuckDB'
        result = dp.preflight(conn, conn.route, 'duck_lab', QUERY)
        self.assertFalse(result['available'], result)
        self.assertIn('ERROR 7501', result['reason'])
        self.assertTrue(all(sql == 'EXPLAIN ' + QUERY for _, sql in conn.sent))

    def test_refusals_before_send(self):
        for query in ['SELECT 1; SELECT 2', 'SELECT GET_LOCK(\'x\', 0)', 'SELECT run_in_duckdb(\'SELECT 1\')',
                      "SELECT load_file('/tmp/private')", "SELECT * FROM read_text('/tmp/private')",
                      'WITH c AS (SELECT 1) UPDATE events SET kind=1',
                      'SELECT * FROM (SELECT unknown_function()) t', "SELECT 'unfinished"]:
            conn = FakeConnection()
            self.assertFalse(dp.preflight(conn, conn.route, 'duck_lab', query)['available'])
            self.assertEqual(conn.sent, [])
        conn = FakeConnection()
        self.assertFalse(dp.preflight(conn, 'unknown', 'duck_lab', QUERY)['available'])
        self.assertFalse(dp.preflight(conn, conn.route, 'bad.schema', QUERY)['available'])
        self.assertEqual(conn.sent, [])

    def test_bounded_errors_restore_database_and_refuse_malformed_plan(self):
        conn = FakeConnection()
        conn.failure = 'client failed\nERROR 1146: fixture-secret ' + 'x' * 1000 + '\nextra'
        result = dp.preflight(conn, conn.route, 'duck_lab', QUERY)
        self.assertFalse(result['available'])
        self.assertEqual(conn.database, 'original')
        self.assertTrue(result['reason'].startswith('ERROR 1146'))
        self.assertNotIn(conn.password, result['reason'])
        self.assertLessEqual(len(result['reason']), dp.ERROR_BOUND)
        conn.failure = None
        for rows in [[], [['not JSON']], [['x', 'y']]]:
            conn.explain = rows
            self.assertFalse(dp.preflight(conn, conn.route, 'duck_lab', QUERY)['available'])
        conn.explain = None
        conn.plan_names = ['t%d' % i for i in range(129)]
        self.assertFalse(dp.preflight(conn, conn.route, 'duck_lab', QUERY)['available'])


class ProfileTests(unittest.TestCase):
    def test_recorded_binary_cell_opens_as_plan(self):
        text = (FIXTURES / 'mariadb-11.8.10' / 'run_in_duckdb_cell.hex.txt').read_text()
        expected = dp.profile_from_result(bytes.fromhex(text.strip()[2:]).decode('utf-8'))
        for cell in [text, ' \t\n' + text.strip() + '\r\n ', text.upper().replace('0X', '0x', 1)]:
            with self.subTest(prefix=cell[:15]):
                plan = dp.profile_from_result(cell)
                self.assertEqual(plan, expected)
                self.assertEqual(parser.parse_explain(plan)['engine'], 'duckdb')

    def test_binary_cell_requires_even_hex_digits_and_strict_utf8(self):
        for cell in ['0x', '0x0', '0x123', '0xgg', '0x12 34', '0x12\n34', '0x１２']:
            with self.subTest(cell=cell), self.assertRaisesRegex(ValueError, 'hex'):
                dp.profile_from_result(cell)
        for cell in ['0xff', '0xc328', '0xeda080']:
            with self.subTest(cell=cell), self.assertRaisesRegex(ValueError, 'UTF-8'):
                dp.profile_from_result(cell)

    def test_binary_cell_size_limit_precedes_decoding(self):
        from myflames.plan_input import MAX_PLAN
        cell = '0x' + '20' * (MAX_PLAN + 1)
        with mock.patch.object(dp, 'bytes', wraps=bytes, create=True) as decoder:
            with self.assertRaisesRegex(ValueError, 'size limit'):
                dp.profile_from_result(cell)
            decoder.fromhex.assert_not_called()

    def test_binary_cell_decoded_size_boundary_and_validation(self):
        from myflames.plan_input import MAX_PLAN
        profile = '[{"name":"SEQ_SCAN","extra_info":{}}]'
        text = profile + ' ' * (MAX_PLAN - len(profile))
        self.assertEqual(dp.profile_from_result('0x' + text.encode('utf-8').hex()), profile)
        for value, error in [('{}', 'recognized DuckDB'), ('{"result":"error"}', 'no profile'),
                             ('{"latency":-1,"children":[{"operator_name":"SEQ_SCAN"}]}', 'latency'),
                             (profile + ' trailing text', 'Unexpected text'),
                             ('Catalog Error: missing table', 'Catalog Error')]:
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, error):
                dp.profile_from_result('0x' + value.encode('utf-8').hex())

    def test_all_recorded_profiles_and_error_cells(self):
        paths = list(FIXTURES.glob('*/duckdb_q*.analyze.txt'))
        self.assertTrue(paths)
        for path in paths:
            text = path.read_text()
            with self.subTest(path=str(path)):
                if 'Catalog Error' in text:
                    with self.assertRaisesRegex(ValueError, 'Catalog Error'):
                        dp.profile_from_result(text)
                else:
                    plan = dp.profile_from_result(text)
                    self.assertIsInstance(parser.parse_explain(plan), dict)
                    cell = text[text.index('explain_key'):]
                    self.assertEqual(dp.profile_from_result(cell), plan)
        text = (FIXTURES / 'mariadb-11.8.10' / 'duckdb_count_star.analyze.txt').read_text()
        with self.assertRaises(ValueError) as caught:
            dp.profile_from_result(text)
        self.assertEqual(str(caught.exception), plan_duckdb.ERROR_PROFILE_TEXT)
        for text in [None, '', 'Catalog Error: ' + 'x' * 2000 + '\nsecret second line']:
            with self.assertRaises(ValueError) as caught:
                dp.profile_from_result(text)
            self.assertLessEqual(len(str(caught.exception)), dp.ERROR_BOUND)
            self.assertNotIn('second line', str(caught.exception))

    def test_risky_reasons_and_policy(self):
        for route in ['mariadb-plugin', 'alisql']:
            sql = dp.build_statement(route, 'duck_lab', QUERY)
            verdict = dbops.classify(sql)
            self.assertEqual((verdict['kind'], verdict['category']), ('risky', 'server'))
            self.assertIn("DuckDB's own access", ' '.join(verdict['reasons']))
            self.assertEqual(dbops.decide(verdict, 'development', True)['action'], 'refuse')
            self.assertEqual(dbops.decide(verdict, 'development', False)['action'], 'confirm')
        for name in ['DUCKDB_LOAD_PARQUET', 'DUCKDB_LOAD_CSV', 'DUCKDB_LOAD_JSON', 'DUCKDB_EXPORT_PARQUET',
                     'DUCKDB_EXPORT_CSV', 'DUCKDB_EXPORT_JSON', 'DUCKDB_EXPORT_DATABASE', 'DUCKDB_CHECKPOINT', 'DUCKDB_ANALYZE']:
            verdict = dbops.classify('SELECT ' + name + "('x')")
            self.assertEqual((verdict['kind'], verdict['category']), ('risky', 'server'))
            self.assertIn('DuckDB state', ' '.join(verdict['reasons']))
        self.assertEqual(dbops.classify("SELECT 'run_in_duckdb(1)' ")['kind'], 'read')
        self.assertEqual(dbops.classify('CALL other.query(1)')['category'], 'unknown')
        self.assertEqual(dbops.classify('CALL `dbms_duckdb`.`query`(1)')['category'], 'server')

    def test_7501_sentence(self):
        text = 'ERROR 7501 (HY000) at line 8: [DuckDB] Parser Error: syntax error at or near "FORMAT"'
        for mode in ['explain', 'analyze']:
            self.assertEqual(live.client_error_text(text, mode, '8.0.44-3-alisql-dev'), live.ALISQL_DUCKDB_PLAN_ERROR)
        for other in [text.replace('7501', '1064'), text.replace('Parser Error', 'Catalog Error')]:
            self.assertNotEqual(live.client_error_text(other), live.ALISQL_DUCKDB_PLAN_ERROR)
        self.assertNotEqual(live.client_error_text(text, maria=True), live.ALISQL_DUCKDB_PLAN_ERROR)
        self.assertEqual(live.client_error_text('ERROR 7501: [DuckDB] Parser Error: near FORMAT'),
                         live.ALISQL_DUCKDB_PLAN_ERROR)

    def test_capture_preserves_bounded_redacted_details(self):
        conn = FakeConnection('alisql')
        job = live.LiveJob({'connection': {'host': 'localhost', 'password': conn.password}, 'query': QUERY})
        raw = 'ERROR 7501 (HY000): [DuckDB] Parser Error: fixture-secret ' + 'x' * 2000
        with mock.patch.object(job, '_open_connection', return_value=conn), \
                mock.patch.object(job, '_run_script', return_value=('', raw)):
            job.run()
        self.assertEqual(job.state, 'failed')
        self.assertEqual(job.error, live.ALISQL_DUCKDB_PLAN_ERROR)
        self.assertIn('ERROR 7501', job.snapshot()['details'])
        self.assertNotIn(conn.password, job.snapshot()['details'])
        self.assertEqual(len(job.snapshot()['details']), 1500)

    def test_editor_preserves_bounded_redacted_details(self):
        from myflames.editor_session import EditorSession, EditorError
        session = object.__new__(EditorSession)
        session._conn = SimpleNamespace(password='fixture-secret')
        session.engine, session.server_version = 'mysql', '8.0.44-3-alisql-dev'
        session.ended = True
        session.end_message = 'ERROR 7501: [DuckDB] Parser Error: fixture-secret ' + 'x' * 2000
        session.run_lock = threading.Lock()
        session.run_lock.acquire()
        with mock.patch.object(session, '_acquire_run_lock', return_value=True), self.assertRaises(EditorError) as caught:
            session.run_plan(QUERY)
        self.assertEqual(str(caught.exception), live.ALISQL_DUCKDB_PLAN_ERROR)
        self.assertIn('ERROR 7501', caught.exception.details)
        self.assertNotIn('fixture-secret', caught.exception.details)
        self.assertEqual(len(caught.exception.details), 1500)
        self.assertFalse(session.run_lock.locked())


class EndpointTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        patch = mock.patch.dict(os.environ, {'HOME': self.temp.name, 'USERPROFILE': self.temp.name,
                                            'MYFLAMES_SECRET_BACKEND': 'vault'})
        patch.start()
        self.addCleanup(patch.stop)
        self.server = SimpleNamespace(origin='http://127.0.0.1:8765', token='test-token',
                                      cookie_name='myflames_test', session_secret='test-secret', store=WorkspaceStore())
        self.conn = FakeConnection()
        patch = mock.patch('myflames.connector.MySQLConnection', return_value=self.conn)
        self.factory = patch.start()
        self.addCleanup(patch.stop)
        self.payload = {'connection': {'host': 'localhost', 'user': 'root'}, 'schema': 'duck_lab', 'query': QUERY}

    def post(self, path, payload, headers=None):
        body = json.dumps(payload).encode()
        handler = object.__new__(ui.WorkspaceHandler)
        handler.server, handler.connection = self.server, mock.Mock()
        handler.path, handler.command = path, 'POST'
        handler.request_version, handler.requestline = 'HTTP/1.1', 'POST %s HTTP/1.1' % path
        handler.headers = Message()
        values = {'Host': '127.0.0.1:8765', 'Origin': self.server.origin,
                  'Cookie': 'myflames_test=test-secret', 'X-Myflames-Token': 'test-token',
                  'Content-Type': 'application/json', 'Content-Length': str(len(body))}
        values.update(headers or {})
        for key, value in values.items():
            handler.headers[key] = value
        handler.rfile, handler.wfile = io.BytesIO(body), io.BytesIO()
        handler.do_POST()
        head, body = handler.wfile.getvalue().split(b'\r\n\r\n', 1)
        return int(head.split()[1]), json.loads(body)

    def test_prepare_shape_read_only_and_order(self):
        path = '/api/live/duckdb-profile/prepare'
        status, result = self.post(path, self.payload)
        self.assertEqual(status, 200, result)
        self.assertEqual(set(result), {'available', 'reason', 'route', 'statement', 'tables'})
        self.assertTrue(result['available'], result)
        self.assertEqual(result['statement'], dp.build_statement('mariadb-plugin', 'duck_lab', QUERY))
        self.assertTrue(self.conn.closed)
        self.assertEqual(self.factory.call_args.kwargs['query_timeout'], 30)
        self.assertFalse(any('run_in_duckdb(' in sql or 'CALL ' in sql for _, sql in self.conn.sent))
        self.conn.sent.clear()
        self.payload['connection']['read_only'] = True
        status, result = self.post(path, self.payload)
        self.assertEqual(status, 200)
        self.assertFalse(result['available'])
        self.assertIn('Read-only', result['reason'])
        self.assertIsNone(result['statement'])
        self.assertFalse(any(sql.startswith('EXPLAIN') for _, sql in self.conn.sent))
        self.conn.enabled = False
        self.payload['query'] = None
        status, result = self.post(path, self.payload)
        self.assertIn('plugin', result['reason'])  # availability precedes query validation

    def test_auth_limits_and_parse_endpoint(self):
        path = '/api/live/duckdb-profile/prepare'
        for headers in [{'Origin': 'https://attacker.invalid'}, {'X-Myflames-Token': 'wrong'},
                        {'Content-Length': str(ui.MAX_BODY + 1)}]:
            status, result = self.post(path, self.payload, headers)
            self.assertIn(status, (403, 413), result)
        self.factory.assert_not_called()

    def test_saved_read_only_cannot_be_downgraded_by_the_request(self):
        settings = dict(self.payload['connection'], name='Saved read-only', read_only=True, port=3306)
        profile = self.server.store.save('profile', settings, password='saved-secret', remember=True)
        payload = dict(self.payload, connection=dict(settings, profile_id=profile['id'], read_only=False))
        status, result = self.post('/api/live/duckdb-profile/prepare', payload)
        self.assertEqual(status, 200, result)
        self.assertFalse(result['available'])
        self.assertIn('Read-only', result['reason'])
        self.assertIsNone(result['statement'])
        self.assertEqual(self.factory.call_args.kwargs['password'], 'saved-secret')
        self.assertFalse(any(sql.startswith('EXPLAIN') for _, sql in self.conn.sent))

    def test_parse_endpoint_never_connects(self):
        text = (FIXTURES / 'mariadb-11.8.10' / 'duckdb_q1.analyze.txt').read_text()
        status, result = self.post('/api/plan/duckdb-profile', {'text': text})
        self.assertEqual(status, 200, result)
        self.assertEqual(result, {'plan': dp.profile_from_result(text)})
        status, result = self.post('/api/plan/duckdb-profile', {'text': 'Catalog Error: ' + 'x' * 1000})
        self.assertEqual(status, 400)
        self.assertLess(len(result['error']), 350)
        self.factory.assert_not_called()

    def test_parse_endpoint_accepts_recorded_binary_cell_without_connecting(self):
        text = (FIXTURES / 'mariadb-11.8.10' / 'run_in_duckdb_cell.hex.txt').read_text()
        status, result = self.post('/api/plan/duckdb-profile', {'text': text})
        self.assertEqual(status, 200, result)
        self.assertEqual(parser.parse_explain(result['plan'])['engine'], 'duckdb')
        for cell in ['0x123', '0xzz', '0xff']:
            status, result = self.post('/api/plan/duckdb-profile', {'text': cell})
            self.assertEqual(status, 400, result)
            self.assertLessEqual(len(result['error']), dp.ERROR_BOUND)
        self.factory.assert_not_called()

    def test_parse_endpoint_accepts_bare_alisql_profile(self):
        text = (FIXTURES / 'alisql-8.0.44-3' / 'duckdb_q1.analyze.json').read_text()
        status, result = self.post('/api/plan/duckdb-profile', {'text': text})
        self.assertEqual(status, 200, result)
        self.assertEqual(json.loads(result['plan']), json.loads(text))
        self.assertEqual(parser.parse_explain(result['plan'])['engine'], 'duckdb')
        self.factory.assert_not_called()

    def test_bare_and_wrapped_profiles_share_validation(self):
        from myflames.plan_input import MAX_PLAN
        for value in ['{}', '{"operation": "Table scan"}', '{"result": "error"}',
                      '{"latency": -1, "children": [{"operator_name": "SEQ_SCAN"}]}',
                      '{"latency": NaN, "children": [{"operator_name": "SEQ_SCAN"}]}',
                      '{"latency": 1, "children": []}']:
            for text in [value, 'analyzed_plan\t' + value]:
                with self.subTest(text=text):
                    status, result = self.post('/api/plan/duckdb-profile', {'text': text})
                    self.assertEqual(status, 400, result)
        for text in ['{}' + ' ' * MAX_PLAN, 'analyzed_plan\t{}' + ' ' * MAX_PLAN]:
            with self.assertRaisesRegex(ValueError, 'size limit'):
                dp.profile_from_result(text)
        self.factory.assert_not_called()

    def test_unavailable_errors_and_invalid_schema(self):
        for key, value in [('query', 'SELECT 1; SELECT 2'), ('schema', 'bad.schema')]:
            payload = dict(self.payload, **{key: value})
            status, result = self.post('/api/live/duckdb-profile/prepare', payload)
            self.assertEqual(status, 200)
            self.assertFalse(result['available'])
            self.assertIsNone(result['statement'])
        self.payload['connection']['password'] = 'fixture-secret'
        with mock.patch.object(FakeConnection, '__enter__', side_effect=ConnectorError('ERROR 1045: fixture-secret')):
            status, result = self.post('/api/live/duckdb-profile/prepare', self.payload)
        self.assertEqual(status, 200)
        self.assertFalse(result['available'])
        self.assertNotIn('fixture-secret', json.dumps(result))


if __name__ == '__main__':
    unittest.main()
