"""DuckDB annotations are optional read-only evidence, never a profiling run."""
import copy
import unittest
from unittest.mock import patch

import test_live as fixtures
from myflames import live
from myflames.connector import ConnectorError
from myflames.perf_common import literal


class DuckdbCaptureTests(unittest.TestCase):
    def setUp(self):
        # Use the existing capture adapter and marker protocol fakes.
        fixtures.TestCaptureProtocol.setUp(self)
        patcher = patch('myflames.live.collect_stats_freshness', return_value={})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.conn.server_version.return_value = '11.8.10-MariaDB'
        self.conn.is_mariadb.return_value = True
        self.conn.duckdb_facet.return_value = {'route': 'mariadb-plugin', 'enabled': True}
        self.conn.query_rows.return_value = [('duck_lab', 'events', 'DUCKDB'), ('duck_lab', 'users', 'InnoDB')]

    def capture(self, query='SELECT * FROM events JOIN users USING (id)', failed=False):
        job = live.LiveJob(fixtures.payload(query=query, parameters={}, mode='explain',
            connection={'host': 'localhost', 'database': 'duck_lab'}))
        def script(conn, sql, marker):
            self.assertIs(conn, self.conn)
            self.assertNotIn('run_in_duckdb(', sql.lower())
            self.assertNotIn('dbms_duckdb.query(', sql.lower())
            self.conn.duckdb_facet.assert_not_called()
            return ('', 'ERROR 1146: missing table') if failed else (fixtures.captured(marker, raw=fixtures.MARIA), '')
        with patch.object(job, '_run_script', side_effect=script):
            job.run()
        if not failed:
            self.assertEqual(job.state, 'complete', job.error)
        return job

    def test_one_bounded_read_on_the_existing_connection(self):
        job = self.capture()
        self.connection_type.assert_called_once()
        self.conn.duckdb_facet.assert_called_once_with()
        self.conn.query_rows.assert_called_once()
        sql = self.conn.query_rows.call_args.args[0]
        self.assertTrue(sql.startswith('SELECT TABLE_SCHEMA, TABLE_NAME, ENGINE FROM information_schema.TABLES WHERE '))
        self.assertTrue(sql.endswith(' LIMIT 129'))
        self.assertIn('TABLE_SCHEMA=' + literal('duck_lab'), sql)
        self.assertEqual(job.result['duckdb'], {'route': 'mariadb-plugin', 'tables': ['duck_lab.events'], 'other_tables': ['duck_lab.users']})

    def test_alisql_success_can_also_carry_metadata(self):
        self.conn.is_mariadb.return_value = False
        self.conn.server_version.return_value = '8.0.44-3-alisql-dev'
        self.conn.duckdb_facet.return_value = {'route': 'alisql', 'enabled': True}
        self.assertEqual(self.capture().result['duckdb']['route'], 'alisql')

    def test_ordinary_mysql_products_send_no_additional_sql(self):
        for version, comment in [('9.7.0', 'MySQL Community Server'),
                                 ('8.4.7-7', 'Percona Server'),
                                 ('8.4.6-villagesql-0.0.8', 'VillageSQL')]:
            with self.subTest(version=version):
                self.conn.reset_mock()
                self.conn.is_mariadb.return_value = False
                self.conn.server_version.return_value = version
                self.conn._version_comment_cache = comment
                job = self.capture()
                self.assertNotIn('duckdb', job.result)
                self.conn.duckdb_facet.assert_not_called()
                self.conn.query_rows.assert_not_called()
                self.conn.run.assert_not_called()
                self.conn.server_version.assert_called_once_with()
                self.conn.is_mariadb.assert_called_once_with()

    def test_only_boolean_true_enables_metadata_reads(self):
        for value in (False, None, 1, 'ON'):
            with self.subTest(enabled=value):
                self.conn.reset_mock()
                self.conn.duckdb_facet.return_value = {'route': 'mariadb-plugin', 'enabled': value}
                self.assertNotIn('duckdb', self.capture().result)
                self.conn.query_rows.assert_not_called()

    def test_failed_capture_never_probes(self):
        job = self.capture(failed=True)
        self.assertEqual(job.state, 'failed')
        self.conn.duckdb_facet.assert_not_called()
        self.conn.query_rows.assert_not_called()

    def test_alisql_recovery_keeps_the_bound_query(self):
        self.conn.is_mariadb.return_value = False
        self.conn.server_version.return_value = '8.0.44-3-alisql-dev'
        job = live.LiveJob(fixtures.payload(query='SELECT * FROM duck_lab.events WHERE id = :id',
            parameters={'id': 42}, mode='explain'))
        diagnostic = 'ERROR 7501 (HY000): [DuckDB] Parser Error: syntax error at or near "FORMAT"'
        with patch.object(job, '_run_script', return_value=('', diagnostic)):
            job.run()
        self.assertEqual(job.error, live.ALISQL_DUCKDB_PLAN_ERROR)
        self.assertEqual(job.snapshot()['query'], 'SELECT * FROM duck_lab.events WHERE id = 42')
        self.conn.duckdb_facet.assert_not_called()
        self.conn.query_rows.assert_not_called()

    def test_optional_read_failures_never_fail_capture(self):
        for method in ('duckdb_facet', 'query_rows'):
            for error in (ConnectorError('access denied'), RuntimeError('malformed reply')):
                with self.subTest(method=method, error=error):
                    self.conn.reset_mock()
                    getattr(self.conn, method).side_effect = error
                    self.assertNotIn('duckdb', self.capture().result)
                    getattr(self.conn, method).side_effect = None

    def test_missing_engine_or_table_is_unknown_not_other(self):
        for rows in ([], [('duck_lab', 'events', None)], [('duck_lab', 'events', 'DUCKDB')]):
            with self.subTest(rows=rows):
                self.conn.reset_mock()
                self.conn.query_rows.return_value = rows
                self.assertNotIn('duckdb', self.capture().result)

    def test_casefolded_catalog_matches_are_unique_and_exact_wins(self):
        self.conn.query_rows.return_value = [('duck_lab', 'events', 'DUCKDB')]
        self.assertEqual(self.capture('SELECT * FROM EVENTS').result['duckdb']['tables'], ['duck_lab.EVENTS'])
        self.conn.reset_mock()
        self.conn.query_rows.return_value = [('duck_lab', 'events', 'DUCKDB'), ('duck_lab', 'Events', 'InnoDB')]
        self.assertNotIn('duckdb', self.capture('SELECT * FROM EVENTS').result)
        self.conn.reset_mock()
        self.assertEqual(self.capture('SELECT * FROM events').result['duckdb']['tables'], ['duck_lab.events'])
        self.conn.reset_mock()
        self.conn.query_rows.return_value = [('duck_lab', 'events', 'DUCKDB'), ('duck_lab', 'Events', None)]
        self.assertNotIn('duckdb', self.capture('SELECT * FROM EVENTS').result)

    def test_no_duckdb_tables_keeps_empty_annotation(self):
        self.conn.query_rows.return_value = [('duck_lab', 'events', 'InnoDB'), ('duck_lab', 'users', 'InnoDB')]
        self.assertEqual(self.capture().result['duckdb']['tables'], [])

    def test_no_tables_needs_no_catalog_read(self):
        result = self.capture('SELECT 1').result
        self.assertEqual(result['duckdb'], {'route': 'mariadb-plugin', 'tables': [], 'other_tables': []})
        self.conn.query_rows.assert_not_called()

    def test_cte_aliases_and_duplicate_tables_do_not_become_catalog_names(self):
        self.conn.query_rows.return_value = [('duck_lab', 'events', 'duckdb')]
        result = self.capture('WITH e AS (SELECT * FROM events) SELECT * FROM e JOIN events again USING (id)').result
        self.assertEqual(result['duckdb']['tables'], ['duck_lab.events'])
        self.conn.query_rows.assert_called_once()

    def test_quoted_identifiers_stay_hex_literals(self):
        self.conn.query_rows.return_value = [("db'quote", 'a.b', 'DUCKDB')]
        result = self.capture("SELECT * FROM `db'quote`.`a.b`").result
        sql = self.conn.query_rows.call_args.args[0]
        self.assertNotIn("db'quote", sql)
        self.assertIn(literal("db'quote"), sql)
        self.assertIn(literal('a.b'), sql)
        self.assertEqual(result['duckdb']['tables'], ["db'quote.a.b"])

    def test_table_limits_and_extractor_caveats_omit_evidence(self):
        cases = [([(str(n), 't') for n in range(129)], []),
                 ([('x' * 65, 't')], []), ([('db', 't')], ['Statement text was limited to 100,000 tokens.'])]
        for refs, notes in cases:
            with self.subTest(refs=len(refs), notes=notes), patch.object(live, 'extract_table_references', return_value=(refs, notes)):
                self.conn.reset_mock()
                self.assertNotIn('duckdb', self.capture().result)
                self.conn.query_rows.assert_not_called()

    def test_oversized_catalog_reply_is_omitted(self):
        self.conn.query_rows.return_value *= 65
        self.assertNotIn('duckdb', self.capture().result)

    def test_normalize_preserves_only_valid_bounded_annotation(self):
        capture = self.capture().result
        result = live.normalize_capture(capture)
        self.assertEqual(result['duckdb'], capture['duckdb'])
        self.assertIsNot(result['duckdb']['tables'], capture['duckdb']['tables'])
        for bad in (None, {}, {'route': 'other', 'tables': [], 'other_tables': []},
                    {'route': 'alisql', 'tables': [5], 'other_tables': []},
                    {'route': 'alisql', 'tables': ['a.b'] * 129, 'other_tables': []},
                    {'route': 'alisql', 'tables': ['x' * 130], 'other_tables': []}):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, 'DuckDB metadata'):
                live.normalize_capture({**capture, 'duckdb': bad})
        previous = copy.deepcopy(capture)
        del previous['duckdb']
        self.assertNotIn('duckdb', live.normalize_capture(previous))
