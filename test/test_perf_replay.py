"""Synthetic preflight aliases preserve exact replay SQL and consumption."""
import unittest

from _perf_replay import (HEALTH_DUCKDB_VARIABLES, INDEXES_DUCKDB_VARIABLES,
                          REPLICATION_DUCKDB_VARIABLES, ReplayConn, expand_replication_variables_sql,
                          expanded_preflight_sql)


NAMES = ('performance_schema', 'userstat', 'version', 'version_comment')
RESPONSE = 'performance_schema\tON\nversion\t8.4.11\nversion_comment\tSource distribution\n'


def statement(names=NAMES, tag='test'):
    return ('/*myflames:%s*/ SHOW GLOBAL VARIABLES WHERE Variable_name IN (%s)'
            % (tag, ', '.join("'%s'" % name for name in names)))


class TestExpandedPreflightSQL(unittest.TestCase):
    def test_four_identity_names(self):
        self.assertEqual(expanded_preflight_sql(statement(), RESPONSE),
                         statement(NAMES + ('villagesql_server_version',)))

    def test_extra_names_and_any_view_tag(self):
        for tag, extras in (('report', ()), ('waits', ('datadir',)),
                            ('io', ('datadir', 'innodb_data_home_dir')),
                            ('config', ('max_connections', 'innodb_buffer_pool_size'))):
            with self.subTest(tag=tag):
                names = tuple(sorted(NAMES + extras))
                self.assertEqual(expanded_preflight_sql(statement(names, tag), RESPONSE),
                                 statement(sorted(names + ('villagesql_server_version',)), tag))

    def test_existing_name_is_unchanged(self):
        sql = statement(NAMES + ('villagesql_server_version',))
        self.assertEqual(expanded_preflight_sql(sql, RESPONSE), sql)

    def test_villagesql_recording_is_unchanged(self):
        for response, version in (
                (RESPONSE.replace('8.4.11', '8.4.11-villagesql-0.0.8'), ''),
                (RESPONSE.replace('Source distribution', 'VillageSQL Server - GPL'), ''),
                (RESPONSE, '8.4.11-villagesql-0.0.8')):
            with self.subTest(response=response, version=version):
                self.assertEqual(expanded_preflight_sql(statement(), response, version), statement())
                conn = ReplayConn([[statement(), response]], version=version)
                self.assertEqual(conn.aliases, {})

    def test_other_statements_are_unchanged(self):
        for sql in ('/*myflames:test*/ SELECT @@version',
                    '/*myflames:test*/ SHOW GLOBAL VARIABLES',
                    statement(('version', 'version_comment')),
                    statement() + ' LIMIT 1',
                    statement().replace(', ', ',')):
            with self.subTest(sql=sql):
                self.assertEqual(expanded_preflight_sql(sql, RESPONSE), sql)

    def test_noncanonical_recordings_cannot_alias_sorted_or_deduplicated_sql(self):
        for names in (tuple(reversed(NAMES)), NAMES + ('version',),
                      tuple(reversed(NAMES)) + ('version',)):
            with self.subTest(names=names):
                original = statement(names)
                self.assertEqual(expanded_preflight_sql(original, RESPONSE), original)
                conn = ReplayConn([[original, RESPONSE]])
                self.assertEqual(conn.aliases, {})
                with self.assertRaisesRegex(AssertionError, 'unexpected SQL'):
                    conn.run(statement(sorted(NAMES + ('villagesql_server_version',))))

    def test_alias_consumes_original_and_preserves_other_unseen_answers(self):
        original = statement()
        expanded = expanded_preflight_sql(original, RESPONSE)
        other = '/*myflames:test*/ SHOW GLOBAL STATUS'
        calls = [[original, RESPONSE], [other, 'Uptime\t100\n']]
        conn = ReplayConn(calls)
        self.assertEqual(conn.aliases, {expanded: original})
        self.assertEqual(conn.run(expanded), RESPONSE)
        self.assertEqual(conn.seen, {original: 1, expanded: 1})
        self.assertEqual([sql for sql in conn.answers if sql not in conn.seen], [other])
        self.assertEqual(calls, [[original, RESPONSE], [other, 'Uptime\t100\n']])
        with self.assertRaisesRegex(AssertionError, 'unexpected SQL'):
            conn.run(statement(NAMES + ('unrelated_variable',)))

    def test_original_and_alias_share_recorded_response_order(self):
        original = statement()
        expanded = expanded_preflight_sql(original, RESPONSE)
        conn = ReplayConn([[original, RESPONSE], [original, 'second response']])
        self.assertEqual(conn.run(original), RESPONSE)
        self.assertEqual(conn.run(expanded), 'second response')
        self.assertEqual(conn.seen, {original: 2, expanded: 2})

    def test_real_expanded_recording_keeps_its_independent_answer_stream(self):
        original = statement()
        expanded = expanded_preflight_sql(original, RESPONSE)
        for calls in ([[original, RESPONSE], [expanded, 'expanded first'],
                       [original, 'original second'], [expanded, 'expanded second']],
                      [[expanded, 'expanded first'], [original, RESPONSE],
                       [expanded, 'expanded second'], [original, 'original second']]):
            with self.subTest(calls=calls):
                conn = ReplayConn(calls)
                self.assertNotIn(expanded, conn.aliases)
                self.assertEqual(conn.run(expanded), 'expanded first')
                self.assertEqual(conn.run(original), RESPONSE)
                self.assertEqual(conn.run(expanded), 'expanded second')
                self.assertEqual(conn.run(original), 'original second')
                self.assertEqual(conn.seen, {original: 2, expanded: 2})


class TestDuckDBReplayAliases(unittest.TestCase):
    def test_health_aliases_only_exact_historical_forms_to_current_variables(self):
        from myflames.health import HEALTH_TAG, VARIABLES
        prefix = HEALTH_TAG + 'SHOW GLOBAL VARIABLES WHERE Variable_name IN '
        pre_duckdb = [name for name in VARIABLES if name not in HEALTH_DUCKDB_VARIABLES]
        pre_vsql = [name for name in pre_duckdb if name != 'villagesql_server_version']
        current = prefix + '(' + ', '.join("'%s'" % name for name in VARIABLES) + ')'
        pre_duckdb_sql = prefix + '(' + ', '.join("'%s'" % name for name in pre_duckdb) + ')'
        pre_vsql_sql = prefix + '(' + ', '.join("'%s'" % name for name in pre_vsql) + ')'
        for sql, answer in ((pre_vsql_sql, RESPONSE),
                            (pre_duckdb_sql, RESPONSE),
                            (pre_duckdb_sql, RESPONSE.replace('8.4.11', '8.4.11-villagesql-0.0.8'))):
            with self.subTest(sql=sql, answer=answer):
                conn = ReplayConn([[sql, answer]])
                self.assertEqual(conn.aliases, {current: sql})
                self.assertEqual(conn.run(current), answer)
                self.assertEqual([key for key in conn.answers if key not in conn.seen], [])
        vsql_without_vsql_var = ReplayConn([[pre_vsql_sql, RESPONSE.replace('8.4.11', '8.4.11-villagesql-0.0.8')]])
        self.assertEqual(vsql_without_vsql_var.aliases, {})

    def test_indexes_aliases_only_to_indexes_duckdb_variables_and_leaves_no_unseen_intermediate(self):
        from myflames.perf_common import PREFLIGHT_VARIABLES
        names = sorted(set(PREFLIGHT_VARIABLES))
        pre_vsql = [name for name in names if name != 'villagesql_server_version']
        current = statement(sorted(names + list(INDEXES_DUCKDB_VARIABLES)), tag='indexes')
        for variant, answer in ((pre_vsql, RESPONSE),
                                (names, RESPONSE),
                                (names, RESPONSE.replace('8.4.11', '8.4.11-villagesql-0.0.8'))):
            with self.subTest(variant=variant):
                recorded = statement(variant, tag='indexes')
                conn = ReplayConn([[recorded, answer]])
                self.assertEqual(conn.aliases, {current: recorded})
                self.assertEqual(conn.run(current), answer)
                self.assertEqual([key for key in conn.answers if key not in conn.seen], [])

    def test_checks_aliases_only_exact_pre_duckdb_lists_to_current_variables(self):
        from myflames.perf_common import PREFLIGHT_VARIABLES
        from myflames.server_checks import VARIABLES
        # The alias is derived from VARIABLES, so pin the two names it adds.
        for name in ('duckdb_mode', 'duckdb_memory_limit'):
            self.assertIn(name, VARIABLES)
        names = sorted(set(PREFLIGHT_VARIABLES + VARIABLES))
        old = [name for name in names if name not in ('duckdb_mode', 'duckdb_memory_limit')]
        pre_vsql = [name for name in old if name != 'villagesql_server_version']
        current = statement(names, tag='checks')
        for variant, answer in ((pre_vsql, RESPONSE), (old, RESPONSE),
                                (old, RESPONSE.replace('8.4.11', '8.4.11-villagesql-0.0.8'))):
            with self.subTest(size=len(variant), answer=answer[:20]):
                recorded = statement(variant, tag='checks')
                conn = ReplayConn([[recorded, answer]])
                self.assertEqual(conn.aliases, {current: recorded})
                self.assertEqual(conn.run(current), answer)
                self.assertEqual([key for key in conn.answers if key not in conn.seen], [])
        # A list that differs in any other name is a real change, never aliased.
        near_miss = statement([name for name in old if name != 'max_connections'], tag='checks')
        self.assertEqual(ReplayConn([[near_miss, RESPONSE]]).aliases, {})
        vsql_without_vsql_var = ReplayConn([[statement(pre_vsql, tag='checks'),
                                             RESPONSE.replace('8.4.11', '8.4.11-villagesql-0.0.8')]])
        self.assertEqual(vsql_without_vsql_var.aliases, {})

    def test_other_views_never_gain_duckdb_variables(self):
        for tag in ('config', 'waits', 'tables'):
            recorded = statement(NAMES, tag=tag)
            conn = ReplayConn([[recorded, RESPONSE]])
            expanded = statement(sorted(NAMES + ('villagesql_server_version',)), tag=tag)
            self.assertEqual(conn.aliases, {expanded: recorded})
            for duckdb_var in set(HEALTH_DUCKDB_VARIABLES + INDEXES_DUCKDB_VARIABLES + REPLICATION_DUCKDB_VARIABLES):
                with self.assertRaisesRegex(AssertionError, 'unexpected SQL'):
                    conn.run(statement(sorted(NAMES + ('villagesql_server_version', duckdb_var)), tag=tag))

    def test_expand_replication_variables_adds_only_replication_duckdb_names(self):
        recorded = statement(('enforce_gtid_consistency', 'version'), tag='replication')
        expanded = expand_replication_variables_sql(recorded)
        expected = statement(REPLICATION_DUCKDB_VARIABLES + ('enforce_gtid_consistency', 'version'), tag='replication')
        self.assertEqual(expanded, expected)
        self.assertNotIn('binlog_row_image', expanded)
        self.assertEqual(expand_replication_variables_sql(expanded), expanded)


if __name__ == '__main__':
    unittest.main()
