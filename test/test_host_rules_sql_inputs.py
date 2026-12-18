"""Every SQL variable a host check reads is in host_rules.SQL_VARIABLES.

Health reads only its own few variables; Health, the Full analysis report and
Read host top them up from SQL_VARIABLES (remote_trace._sql_variables). A
name missing from the list would leave its check "unknown" on real servers,
which mocked unit tests never show.
"""
import inspect
import re
import unittest
from unittest import mock

from myflames import host_rules, remote_trace

_READS = re.compile(r'(?:variables\.get|_read_nonneg|_read_int|_read_var|_var)\(\s*"([a-z0-9_]+)"'
                    r'|_sql_setting\(\s*variables\s*,\s*"([a-z0-9_]+)"')


class SqlInputsTests(unittest.TestCase):
    def test_every_variable_a_check_reads_is_listed(self):
        source = inspect.getsource(host_rules)
        names = {a or b for a, b in _READS.findall(source)}
        self.assertTrue(names, "the pattern still finds the variable reads")
        self.assertEqual(sorted(names - set(host_rules.SQL_VARIABLES)), [])

    def test_sql_variables_tops_up_health_in_one_statement(self):
        conn = mock.Mock()
        seen = []

        def rows(_conn, sql):
            seen.append(sql)
            return [[name, "1"] for name in re.findall(r"'([a-z0-9_]+)'", sql)]
        with mock.patch('myflames.health._rows', side_effect=rows), \
                mock.patch('myflames.health.read_variables', return_value={'max_connections': '100'}):
            got = remote_trace._sql_variables(conn)
        self.assertEqual(len(seen), 1)
        self.assertNotIn("'max_connections'", seen[0])
        self.assertEqual(got['max_connections'], '100')
        for name in host_rules.SQL_VARIABLES:
            self.assertIn(name, got)
        # Already complete: no statement at all.
        seen.clear()
        with mock.patch('myflames.health._rows', side_effect=rows):
            remote_trace._sql_variables(conn, dict.fromkeys(host_rules.SQL_VARIABLES, "1"))
        self.assertEqual(seen, [])
