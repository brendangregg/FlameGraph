"""Timing comparisons must use the same measurement basis on both sides."""
from html.parser import HTMLParser
import json
from pathlib import Path
import unittest

from myflames.output_compare import render_compare


class TimingCells(HTMLParser):
    def __init__(self):
        super().__init__()
        self.rows = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'tr' and 'data-match-method' in attrs:
            self.rows.append(attrs)


class DuckDBComparisonTests(unittest.TestCase):
    def test_cross_engine_times_have_no_verdict_delta_or_color(self):
        fixtures = Path(__file__).parent / 'fixtures'
        mysql = (fixtures / 'explain-001-table-scan-users-no-filter.json').read_text()
        duck = (fixtures / 'duckdb/alisql-8.0.44-3/duckdb_q2b.analyze.json').read_text()
        for before, after in [(mysql, duck), (duck, mysql)]:
            with self.subTest(duckdb_before=before == duck):
                html = render_compare(before, after)
                self.assertIn('not comparable', html)
                self.assertNotIn('Query got faster', html)
                self.assertNotIn('Query got slower', html)
                self.assertNotIn('Query time unchanged', html)
                self.assertNotRegex(html, r'[+\-]?\d+\.\d+%')
                self.assertIn('Before: ' + ('CPU time (summed over threads)' if before == duck else 'Wall time'), html)
                self.assertIn('After: ' + ('CPU time (summed over threads)' if after == duck else 'Wall time'), html)
                self.assertRegex(html, r'class="card neutral">\s*<div class="val">Not comparable</div>')
                rows = TimingCells()
                rows.feed(html)
                self.assertTrue(rows.rows)
                self.assertTrue(all(row['class'] == 'neutral' for row in rows.rows))
                self.assertIn('Rows (before)', html)
                self.assertIn('Rows (after)', html)
                self.assertIn('Operators (before / after)', html)

    def test_matching_operators_also_suppress_timing_deltas(self):
        duck = json.dumps({'latency': 1, 'cpu_time': 0.01, 'children': [
            {'operator_name': 'SEQ_SCAN', 'operator_timing': 0.01, 'operator_cardinality': 7,
             'extra_info': {'Table': 'events'}, 'children': []}]})
        mysql = json.dumps({'operation': 'Table scan on events', 'table_name': 'events', 'actual_last_row_ms': 100,
                            'actual_rows': 11, 'actual_loops': 1})
        html = render_compare(mysql, duck)
        self.assertNotIn('Query got faster', html)
        self.assertNotRegex(html, r'<tr class="(?:better|worse)"')
        self.assertIn('<td>11</td><td>7</td>', html)
        self.assertIn('<td class="neutral">Not comparable</td>', html)

    def test_same_engine_keeps_timing_verdicts(self):
        before = {'operation': 'Table scan on events', 'actual_last_row_ms': 100,
                  'actual_rows': 11, 'actual_loops': 1}
        after = dict(before, actual_last_row_ms=50)
        html = render_compare(json.dumps(before), json.dumps(after))
        self.assertIn('Query got faster', html)
        self.assertIn('50.0%', html)
        self.assertIn('class="card better"', html)
        self.assertNotIn('not comparable', html)

    def test_compare_title_applies_duckdb_and_mysql_redaction_when_either_side_is_duckdb(self):
        fixtures = Path(__file__).parent / 'fixtures'
        mysql = (fixtures / 'explain-001-table-scan-users-no-filter.json').read_text()
        duck = (fixtures / 'duckdb/alisql-8.0.44-3/duckdb_q2b.analyze.json').read_text()
        title = (
            'Plan for $$TITLE_SECRET$$ and 123_456_789 and "DQ_SECRET" '
            "and 'SQ_SECRET' and /* a /* b */ COMMENT_SECRET */"
        )
        for before, after in [(mysql, duck), (duck, mysql), (duck, duck)]:
            with self.subTest(before_duck=before == duck, after_duck=after == duck):
                html = render_compare(before, after, title=title, hide_literals=True)
                for secret in ('TITLE_SECRET', '123_456_789', 'DQ_SECRET', 'SQ_SECRET', 'COMMENT_SECRET'):
                    self.assertNotIn(secret, html)
                self.assertIn('Plan for ? and ? and ? and ? and ?', html)

        tricky = r"Plan for 'a\' MYSQL_SECRET' and $$DUCK_SECRET$$"
        html = render_compare(mysql, duck, title=tricky, hide_literals=True)
        self.assertNotIn('MYSQL_SECRET', html)
        self.assertNotIn('DUCK_SECRET', html)

        mysql_title = "Plan for 'MYSQL_SECRET'"
        self.assertNotIn('MYSQL_SECRET', render_compare(mysql, mysql, title=mysql_title, hide_literals=True))
        unhidden = render_compare(mysql, duck, title=title, hide_literals=False)
        self.assertIn('TITLE_SECRET', unhidden)
        self.assertIn('123_456_789', unhidden)

    def test_estimate_only_duckdb_fixture_reports_not_measured_never_cpu_or_not_comparable(self):
        fixtures = Path(__file__).parent / 'fixtures'
        duck_est = (fixtures / 'duckdb/mariadb-11.8.10/duckdb_q1.explain.json').read_text(encoding='utf-8')
        mysql = (fixtures / 'explain-001-table-scan-users-no-filter.json').read_text(encoding='utf-8')

        same_html = render_compare(duck_est, duck_est)
        self.assertIn('Query time: Timing not measured', same_html)
        self.assertIn('Timing comparison unavailable', same_html)
        self.assertNotIn('CPU time', same_html)
        self.assertNotIn('summed over threads', same_html)
        self.assertNotIn('Wall time', same_html)
        self.assertNotIn('Not comparable', same_html)
        self.assertNotIn('not comparable', same_html)

        for before, after, expected_basis in (
            (duck_est, mysql, 'Before: Timing not measured; After: Wall time'),
            (mysql, duck_est, 'Before: Wall time; After: Timing not measured'),
        ):
            with self.subTest(expected_basis=expected_basis):
                html = render_compare(before, after)
                self.assertIn(expected_basis, html)
                self.assertIn('Timing comparison unavailable', html)
                self.assertNotIn('CPU time', html)
                self.assertNotIn('summed over threads', html)
                self.assertNotIn('Not comparable', html)
                self.assertNotIn('not comparable', html)


if __name__ == '__main__':
    unittest.main()
