import json
import unittest
from pathlib import Path

from myflames.chart_data import build_chart_data
from myflames.digest import build_digest, build_digest_prompt, build_raw_prompt
from myflames.glossary import generate_executive_summary
from myflames.output_sidecar import build_sidecar, validate_sidecar
from myflames.parser import analyze_plan, parse_explain
from test_chart_data import validate, SCHEMA, COMPACT_SCHEMA

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = (
    ROOT / 'test/fixtures/duckdb/mariadb-11.8.10/duckdb_q2b.analyze.json',
    ROOT / 'test/fixtures/duckdb/alisql-8.0.44-3/duckdb_q2b.analyze.json',
)


class DuckDBOutputContracts(unittest.TestCase):
    def test_fixtures_validate_sidecar_and_both_chart_schemas(self):
        for path in FIXTURES:
            root = parse_explain(path.read_text(encoding='utf-8'))
            analysis = analyze_plan(root)
            sidecar = build_sidecar(root, analysis)
            validate_sidecar(sidecar)
            self.assertEqual(sidecar['source']['engine'], 'duckdb')
            validate(build_chart_data(root), SCHEMA)
            validate(build_chart_data(root, compact=True), COMPACT_SCHEMA)

    def test_duckdb_contract_wording_and_prompt(self):
        root = parse_explain(FIXTURES[0].read_text(encoding='utf-8'))
        analysis = analyze_plan(root)
        sidecar = build_sidecar(root, analysis)
        digest = build_digest(sidecar)
        self.assertIn('duckdb', digest.lower())
        self.assertNotIn('engine unknown', digest.lower())
        self.assertNotIn('dev.mysql.com', json.dumps(sidecar.get('findings', [])))
        self.assertIn('DuckDB running inside MariaDB or AliSQL', build_raw_prompt('{}', engine='duckdb'))
        self.assertIn('DuckDB running inside MariaDB or AliSQL', build_digest_prompt(digest, engine='duckdb'))
        self.assertIn('CPU time summed over threads', generate_executive_summary(root, analysis))
        data = build_chart_data(root)
        self.assertEqual(data['timing_basis'], 'cpu_summed_over_threads')
        self.assertEqual(data.get('wall_ms'), root.get('duckdb_wall_ms'))


class DuckDBRenderedTiming(unittest.TestCase):
    """Orchestrator review: rendered outputs name the timing basis, and the
    token-savings section still renders (a scope error once hid it)."""

    MYSQL = ROOT / 'test/fixtures/explain-001-table-scan-users-no-filter.json'

    def test_html_report_labels_cpu_time_and_keeps_token_savings(self):
        from myflames.output_html_report import render_html_report
        for path in FIXTURES:
            html = render_html_report(path.read_text(encoding='utf-8'), view_type='flamegraph')
            self.assertIn('ms CPU time (summed over threads)', html)
            self.assertIn('class="token-savings"', html)
        html = render_html_report(self.MYSQL.read_text(encoding='utf-8'), view_type='flamegraph')
        self.assertIn('class="token-savings"', html)
        self.assertNotIn('summed over threads', html)

    def test_summary_wall_time_keeps_precision(self):
        root = parse_explain(FIXTURES[0].read_text(encoding='utf-8'))
        root = dict(root, duckdb_wall_ms=0.4)
        self.assertIn('(0.40 ms wall time)', generate_executive_summary(root, analyze_plan(root)))
        mysql = parse_explain(self.MYSQL.read_text(encoding='utf-8'))
        self.assertNotIn('CPU time', generate_executive_summary(mysql, analyze_plan(mysql)))

    def test_compare_and_workbench_name_the_timing_basis(self):
        from myflames.output_compare import render_compare
        from myflames.output_workbench import render_workbench
        duck = FIXTURES[0].read_text(encoding='utf-8')
        mysql = self.MYSQL.read_text(encoding='utf-8')
        self.assertIn('Query time: CPU time (summed over threads)', render_compare(duck, duck))
        self.assertIn('not comparable', render_compare(mysql, duck))
        self.assertNotIn('summed over threads', render_compare(mysql, mysql))
        self.assertIn('CPU time (ms, summed over threads)', render_workbench(parse_explain(duck)))
        self.assertNotIn('summed over threads', render_workbench(parse_explain(mysql)))
