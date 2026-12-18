"""DuckDB literal hiding at the raw-plan and report export boundaries."""
import copy
import json
import os
import sys
import unittest
from unittest import mock

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(TEST_DIR))

from myflames.output_html_report import render_html_report
from myflames.output_sidecar import build_sidecar
from myflames.parser import analyze_plan, flatten_nodes, hide_plan_json_literals, parse_explain
from myflames.plan_privacy import (
    _hide_duckdb_extra,
    _hide_schema_literals,
    hide_analysis_literals,
    hide_duckdb_literals,
    hide_literals,
    hide_plan_literals,
    hide_prose_literals,
    plan_literal_labels,
)


class TestDuckDBExpressionPrivacy(unittest.TestCase):
    def test_expression_literals_and_column_references(self):
        cases = {
            '"/"(#3, CAST(#2 AS DOUBLE))': '"/"(#3, CAST(#2 AS DOUBLE))',
            '#2': '#2',
            'count_star()': 'count_star()',
            'optional: customer_id IN PRF(customer_id)': 'optional: customer_id IN PRF(customer_id)',
            'customer_id = customer_id': 'customer_id = customer_id',
            "s = 'TOPSECRET'": 's = ?',
            'ssn>=123456789': 'ssn>=?',
            "x = 'it''s'::VARCHAR": 'x = ?::VARCHAR',
            "d >= '2024-01-01'::DATE": 'd >= ?::DATE',
            'v BETWEEN 1.5 AND 2e3': 'v BETWEEN ? AND ?',
            'col2 + t1.c3 + __duckdb.duck_lab.events': 'col2 + t1.c3 + __duckdb.duck_lab.events',
            '"col2" = -0.5 OR "a""2" = +2E-3': '"col2" = -? OR "a""2" = +?',
            "coalesce(#2, 'x') + .25": 'coalesce(#2, ?) + ?',
            "x = 'unterminated": 'x = ?',
            'x = $$PRIVATE$$ OR id=987_654_321': 'x = ? OR id=?',
            'x = $tag$PRIVATE ) \' " $other$ $tag$': 'x = ?',
            'x = $Tag_1$PRIVATE$Tag_1$': 'x = ?',
            'x = $$unfinished': 'x = ?',
            r"x = E'PRIV\'ATE' OR n=1_234.5_6e+7_8": 'x = ? OR n=?',
            'x = 0xDEAD_BEEF OR y=.1_2E-3_4': 'x = ? OR y=?',
            'x = 0b1010 OR y=0b10_10': 'x = ? OR y=?',
            '"PRIVATE" = $$hidden$$ AND #123 = 987_654_321': '"PRIVATE" = ? AND #123 = ?',
            'SELECT 1 -- PRIVATE\n/* PRIVATE /* nested */ PRIVATE */ #2': 'SELECT ? ?\n? #2',
            "SELECT X'DEADBEEF', B'1010', N'secret'": 'SELECT ?, ?, ?',
            "SELECT x'deadbeef', b'1010', n'secret'": 'SELECT ?, ?, ?',
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                hidden = hide_duckdb_literals(text)
                self.assertEqual(hidden, expected)
                self.assertEqual(hide_duckdb_literals(hidden), hidden)

    def test_prose_prefixed_literals_and_apostrophe_control(self):
        cases = (
            ("Filter: X'DEADBEEF' AND B'1010' AND N'secret' (Bob's 42 rows)",
             "Filter: ? AND ? AND ? (Bob's 42 rows)"),
            ("x'deadbeef', b'1010', n'secret' in Bob's query",
             "?, ?, ? in Bob's query"),
            (r"Filter: E'PRIV\'ATE' AND X'CAFE' (don't hide 7 rows)",
             "Filter: ? AND ? (don't hide 7 rows)"),
            ("Bob's colX'keep' 123X'keep' _n'keep' users' (42 rows)",
             "Bob's colX'keep' 123X'keep' _n'keep' users' (42 rows)"),
        )
        for text, expected in cases:
            with self.subTest(text=text):
                hidden = hide_prose_literals(text, duckdb=True)
                self.assertEqual(hidden, expected)
                for secret in ('DEADBEEF', '1010', 'secret', 'deadbeef', 'PRIV', 'CAFE'):
                    self.assertNotIn(secret, hidden)

    def test_extra_info_allowlist_and_unknown_keys(self):
        metadata = {"Estimated Cardinality": "123456789", "Table": "__duckdb.db2.table3",
                    "Type": "Sequential Scan", "Join Type": "INNER"}
        expressions = {
            "Filters": "s = 'TOPSECRET' AND ssn = 987654321",
            "Conditions": ["s = 'TOPSECRET'", "ssn = 987654321"],
            "Projections": ["'TOPSECRET'", "987654321", '#2', '"/"(#3, CAST(#2 AS DOUBLE))'],
            "Aggregates": ["count_star()", "sum(987654321)"],
            "Groups": ["#2", "'TOPSECRET'"],
            "Dynamic Filters": "optional: ssn>=987654321",
            "Future DuckDB Key": ["'TOPSECRET'", "987654321"],
            "Nested Future Key": {"value": "'TOPSECRET'", "Table": "'TOPSECRET'"},
        }
        original = {"extra_info": dict(metadata, **expressions)}
        snapshot = copy.deepcopy(original)
        result = hide_plan_literals(original)
        self.assertEqual(original, snapshot)
        self.assertNotIn('TOPSECRET', json.dumps(result))
        self.assertNotIn('987654321', json.dumps(result))
        for key, value in metadata.items():
            self.assertEqual(result["extra_info"][key], value)
        self.assertEqual(result["extra_info"]["Projections"],
                         ['?', '?', '#2', '"/"(#3, CAST(#2 AS DOUBLE))'])

    def test_mysql_and_mariadb_fields_keep_existing_rules(self):
        plan = {"operation": 'Filter: x = "private"', "condition": "id = 123 # private",
                "actual_rows": 123, "table_name": "table123", "estimated_rows": 456}
        result = hide_plan_literals(plan)
        self.assertEqual(result["operation"], 'Filter: x = ?')
        self.assertEqual(result["condition"], 'id = ? ?')
        for field in ('actual_rows', 'table_name', 'estimated_rows'):
            self.assertEqual(result[field], plan[field])


class TestDuckDBExportPrivacy(unittest.TestCase):
    def test_extended_literals_in_recorded_profiles_on_every_sharing_path(self):
        from myflames import ui
        from myflames.chart_data import build_chart_data
        from myflames.digest import build_digest
        from myflames.parser import hide_parsed_plan_literals
        from myflames.plan_privacy import hide_analysis_literals, plan_literal_labels
        expression = (r'"identifier987" = $$PRIVATE_DOLLAR$$ OR x=$tag$PRIVATE_TAG$tag$ '
                      r"OR x=E'PRIVATE_ESC\'APED' OR id=987_654_321 OR n=1_234.5_6e+7_8 OR h=0xDEAD_BEEF")
        query = 'SELECT "identifier987" FROM events WHERE ' + expression
        secrets = ['PRIVATE_DOLLAR', 'PRIVATE_TAG', 'PRIVATE_ESC', '987_654_321', '1_234.5_6e+7_8', '0xDEAD_BEEF']
        for folder in ['mariadb-11.8.10', 'alisql-8.0.44-3']:
            with self.subTest(folder=folder):
                path = os.path.join(TEST_DIR, 'fixtures', 'duckdb', folder, 'duckdb_q2b.analyze.json')
                with open(path, encoding='utf-8') as handle:
                    data = json.load(handle)
                if 'operator' in data:
                    data['query']['sql'] = query
                    nodes = data['operator']
                else:
                    data['query_name'] = query
                    nodes = data['children']
                stack = list(nodes)
                while stack:
                    node = stack.pop()
                    node.setdefault('extra_info', {})['Conditions'] = expression
                    stack.extend(node.get('children', []))
                text = json.dumps(data)
                root = parse_explain(text)
                sidecar = build_sidecar(root, analyze_plan(root), query_raw=query)
                hidden_sidecar = hide_analysis_literals(sidecar, plan_literal_labels(root))
                hidden_text = hide_plan_json_literals(text)
                paths = {
                    'raw profile': hidden_text,
                    'HTML report': ui.api_response('/api/report', {'plan': text, 'query': query, 'hide_literals': True})['html'],
                    'JSON report': ui.api_response('/api/report', {'plan': text, 'query': query, 'hide_literals': True, 'format': 'json'}),
                    'supplied sidecar': ui.api_response('/api/report', {'plan': text, 'analysis': sidecar, 'hide_literals': True, 'format': 'json'}),
                    'chart from raw': build_chart_data(parse_explain(hidden_text)),
                    'chart from tree': build_chart_data(hide_parsed_plan_literals(root)),
                    'sidecar': hidden_sidecar,
                    'digest': build_digest(hidden_sidecar),
                }
                for name, value in paths.items():
                    rendered = value if isinstance(value, str) else json.dumps(value)
                    with self.subTest(path=name):
                        for secret in secrets:
                            self.assertNotIn(secret, rendered)
                self.assertIn('"identifier987"', json.loads(hidden_text).get('query', {}).get('sql',
                              json.loads(hidden_text).get('query_name', '')))
                self.assertEqual(json.loads(text), data)
                for secret in secrets:
                    self.assertIn(secret, text)
                    self.assertIn(secret, json.dumps(sidecar))
                self.assertIn('PRIVATE_DOLLAR', ui.api_response('/api/report', {'plan': text, 'query': query})['html'])

    def test_recorded_profiles_hide_secrets_in_all_export_paths(self):
        # Each field carries distinct values so a different redacted field
        # cannot accidentally satisfy a negative control.
        secrets = {
            "Filters": ("SECRET_F", "912345671"),
            "Conditions": ("SECRET_C", "912345672"),
            "Projections": ("SECRET_P", "912345673"),
            "Dynamic Filters": ("SECRET_D", "912345674"),
            "Unrecognized Expression": ("SECRET_U", "912345675"),
        }
        query = "SELECT 'QUERY_PRIVATE', 912345676 FROM events"
        all_secrets = [value for pair in secrets.values() for value in pair] + ['QUERY_PRIVATE', '912345676']
        for folder in ('mariadb-11.8.10', 'alisql-8.0.44-3'):
            for suffix in ('analyze', 'explain'):
                for list_values in (False, True):
                    with self.subTest(folder=folder, suffix=suffix, list_values=list_values):
                        path = os.path.join(TEST_DIR, 'fixtures', 'duckdb', folder,
                                            'duckdb_q2b.' + suffix + '.json')
                        with open(path, encoding='utf-8') as handle:
                            data = json.load(handle)
                        if isinstance(data, dict):
                            if 'operator' in data:
                                data['query']['sql'] = query
                                operators = data['operator']
                            else:
                                data['query_name'] = query
                                operators = data['children']
                        else:
                            operators = data
                        stack = list(operators)
                        while stack:
                            node = stack.pop()
                            extra = node.setdefault('extra_info', {})
                            for field, (string, number) in secrets.items():
                                parts = ["s = '%s'" % string, 'ssn >= ' + number]
                                extra[field] = parts if list_values else ' AND '.join(parts)
                            stack.extend(node.get('children', []))
                        original = copy.deepcopy(data)
                        text = json.dumps(data)
                        hidden = hide_plan_json_literals(text)
                        for secret in all_secrets:
                            self.assertNotIn(secret, hidden)
                        self.assertEqual(data, original)
                        self.assertEqual(hide_plan_json_literals(hidden), hidden)

                        raw_root, hidden_root = parse_explain(text), parse_explain(hidden)
                        before, after = list(flatten_nodes(raw_root)), list(flatten_nodes(hidden_root))
                        self.assertEqual(len(before), len(after))
                        self.assertEqual([n['details']['estimated_rows'] for n in before],
                                         [n['details']['estimated_rows'] for n in after])
                        self.assertEqual([n['total_time'] for n in before], [n['total_time'] for n in after])

                        html = render_html_report(text, view_type='flamegraph', query_text=query, hide_literals=True)
                        visible_html = render_html_report(text, view_type='flamegraph', query_text=query)
                        # ui.py /api/report format=json: redact raw JSON,
                        # reparse, analyze, then build_sidecar with hidden SQL.
                        sidecar = json.dumps(build_sidecar(hidden_root, analyze_plan(hidden_root),
                                                         query_raw=hide_literals(query)))
                        visible_sidecar = json.dumps(build_sidecar(raw_root, analyze_plan(raw_root), query_raw=query))
                        for secret in all_secrets:
                            self.assertNotIn(secret, html)
                            self.assertNotIn(secret, sidecar)
                        # Conditions and query SQL reach both export formats.
                        # Other extra_info keys can be omitted by normalization,
                        # so their negative control is the original raw JSON.
                        for pair in secrets.values():
                            for secret in pair:
                                self.assertIn(secret, text)
                        for secret in secrets['Conditions'] + ('QUERY_PRIVATE', '912345676'):
                            self.assertIn(secret, visible_html)
                            self.assertIn(secret, visible_sidecar)
                        if isinstance(data, dict):
                            self.assertIn('QUERY_PRIVATE', text)
                            self.assertIn('912345676', text)

    def test_extra_info_non_allowlisted_numbers_are_hidden_keeping_bool_and_none(self):
        extra = {
            'Estimated Cardinality': 123456,
            'Table': '__duckdb.db.t',
            'Type': 'SEQ_SCAN',
            'Join Type': 'INNER',
            'NumericRaw': 999888777,
            'FloatRaw': 3.14159,
            'BoolTrue': True,
            'BoolFalse': False,
            'NullVal': None,
            'Nested': [999888777, -2.5, True, False, None, "s = 'SECRET'"],
            'NestedDict': {'count': 777666555, 'flag': True, 'empty': None},
        }
        snapshot = copy.deepcopy(extra)
        direct = _hide_duckdb_extra({k: v for k, v in extra.items()
                                     if k not in ('Estimated Cardinality', 'Table', 'Type', 'Join Type')})
        self.assertEqual(direct['NumericRaw'], '?')
        self.assertEqual(direct['FloatRaw'], '?')
        self.assertIs(direct['BoolTrue'], True)
        self.assertIs(direct['BoolFalse'], False)
        self.assertIsNone(direct['NullVal'])
        self.assertEqual(direct['Nested'], ['?', '?', True, False, None, 's = ?'])
        self.assertEqual(direct['NestedDict'], {'count': '?', 'flag': True, 'empty': None})

        plan = {'extra_info': extra}
        redacted = hide_plan_literals(plan)
        self.assertEqual(extra, snapshot)
        self.assertEqual(redacted['extra_info']['Estimated Cardinality'], 123456)
        self.assertEqual(redacted['extra_info']['NumericRaw'], '?')
        self.assertEqual(redacted['extra_info']['FloatRaw'], '?')
        self.assertIs(redacted['extra_info']['BoolTrue'], True)
        self.assertIs(redacted['extra_info']['BoolFalse'], False)
        self.assertIsNone(redacted['extra_info']['NullVal'])
        self.assertEqual(redacted['extra_info']['Nested'], ['?', '?', True, False, None, 's = ?'])

        path = os.path.join(TEST_DIR, 'fixtures', 'duckdb', 'mariadb-11.8.10', 'duckdb_q2b.analyze.json')
        with open(path, encoding='utf-8') as handle:
            profile = json.load(handle)
        profile['operator'][0].setdefault('extra_info', {})['NumericRaw'] = 999888777
        hidden_profile = hide_plan_json_literals(json.dumps(profile))
        self.assertNotIn('999888777', hidden_profile)
        self.assertEqual(json.loads(hidden_profile)['operator'][0]['extra_info']['NumericRaw'], '?')

    def test_html_report_title_uses_duckdb_rules_when_plan_is_duckdb(self):
        title = 'Plan for $$TITLE_SECRET$$ and 123_456_789 and "col123" and $t$TAG_SECRET$t$'
        for folder in ('mariadb-11.8.10', 'alisql-8.0.44-3'):
            with self.subTest(folder=folder):
                path = os.path.join(TEST_DIR, 'fixtures', 'duckdb', folder, 'duckdb_q2b.analyze.json')
                with open(path, encoding='utf-8') as handle:
                    raw = handle.read()
                html = render_html_report(raw, view_type='flamegraph', title=title, hide_literals=True)
                for secret in ('TITLE_SECRET', '123_456_789', 'TAG_SECRET'):
                    self.assertNotIn(secret, html)
                self.assertIn('Plan for ? and ? and &quot;col123&quot; and ?', html)
                default_html = render_html_report(raw, view_type='flamegraph', hide_literals=True)
                self.assertIn('DuckDB Query Plan', default_html)

    def test_deep_nesting_raises_value_error_in_every_literal_hiding_entry_point(self):
        from myflames import ui

        deep_extra_text = '{"extra_info": ' + '{"a": ' * 1500 + '"secret"' + '}' * 1500 + '}'
        for label, fn in (
            ('hide_plan_json_literals', lambda: hide_plan_json_literals(deep_extra_text)),
            ('render_html_report', lambda: render_html_report(deep_extra_text, hide_literals=True)),
            ('/api/report', lambda: ui.api_response('/api/report', {'plan': deep_extra_text, 'hide_literals': True})),
        ):
            with self.subTest(path=label):
                with self.assertRaisesRegex(ValueError, 'maximum 80 levels'):
                    fn()

        path = os.path.join(TEST_DIR, 'fixtures', 'duckdb', 'mariadb-11.8.10', 'duckdb_q2b.analyze.json')
        with open(path, encoding='utf-8') as handle:
            duck_text = handle.read()
        duck_marker = json.loads(duck_text)
        duck_marker['operator'][0]['extra_info'] = '__DEEP_EXTRA__'
        deep_duck_text = json.dumps(duck_marker).replace(
            '"__DEEP_EXTRA__"', '{"a":' * 1500 + '"secret"' + '}' * 1500)
        for label, fn in (
            ('duckdb hide_plan_json_literals', lambda: hide_plan_json_literals(deep_duck_text)),
            ('duckdb render_html_report', lambda: render_html_report(deep_duck_text, hide_literals=True)),
            ('duckdb /api/report', lambda: ui.api_response('/api/report', {'plan': deep_duck_text, 'hide_literals': True})),
        ):
            with self.subTest(path=label):
                with self.assertRaisesRegex(ValueError, 'maximum 80 levels'):
                    fn()

        deep_obj = 'secret'
        for _ in range(1500):
            deep_obj = {'a': deep_obj}

        for label, fn in (
            ('_hide_duckdb_extra', lambda: _hide_duckdb_extra(deep_obj)),
            ('hide_plan_literals', lambda: hide_plan_literals({'extra_info': deep_obj})),
            ('hide_plan_literals nested', lambda: hide_plan_literals(deep_obj)),
        ):
            with self.subTest(path=label):
                with self.assertRaisesRegex(ValueError, 'maximum 80 levels'):
                    fn()

        deep_hostile = 'secret'
        for _ in range(300):
            deep_hostile = {'a': deep_hostile}
        deep_list = 'secret'
        for _ in range(300):
            deep_list = [deep_list]

        root = parse_explain(duck_text)
        deep_sidecar = build_sidecar(root, analyze_plan(root))
        deep_sidecar['collected'] = {'extra': deep_hostile}

        for label, fn in (
            ('hide_analysis_literals', lambda: hide_analysis_literals(deep_sidecar)),
            ('_hide_schema_literals', lambda: _hide_schema_literals(deep_hostile)),
            ('hide_analysis_literals schema', lambda: hide_analysis_literals({'collected': {'schema': {'t': deep_hostile}}})),
            ('hide_analysis_literals lookup_preview', lambda: hide_analysis_literals({'lookup_condition': 'a <-> 1', 'note': deep_list})),
            ('/api/report supplied analysis', lambda: ui.api_response('/api/report', {
                'plan': duck_text, 'format': 'json', 'hide_literals': True, 'analysis': deep_sidecar,
            })),
        ):
            with self.subTest(path=label):
                with self.assertRaisesRegex(ValueError, 'maximum 256 levels'):
                    fn()

    def test_depth_boundary_matches_parser_and_validates_before_redacting(self):
        # Parser and raw-plan literal hiding accept depth 80 (79 nested lists
        # inside root dict) and reject depth 81 (80 nested lists inside root dict).
        for depth, accepted in ((79, True), (80, False)):
            text = ('{"operation":"Table scan on t","metadata":' +
                    '[' * depth + '"secret"' + ']' * depth + '}')
            obj = json.loads(text)
            with self.subTest(raw_depth=depth):
                if accepted:
                    self.assertEqual(parse_explain(text)['engine'], 'mysql')
                    hide_plan_json_literals(text)
                    hide_plan_literals(obj)
                else:
                    for fn in (
                        lambda: parse_explain(text),
                        lambda: hide_plan_json_literals(text),
                        lambda: hide_plan_literals(obj),
                    ):
                        with self.assertRaisesRegex(ValueError, 'maximum 80 levels'):
                            fn()

        # Generated analysis/schema structures allow 256 levels and reject > 256,
        # even under a deep caller stack (about 150 frames).
        def under_deep_stack(depth_frames, fn):
            if depth_frames <= 0:
                return fn()
            return under_deep_stack(depth_frames - 1, fn)

        for depth, accepted in ((256, True), (257, False)):
            analysis = "'secret'"
            for _ in range(depth):
                analysis = {'a': analysis}
            with self.subTest(analysis_depth=depth):
                if accepted:
                    self.assertIsInstance(under_deep_stack(150, lambda: hide_analysis_literals(analysis)), dict)
                    self.assertIsInstance(under_deep_stack(150, lambda: _hide_schema_literals(analysis)), dict)
                else:
                    with self.assertRaisesRegex(ValueError, 'maximum 256 levels'):
                        under_deep_stack(150, lambda: hide_analysis_literals(analysis))
                    with self.assertRaisesRegex(ValueError, 'maximum 256 levels'):
                        under_deep_stack(150, lambda: _hide_schema_literals(analysis))

        # _hide_duckdb_extra boundary: 80 dicts wrapping "secret" -> depth 80 (accepted),
        # 81 dicts wrapping "secret" -> depth 81 (rejected).
        ok_extra = "'secret'"
        for _ in range(80):
            ok_extra = {'a': ok_extra}
        self.assertIsInstance(_hide_duckdb_extra(ok_extra), dict)
        too_deep_extra = {'a': ok_extra}
        with self.assertRaisesRegex(ValueError, 'maximum 80 levels'):
            _hide_duckdb_extra(too_deep_extra)

        too_deep_analysis = "'secret'"
        for _ in range(257):
            too_deep_analysis = {'a': too_deep_analysis}

        # Validation must happen before any literal redaction runs.
        with mock.patch('myflames.plan_privacy.hide_duckdb_literals') as hide_duck:
            with self.assertRaisesRegex(ValueError, 'maximum 80 levels'):
                hide_plan_literals({'query': {'sql': "SELECT 'x'"}, 'extra_info': too_deep_extra})
            with self.assertRaisesRegex(ValueError, 'maximum 80 levels'):
                _hide_duckdb_extra({'ok': "SELECT 'x'", 'deep': too_deep_extra})
            with self.assertRaisesRegex(ValueError, 'maximum 256 levels'):
                hide_analysis_literals({'source': {'engine': 'duckdb'}, 'raw': "SELECT 'x'", 'extra': too_deep_analysis})
            hide_duck.assert_not_called()

    def test_flat_mariadb_joins_export_with_hidden_literals(self):
        from myflames import ui

        for table_count in (41, 61):
            with self.subTest(table_count=table_count):
                raw = json.dumps({
                    'query_block': {
                        'select_id': 1,
                        'nested_loop': [
                            {
                                'table': {
                                    'table_name': 't%d' % i,
                                    'access_type': 'ALL',
                                    'r_loops': 1,
                                    'r_rows': 5,
                                    'r_total_time_ms': 0.1,
                                    'attached_condition': "t%d.col = 'MARIADB_SECRET_%d'" % (i, i),
                                }
                            }
                            for i in range(1, table_count + 1)
                        ],
                    }
                })
                query = "SELECT 'QUERY_SECRET_VAL' FROM t1"
                html = render_html_report(raw, query_text=query, hide_literals=True)
                self.assertIn('Literal values hidden', html)
                self.assertNotIn('QUERY_SECRET_VAL', html)

                root = parse_explain(raw)
                sidecar = build_sidecar(root, analyze_plan(root), query_raw=query)
                hidden_sidecar = hide_analysis_literals(sidecar, plan_literal_labels(root))
                self.assertNotIn('QUERY_SECRET_VAL', json.dumps(hidden_sidecar))

                api_html = ui.api_response('/api/report', {
                    'plan': raw, 'query': query, 'hide_literals': True,
                })['html']
                api_json = ui.api_response('/api/report', {
                    'plan': raw, 'format': 'json', 'analysis': sidecar, 'hide_literals': True,
                })['analysis']
                for i in range(1, table_count + 1):
                    secret = 'MARIADB_SECRET_%d' % i
                    self.assertNotIn(secret, html)
                    self.assertNotIn(secret, json.dumps(hidden_sidecar))
                    self.assertNotIn(secret, api_html)
                    self.assertNotIn(secret, json.dumps(api_json))


if __name__ == '__main__':
    unittest.main()
