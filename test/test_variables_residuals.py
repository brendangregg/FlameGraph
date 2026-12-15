"""Abuse-case tests for exact variable value checks and sensitive refusal reasons.

Synthetic server reads only; real normalization, plan building, privacy
boundaries, policy gates and audit persistence run unchanged.
"""
import copy
import json
import os
import re
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, os.path.dirname(__file__))

from _perf_replay import FakeFactory  # noqa: E402
from _reviewed_replay import ReplayConn  # noqa: E402
from test_variables import mariadb_variable, mysql_variable  # noqa: E402
from test_vsql_fix1_fx1 import secret_info  # noqa: E402
from myflames import dbops, ui, variables as V  # noqa: E402
from myflames.workspace_store import WorkspaceStore  # noqa: E402

MARKER = 'S3CR3T-ab12'


def _plan_via_conn(info_or_v, value, mode='global', from_info=False):
    conn = ReplayConn([[V.TAG + 'SHOW GRANTS', '']])
    if from_info:
        with mock.patch.object(V, '_read', return_value=info_or_v):
            return V.plan_change(conn, info_or_v['name'], value, mode), conn
    with mock.patch.object(V, 'read_variable', return_value=info_or_v):
        return V.plan_change(conn, info_or_v['name'], value, mode), conn


class TestExactValueChecks(unittest.TestCase):
    def test_names_reject_unicode_before_normalizing(self):
        for name in ('\u212aey_buffer_size', '@@GLOBAL.\u212aey_buffer_size',
                     'key_buffer_size\u00a0', '\u2003key_buffer_size', 'vsql_rest.\u212aey'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                V.check_name(name)
        self.assertEqual(V.check_name(' @@GLOBAL.Key-Buffer-Size '), 'key_buffer_size')

    def test_plan_bounds_the_final_encoded_statement(self):
        v = mysql_variable('init_connect', global_value='')
        for raw, status in (('\u00e9' * 1600, 'ready'), ('\u00e9' * 3100, 'refused'),
                            ('\U0001f512' * 1600, 'refused')):
            with self.subTest(char=raw[0], length=len(raw)):
                self.assertLessEqual(len(raw), V.MAX_VALUE_LENGTH)
                normalized = V.normalize_value(v, raw)
                self.assertEqual(normalized['problems'], [])
                statement = V.statement_for(v['name'], 'global', normalized['literal'])
                plan, _ = _plan_via_conn(v, raw)
                self.assertEqual(plan['status'], status)
                self.assertEqual(plan['requested'], raw)
                if status == 'ready':
                    self.assertLessEqual(len(statement), V.MAX_VALUE_LENGTH * 3)
                    self.assertEqual(plan['statement'], statement)
                    V.check_expect(plan['expect'], v['name'], 'global')
                else:
                    self.assertGreater(len(statement), V.MAX_VALUE_LENGTH * 3)
                    self.assertEqual([p['code'] for p in plan['problems']], ['value_too_long'])
                    self.assertIsNone(plan['statement'])
                    self.assertIsNone(plan['expect'])

        # A statement exactly at the request limit still fits; one more
        # character must refuse even though the input length remains valid.
        overhead = len("SET GLOBAL init_connect = CONVERT(X'' USING utf8mb4)")
        byte_budget = (V.MAX_VALUE_LENGTH * 3 - overhead) // 2
        boundary = '\u00e9' * (byte_budget // 2) + 'a' * (byte_budget % 2)
        plan = V.build_plan(v, boundary, 'global')
        self.assertEqual(plan['status'], 'ready')
        self.assertEqual(len(plan['statement']), V.MAX_VALUE_LENGTH * 3)
        V.check_expect(plan['expect'], v['name'], 'global')
        for mode in ('global', 'persist'):
            with self.subTest(mode=mode):
                refused = V.build_plan(v, boundary + 'a', mode)
                self.assertEqual(refused['status'], 'refused')
                self.assertIn('value_too_long', [p['code'] for p in refused['problems']])
                self.assertIsNone(refused['statement'])
                self.assertIsNone(refused['expect'])

    def test_undo_warns_when_only_persisted_state_can_be_restored(self):
        warning = 'Undo cannot restore the previous running value automatically; note it before applying.'
        for mode in ('global', 'persist', 'session'):
            with self.subTest(mode=mode):
                name = 'group_concat_max_len' if mode == 'session' else 'max_connections'
                v = mysql_variable(name, global_value='not-a-number', session_value='not-a-number')
                plan = V.build_plan(v, '300', mode)
                self.assertEqual(plan['status'], 'ready')
                self.assertEqual(plan['undo'], ['RESET PERSIST max_connections;'] if mode == 'persist' else [])
                self.assertIn(warning, plan['caveats'])
                self.assertNotIn('not-a-number', ' '.join(plan['undo']))
        valid = V.build_plan(mysql_variable('max_connections'), '300', 'persist')
        self.assertEqual(valid['undo'], ['SET GLOBAL max_connections = 151;', 'RESET PERSIST max_connections;'])
        self.assertNotIn(warning, valid['caveats'])
        restart_only = V.build_plan(v, '300', 'persist_only')
        self.assertEqual(restart_only['status'], 'ready')
        self.assertNotIn(warning, restart_only['caveats'])

    def test_regexes_are_end_anchored_and_ascii_only(self):
        for bad in ('1\n', '1\r\n', ' 1', '1 ', '\u0661\u0662', '\uff11\uff12'):
            with self.subTest(pattern='_INT', bad=bad):
                self.assertIsNone(V._INT.match(bad))
                self.assertIsNone(V._INT.fullmatch(bad))
            with self.subTest(pattern='_DECIMAL', bad=bad):
                self.assertIsNone(V._DECIMAL.match(bad))
                self.assertIsNone(V._DECIMAL.fullmatch(bad))
        for bad in ('8M\n', '8M\r\n', ' 8M', '8\nM', '8\rM', '\u0668M', '\uff18M', '8\u212a'):
            with self.subTest(pattern='_SIZE', bad=bad):
                self.assertIsNone(V._SIZE.match(bad))
                self.assertIsNone(V._SIZE.fullmatch(bad))
        for good in ('8M', '8 M', '8\tM'):
            with self.subTest(pattern='_SIZE', good=good):
                self.assertIsNotNone(V._SIZE.fullmatch(good))
        self.assertIsNone(V._PLAIN_TEXT.match('abc\n'))
        self.assertIsNone(V._PLAIN_TEXT.fullmatch('abc\n'))
        self.assertEqual(V._text_literal('abc\n'), "CONVERT(X'6162630a' USING utf8mb4)")
        self.assertIsNone(V._NAME.match('max_connections\n'))
        self.assertIsNone(V._NAME.fullmatch('max_connections\n'))
        for bad_name in ('max_connections\n', 'max_connections\r\n', 'abc\n'):
            with self.subTest(bad_name=bad_name), self.assertRaises(ValueError):
                V.check_name(bad_name)
        self.assertIsNone(V._flag_values('index_merge\n=on'))
        self.assertIsNone(V._flag_values('index_merge=on\n'))
        typed = V.typed_statement('init_connect', 'global', 'abc\n')
        self.assertEqual(typed, "SET GLOBAL init_connect = CONVERT(X'6162630a' USING utf8mb4)")
        self.assertNotIn('\n', typed)

    def test_integer_trimmed_and_abuse_cases(self):
        v = mysql_variable('max_connections')
        for raw, literal in ((' 1', '1'), ('1 ', '1'), ('1\r\n', '1'), ('1', '1'), ('300', '300'), ('+50', '50'),
                             (250, '250')):
            with self.subTest(valid=raw):
                plan, _ = _plan_via_conn(v, raw, 'global')
                self.assertEqual(plan['status'], 'ready')
                self.assertEqual(plan['statement'], 'SET GLOBAL max_connections = %s' % literal)
        for raw in ('\u0661\u0662', '\uff11\uff12', '1\n2', '1\x00'):
            with self.subTest(bad=raw):
                normalized = V.normalize_value(v, raw)
                self.assertIsNone(normalized['literal'])
                self.assertEqual([p['code'] for p in normalized['problems']], ['invalid_value'])
                plan, _ = _plan_via_conn(v, raw, 'global')
                self.assertEqual(plan['status'], 'refused')
                self.assertIsNone(plan['statement'])
                self.assertEqual([p['code'] for p in plan['problems']], ['invalid_value'])

    def test_double_trimmed_and_abuse_cases(self):
        v = mysql_variable('long_query_time', global_value='10.000000')
        for raw, literal in ((' 1', '1'), ('1 ', '1'), ('1\r\n', '1'), ('2.50', '2.5')):
            with self.subTest(valid=raw):
                plan, _ = _plan_via_conn(v, raw, 'global')
                self.assertEqual(plan['status'], 'ready')
                self.assertEqual(plan['statement'], 'SET GLOBAL long_query_time = %s' % literal)
        for raw in ('\u0661\u0662', '\uff11\uff12', '1\n.5', '1.5\x00'):
            with self.subTest(bad=raw):
                normalized = V.normalize_value(v, raw)
                self.assertIsNone(normalized['literal'])
                self.assertEqual([p['code'] for p in normalized['problems']], ['invalid_value'])
                plan, _ = _plan_via_conn(v, raw, 'global')
                self.assertEqual(plan['status'], 'refused')
                self.assertIsNone(plan['statement'])
                self.assertEqual([p['code'] for p in plan['problems']], ['invalid_value'])

    def test_bytes_trimmed_and_abuse_cases(self):
        v = mysql_variable('innodb_buffer_pool_size', global_value='134217728',
                           info={'source': 'COMPILED', 'min': '5242880', 'max': '9223372036854775807'})
        for raw, expected in ((' 8M ', '8388608'), ('8M', '8388608'), ('8 M', '8388608'), ('8\tM', '8388608'),
                              (' 5242880 ', '5242880'), ('1G', '1073741824')):
            with self.subTest(valid=raw):
                plan, _ = _plan_via_conn(v, raw, 'global')
                self.assertEqual(plan['status'], 'ready')
                self.assertEqual(plan['statement'], 'SET GLOBAL innodb_buffer_pool_size = %s' % expected)
        for raw in ('8\nM', '8\rM', '\u0661\u0662M', '\uff11\uff12M', '\u0661\u0662', '\uff11\uff12',
                    '8\u212a', '8M\x00'):
            with self.subTest(bad=raw):
                normalized = V.normalize_value(v, raw)
                self.assertIsNone(normalized['literal'])
                self.assertEqual([p['code'] for p in normalized['problems']], ['invalid_value'])
                plan, _ = _plan_via_conn(v, raw, 'global')
                self.assertEqual(plan['status'], 'refused')
                self.assertIsNone(plan['statement'])
                self.assertEqual([p['code'] for p in plan['problems']], ['invalid_value'])

    def test_string_newline_uses_hex_literal_and_other_kinds_trim_or_refuse_nul(self):
        string_v = mariadb_variable('init_connect', type='VARCHAR', min=None, max=None, block=None, global_value='')
        plan, _ = _plan_via_conn(string_v, 'abc\n', 'global')
        self.assertEqual(plan['status'], 'ready')
        self.assertEqual(plan['statement'], "SET GLOBAL init_connect = CONVERT(X'6162630a' USING utf8mb4)")
        self.assertNotIn('\n', plan['statement'])
        self.assertNotIn('\r', plan['statement'])
        self.assertNotIn("'abc\n'", plan['statement'])

        crlf_plan, _ = _plan_via_conn(string_v, 'abc\r\n', 'global')
        self.assertEqual(crlf_plan['status'], 'ready')
        self.assertEqual(crlf_plan['statement'], "SET GLOBAL init_connect = CONVERT(X'6162630d0a' USING utf8mb4)")
        self.assertNotIn('\n', crlf_plan['statement'])
        self.assertNotIn('\r', crlf_plan['statement'])

        nul_normalized = V.normalize_value(string_v, 'abc\x00')
        self.assertIsNone(nul_normalized['literal'])
        self.assertEqual([p['code'] for p in nul_normalized['problems']], ['invalid_value'])
        nul_plan, _ = _plan_via_conn(string_v, 'abc\x00', 'global')
        self.assertEqual(nul_plan['status'], 'refused')
        self.assertIsNone(nul_plan['statement'])
        self.assertEqual([p['code'] for p in nul_plan['problems']], ['invalid_value'])

        # Valid string preserves surrounding spaces verbatim.
        space_plan, _ = _plan_via_conn(string_v, ' SET NAMES utf8mb4 ', 'global')
        self.assertEqual(space_plan['status'], 'ready')
        self.assertEqual(space_plan['statement'], "SET GLOBAL init_connect = ' SET NAMES utf8mb4 '")

        enum_v = mysql_variable('transaction_isolation', global_value='REPEATABLE-READ')
        self.assertEqual(V.build_plan(enum_v, ' READ-COMMITTED ', 'global')['statement'],
                         "SET GLOBAL transaction_isolation = 'READ-COMMITTED'")
        self.assertEqual([p['code'] for p in V.build_plan(enum_v, 'READ-COMMITTED\x00', 'global')['problems']],
                         ['invalid_value'])

        set_v = mysql_variable('log_output', global_value='FILE')
        self.assertEqual(V.build_plan(set_v, ' file, table ', 'global')['statement'],
                         "SET GLOBAL log_output = 'FILE,TABLE'")
        self.assertEqual([p['code'] for p in V.build_plan(set_v, 'FILE\x00', 'global')['problems']],
                         ['invalid_value'])

        flag_v = mysql_variable('optimizer_switch', global_value='index_merge=on,hash_join=on')
        self.assertEqual(V.build_plan(flag_v, ' index_merge=off ', 'global')['statement'],
                         "SET GLOBAL optimizer_switch = 'index_merge=off'")
        self.assertEqual([p['code'] for p in V.build_plan(flag_v, 'index_merge=off\x00', 'global')['problems']],
                         ['invalid_value'])

        bool_v = mysql_variable('slow_query_log', global_value='OFF')
        self.assertEqual(V.build_plan(bool_v, ' 1 ', 'global')['statement'], 'SET GLOBAL slow_query_log = ON')
        for bad in ('\u0661', 'ON\x00'):
            with self.subTest(kind='boolean', bad=bad):
                plan = V.build_plan(bool_v, bad, 'global')
                self.assertEqual(plan['status'], 'refused')
                self.assertIsNone(plan['statement'])
                self.assertEqual([p['code'] for p in plan['problems']], ['invalid_value'])

        unknown_v = mysql_variable('unknown_plugin_var', global_value='abc', info=None)
        unknown_nl = V.build_plan(unknown_v, 'a\nb', 'global')
        self.assertEqual(unknown_nl['statement'], "SET GLOBAL unknown_plugin_var = CONVERT(X'610a62' USING utf8mb4)")
        self.assertNotIn('\n', unknown_nl['statement'])
        self.assertEqual(V.build_plan(unknown_v, '\u0661\u0662', 'global')['statement'],
                         "SET GLOBAL unknown_plugin_var = CONVERT(X'd9a1d9a2' USING utf8mb4)")
        self.assertEqual([p['code'] for p in V.build_plan(unknown_v, 'abc\x00', 'global')['problems']],
                         ['invalid_value'])

    def test_refused_null_statement_for_and_undo_never_fabricate_literal(self):
        v = mysql_variable('max_connections')
        normalized = V.normalize_value(v, None)
        self.assertIsNone(normalized['literal'])
        self.assertEqual([p['code'] for p in normalized['problems']], ['invalid_value'])
        with self.assertRaises(ValueError):
            V.statement_for('max_connections', 'global', None)
        self.assertEqual(V.statement_for('max_connections', 'reset_persist'), 'RESET PERSIST max_connections')
        bad_current = mysql_variable('max_connections', global_value='not-a-number')
        self.assertEqual(V._undo(bad_current, 'global'), [])


class TestSensitiveRefusalReasons(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        env = mock.patch.dict(os.environ, {
            'HOME': self.temp.name, 'USERPROFILE': self.temp.name,
            'MYFLAMES_SECRET_BACKEND': 'vault',
        })
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE', None)
        self.store = WorkspaceStore(Path(self.temp.name) / 'workspace.sqlite3')
        self.workspace = types.SimpleNamespace(store=self.store)
        self.connection = {'host': '127.0.0.1', 'port': 34811, 'user': 'root', 'password': 'conn-password-not-real'}

    def assert_no_marker(self, payload, marker=MARKER):
        text = json.dumps(payload)
        for forbidden in (marker, marker.encode('utf-8').hex(), marker.encode('utf-8').hex().upper()):
            self.assertNotIn(forbidden, text)

    def test_every_problem_code_in_variables_has_a_fixed_sensitive_message(self):
        package = Path(__file__).resolve().parents[1] / 'myflames'
        source = ''.join((package / name).read_text(encoding='utf-8') for name in ('variables.py', 'variable_ops.py'))
        codes = set(re.findall(r'_problem\(\s*"([a-z_]+)"', source))
        codes.update(re.findall(r'fail\(\s*"([a-z_]+)"', source))
        self.assertTrue(codes)
        for code in sorted(codes):
            with self.subTest(code=code):
                self.assertIn(code, V._SENSITIVE_PROBLEM_TEXT)
                message = V._SENSITIVE_PROBLEM_TEXT[code]
                self.assertTrue(message)
                self.assertNotIn('\u2014', message)

    def test_refused_secret_plan_keeps_requested_and_variable_mode_reasons(self):
        cases = (
            ('invalid_numeric', secret_info(name='vsql_rest.jwt_secret', numeric=True), MARKER, 'global', None),
            ('string_persist_only', secret_info(name='vsql_rest.jwt_secret', numeric=False), MARKER, 'persist_only',
             'persist_only'),
            ('read_only_global', secret_info(name='report_password', numeric=False), MARKER, 'global', 'global'),
            ('redacted_value', secret_info(name='vsql_rest.jwt_secret'), MARKER + dbops.REDACTED, 'global', None),
        )
        for label, info, value, mode, unavailable_mode in cases:
            with self.subTest(case=label):
                variable = V.describe(info)
                plan = V.build_plan(variable, value, mode)
                self.assertEqual(plan['status'], 'refused')
                self.assertEqual(plan['requested'], value)
                self.assertIs(plan['variable'], variable)
                self.assert_no_marker(plan['problems'])
                for problem in plan['problems']:
                    self.assertEqual(problem['message'], V._sensitive_problem(problem)['message'])
                self.assertEqual(plan['variable']['modes'], variable['modes'])
                if unavailable_mode is not None:
                    reason = plan['variable']['modes'][unavailable_mode]['reason']
                    self.assertTrue(reason)
                    self.assertNotIn(dbops.REDACTED, reason)

                plan_conn = ReplayConn([[V.TAG + 'SHOW GRANTS', '']])
                with mock.patch('myflames.connector.MySQLConnection', FakeFactory(plan_conn)), \
                        mock.patch.object(V, '_read', return_value=info):
                    http_plan = ui._variable_response('/api/live/variable/plan', {
                        'connection': self.connection, 'name': info['name'], 'value': value, 'mode': mode,
                    }, self.workspace)
                self.assertEqual(http_plan['status'], 'refused')
                self.assertEqual(http_plan['requested'], value)
                self.assert_no_marker(http_plan['problems'])
                self.assertEqual(http_plan['variable']['modes'], variable['modes'])
                if unavailable_mode is not None:
                    self.assertEqual(http_plan['variable']['modes'][unavailable_mode]['reason'],
                                     variable['modes'][unavailable_mode]['reason'])

    def test_refused_sensitive_values_keep_code_and_fixed_message_in_results_and_audits(self):
        cases = (
            ('wrong_type', secret_info(name='vsql_rest.jwt_secret', numeric=True), MARKER, 'global', 'invalid_value'),
            ('out_of_range', secret_info(name='vsql_rest.jwt_secret', numeric=True), '9123456789012', 'global', 'out_of_range'),
            ('too_long', secret_info(name='vsql_rest.jwt_secret', numeric=False), MARKER + 'x' * 4100, 'global', 'value_too_long'),
            ('nul_char', secret_info(name='vsql_rest.jwt_secret', numeric=False), MARKER + '\x00', 'global', 'invalid_value'),
            ('redacted_marker', secret_info(name='vsql_rest.jwt_secret', numeric=False), MARKER + dbops.REDACTED, 'global', 'redacted_value'),
            ('mode_unavailable', secret_info(name='report_password', numeric=False), MARKER, 'global', 'mode_unavailable'),
        )
        for label, info, bad_value, mode, expected_code in cases:
            with self.subTest(case=label):
                marker = bad_value if label == 'out_of_range' else MARKER
                expected_text = V._SENSITIVE_PROBLEM_TEXT[expected_code]
                variable = V.describe(info)

                # 1. Public result and audit row via apply_change (forged expect with bad requested value).
                valid_v = copy.deepcopy(variable)
                if not valid_v['modes'][mode]['available']:
                    valid_v['modes'][mode] = {'available': True, 'reason': None, 'recommended': False}
                seed = V.build_plan(valid_v, '123456' if label in ('wrong_type', 'out_of_range') else 'valid-secret', mode)
                self.assertEqual(seed['status'], 'ready', seed['problems'])
                forged_request = dict(seed, requested=bad_value)
                audit = dbops.AuditTrail(self.store, V.OPERATIONS[mode], 'ui')
                apply_conn = ReplayConn([])
                with mock.patch.object(V, 'read_variable', return_value=variable):
                    result = V.apply_change(apply_conn, forged_request, seed['expect'], confirmed=True, audit=audit)
                self.assertEqual((result['status'], result['outcome']), ('refused', 'invalid'))
                self.assertEqual(apply_conn.calls, [])
                self.assertIn({'code': expected_code, 'message': expected_text}, result['plan']['problems'])
                self.assertIn(expected_text, result['message'])
                self.assertIn(dbops.REDACTED, result['message'])
                self.assert_no_marker(result, marker)
                if label == 'too_long':
                    self.assertIn(str(V.MAX_VALUE_LENGTH), expected_text)
                    self.assertNotIn(str(len(bad_value)), json.dumps(result))

                record = next(row for row in dbops.audit_report(self.store)['records'] if row['id'] == result['audit_id'])
                self.assertEqual((record['status'], record['outcome']), ('refused', 'invalid'))
                self.assertIn(expected_text, record['message'])
                self.assert_no_marker(record, marker)

                # 2. HTTP JSON from /api/live/variable/apply (valid review token whose fresh read turns invalid).
                safety, _ = ui._variable_policy(info['name'], mode, self.connection, self.store)
                expect = dict(seed['expect'], connection_identity=dbops.connection_identity(self.connection, safety))
                details = {'name': info['name'], 'mode': mode, 'requested': bad_value, 'expect': dict(expect)}
                expect['review_token'] = ui._review_tokens(self.workspace).issue(
                    'variable', expect['connection_identity'], details)
                http_conn = ReplayConn([])
                with mock.patch('myflames.connector.MySQLConnection', FakeFactory(http_conn)), \
                        mock.patch.object(V, 'read_variable', return_value=variable):
                    http_result = ui._variable_response('/api/live/variable/apply', {
                        'connection': self.connection, 'name': info['name'], 'mode': mode,
                        'value': bad_value, 'expect': expect, 'confirmed': True,
                    }, self.workspace)
                self.assertEqual((http_result['status'], http_result['outcome']), ('refused', 'invalid'))
                self.assertEqual(http_conn.calls, [])
                self.assertIn({'code': expected_code, 'message': expected_text}, http_result['plan']['problems'])
                self.assertIn(expected_text, http_result['message'])
                self.assert_no_marker(http_result, marker)
                http_record = next(row for row in dbops.audit_report(self.store)['records']
                                   if row['id'] == http_result['audit_id'])
                self.assertIn(expected_text, http_record['message'])
                self.assert_no_marker(http_record, marker)

    def test_sensitive_audit_completions_keep_only_fixed_problem_texts(self):
        problems = [
            {'code': 'value_too_long', 'message': 'Too long: ' + MARKER},
            {'code': MARKER, 'message': 'Unknown reason: ' + MARKER},
        ]
        # The generic fallback is outside the fixed-message table. The store
        # therefore replaces this whole message with the bare safe prefix.
        expected = 'Sensitive variable change: values are redacted.'
        for method in ('outcome', 'complete', 'complete_unsent'):
            for nested in (False, True):
                with self.subTest(method=method, nested=nested):
                    audit = V._SensitiveAudit(dbops.AuditTrail(self.store, 'set_global', 'ui'))
                    plan = {'name': 'vsql_rest.jwt_secret', 'requested': MARKER, 'problems': problems}
                    target = {'plan': plan} if nested else plan
                    if method == 'outcome':
                        audit.outcome([MARKER], 'refused', outcome='invalid', target=target, message=MARKER)
                    else:
                        audit.attempt([MARKER], target=target)
                        if method == 'complete':
                            audit.complete('refused', outcome='invalid', message=MARKER)
                        else:
                            audit.complete_unsent('refused', [MARKER], outcome='invalid', message=MARKER)
                    record = next(row for row in dbops.audit_report(self.store)['records'] if row['id'] == audit.id)
                    self.assertEqual((record['status'], record['outcome']), ('refused', 'invalid'))
                    self.assertEqual(record['message'], expected)
                    self.assert_no_marker(record)

    def test_unknown_problem_code_gets_generic_value_free_message(self):
        for code in ('future_unmapped_code', MARKER, '', None, [], {}):
            with self.subTest(code=code):
                self.assertEqual(V._sensitive_problem({'code': code, 'message': MARKER}),
                                 {'code': 'refused', 'message': V._SENSITIVE_PROBLEM_FALLBACK})
        fake_result = {
            'name': 'vsql_rest.jwt_secret',
            'status': 'refused',
            'message': 'Leaked ' + MARKER,
            'requested': MARKER,
            'plan': {
                'name': 'vsql_rest.jwt_secret',
                'status': 'refused',
                'requested': MARKER,
                'problems': [{'code': 'future_unmapped_code', 'message': 'Rejected value ' + MARKER}],
            },
        }
        safe = V._SensitiveAudit._safe(fake_result)
        self.assertEqual(safe['plan']['problems'],
                         [{'code': 'refused', 'message': V._SENSITIVE_PROBLEM_FALLBACK}])
        self.assert_no_marker(safe)
        public = V._public_result(fake_result)
        self.assertEqual(public['plan']['problems'],
                         [{'code': 'refused', 'message': V._SENSITIVE_PROBLEM_FALLBACK}])
        self.assertIn(V._SENSITIVE_PROBLEM_FALLBACK, public['message'])
        self.assert_no_marker(public)

    def test_non_sensitive_variable_keeps_original_messages(self):
        v = mysql_variable('max_connections')
        bad_plan = V.build_plan(v, 'not-a-number', 'global')
        self.assertEqual(bad_plan['status'], 'refused')
        self.assertEqual(bad_plan['problems'][0]['code'], 'invalid_value')
        self.assertIn("'not-a-number'", bad_plan['problems'][0]['message'])

        range_plan = V.build_plan(v, '0', 'global')
        self.assertEqual(range_plan['problems'][0]['code'], 'out_of_range')
        self.assertIn('from 1 to 100,000', range_plan['problems'][0]['message'])

        long_plan = V.build_plan(v, 'a' * (V.MAX_VALUE_LENGTH + 1), 'global')
        self.assertEqual(long_plan['problems'][0]['code'], 'value_too_long')
        self.assertIn('4096', long_plan['problems'][0]['message'])

        result = V._result(bad_plan, 'refused', 'Nothing was sent: ' + bad_plan['problems'][0]['message'])
        self.assertEqual(result['plan']['problems'][0]['message'], bad_plan['problems'][0]['message'])
        self.assertIn("'not-a-number'", result['message'])


if __name__ == '__main__':
    unittest.main()
