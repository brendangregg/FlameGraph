"""SECFIX5-OUT regression and abuse-case tests for recording output decoding."""
import json
import unittest
from unittest import mock

import myflames
from myflames import (
    connector,
    ebpf_catalog,
    ebpf_output,
    galera_host,
    remote_trace,
    ssh_connections,
)
from test_remote_trace import TraceHarness


def _galera_style_result(raw_text, ssh_secret, outcome='ok', exit_code=0, reason=None):
    data = raw_text.encode('utf-8')
    res = galera_host.HostResult(
        exit_code=exit_code,
        output=galera_host._safe_output(data, ssh_secret, outcome == 'unknown'),
        truncated=False,
        outcome=outcome,
        reason=reason,
    )
    res._parse_text = connector.terminal_text(data.decode('utf-8', 'replace'))
    return res


def _stack_map(*keys_and_counts):
    return json.dumps({
        'type': 'map',
        'name': '@samples',
        'data': {'@samples': dict(keys_and_counts)},
    })


class Secfix5RedactionOrderEndToEndTests(TraceHarness):
    def _configure_secrets(self, ssh_secret, sql_secret):
        saved = ssh_connections.save(self.store, {
            'connection': {
                'id': self.ssh['id'],
                'name': 'DB1 SECFIX5',
                'host': 'db1.example',
                'port': 22,
                'user': 'ops',
                'auth': 'password',
            },
            'secret': ssh_secret,
        })['connection']
        self.ssh = ssh_connections.get(self.store, saved['id'])
        self.profile = self.store.save('profile', {
            'name': 'db1-prod',
            'host': 'db1.example',
            'port': 3306,
            'user': 'ops',
            'type': 'production',
        }, 'p1', password=sql_secret, remember=True)

    def _run_real(self, result, catalog_id='cpu_profile', options=None):
        with remote_trace._LOCK:
            remote_trace._BUSY.clear()
        self.trace_handler = lambda _kw, r=result: r
        with mock.patch.object(myflames, 'ebpf_catalog', ebpf_catalog), \
                mock.patch.object(remote_trace, 'ebpf_catalog', ebpf_catalog, create=True), \
                mock.patch.dict('sys.modules', {'myflames.ebpf_catalog': ebpf_catalog}):
            plan = self.planned(
                catalog_id=catalog_id,
                options=options if options is not None else {'seconds': 5},
            )
            return self.finish(self.start(plan)), plan

    def _assert_clean_sinks(self, ended, *forbidden):
        blobs = [json.dumps(ended), json.dumps(ended, ensure_ascii=False)]
        if ended.get('state') == 'done':
            saved = remote_trace.save({'recording_id': ended['recording_id']}, self.workspace)
            saved_path = self.store.path.parent / 'recordings' / (ended['recording_id'] + '.json')
            blobs.extend([
                json.dumps(saved),
                json.dumps(saved, ensure_ascii=False),
                saved_path.read_text(encoding='utf-8'),
            ])
        audits = self.store.audit_records()
        blobs.extend([json.dumps(audits), json.dumps(audits, ensure_ascii=False)])
        for secret in forbidden:
            for blob in blobs:
                self.assertNotIn(secret, blob)
                self.assertNotIn(connector.terminal_text(secret), blob)

    def test_ssh_password_substring_of_sql_password_success_branch(self):
        ssh_pw = 'ops2026'
        sql_pw = 'ops2026_mysql_prod_secret'
        tail = '_mysql_prod_secret'
        self._configure_secrets(ssh_pw, sql_pw)

        lines = [
            _stack_map(('104,' + sql_pw + ',\n\t0x10 fn_' + sql_pw + ' (/app/bin)\n,', 3)),
            json.dumps({'type': 'warnf', 'msg': 'warn ' + sql_pw}),
            json.dumps({'type': 'error', 'data': 'partial ' + sql_pw}),
        ]
        res = _galera_style_result('\n'.join(lines) + '\n', ssh_pw, outcome='ok')
        ended, _ = self._run_real(res)
        self.assertEqual(ended['state'], 'done', ended)
        self.assertTrue(ended['result'].get('notes'))
        self._assert_clean_sinks(ended, ssh_pw, sql_pw, tail)

    def test_ssh_password_substring_of_sql_password_error_branch(self):
        ssh_pw = 'ops2026'
        sql_pw = 'ops2026_mysql_prod_secret'
        tail = '_mysql_prod_secret'
        self._configure_secrets(ssh_pw, sql_pw)

        raw = 'ERROR: auth failed for ' + sql_pw + '\n'
        res = _galera_style_result(
            raw, ssh_pw, outcome='error', exit_code=1,
            reason='The host command exited with status 1.',
        )
        ended, _ = self._run_real(res)
        self.assertEqual(ended['state'], 'failed', ended)
        self.assertIn('[redacted]', ended['message'])
        self._assert_clean_sinks(ended, ssh_pw, sql_pw, tail)

    def test_shorter_sql_secret_inside_json_escaped_longer_ssh_secret_success_branch(self):
        sql_pw = 'foo123'
        ssh_pw = 'pre"foo123"post_ssh_secret'
        self._configure_secrets(ssh_pw, sql_pw)

        lines = [
            _stack_map(('104,mysqld,\n\t0x10 fn_' + ssh_pw + ' (/app/bin)\n,', 4)),
            json.dumps({'type': 'warnf', 'msg': 'warn ' + ssh_pw}),
            json.dumps({'type': 'error', 'data': 'note ' + ssh_pw}),
        ]
        res = _galera_style_result('\n'.join(lines) + '\n', ssh_pw, outcome='ok')
        ended, _ = self._run_real(res)
        self.assertEqual(ended['state'], 'done', ended)
        self.assertTrue(ended['result'].get('notes'))
        self._assert_clean_sinks(ended, ssh_pw, sql_pw, 'pre"', '"post_ssh_secret', 'post_ssh_secret')

    def test_shorter_sql_secret_inside_json_escaped_longer_ssh_secret_error_branch(self):
        sql_pw = 'foo123'
        ssh_pw = 'pre"foo123"post_ssh_secret'
        self._configure_secrets(ssh_pw, sql_pw)

        raw = json.dumps({'type': 'error', 'data': 'fail ' + ssh_pw}) + '\n'
        res = _galera_style_result(
            raw, ssh_pw, outcome='error', exit_code=1,
            reason='The host command exited with status 1.',
        )
        ended, _ = self._run_real(res)
        self.assertEqual(ended['state'], 'failed', ended)
        self.assertIn('[redacted]', ended['message'])
        self._assert_clean_sinks(ended, ssh_pw, sql_pw, 'pre"', '"post_ssh_secret', 'post_ssh_secret')

    def test_shorter_ssh_secret_inside_json_escaped_longer_sql_secret(self):
        ssh_pw = 'bar456'
        sql_pw = 'pre"bar456"post_sql_secret'
        self._configure_secrets(ssh_pw, sql_pw)

        ok_lines = [
            _stack_map(('104,mysqld,\n\t0x10 fn_' + sql_pw + ' (/app/bin)\n,', 2)),
            json.dumps({'type': 'warnf', 'msg': 'warn ' + sql_pw}),
            json.dumps({'type': 'error', 'data': 'note ' + sql_pw}),
        ]
        ok_res = _galera_style_result('\n'.join(ok_lines) + '\n', ssh_pw, outcome='ok')
        ended_ok, _ = self._run_real(ok_res)
        self.assertEqual(ended_ok['state'], 'done', ended_ok)
        self._assert_clean_sinks(ended_ok, ssh_pw, sql_pw, 'pre"', '"post_sql_secret', 'post_sql_secret')

        err_raw = json.dumps({'type': 'runtime_error', 'msg': 'fail ' + sql_pw}) + '\n'
        err_res = _galera_style_result(
            err_raw, ssh_pw, outcome='error', exit_code=1,
            reason='The host command exited with status 1.',
        )
        ended_err, _ = self._run_real(err_res)
        self.assertEqual(ended_err['state'], 'failed', ended_err)
        self._assert_clean_sinks(ended_err, ssh_pw, sql_pw, 'pre"', '"post_sql_secret', 'post_sql_secret')

    def test_read_events_orders_secrets_longest_first_regardless_of_input_order(self):
        short_sec = 'foo123'
        long_sec = 'pre"foo123"post_secret'
        line = json.dumps({'type': 'warnf', 'msg': 'val ' + long_sec})
        events = ebpf_output.read_events(line, '0.26.0', hide=(short_sec, long_sec))
        self.assertEqual(events[0]['data'], 'val [redacted]')


class Secfix5PlainTextClassificationTests(unittest.TestCase):
    def test_indented_error_after_compiler_warning_is_fatal_error(self):
        for indent in ('  ', '\t'):
            text = (
                'stdin:1:1: WARNING: Return value discarded.\n'
                '%sERROR: Failed to attach probe\n' % indent
            )
            with self.subTest(indent=repr(indent)):
                events = ebpf_output.read_events(text, '0.26.0')
                self.assertEqual([ev['type'] for ev in events], ['warning', 'stderr'])
                self.assertEqual(events[1].get('severity'), 'error')
                parsed = ebpf_catalog.parse('cpu_profile', text, '0.26.0')
                self.assertIn('error', parsed)
                self.assertIn('Failed to attach probe', parsed['error'])

    def test_error_after_warning_on_same_line_is_fatal_error(self):
        for text in (
            'stdin:1:1: WARNING: foo: ERROR: Failed to attach probe\n',
            'WARNING: something: ERROR: Failed to attach probe\n',
        ):
            with self.subTest(text=text):
                events = ebpf_output.read_events(text, '0.26.0')
                self.assertEqual(len(events), 1)
                self.assertEqual(events[0]['type'], 'stderr')
                self.assertEqual(events[0].get('severity'), 'error')
                parsed = ebpf_catalog.parse('cpu_profile', text, '0.26.0')
                self.assertIn('error', parsed)
                self.assertIn('Failed to attach probe', parsed['error'])

    def test_indented_error_past_text_line_cap_is_kept_and_fails(self):
        prefix = 'note line\n' + ('WARNING: minor\n' * 50)
        text = prefix + '  ERROR: BPF program failed\n'
        events = ebpf_output.read_events(text, '0.26.0')
        err_events = [ev for ev in events if ev.get('type') == 'stderr' and ev.get('severity') == 'error']
        self.assertEqual(len(err_events), 1)
        self.assertIn('BPF program failed', err_events[0]['data'])
        parsed = ebpf_catalog.parse('cpu_profile', text, '0.26.0')
        self.assertIn('error', parsed)
        self.assertIn('BPF program failed', parsed['error'])

        with_data = prefix + _stack_map(('104,mysqld,\n\t0x10 fn (/app)\n,', 2)) + '\n  ERROR: late attach fail\n'
        parsed_with_data = ebpf_catalog.parse('cpu_profile', with_data, '0.26.0')
        self.assertIn('error', parsed_with_data)
        self.assertIn('late attach fail', parsed_with_data['error'])

        many_errors = prefix + ''.join('  ERROR: later error %d\n' % i for i in range(60))
        many_events = ebpf_output.read_events(many_errors, '0.26.0')
        self.assertEqual(len([ev for ev in many_events if ev.get('severity') == 'error']), 1)
        self.assertIn('error', ebpf_catalog.parse('cpu_profile', many_errors, '0.26.0'))

    def test_midline_warning_without_warning_prefix_or_compiler_form_is_stderr(self):
        text = 'libbpf: prog x: load failed: WARNING: verifier rejected\n'
        events = ebpf_output.read_events(text, '0.26.0')
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]['type'], 'stderr')
        self.assertNotIn('severity', events[0])
        parsed = ebpf_catalog.parse('cpu_profile', text, '0.26.0')
        self.assertIn('error', parsed)


class Secfix5EmptyMsgTests(unittest.TestCase):
    def test_empty_and_whitespace_msg_in_message_events_fall_back(self):
        cases = (
            ({'type': 'helper_error', 'helper': 'probe_read', 'retcode': -14, 'msg': ''},
             'bpftrace reported probe_read.'),
            ({'type': 'helper_error', 'helper': 'probe_read', 'retcode': -14, 'msg': '   '},
             'bpftrace reported probe_read.'),
            ({'type': 'helper_error', 'helper': '   ', 'retcode': -14, 'msg': '   '},
             'bpftrace reported helper_error.'),
            ({'type': 'runtime_error', 'msg': ''},
             'bpftrace reported runtime_error.'),
            ({'type': 'runtime_error', 'msg': '   '},
             'bpftrace reported runtime_error.'),
            ({'type': 'errorf', 'msg': ''},
             'bpftrace reported errorf.'),
            ({'type': 'errorf', 'msg': ' \t '},
             'bpftrace reported errorf.'),
        )
        for payload, expected in cases:
            line = json.dumps(payload)
            with self.subTest(payload=payload):
                events = ebpf_output.read_events(line, '0.26.0')
                self.assertEqual(events[0]['type'], 'error')
                self.assertEqual(events[0]['data'], expected)
                parsed = ebpf_catalog.parse('cpu_profile', line, '0.26.0')
                self.assertEqual(parsed, {'error': expected, 'retryable': False})

    def test_error_event_with_empty_text_returns_default_error(self):
        for payload in (
            {'type': 'error', 'data': ''},
            {'type': 'error', 'data': '   '},
            {'type': 'error', 'data': {'msg': '   '}},
            {'type': 'error', 'data': {}},
        ):
            line = json.dumps(payload)
            with self.subTest(payload=payload):
                parsed = ebpf_catalog.parse('cpu_profile', line, '0.26.0')
                self.assertEqual(parsed, {'error': 'bpftrace reported an error.', 'retryable': False})


class Secfix5DuplicateAndConstantTests(unittest.TestCase):
    def test_structural_duplicates_fail_closed(self):
        structural_cases = (
            '{"type":"error","data":"fatal failure","type":"warnf","msg":"ok"}',
            '{"type":"helper_error","helper":"probe_read","retcode":-14,"helper":"get_stackid","retcode":-17}',
            '{"type":"map","data":{"@samples":{"a":1},"@samples":{"a":99}}}',
            '{"type":"hist","data":{"@lat":{"a":[{"min":0,"max":1,"count":1}]},"@lat":{"b":[{"min":0,"max":1,"count":2}]}}}',
            '{"type":"stats","data":{"@s":{"k":{"count":1}},"@s":{"k":{"count":2}}}}',
            '{"type":"attached_probes","data":{"probes":1,"probes":2}}',
            '{"type":"lost_events","data":{"events":1,"events":2}}',
            '{"type":"hist","data":{"@h":{"k":[{"min":1,"min":2,"max":3,"count":4}]}}}',
            '{"type":"hist","data":{"@h":{"k":"[{\\"min\\":1,\\"min\\":2,\\"max\\":3,\\"count\\":4}]"}}}',
            '{"type":"printf","data":{"a":1,"a":2}}',
            '{"type":"error","data":{"msg":"fatal","msg":"ok"}}',
            '{"type":"stats","data":{"@st":{"7,mysqld":{"count":1,"count":2,"average":1,"total":1}}}}',
            '{"type":"stats","data":{"@st":{"count":1,"count":2,"average":1,"total":1}}}',
        )
        for line in structural_cases:
            with self.subTest(line=line):
                with self.assertRaises(ebpf_output.EbpfOutputError):
                    ebpf_output.read_events(line, '0.26.0')
                parsed = ebpf_catalog.parse('cpu_profile', line, '0.26.0')
                self.assertIn('error', parsed)

    def test_nan_and_infinity_rejected(self):
        for line in (
            '{"type":"stats","data":{"@s":{"k":{"count":1,"average":NaN,"total":1}}}}',
            '{"type":"stats","data":{"@s":{"k":{"count":1,"average":Infinity,"total":1}}}}',
            '{"type":"stats","data":{"@s":{"k":{"count":1,"average":-Infinity,"total":1}}}}',
            '{"type":"printf","data":NaN}',
            '{"type":"error","data":Infinity}',
            '{"type":"hist","data":{"@h":{"k":"[{\\"min\\":1,\\"count\\":1,\\"extra\\":NaN}]"}}}',
        ):
            with self.subTest(line=line):
                with self.assertRaises(ebpf_output.EbpfOutputError):
                    ebpf_output.read_events(line, '0.26.0')
                parsed = ebpf_catalog.parse('cpu_profile', line, '0.26.0')
                self.assertIn('error', parsed)

    def test_duplicate_count_bookkeeping_in_stats_and_map(self):
        secrets = ('SEC_ALPHA', 'SEC_BETA')
        stats_line = (
            '{"type":"stats","data":{"@s":{'
            '"dup":{"count":1,"total":1},'
            '"dup":{"count":2,"total":2},'
            '"k_SEC_ALPHA":{"count":3,"total":3},'
            '"k_SEC_BETA":{"count":4,"total":4}'
            '}}}'
        )
        stats_events = ebpf_output.read_events(stats_line, '0.26.0', hide=secrets)
        stats_dup = [ev for ev in stats_events if ev.get('name') == 'duplicate_key']
        self.assertEqual(len(stats_dup), 1)
        self.assertEqual(stats_dup[0]['count'], 2)

        map_collision_only = '{"type":"map","data":{"@comm":{"k_SEC_ALPHA":"a","k_SEC_BETA":"b"}}}'
        map_events_1 = ebpf_output.read_events(map_collision_only, '0.26.0', hide=secrets)
        map_dup_1 = [ev for ev in map_events_1 if ev.get('name') == 'duplicate_key']
        self.assertEqual(len(map_dup_1), 1)
        self.assertEqual(map_dup_1[0]['count'], 1)

        map_both = '{"type":"map","data":{"@comm":{"x":"one","x":"two","k_SEC_ALPHA":"a","k_SEC_BETA":"b"}}}'
        map_events_2 = ebpf_output.read_events(map_both, '0.26.0', hide=secrets)
        map_dup_2 = [ev for ev in map_events_2 if ev.get('name') == 'duplicate_key']
        self.assertEqual(len(map_dup_2), 1)
        self.assertEqual(map_dup_2[0]['count'], 2)


if __name__ == '__main__':
    unittest.main()
