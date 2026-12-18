"""SECFIX3-A abuse-case tests: redact decoded recording strings before truncation."""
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

# Both secrets contain a double quote, a backslash, a non-ASCII char and ESC.
SSH_TRICKY = 'Zq7"Vx\\caf\u00e9\x1b91'
SQL_TRICKY = 'Kw8"Py\\na\u00efve\x1b42'


def _host_result(output, outcome='ok', exit_code=0, truncated=False, reason=None):
    res = galera_host.HostResult(
        exit_code=exit_code,
        output=output,
        truncated=truncated,
        outcome=outcome,
        reason=reason,
    )
    res._parse_text = output
    return res


def _secret_prefixes(secret, min_len=3):
    forms = [
        secret,
        connector.terminal_text(secret),
        json.dumps(secret)[1:-1],
        json.dumps(secret, ensure_ascii=False)[1:-1],
    ]
    prefixes = []
    for form in forms:
        for length in range(min_len, len(form) + 1):
            piece = form[:length]
            if piece not in prefixes:
                prefixes.append(piece)
    return prefixes


class RemoteTraceSecfix3aTests(TraceHarness):
    def setUp(self):
        super().setUp()
        saved = ssh_connections.save(self.store, {
            'connection': {'id': self.ssh['id'], 'name': 'DB1 SECFIX3A',
                           'host': 'db1.example', 'port': 22, 'user': 'ops',
                           'auth': 'password'},
            'secret': SSH_TRICKY,
        })['connection']
        self.ssh = ssh_connections.get(self.store, saved['id'])
        self.profile = self.store.save('profile', {
            'name': 'db1-prod', 'host': 'db1.example', 'port': 3306,
            'user': 'ops', 'type': 'production',
        }, 'p1', password=SQL_TRICKY, remember=True)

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

    def _assert_no_prefix_leaks(self, value, *secrets):
        if isinstance(value, str):
            blobs = (value,)
        else:
            blobs = (json.dumps(value), json.dumps(value, ensure_ascii=False))
        for secret in secrets:
            for prefix in _secret_prefixes(secret, min_len=3):
                for blob in blobs:
                    self.assertNotIn(prefix, blob)

    def _assert_clean_recording_and_audit(self, ended, *secrets):
        self._assert_no_prefix_leaks(ended, *secrets)
        if ended.get('state') == 'done':
            saved = remote_trace.save({'recording_id': ended['recording_id']}, self.workspace)
            self._assert_no_prefix_leaks(saved, *secrets)
            saved_path = self.store.path.parent / 'recordings' / (ended['recording_id'] + '.json')
            saved_text = saved_path.read_text(encoding='utf-8')
            self._assert_no_prefix_leaks(saved_text, *secrets)
        self._assert_no_prefix_leaks(self.store.audit_records(), *secrets)

    def test_q1_quoted_secrets_cut_into_recording_note_never_leak_any_prefix(self):
        # Exact Q1 reproducer: JSON-escaped secret with quote, backslash,
        # non-ASCII and ESC straddling the 300-char error-to-note cut when
        # map data is present, so the note is ~382 chars (< 400 cap).
        for ensure_ascii in (True, False):
            for label, secret in (('ssh', SSH_TRICKY), ('sql', SQL_TRICKY)):
                with self.subTest(ensure_ascii=ensure_ascii, secret=label):
                    lines = [
                        json.dumps({
                            'type': 'map',
                            'name': '@samples',
                            'data': {'@samples': {
                                '104,mysqld,\n\t0x10 ' + ('f' * 245) + secret + ' (/app/bin)\n,': 3,
                            }},
                        }, ensure_ascii=ensure_ascii),
                        json.dumps({
                            'type': 'error',
                            'data': ('A' * 295) + secret,
                        }, ensure_ascii=ensure_ascii),
                        json.dumps({
                            'type': 'warnf',
                            'msg': ('W' * 495) + secret,
                        }, ensure_ascii=ensure_ascii),
                        json.dumps({
                            'type': 'printf',
                            'data': ('P' * 395) + secret + '\n',
                        }, ensure_ascii=ensure_ascii),
                    ]
                    raw = '\n'.join(lines) + '\n'
                    ended, _ = self._run_real(_host_result(raw, outcome='ok'))
                    self.assertEqual(ended['state'], 'done', ended)
                    self.assertTrue(ended['result'].get('notes'))
                    self.assertIn('may be incomplete', ended['result']['notes'][0])
                    self._assert_clean_recording_and_audit(ended, SSH_TRICKY, SQL_TRICKY)

    def test_error_warning_map_key_and_printf_with_map_present_and_absent(self):
        for label, secret in (('ssh', SSH_TRICKY), ('sql', SQL_TRICKY)):
            map_line = json.dumps({
                'type': 'map',
                'name': '@samples',
                'data': {'@samples': {
                    '104,' + ('c' * 58) + secret + ',\n\t0x10 fn_' + ('x' * 240) + secret + ' (/app)\n,': 5,
                }},
            })
            # 1. Error event: with map data present (note) and absent (fatal error, ok + error outcomes).
            for with_map, outcome in ((True, 'ok'), (False, 'ok'), (False, 'error')):
                with self.subTest(secret=label, case='error', with_map=with_map, outcome=outcome):
                    err_lines = [
                        json.dumps({'type': 'error', 'data': ('E' * 295) + secret}),
                        json.dumps({'type': 'error', 'data': {'msg': ('D' * 395) + secret}}),
                        json.dumps({'type': 'runtime_error', 'msg': ('R' * 495) + secret}),
                        json.dumps({'type': 'helper_error', 'helper': ('h' * 75) + secret, 'retcode': -7}),
                    ]
                    if with_map:
                        err_lines.insert(0, map_line)
                    raw = '\n'.join(err_lines) + '\n'
                    res = _host_result(
                        raw,
                        outcome=outcome,
                        exit_code=0 if outcome == 'ok' else 1,
                        reason=None if outcome == 'ok' else 'The host command exited with status 1.',
                    )
                    ended, _ = self._run_real(res)
                    self.assertEqual(ended['state'], 'done' if with_map else 'failed', ended)
                    self._assert_clean_recording_and_audit(ended, SSH_TRICKY, SQL_TRICKY)

            # 2. Warning (JSON warnf + plain stderr WARNING): with map data present and absent.
            for with_map in (True, False):
                with self.subTest(secret=label, case='warning', with_map=with_map):
                    warn_lines = [
                        'WARNING: ' + ('w' * 490) + secret,
                        json.dumps({'type': 'warnf', 'msg': ('W' * 395) + secret}),
                    ]
                    if with_map:
                        warn_lines.append(map_line)
                    raw = '\n'.join(warn_lines) + '\n'
                    ended, _ = self._run_real(_host_result(raw, outcome='ok'))
                    self.assertEqual(ended['state'], 'done', ended)
                    self.assertTrue(ended['result'].get('notes'))
                    self._assert_clean_recording_and_audit(ended, SSH_TRICKY, SQL_TRICKY)

            # 3. Map key (with map data present, plus non-numeric helper map value).
            with self.subTest(secret=label, case='map_key'):
                helper_map = json.dumps({
                    'type': 'map',
                    'name': '@fname',
                    'data': {'@fname': {('k' * 200) + secret: '/var/lib/mysql/' + secret}},
                })
                raw = map_line + '\n' + helper_map + '\n'
                ended, _ = self._run_real(_host_result(raw, outcome='ok'))
                self.assertEqual(ended['state'], 'done', ended)
                self.assertEqual(ended['result']['total'], 5)
                self._assert_clean_recording_and_audit(ended, SSH_TRICKY, SQL_TRICKY)

            # 4. Printf line (slow_fs_ops): with map data present and absent, straddling comm (64) and file (256).
            for with_map in (True, False):
                with self.subTest(secret=label, case='printf', with_map=with_map):
                    printf_line = json.dumps({
                        'type': 'printf',
                        'data': 'fs\t1000\t104\t' + ('c' * 58) + secret + '\tread\t15000\t/var/lib/mysql/'
                                + ('p' * 235) + secret + '\n',
                    })
                    lines = [printf_line, json.dumps({'type': 'error', 'data': ('Q' * 295) + secret})]
                    if with_map:
                        lines.append(json.dumps({
                            'type': 'map',
                            'name': '@extra',
                            'data': {'@extra': {'k_' + secret: 1}},
                        }))
                    raw = '\n'.join(lines) + '\n'
                    ended, _ = self._run_real(
                        _host_result(raw, outcome='ok'),
                        catalog_id='slow_fs_ops',
                        options={'seconds': 5, 'min_ms': 10},
                    )
                    self.assertEqual(ended['state'], 'done', ended)
                    self.assertEqual(len(ended['result']['events']), 1)
                    self.assertEqual(ended['result']['events'][0]['fields']['duration_us'], 15000)
                    self._assert_clean_recording_and_audit(ended, SSH_TRICKY, SQL_TRICKY)

    def test_read_events_redacts_all_decoded_strings_and_keeps_typed_numbers(self):
        numeric_secret = '42'
        secrets = (SSH_TRICKY, SQL_TRICKY, numeric_secret)
        lines = [
            json.dumps({'type': 'attached_probes', 'data': {'probes': 42}}),
            json.dumps({'type': 'lost_events', 'data': {'events': '42'}}),
            json.dumps({'type': 'map', 'data': {'@samples': {
                'k_' + SSH_TRICKY: '9007199254740993',
                'v_' + SQL_TRICKY: 'val_' + SSH_TRICKY,
                'n_42': 42,
            }}}),
            json.dumps({'type': 'hist', 'data': {'@lat': {
                'h_' + SSH_TRICKY: [{'min': 42, 'max': 84, 'count': 42}],
            }}}),
            json.dumps({'type': 'stats', 'data': {'@st': {
                's_' + SQL_TRICKY: {'count': '42', 'average': 42.5, 'total': 42},
            }}}),
            json.dumps({'type': 'printf', 'data': ('P' * 495) + SSH_TRICKY + ' ' + SQL_TRICKY}),
            json.dumps({'type': 'error', 'data': ('E' * 495) + SSH_TRICKY}),
            json.dumps({'type': 'runtime_error', 'msg': ('R' * 495) + SQL_TRICKY}),
            json.dumps({'type': 'warnf', 'msg': ('W' * 495) + SSH_TRICKY}),
            json.dumps({'type': 'helper_error', 'helper': ('H' * 75) + SQL_TRICKY, 'retcode': -42}),
            'ERROR: ' + ('S' * 490) + SSH_TRICKY,
        ]
        events = ebpf_output.read_events('\n'.join(lines) + '\n', '0.26.0', hide=secrets)

        # Typed numbers remain numeric (int/float), even when equal to numeric_secret.
        self.assertIs(type(events[0]['data']), int)
        self.assertEqual(events[0]['data'], 42)
        self.assertIs(type(events[1]['data']), int)
        self.assertEqual(events[1]['data'], 42)
        map_data = events[2]['data']
        self.assertEqual(map_data['k_[redacted]'], 9007199254740993)
        self.assertIs(type(map_data['k_[redacted]']), int)
        self.assertEqual(map_data['v_[redacted]'], 'val_[redacted]')
        self.assertEqual(map_data['n_[redacted]'], 42)
        self.assertIs(type(map_data['n_[redacted]']), int)
        hist_data = events[3]['data']
        self.assertEqual(hist_data['h_[redacted]'], [{'min': 42, 'max': 84, 'count': 42}])
        stats_data = events[4]['data']
        self.assertEqual(stats_data['s_[redacted]'], {'count': 42, 'average': 42.5, 'total': 42})
        self.assertIs(type(stats_data['s_[redacted]']['average']), float)
        self.assertEqual(events[9]['retcode'], -42)
        self.assertIs(type(events[9]['retcode']), int)

        # No 3+ char prefix of either tricky secret survives anywhere in events.
        self._assert_no_prefix_leaks(events, SSH_TRICKY, SQL_TRICKY)
        # And the numeric secret is redacted in string fields too.
        self.assertNotIn('42', next(k for k in map_data if k.startswith('n_')))

    def test_parse_decodes_before_redacting_and_post_parse_safe_result_preserved(self):
        # SECFIX5-OUT: parse gets the unredacted transport text with every
        # secret in hide=, so JSON is decoded before any secret is replaced (a
        # raw pre-parse pass could cut a longer secret that contains a shorter
        # one). _safe_result still redacts anything parse returns.
        plain_secret = 'PlainSshSecretToken77'
        saved = ssh_connections.save(self.store, {
            'connection': {'id': self.ssh['id'], 'name': 'DB1 DID',
                           'host': 'db1.example', 'port': 22, 'user': 'ops',
                           'auth': 'password'},
            'secret': plain_secret,
        })['connection']
        self.ssh = ssh_connections.get(self.store, saved['id'])

        seen_inputs = []

        def fake_parse(entry_id, output_text, version, threads=None, arch=None, hide=()):
            seen_inputs.append((output_text, tuple(hide)))
            return {
                'kind': 'stacks',
                'total': 1,
                'stacks': [{'thread': 'other', 'comm': 'm', 'frames': ['leak_' + SQL_TRICKY], 'count': 1}],
                'truncated': False,
                'notes': ['note_' + plain_secret],
            }

        self.catalog.parse = mock.Mock(side_effect=fake_parse)
        self.trace_handler = lambda _kw: _host_result('raw ' + plain_secret + '\n', outcome='ok')
        plan = self.planned()
        ended = self.finish(self.start(plan))

        self.assertEqual(len(seen_inputs), 1)
        # No raw pre-parse pass: parse decodes first and redacts with hide=.
        self.assertIn(plain_secret, seen_inputs[0][0])
        # Both secrets were forwarded to parse via hide=.
        self.assertIn(plain_secret, seen_inputs[0][1])
        self.assertIn(SQL_TRICKY, seen_inputs[0][1])
        # Post-parse _safe_result scrubbed both secrets from the mock parser return.
        self._assert_clean_recording_and_audit(ended, plain_secret, SQL_TRICKY)


if __name__ == '__main__':
    unittest.main()
