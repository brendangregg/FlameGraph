# Copyright 2026 Vinicius Grippa / myflames contributors
# SPDX-License-Identifier: Apache-2.0
"""Abuse-case tests for RR5 trace runtime findings 4 and 9."""
import gzip
import io
import json
import os
import subprocess
import tracemalloc
import unittest
from unittest import mock

import myflames
from myflames import ebpf_catalog, galera_host, host_metrics, managed_shell, remote_service, remote_trace, sftp
from test_remote_trace import TraceHarness
import test_remote_trace_secfix

_REAL_GALERA_RUN = galera_host.run


class _FakeTraceProcess(object):
    """In-memory subprocess double yielding bounded stdout bytes."""

    def __init__(self, data):
        self.pid = 0
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(data)
        self.stderr = None
        self.returncode = 0

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.returncode = -1


def _load_scaled_offcpu(target_bytes):
    path = os.path.join(
        os.path.dirname(__file__),
        'fixtures', 'ebpf', 'live', '0.26.0', 'off_cpu-r9-my97.txt.gz',
    )
    with gzip.open(path, 'rt', encoding='utf-8') as handle:
        src = handle.read()
    lines = src.splitlines()
    prefix = []
    map_obj = None
    for line in lines:
        if line.lstrip().startswith('{'):
            decoded = json.loads(line)
            if decoded.get('type') == 'map':
                map_obj = decoded
            else:
                prefix.append(line)
        else:
            prefix.append(line)
    items = list(map_obj['data']['@offcpu'].items())
    base_size = len(json.dumps(items))
    reps = (target_bytes // base_size) + 1
    repeated = {}
    for idx in range(reps):
        for key, value in items:
            repeated['%d_%s' % (idx, key)] = value
    payload = '\n'.join(prefix + [json.dumps({'type': 'map', 'data': {'@offcpu': repeated}})]) + '\n'
    return payload.encode('utf-8')


class TraceOutputMemoryTests(TraceHarness):
    """RR5 Finding 4: trace output skips redundant display redaction, 6x escape, and copies."""

    def _run_trace_payload(self, raw_bytes, use_real_catalog=False):
        self.ebpf['bpftrace']['version'] = '0.26.0'
        self.entries[0]['id'] = 'off_cpu'
        self.catalog.CATALOG = tuple(ebpf_catalog.CATALOG)
        holder = [raw_bytes]
        recorded_calls = []

        def run_real_trace(argv, ssh, secret, timeout, **kwargs):
            if not kwargs.get('trace'):
                return self._fake_host_run(argv, ssh, secret, timeout, **kwargs)
            recorded_calls.append(dict(kwargs))
            proc = _FakeTraceProcess(holder[0])
            holder[0] = b''
            with mock.patch.object(subprocess, 'Popen', return_value=proc), \
                    mock.patch.object(managed_shell, '_kill_probe'):
                return _REAL_GALERA_RUN(argv, ssh, secret, timeout, **kwargs)

        with remote_trace._LOCK:
            remote_trace._BUSY.clear()
        with mock.patch.object(galera_host, 'run', side_effect=run_real_trace), \
                mock.patch.object(sftp, 'find_ssh', return_value='/test/ssh'), \
                mock.patch.object(sftp, 'ssh_options', return_value=[]):
            if use_real_catalog:
                with mock.patch.object(myflames, 'ebpf_catalog', ebpf_catalog), \
                        mock.patch.object(remote_trace, 'ebpf_catalog', ebpf_catalog, create=True), \
                        mock.patch.dict('sys.modules', {'myflames.ebpf_catalog': ebpf_catalog}):
                    plan = self.planned(catalog_id='off_cpu', options={'seconds': 5})
                    tracemalloc.start()
                    started = self.start(plan)
                    job = self.workspace.remote_traces['jobs'][started['recording_id']]
                    job['worker'].join(15)
                    self.assertFalse(job['worker'].is_alive())
                    ended = remote_trace.get({'recording_id': started['recording_id']}, self.workspace)
                    _cur, peak = tracemalloc.get_traced_memory()
                    tracemalloc.stop()
            else:
                plan = self.planned(catalog_id='off_cpu', options={'seconds': 5})
                tracemalloc.start()
                started = self.start(plan)
                job = self.workspace.remote_traces['jobs'][started['recording_id']]
                job['worker'].join(15)
                self.assertFalse(job['worker'].is_alive())
                ended = remote_trace.get({'recording_id': started['recording_id']}, self.workspace)
                _cur, peak = tracemalloc.get_traced_memory()
                tracemalloc.stop()
        return ended, peak, recorded_calls

    def test_control_bytes_keep_peak_memory_under_six_times_raw(self):
        # 1 MiB probe with cap=1 MiB reproduces the 69x amplification before the fix in <1 s.
        size = 1 << 20
        ctrl_raw = b'\x01' * size
        with mock.patch.object(remote_trace, 'OUTPUT_CAP', size):
            ended_ctrl, peak_ctrl, calls_ctrl = self._run_trace_payload(ctrl_raw)
        self.assertEqual(ended_ctrl['state'], 'failed', ended_ctrl)
        self.assertIn('exceeded the 1 MiB limit', ended_ctrl['message'])
        self.assertTrue(calls_ctrl[0].get('parse_only'))
        self.assertLess(peak_ctrl, 6 * size, 'control-byte peak %d exceeded 6x %d' % (peak_ctrl, size))

    def test_sql_keywords_skip_display_redaction_under_six_times_raw(self):
        # 1 MiB probe reproduces the 52x SQL-keyword display redaction cost before the fix.
        size = 1 << 20
        unit = b"IDENTIFIED BY 'a'; "
        sql_raw = (unit * ((size // len(unit)) + 1))[:size]
        ended_sql, peak_sql, calls_sql = self._run_trace_payload(sql_raw)
        self.assertEqual(ended_sql['state'], 'done', ended_sql)
        self.assertTrue(calls_sql[0].get('parse_only'))
        self.assertLess(peak_sql, 6 * size, 'SQL-keyword peak %d exceeded 6x %d' % (peak_sql, size))

    def test_control_bytes_past_32_mib_escaped_cap_still_refuse_with_limit_message(self):
        # 6 MiB of 0x01 expands past the 32 MiB cap during terminal_text escaping.
        raw = b'\x01' * (6 << 20)
        ended, peak, _calls = self._run_trace_payload(raw)
        self.assertEqual(ended['state'], 'failed', ended)
        self.assertIn('exceeded the 32 MiB limit', ended['message'])
        self.assertLess(peak, 6 * (32 << 20))

    def test_scaled_off_cpu_json_parses_identically_without_full_utf8_reencode(self):
        offcpu_bytes = _load_scaled_offcpu(2 << 20)
        expected = remote_trace._safe_result(
            ebpf_catalog.parse('off_cpu', offcpu_bytes.decode('utf-8'), '0.26.0', arch=None, hide=()),
            (),
        )
        expected['thread_kinds_note'] = 'Thread kinds come from OS thread names only: Performance Schema is off.'
        expected.setdefault('notes', []).append(expected['thread_kinds_note'])
        with mock.patch.object(remote_trace, '_utf8_exceeds', wraps=remote_trace._utf8_exceeds) as checked:
            ended, peak, calls = self._run_trace_payload(offcpu_bytes, use_real_catalog=True)
        self.assertEqual(ended['state'], 'done', ended)
        self.assertTrue(calls[0].get('parse_only'))
        self.assertEqual(checked.call_count, 1)
        self.assertEqual(ended['result'], expected)
        self.assertLess(peak, 6 * len(offcpu_bytes))

    def test_parse_only_is_restricted_to_trace_mode(self):
        for bad in (1, 'yes', None):
            with self.subTest(parse_only=bad), self.assertRaises(ValueError):
                _REAL_GALERA_RUN(['systemctl', 'start', 'mariadb.service'], self.ssh, None, 1,
                                 host_key_alias='db1.example', parse_only=bad)
        with self.assertRaises(ValueError):
            _REAL_GALERA_RUN(['systemctl', 'start', 'mariadb.service'], self.ssh, None, 1,
                             host_key_alias='db1.example', parse_only=True)


class ReadinessCapabilityRestorationTests(TraceHarness):
    """RR5 Finding 9: readiness and host reads preserve validated facts and enum codes."""

    _host_read = test_remote_trace_secfix.RemoteTraceSecfixTests._host_read

    def setUp(self):
        super().setUp()
        self.metrics.BPFTRACE_PATHS = host_metrics.BPFTRACE_PATHS
        self.ebpf = {
            'bpftrace': {'path': '/usr/bin/bpftrace', 'version': '0.21.0'},
            'arch': 'aarch64',
            'btf': True,
            'lockdown': 'integrity',
            'sudo': {'status': 'allowed', 'detail': 'allowed a 1', 'env_keep': 'present'},
            'root_login': False,
        }
        self.catalog.entries.side_effect = ebpf_catalog.entries

    def test_digit_and_single_alpha_secrets_preserve_facts_across_all_paths(self):
        with mock.patch.object(remote_service, '_secret', return_value='1'):
            r_digit = remote_trace.readiness({'connection': self._conn_dict()}, self.workspace)
            h_open = self._host_read(open_session=True)
            h_cached = self._host_read(open_session=False)
        self.assertEqual(r_digit['state'], 'ready')
        for view in (r_digit['ebpf'], h_open['host']['ebpf'], h_open['readiness']['ebpf'],
                     h_cached['host']['ebpf'], h_cached['readiness']['ebpf']):
            # RR6 finding 4: host-reported version text is not restored when a
            # secret spells part of it; the state above stays ready.
            self.assertEqual(view['bpftrace']['version'], '0.2[redacted].0')
            self.assertEqual(view['bpftrace']['path'], '/usr/bin/bpftrace')
            self.assertEqual(view['sudo']['detail'], 'allowed a [redacted]')

        with mock.patch.object(remote_service, '_secret', return_value='a'):
            r_alpha = remote_trace.readiness({'connection': self._conn_dict()}, self.workspace)
            h_alpha_open = self._host_read(open_session=True)
            h_alpha_cached = self._host_read(open_session=False)
            planned = self.planned()
        for readiness_view in (r_alpha, h_alpha_open['readiness'], h_alpha_cached['readiness']):
            self.assertEqual(readiness_view['state'], 'ready')
            self.assertEqual(readiness_view['ebpf']['arch'], 'aarch64')
            self.assertEqual(readiness_view['ebpf']['lockdown'], 'integrity')
            self.assertEqual(readiness_view['ebpf']['sudo']['status'], 'allowed')
            self.assertEqual(readiness_view['ebpf']['sudo']['env_keep'], 'present')
            self.assertNotIn('allowed', readiness_view['ebpf']['sudo']['detail'])
            self.assertIn('[redacted]', readiness_view['ebpf']['sudo']['detail'])
            self.assertTrue(any(entry['enabled'] for entry in readiness_view['catalog']))
            self.assertTrue(all(entry['kind'] in ('stacks', 'histogram', 'events', 'table')
                                for entry in readiness_view['catalog']))
        for host_ebpf in (h_alpha_open['host']['ebpf'], h_alpha_cached['host']['ebpf']):
            self.assertEqual(host_ebpf['sudo']['status'], 'allowed')
            self.assertEqual(host_ebpf['arch'], 'aarch64')
        self.assertEqual(planned['catalog_id'], 'cpu_profile')

    def test_unrecognized_codes_are_not_restored(self):
        raw_ebpf = {
            'bpftrace': {'path': '/tmp/secret/bpftrace', 'version': '0.21.0secret'},
            'arch': 'custom_secret',
            'lockdown': 'custom_secret',
            'sudo': {'status': 'allowed_secret', 'env_keep': 'present_secret', 'detail': 'secret'},
        }
        redacted_ebpf = remote_trace._redact_value(raw_ebpf, ('secret',))
        remote_trace._restore_bpftrace_facts(redacted_ebpf, raw_ebpf)
        self.assertEqual(redacted_ebpf['bpftrace']['path'], '/tmp/[redacted]/bpftrace')
        self.assertEqual(redacted_ebpf['bpftrace']['version'], '0.21.0[redacted]')
        self.assertEqual(redacted_ebpf['arch'], 'custom_[redacted]')
        self.assertEqual(redacted_ebpf['lockdown'], 'custom_[redacted]')
        self.assertEqual(redacted_ebpf['sudo']['status'], 'allowed_[redacted]')
        self.assertEqual(redacted_ebpf['sudo']['env_keep'], 'present_[redacted]')

        raw_ready = {
            'state': 'custom_secret',
            'ebpf': raw_ebpf,
            'catalog': [{'id': 'unknown_secret', 'kind': 'kind_secret', 'overhead': 'high_secret'}],
        }
        redacted_ready = remote_trace._redact_value(raw_ready, ('secret',))
        remote_trace._restore_readiness_facts(redacted_ready, raw_ready)
        self.assertEqual(redacted_ready['state'], 'custom_[redacted]')
        self.assertEqual(redacted_ready['catalog'][0]['id'], 'unknown_[redacted]')
        self.assertEqual(redacted_ready['catalog'][0]['kind'], 'kind_[redacted]')
        self.assertEqual(redacted_ready['catalog'][0]['overhead'], 'high_[redacted]')


class BoundedTerminalTextMatchesTerminalText(unittest.TestCase):
    """_bounded_terminal_text keeps its own escape table: it must stay equal to
    text_format.terminal_text for every code point and cap the same way."""

    def test_every_code_point_through_u2100_and_the_bidi_block(self):
        from myflames.text_format import terminal_text
        points = list(range(0, 0x2100)) + list(range(0x2000, 0x2070))
        text = ''.join(chr(cp) for cp in points if not 0xD800 <= cp <= 0xDFFF)
        bounded, over = galera_host._bounded_terminal_text(text, 10 ** 9)
        self.assertFalse(over)
        self.assertEqual(bounded, terminal_text(text))

    def test_cap_matches_slicing_the_full_escape(self):
        from myflames.text_format import terminal_text
        text = ('ab\x1b[31m\u202e' * 20000) + 'tail'
        full = terminal_text(text)
        for cap in (1, 5, 6, 65535, 65536, 65537, len(full) - 1, len(full), len(full) + 1):
            with self.subTest(cap=cap):
                bounded, over = galera_host._bounded_terminal_text(text, cap)
                self.assertEqual(bounded, full[:cap])
                self.assertEqual(over, len(full) > cap)


if __name__ == '__main__':
    unittest.main()
