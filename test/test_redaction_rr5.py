"""SECFIX8-R abuse-case tests for RR5 redaction findings 1, 2, 3, 5 and 6."""
import gc
import json
import time
import tracemalloc
import unittest
from unittest import mock

import myflames
from myflames import (
    connector,
    dbops,
    ebpf_catalog,
    ebpf_output,
    remote_actions,
    remote_service,
    remote_trace,
    ssh_connections,
)
from test_remote_trace import TraceHarness
from test_remote_trace_secfix5_out import _galera_style_result, _stack_map


class RedactionRR5EndToEndTests(TraceHarness):
    def _configure(self, ssh_secret, sql_secret):
        saved = ssh_connections.save(self.store, {
            'connection': {
                'id': self.ssh['id'],
                'name': 'RR5',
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

    def _run_real(self, result):
        with remote_trace._LOCK:
            remote_trace._BUSY.clear()
        self.trace_handler = lambda _kw, r=result: r
        with mock.patch.object(myflames, 'ebpf_catalog', ebpf_catalog), \
                mock.patch.object(remote_trace, 'ebpf_catalog', ebpf_catalog, create=True), \
                mock.patch.dict('sys.modules', {'myflames.ebpf_catalog': ebpf_catalog}):
            plan = self.planned(catalog_id='cpu_profile', options={'seconds': 5})
            return self.finish(self.start(plan))

    def test_finding1_crlf_multiline_secret_hidden_after_terminal_text(self):
        secret = 'Sec1Head\nSec1Tail'
        tricky = "Sec1Ctrl\x1b'q\nSec1End"
        self._configure('ssh-rr5-secret', secret)

        # Direct _redact_text check covering CRLF and control characters after terminal_text.
        escaped_crlf = connector.terminal_text('WARNING: Sec1Head\r\nSec1Tail\r\n')
        redacted = remote_actions._redact_text(escaped_crlf, secret)
        self.assertNotIn('Sec1Head', redacted)
        self.assertNotIn('Sec1Tail', redacted)
        self.assertIn('[redacted]', redacted)

        escaped_tricky = connector.terminal_text(
            tricky.replace('\n', '\r\n').replace("'", "''")
        )
        redacted_tricky = remote_actions._redact_text(escaped_tricky, tricky)
        self.assertEqual(redacted_tricky, '[redacted]')

        # End-to-end note path: parsed notes, saved recording JSON and audit row.
        note_raw = _stack_map(('104,mysqld,\n\t0x10 work (/app/bin)\n,', 3)) + '\nWARNING: Sec1Head\r\nSec1Tail\r\n'
        done = self._run_real(_galera_style_result(note_raw, 'ssh-rr5-secret', outcome='ok'))
        self.assertEqual(done['state'], 'done', done)
        saved = remote_trace.save({'recording_id': done['recording_id']}, self.workspace)
        saved_path = self.store.path.parent / 'recordings' / (done['recording_id'] + '.json')
        note_blobs = [
            json.dumps(done),
            json.dumps(saved),
            saved_path.read_text(encoding='utf-8'),
            json.dumps(self.store.audit_records()),
        ]
        for blob in note_blobs:
            self.assertNotIn('Sec1Head', blob)
            self.assertNotIn('Sec1Tail', blob)

        # End-to-end error path: parsed error message and SQLite audit row.
        err_raw = 'ERROR: failed Sec1Head\r\nSec1Tail\r\n'
        failed = self._run_real(_galera_style_result(
            err_raw, 'ssh-rr5-secret', outcome='error', exit_code=1,
            reason='The host command exited with status 1.',
        ))
        self.assertEqual(failed['state'], 'failed', failed)
        self.assertIn('[redacted]', failed['message'])
        for blob in (json.dumps(failed), json.dumps(self.store.audit_records())):
            self.assertNotIn('Sec1Head', blob)
            self.assertNotIn('Sec1Tail', blob)


class RedactionRR5UnitTests(unittest.TestCase):
    def test_finding2_remote_service_safe_hides_multiple_secrets_in_one_pass(self):
        short = "Sec2HeadPASSWORD('x')Sec2Tail"
        longer = 'unrelated_' * 6
        for order in ((longer, short), (short, longer)):
            with self.subTest(order=order):
                out = remote_service._safe('msg ' + short + ' ' + longer, *order)
                self.assertEqual(out, 'msg [redacted] [redacted]')
                self.assertNotIn('Sec2Head', out)
                self.assertNotIn('Sec2Tail', out)
                self.assertNotIn(longer, out)
        crlf_secret = 'Sec2LineA\nSec2LineB'
        escaped = connector.terminal_text('err Sec2LineA\r\nSec2LineB')
        self.assertEqual(remote_service._safe(escaped, crlf_secret), 'err [redacted]')
        self.assertIsNone(remote_service._safe(None, short))

    def test_finding3_plain_stderr_adversarial_multiline_scale_and_memory(self):
        # Verify redaction variants and dbops.redact are not rebuilt/invoked per line.
        small = ('a\n' * 1000) + "IDENTIFIED BY 'a\nb'\n"
        real_variants = dbops.secret_variants
        real_redact = dbops.redact
        with mock.patch.object(dbops, 'secret_variants', side_effect=real_variants) as var_spy, \
                mock.patch.object(dbops, 'redact', side_effect=real_redact) as red_spy:
            events_small = ebpf_output.read_events(small, '0.26.0', hide=('Sec3Alpha', 'Sec3Beta'))
        self.assertTrue(events_small)
        self.assertLessEqual(var_spy.call_count, 8)
        self.assertLessEqual(red_spy.call_count, 4)

        # Verify 4 MiB and 8 MiB budgets (time and peak traced memory).
        for secret_label, secrets in (('none', ()), ('two', ('Sec3Alpha', 'Sec3Beta'))):
            timings = {}
            peaks = {}
            for mib in (4, 8):
                n_lines = (mib * 1024 * 1024) // 2
                inp = ('a\n' * n_lines) + "IDENTIFIED BY 'a\nb'\n"
                gc.collect()
                tracemalloc.start()
                try:
                    t0 = time.perf_counter()
                    events = ebpf_output.read_events(inp, '0.26.0', hide=secrets)
                    dt = time.perf_counter() - t0
                    peak = tracemalloc.get_traced_memory()[1]
                finally:
                    tracemalloc.stop()
                timings[mib] = dt
                peaks[mib] = peak
                self.assertTrue(events)
                self.assertLess(
                    peak, 10 * len(inp),
                    'peak memory too high for %d MiB (%s): %d bytes (%.2fx)'
                    % (mib, secret_label, peak, peak / float(len(inp))),
                )
            self.assertLess(
                timings[4], 3.0,
                '4 MiB parse took %.3fs (%s)' % (timings[4], secret_label),
            )
            self.assertLess(
                timings[8], 2.5 * timings[4],
                '8 MiB parse scaled poorly (%s): 4 MiB=%.3fs, 8 MiB=%.3fs'
                % (secret_label, timings[4], timings[8]),
            )

    def test_finding5_blank_line_cannot_hide_multiline_error(self):
        stack = _stack_map(('104,mysqld,\n\t0x10 work (/app/bin)\n,', 3))

        # Case 1: leading blank lines before multiline ERROR secret with overlapping suffix secret.
        text_a = stack + '\n\nERROR: boom\nfoo\n'
        events_a = ebpf_output.read_events(text_a, '0.26.0', hide=('ERROR: boom\nfoo', 'foo'))
        self.assertTrue(any(ev.get('severity') == 'error' for ev in events_a), events_a)
        parsed_a = ebpf_catalog.parse('cpu_profile', text_a, '0.26.0', hide=('ERROR: boom\nfoo', 'foo'))
        self.assertIn('error', parsed_a)
        self.assertNotIn('boom', parsed_a['error'])
        self.assertNotIn('foo', parsed_a['error'])

        # Case 2: warning + whitespace-only line before ERROR\n[redacted] secret.
        text_b = stack + '\nWARNING: keep\n   \nERROR: boom\n[redacted]\n'
        events_b = ebpf_output.read_events(text_b, '0.26.0', hide=('ERROR: boom\n[redacted]',))
        self.assertTrue(any(ev.get('severity') == 'error' for ev in events_b), events_b)
        parsed_b = ebpf_catalog.parse('cpu_profile', text_b, '0.26.0', hide=('ERROR: boom\n[redacted]',))
        self.assertIn('error', parsed_b)
        self.assertNotIn('boom', parsed_b['error'])

    def test_finding6_multiline_secret_across_diagnostic_does_not_invent_error(self):
        stack = _stack_map(('104,mysqld,\n\t0x10 work (/app/bin)\n,', 3))
        for diag_line, secret in (
            ('ERROR: failed to look up stack id -17', 'failed to look up stack id -17\nbenign_note'),
            ('  ERROR: failed to look up stack id -17 (pid 1): -2',
             'failed to look up stack id -17 (pid 1): -2\nbenign_note'),
        ):
            with self.subTest(diag_line=diag_line):
                text = stack + '\n' + diag_line + '\nbenign_note\n'
                events = ebpf_output.read_events(text, '0.26.0', hide=(secret,))
                self.assertFalse(any(ev.get('severity') == 'error' for ev in events), events)
                parsed = ebpf_catalog.parse('cpu_profile', text, '0.26.0', hide=(secret,))
                self.assertNotIn('error', parsed)
                self.assertEqual(parsed['total'], 3)
                blob = json.dumps(parsed)
                self.assertNotIn('benign_note', blob)
                self.assertNotIn('failed to look up stack id -17', blob)


if __name__ == '__main__':
    unittest.main()
