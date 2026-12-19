"""RR6 abuse-case tests: the re-review of the pid-file refresh, readiness
facts and one-pass redaction (findings 1, 3, 4, 6 and 7), the RR7 re-review
of that fix (findings 1 to 4) and the RR8 re-review of the RR7 fix
(findings 1 to 3)."""
import json
import tracemalloc
import unittest
from unittest import mock

from myflames import dbops, galera_host, host_metrics, remote_actions, remote_service, remote_trace
from myflames.connector import ConnectorError
from test_remote_trace import TraceHarness
import test_redaction_rr5
import test_remote_trace_secfix
from test_remote_trace_secfix5_out import _galera_style_result, _stack_map


def _strings(value):
    """Every string inside a JSON-like value, keys included."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            for text in _strings(key):
                yield text
            for text in _strings(item):
                yield text
    elif isinstance(value, (list, tuple)):
        for item in value:
            for text in _strings(item):
                yield text


class EscapedSpellingUnitTests(unittest.TestCase):
    def test_finding1_backslash_escaped_double_quote_is_a_secret_spelling(self):
        secret = 'pass"word'
        escaped = 'pass\\"word'
        self.assertIn(escaped, dbops.secret_variants(secret))
        for out in (remote_actions._redact_text('warning: %s end' % escaped, secret),
                    remote_service._safe('warning: %s end' % escaped, secret),
                    dbops.redact('warning: %s end' % escaped, secret)):
            self.assertEqual(out, 'warning: [redacted] end')

    def test_finding3_escaping_a_control_character_cannot_spell_the_secret(self):
        # The password holds the six characters \u0001; the host text holds
        # the control character U+0001, which terminal_text escapes into them.
        secret = 'db1\\u0001evil'
        for out in (remote_actions._redact_text('host db1\x01evil', secret),
                    remote_service._safe('host db1\x01evil', secret),
                    remote_actions._compile_redactor(secret)('host db1\x01evil')):
            self.assertEqual(out, 'host [redacted]')
        self.assertEqual(remote_service._safe('db1\x01evil', secret), '[redacted]')


class EscapedSpellingRecordingTests(TraceHarness):
    _configure = test_redaction_rr5.RedactionRR5EndToEndTests._configure
    _run_real = test_redaction_rr5.RedactionRR5EndToEndTests._run_real

    def test_finding1_recording_note_hides_the_escaped_spelling(self):
        secret = 'pass"word'
        self._configure('ssh-rr6-secret', secret)
        raw = (_stack_map(('104,mysqld,\n\t0x10 work (/app/bin)\n,', 3))
               + '\nWARNING: value pass\\"word was quoted\n')
        done = self._run_real(_galera_style_result(raw, 'ssh-rr6-secret', outcome='ok'))
        self.assertEqual(done['state'], 'done', done)
        saved = remote_trace.save({'recording_id': done['recording_id']}, self.workspace)
        for blob in (done, saved, self.store.audit_records()):
            for text in _strings(blob):
                self.assertNotIn('pass\\"word', text)
                self.assertNotIn('pass"word', text)
        self.assertTrue(any('[redacted]' in text for text in _strings(done)))


class ReadinessVersionSecretTests(TraceHarness):
    _host_read = test_remote_trace_secfix.RemoteTraceSecfixTests._host_read

    def setUp(self):
        super().setUp()
        self.metrics.BPFTRACE_PATHS = host_metrics.BPFTRACE_PATHS
        self.secret = '123.456.789'
        self.ebpf['bpftrace']['version'] = self.secret

    def _assert_hidden(self, value):
        for text in _strings(value):
            self.assertNotIn(self.secret, text)

    def test_finding4_a_password_equal_to_the_version_never_comes_back(self):
        conn = dict(self._conn_dict(), password=self.secret)
        with mock.patch.object(remote_trace, '_prove',
                               return_value={'status': 'proved', 'pid': 104, 'start_time': 333}):
            shown = remote_trace.readiness({'connection': conn}, self.workspace)
        self._assert_hidden(shown)
        self.assertEqual(shown['ebpf']['bpftrace']['version'], '[redacted]')
        # The capability keeps the validated version internally.
        stored = remote_trace._registry(self.workspace)['proofs'][self.profile['id']]['ebpf']
        self.assertEqual(stored['bpftrace']['version'], self.secret)

    def test_finding4_host_reads_hide_it_too(self):
        original = self._conn_dict
        self._conn_dict = lambda *args, **kwargs: original(*args, password=self.secret, **kwargs)
        self._assert_hidden(self._host_read(open_session=True))
        with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden')):
            self._assert_hidden(self._host_read(open_session=False))


class PidFileRefreshRR6Tests(TraceHarness):
    _host_read = test_remote_trace_secfix.RemoteTraceSecfixTests._host_read

    def setUp(self):
        super().setUp()
        self.small_reads = []
        original = self.read_small

        def recording_read_small(path, limit=65536):
            self.small_reads.append(path)
            return original(path, limit)
        self.remote.read_small = recording_read_small
        self.default_sql['identity'][0][3] = '11.4.5-MariaDB'
        self.default_sql['main_pid'] = ConnectorError('performance_schema unavailable')
        self.pid_file = self.default_sql['identity'][0][0]

    def _refresh(self):
        with mock.patch.object(galera_host, 'run', side_effect=AssertionError('SSH sign-in forbidden')):
            return self._host_read(open_session=False)

    def test_finding6_another_pid_file_value_needs_a_new_check(self):
        self._host_read(open_session=True)
        self.small_reads.clear()
        self.default_sql['identity'][0][0] = '/run/other/mysqld.pid'
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
            self._refresh()
        self.assertEqual(caught.exception.code, 'needs_check')
        self.assertEqual(self.small_reads.count(self.pid_file), 0)
        self.assertEqual(self.small_reads.count('/run/other/mysqld.pid'), 0)

    def test_finding6_server_start_may_tick_one_second_not_five(self):
        explicit = self._host_read(open_session=True)
        uptime = int(self.default_sql['uptime'][0][1])
        self.default_sql['uptime'] = [['Uptime', str(uptime - 1)]]
        cached = self._refresh()
        self.assertEqual(cached['readiness']['checked_at'], explicit['readiness']['checked_at'])
        self.default_sql['uptime'] = [['Uptime', str(uptime - 5)]]
        with self.assertRaises(remote_actions.RemoteActionRefusal) as caught:
            self._refresh()
        self.assertEqual(caught.exception.code, 'needs_check')

    def test_finding7_one_character_secrets_keep_the_proof_codes(self):
        original = self._conn_dict
        for secret in ('i', 'o'):
            with self.subTest(secret=secret):
                self._conn_dict = lambda *args, s=secret, **kwargs: original(*args, password=s, **kwargs)
                explicit = self._host_read(open_session=True)
                stored = remote_trace._registry(self.workspace)['proofs'][self.profile['id']]['proof']
                self.assertEqual(stored['pid_source'], 'pid_file')
                self.assertEqual(stored['status'], 'proved')
                cached = self._refresh()
                self.assertEqual(cached['readiness']['checked_at'], explicit['readiness']['checked_at'])
        self._conn_dict = original


class RR7RedactionUnitTests(unittest.TestCase):
    def test_finding3_a_secret_inside_the_marker_never_rewrites_it(self):
        self.assertEqual(remote_actions._redact_text("ALTER USER u IDENTIFIED BY 'xyz'", 'act'),
                         "ALTER USER u IDENTIFIED BY '[redacted]'")
        value = 'hello'
        for _ in range(4):
            value = remote_actions._redact_text(value, 'e')
            self.assertEqual(value, 'h[redacted]llo')
        detail = {'sudo': {'detail': 'sudo: a password is required for ops'}}
        once = remote_trace._redact_value(detail, ('e',))
        self.assertEqual(remote_trace._redact_value(once, ('e',)), once)

    def test_finding2_a_marker_next_to_host_text_cannot_spell_a_secret(self):
        for text, secrets, secret in (('host x\x01mysecret', ('x\\u0001', 'd]mysecret'), 'd]mysecret'),
                                      ('WARNING: AAAAA[redacted]BBBBB', ('A[redacted]B',), 'A[redacted]B')):
            with self.subTest(secret=secret):
                out = remote_actions._redact_text(text, *secrets)
                self.assertNotIn(secret, out)
                self.assertIn('[redacted]', out)
        # Past the bound, the whole value is hidden rather than one spelling left.
        out = remote_actions._redact_text('A' * 20 + '[redacted]' + 'B' * 20, 'A[redacted]B')
        self.assertNotIn('A[redacted]B', out)

    def test_finding2_a_secret_holding_the_marker_text_is_still_hidden(self):
        out = remote_actions._redact_text('[redacted]\nERROR: tail', '[redacted]\nERROR: tail')
        self.assertEqual(out, '[redacted]')

    def test_finding4_both_quote_kinds_backslash_escaped(self):
        secret = 'pass\'w"rd'
        spelled = 'pass\\\'w\\"rd'
        self.assertIn(spelled, dbops.secret_variants(secret))
        for out in (dbops.redact('warn: %s end' % spelled, secret),
                    remote_actions._redact_text('warn: %s end' % spelled, secret)):
            self.assertEqual(out, 'warn: [redacted] end')


class RR7AuditVersionTests(TraceHarness):
    def setUp(self):
        super().setUp()
        self.metrics.BPFTRACE_PATHS = host_metrics.BPFTRACE_PATHS
        self.secret = '123.456.789'
        self.ebpf['bpftrace']['version'] = self.secret
        original = self._conn_dict
        self._conn_dict = lambda *args, **kwargs: original(*args, password=self.secret, **kwargs)

    def test_finding1_the_audit_row_never_holds_a_sql_password_equal_to_the_version(self):
        plan = self.planned()
        stored = self.workspace.remote_traces['plans'][plan['token']]
        self.assertEqual(stored['details']['version'], self.secret, 'the token binds the validated version')
        result = self.finish(self.start(plan))
        self.assertIn(result['state'], ('done', 'failed'), result)
        records = self.store.audit_records()
        self.assertTrue(records)
        for text in _strings(records):
            self.assertNotIn(self.secret, text)
        self.assertEqual(records[0]['target']['version'], '[redacted]')


class RR8RedactionUnitTests(unittest.TestCase):
    def test_finding1_a_kept_match_inside_a_marker_cannot_hide_an_overlapping_secret(self):
        # 'acted' lies wholly inside the marker and is kept; 'ted]x' starts
        # inside that same stretch and runs past the marker.
        text = 'x [redacted]x y'
        for out in (remote_actions._redact_text(text, 'acted', 'ted]x'),
                    remote_actions._compile_redactor('acted', 'ted]x')(text),
                    remote_service._safe(text, 'acted', 'ted]x')):
            self.assertNotIn('ted]x', out)
            self.assertIn('[redacted]', out)

    def test_finding2_backslash_escaped_control_characters_are_secret_spellings(self):
        cases = (('ab\ncd', 'ab\\ncd'), ('ab\r\ncd', 'ab\\r\\ncd'), ('ab\0cd', 'ab\\0cd'),
                 ('ab\x1acd', 'ab\\Zcd'), ("a'b\ncd", "a\\'b\\ncd"), ('ab\tcd', 'ab\\tcd'))
        for secret, spelled in cases:
            with self.subTest(secret=secret):
                self.assertIn(spelled, dbops.secret_variants(secret))
                for out in (dbops.redact('warn %s end' % spelled, secret),
                            remote_actions._redact_text('warn %s end' % spelled, secret)):
                    self.assertEqual(out, 'warn [redacted] end')

    def test_finding3_marker_heavy_text_uses_bounded_memory(self):
        text = '[redacted]' * (400 * 1024)  # 4 MiB of markers
        tracemalloc.start()
        try:
            out = remote_actions._replace_outside_markers(remote_actions._secret_forms(('e',)), text)
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(out, text)
        # The RR7 helper kept a span and a start for every marker (about 1 GiB
        # for 32 MiB); the bounded find keeps nothing per marker.
        self.assertLess(peak, len(text) // 4)
        mixed = '[redacted] e\n' * (64 * 1024)
        tracemalloc.start()
        try:
            out = remote_actions._replace_outside_markers(remote_actions._secret_forms(('e',)), mixed)
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(out, '[redacted] [redacted]\n' * (64 * 1024))
        self.assertLess(peak, 8 * len(mixed))


class RR8EscapedControlRecordingTests(TraceHarness):
    _configure = test_redaction_rr5.RedactionRR5EndToEndTests._configure
    _run_real = test_redaction_rr5.RedactionRR5EndToEndTests._run_real

    def test_finding2_escaped_newline_is_hidden_in_notes_saved_files_and_audit(self):
        secret = 'Rr8Head\nRr8Tail'
        self._configure('ssh-rr8-secret', secret)
        raw = (_stack_map(('104,mysqld,\n\t0x10 work (/app/bin)\n,', 3))
               + '\nWARNING: value Rr8Head\\nRr8Tail was quoted\n')
        done = self._run_real(_galera_style_result(raw, 'ssh-rr8-secret', outcome='ok'))
        self.assertEqual(done['state'], 'done', done)
        saved = remote_trace.save({'recording_id': done['recording_id']}, self.workspace)
        failed = self._run_real(_galera_style_result(
            'ERROR: failed Rr8Head\\nRr8Tail\n', 'ssh-rr8-secret', outcome='error', exit_code=1,
            reason='The host command exited with status 1.'))
        self.assertEqual(failed['state'], 'failed', failed)
        for blob in (done, saved, failed, self.store.audit_records()):
            for text in _strings(blob):
                self.assertNotIn('Rr8Head', text)
                self.assertNotIn('Rr8Tail', text)


_RR9_SECRETS = ('Rr9"Head\tRr9Tail', "Rr9'Head\tRr9Tail", 'Rr9\'Head"Mid\nRr9Tail',
                'Rr9Head\x00Mid\x1aRr9Tail', 'Rr9\'Head\r\nRr9Tail')


def _rr9_spellings(secret):
    """How host diagnostics print a secret: JSON, Python repr and the client's escape."""
    client = secret.replace('\\', '\\\\')
    for char, spelled in (('\0', '\\0'), ('\n', '\\n'), ('\r', '\\r'), ('\x1a', '\\Z'),
                          ("'", "\\'"), ('"', '\\"')):
        client = client.replace(char, spelled)
    return {json.dumps(secret)[1:-1], repr(secret)[1:-1], client}


class RR9EscapedSpellingTests(unittest.TestCase):
    def test_quote_and_control_escapes_in_every_convention(self):
        for secret in _RR9_SECRETS:
            for spelled in _rr9_spellings(secret):
                with self.subTest(secret=secret, spelled=spelled):
                    for out in (dbops.redact('warn %s end' % spelled, secret),
                                remote_actions._redact_text('warn %s end' % spelled, secret),
                                remote_service._safe('warn %s end' % spelled, secret)):
                        self.assertEqual(out, 'warn [redacted] end')


class RR9EscapedSpellingRecordingTests(TraceHarness):
    _configure = test_redaction_rr5.RedactionRR5EndToEndTests._configure
    _run_real = test_redaction_rr5.RedactionRR5EndToEndTests._run_real

    def test_json_spelling_of_quote_and_tab_is_hidden_in_notes_saved_files_and_audit(self):
        secret = 'Rr9"Head\tRr9Tail'
        spelled = json.dumps(secret)[1:-1]
        self._configure('ssh-rr9-secret', secret)
        raw = (_stack_map(('104,mysqld,\n\t0x10 work (/app/bin)\n,', 3))
               + '\nWARNING: value %s was quoted\n' % spelled)
        done = self._run_real(_galera_style_result(raw, 'ssh-rr9-secret', outcome='ok'))
        self.assertEqual(done['state'], 'done', done)
        saved = remote_trace.save({'recording_id': done['recording_id']}, self.workspace)
        failed = self._run_real(_galera_style_result(
            'ERROR: failed %s\n' % spelled, 'ssh-rr9-secret', outcome='error', exit_code=1,
            reason='The host command exited with status 1.'))
        self.assertEqual(failed['state'], 'failed', failed)
        for blob in (done, saved, failed, self.store.audit_records()):
            for text in _strings(blob):
                self.assertNotIn('Rr9', text)


if __name__ == '__main__':
    unittest.main()
