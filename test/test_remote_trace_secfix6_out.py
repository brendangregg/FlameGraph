"""SECFIX6-A: plain output and multiple known secrets at recording sinks."""
import json
import unittest
from unittest import mock

import myflames
from myflames import connector, dbops, ebpf_catalog, ebpf_output, remote_actions, remote_trace, ssh_connections
from test_remote_trace import TraceHarness
from test_remote_trace_secfix5_out import _galera_style_result, _stack_map


class Secfix6OutputTests(TraceHarness):
    def _parse(self, text, secrets):
        parsed = ebpf_catalog.parse('cpu_profile', text, '0.26.0', hide=secrets)
        return remote_trace._safe_result(parsed, secrets)

    def _assert_hidden(self, value, fragments):
        blob = json.dumps(value, ensure_ascii=False)
        for fragment in fragments:
            self.assertNotIn(fragment, blob)

    def _saved_result(self, text, secrets):
        # Real catalog, result sanitizer, authorization and recording writer;
        # only the inherited SQL/SSH transport and host readiness are doubles.
        ssh_secret = secrets[1] if len(secrets) > 1 else 'secfix6-ssh'
        saved_ssh = ssh_connections.save(self.store, {
            'connection': {'id': self.ssh['id'], 'name': 'SECFIX6', 'host': 'db1.example',
                           'port': 22, 'user': 'ops', 'auth': 'password'},
            'secret': ssh_secret,
        })['connection']
        self.ssh = ssh_connections.get(self.store, saved_ssh['id'])
        self.profile = self.store.save('profile', {
            'name': 'db1-prod', 'host': 'db1.example', 'port': 3306,
            'user': 'ops', 'type': 'production',
        }, 'p1', password=secrets[0], remember=True)
        self.trace_handler = lambda _kw: _galera_style_result(text, ssh_secret)
        with mock.patch.object(myflames, 'ebpf_catalog', ebpf_catalog), \
                mock.patch.dict('sys.modules', {'myflames.ebpf_catalog': ebpf_catalog}):
            plan = self.planned(catalog_id='cpu_profile', options={'seconds': 5})
            ended = self.finish(self.start(plan))
        self.assertEqual(ended['state'], 'done', ended)
        result = self._parse(text, secrets)
        result['thread_kinds_note'] = 'Thread kinds come from OS thread names only: Performance Schema is off.'
        result.setdefault('notes', []).append(result['thread_kinds_note'])
        self.assertNotIn('error', result)
        self.assertEqual(ended['result'], result)
        saved = remote_trace.save({'recording_id': ended['recording_id']}, self.workspace)
        path = self.store.path.parent / 'recordings' / (ended['recording_id'] + '.json')
        return result, saved, json.loads(path.read_text(encoding='utf-8'))

    def test_multiline_secret_in_plain_error(self):
        secret = 'Sec6Head\nSec6Tail'
        parsed = self._parse('ERROR: rejected ' + secret + '\n', (secret,))
        self.assertIn('error', parsed)
        self.assertIn('[redacted]', parsed['error'])
        self._assert_hidden(parsed, ('Sec6Head', 'Sec6Tail'))

    def test_multiline_secret_in_notes_and_saved_recording(self):
        secret = 'Sec6Head\nSec6Tail'
        text = (_stack_map(('104,mysqld,\n\t0x10 work (/app/bin)\n,', 3))
                + '\nWARNING: observed ' + secret + '\n')
        sinks = self._saved_result(text, (secret,))
        self.assertTrue(sinks[0]['notes'])
        for sink in sinks:
            with self.subTest(sink=type(sink).__name__):
                self._assert_hidden(sink, ('Sec6Head', 'Sec6Tail'))

    def test_multiline_secret_redacted_before_note_caps(self):
        secret = 'Sec6Head' + 'x' * 600 + '\nSec6Tail'
        text = ('WARNING: minor\n' * 51) + 'ERROR: ' + secret + '\n'
        events = ebpf_output.read_events(text, '0.26.0', hide=(secret,))
        errors = [event for event in events if event.get('severity') == 'error']
        self.assertTrue(errors)
        self.assertIn('[redacted]', json.dumps(errors))
        self._assert_hidden(events, ('Sec6Head', 'Sec6Tail'))

    def test_two_secrets_in_decoded_error(self):
        secret = "Sec6HeadPASSWORD('x')Sec6Tail"
        longer = 'unrelated_' * 6
        for secrets in ((secret, longer), (longer, secret)):
            with self.subTest(order=secrets):
                text = json.dumps({'type': 'runtime_error', 'msg': 'failed ' + secret + ' ' + longer})
                parsed = self._parse(text, secrets)
                self.assertIn('error', parsed)
                self._assert_hidden(parsed, ('Sec6Head', 'Sec6Tail', longer))

    def test_two_secrets_in_frame_note_and_saved_recording(self):
        secret = "Sec6HeadPASSWORD('x')Sec6Tail"
        longer = 'unrelated_' * 6
        text = '\n'.join((
            _stack_map(('104,mysqld,\n\t0x10 ' + secret + ' (/app/bin)\n,', 3)),
            json.dumps({'type': 'warnf', 'msg': 'observed ' + secret + ' ' + longer}),
        ))
        sinks = self._saved_result(text, (secret, longer))
        self.assertTrue(sinks[0]['stacks'])
        self.assertTrue(sinks[0]['notes'])
        for sink in sinks:
            self._assert_hidden(sink, ('Sec6Head', 'Sec6Tail', longer))

    def test_error_and_warning_secrets_preserve_original_classification(self):
        for secret in ('ERROR', 'WARNING'):
            for indent in ('  ', '\t'):
                with self.subTest(secret=secret, indent=repr(indent)):
                    text = ('stdin:1:1: WARNING: Return value discarded.\n'
                            + indent + 'ERROR: Failed to attach probe\n')
                    events = ebpf_output.read_events(text, '0.26.0', hide=(secret,))
                    self.assertEqual([event['type'] for event in events], ['warning', 'stderr'])
                    self.assertEqual(events[1].get('severity'), 'error')
                    self.assertNotIn(secret, events[0]['data'] + events[1]['data'])
                    self.assertIn('error', self._parse(text, (secret,)))

    def test_warning_secret_preserves_compiler_context(self):
        text = ('stdin:1:1: WARNING: Return value discarded.\n'
                '  @x = count();\n  ^\n')
        events = ebpf_output.read_events(text, '0.26.0', hide=('WARNING',))
        self.assertEqual([event['type'] for event in events], ['warning'] * 3)
        self.assertNotIn('error', self._parse(text, ('WARNING',)))

    def test_multiline_redaction_retains_separate_late_error(self):
        secret = 'Sec6Head\nSec6Tail'
        text = ('WARNING: minor\n' * 51 + 'WARNING: ' + secret
                + '\nstdin:1:1: WARNING: check\n  ERROR: attach failed\n')
        parsed = self._parse(text, (secret,))
        self.assertIn('attach failed', parsed['error'])
        self._assert_hidden(parsed, ('Sec6Head', 'Sec6Tail'))

    def test_replacement_matching_original_line_cannot_erase_error(self):
        secret = '[redacted]\nERROR: Sec6Tail'
        parsed = self._parse(secret, (secret,))
        self.assertIn('error', parsed)
        self._assert_hidden(parsed, ('Sec6Tail',))

    def test_multiline_secret_across_standalone_diagnostic(self):
        for indent in ('', '  '):
            with self.subTest(indent=indent):
                secret = ('Sec6Head\n' + indent
                          + 'Opening /proc/104/root failed: Too many open files\nSec6Tail')
                text = _stack_map(('104,mysqld,\n\t0x10 work (/app/bin)\n,', 3))
                parsed = self._parse(text + '\nWARNING: ' + secret + '\n', (secret,))
                self.assertNotIn('error', parsed)
                self._assert_hidden(parsed, ('Sec6Head', 'Sec6Tail'))

    def test_plain_blocks_on_each_side_of_json_stay_decode_first(self):
        secret = 'Sec6Head\nSec6Tail'
        text = '\n'.join(('WARNING: ' + secret,
                          _stack_map(('104,mysqld,\n\t0x10 work (/app/bin)\n,', 3)),
                          json.dumps({'type': 'warnf', 'msg': secret}),
                          'WARNING: ' + secret))
        parsed = self._parse(text, (secret,))
        self.assertEqual(parsed['total'], 3)
        self._assert_hidden(parsed, ('Sec6Head', 'Sec6Tail'))


class Secfix6SharedRedactionTests(unittest.TestCase):
    def test_all_literal_variants_precede_generic_redaction(self):
        secret = 'Sec6HeadPASSWORD(\'x\')"\\\x1bSec6Tail'
        longer = 'unrelated_' * 10
        for form in (secret, connector.terminal_text(secret)):
            for variant in (form, form.replace("'", "''"),
                            form.replace('\\', '\\\\').replace("'", "\\'"),
                            form.replace('"', '""')):
                with self.subTest(variant=variant):
                    self.assertEqual(remote_actions._redact_text('value: ' + variant, secret, longer),
                                     'value: [redacted]')

    def test_single_secret_matches_previous_redaction(self):
        # Representative strings from test_redact_known_371 and the existing
        # remote terminal/control-character regression cases.
        samples = (
            "ALTER USER u IDENTIFIED BY 'a'!S3cr3t",
            "ERROR 1231 (42000): Variable 's3_secret_key' can't be set to the value of 'S3cr3t",
            "DELIMITER //\nSET @a = 1\n, s3_secret_key = 'S3cr3t'//\nDELIMITER ;",
            "CHANGE MASTER TO MASTER_PASSWORD=S3cr3tWord, MASTER_PORT=3306",
            "SELECT CONCAT('ALTER USER u IDENTIFIED BY ', 'S3cr3t')",
            "mysql://u:S3cr3t@localhost/db",
            'plain S3cr3t note', None,
        )
        for secret in ('S3cr3t', "S3'cr3t", 'S3"cr3t', 'S3\\cr3t', 'S3\x1bcr3t', 'S3\ncr3t'):
            forms = list(dict.fromkeys((secret, connector.terminal_text(secret))))
            texts = samples + tuple('value: ' + form for form in forms)
            for text in texts:
                with self.subTest(secret=secret, text=text):
                    expected = '' if text is None else str(text)
                    for form in sorted(forms, key=len, reverse=True):
                        expected = dbops.redact(expected, form)
                    expected = connector.terminal_text(dbops.redact(expected))
                    self.assertEqual(remote_actions._redact_text(text, secret), expected)


if __name__ == '__main__':
    unittest.main()
