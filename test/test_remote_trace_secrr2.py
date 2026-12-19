"""SEC-RR2 abuse-case tests for the recording output decoder.

High: a helper_error whose helper is a list or object was turned into text
with str(), which escapes ESC as \\x1b, so a secret slipped past redaction
into the failure message, the audit entry, a note and a saved recording.
Medium: keys that differ only by a secret collapse to one redacted key, and
the decoder kept the last value instead of combining them.
"""
import json
import unittest

from myflames import ebpf_catalog, ebpf_output
from test_remote_trace_secfix3a import (
    SQL_TRICKY,
    SSH_TRICKY,
    RemoteTraceSecfix3aTests,
    _host_result,
)


def _stack_map(*keys_and_counts):
    return json.dumps({'type': 'map', 'name': '@samples',
                       'data': {'@samples': dict(keys_and_counts)}})


class HelperContainerTests(RemoteTraceSecfix3aTests):
    """End to end: result, saved recording and audit entry."""

    # Reuse the harness only; the SECFIX3-A tests run in their own module.
    test_q1_quoted_secrets_cut_into_recording_note_never_leak_any_prefix = None
    test_error_warning_map_key_and_printf_with_map_present_and_absent = None
    test_read_events_redacts_all_decoded_strings_and_keeps_typed_numbers = None
    test_defense_in_depth_raw_pre_parse_and_post_parse_safe_result_preserved = None

    def test_container_helpers_never_reach_any_sink(self):
        for label, secret in (('ssh', SSH_TRICKY), ('sql', SQL_TRICKY)):
            for shape in ([secret], {'name': secret}, [[secret]]):
                for with_map in (True, False):
                    with self.subTest(secret=label, shape=type(shape).__name__, with_map=with_map):
                        lines = [json.dumps({'type': 'helper_error', 'helper': shape, 'retcode': -2})]
                        if with_map:
                            lines.insert(0, _stack_map(('104,mysqld,\n\t0x10 fn (/app/bin)\n,', 3)))
                        ended, _ = self._run_real(_host_result('\n'.join(lines) + '\n', outcome='ok'))
                        self._assert_clean_recording_and_audit(ended, SSH_TRICKY, SQL_TRICKY)


class DecoderUnitTests(unittest.TestCase):
    def _events(self, *lines):
        return ebpf_output.read_events('\n'.join(lines) + '\n', '0.20.2', hide=(SSH_TRICKY, SQL_TRICKY))

    def test_non_string_helper_and_retcode_are_dropped_not_stringified(self):
        events = self._events(json.dumps({'type': 'helper_error', 'helper': [SSH_TRICKY], 'retcode': [SQL_TRICKY]}))
        self.assertEqual(len(events), 1)
        self.assertIsNone(events[0]['helper'])
        self.assertIsNone(events[0]['retcode'])
        self.assertEqual(events[0]['data'], 'bpftrace reported helper_error.')

    def test_string_helper_keeps_its_name_and_integer_retcode(self):
        events = self._events(json.dumps({'type': 'helper_error', 'helper': 'probe_read', 'retcode': -14}))
        self.assertEqual((events[0]['helper'], events[0]['retcode']), ('probe_read', -14))
        self.assertEqual(events[0]['data'], 'bpftrace reported probe_read.')

    def test_map_keys_that_differ_only_by_a_secret_add_up(self):
        events = self._events(_stack_map(('fn_' + SSH_TRICKY, 3), ('fn_' + SQL_TRICKY, 7), ('fn_[redacted]', 5)))
        data = [e for e in events if e['type'] == 'map'][0]['data']
        self.assertEqual(sum(data.values()), 15)
        self.assertEqual(len(data), 1)

    def test_hist_keys_that_differ_only_by_a_secret_merge_buckets(self):
        bucket = [{'min': 1, 'max': 2, 'count': 4}]
        line = json.dumps({'type': 'hist', 'name': '@h',
                           'data': {'@h': {'a' + SSH_TRICKY: bucket, 'a' + SQL_TRICKY: bucket}}})
        data = [e for e in self._events(line) if e['type'] == 'hist'][0]['data']
        self.assertEqual([b['count'] for buckets in data.values() for b in buckets], [8])

    def test_stats_keys_that_differ_only_by_a_secret_combine(self):
        line = json.dumps({'type': 'stats', 'name': '@s', 'data': {'@s': {
            'k' + SSH_TRICKY: {'count': 2, 'average': 5, 'total': 10},
            'k' + SQL_TRICKY: {'count': 3, 'average': 10, 'total': 30},
        }}})
        events = self._events(line)
        record = list([e for e in events if e['type'] == 'stats'][0]['data'].values())[0]
        self.assertEqual((record['count'], record['total'], record['average']), (5, 40, 8))
        self.assertTrue(any(e.get('name') == 'duplicate_key' for e in events))

    def test_parse_result_counts_survive_redaction_collisions(self):
        key_a = '104,mysqld,\n\t0x10 fn_%s (/app/bin)\n,' % SSH_TRICKY
        key_b = '104,mysqld,\n\t0x10 fn_%s (/app/bin)\n,' % SQL_TRICKY
        result = ebpf_catalog.parse('cpu_profile', _stack_map((key_a, 3), (key_b, 7)) + '\n', '0.20.2',
                                    hide=(SSH_TRICKY, SQL_TRICKY))
        self.assertEqual(result.get('total'), 10, result)


if __name__ == '__main__':
    unittest.main()
