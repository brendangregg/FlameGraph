"""The SQL context of a finished recording has one shape: the Recordings view
reads it and apps/workspace/test/host-recordings.mjs mocks it from the same
committed fixture, so the backend and the browser suite cannot drift apart."""
import json
import os
import unittest

from myflames import perf_common, remote_trace

FIXTURE = os.path.join(os.path.dirname(__file__), 'fixtures', 'host', 'recording-context.json')
IDENTITY = {'verified': True, 'server_key': 'mysql:uuid-1'}
WAIT_A = 'wait/io/table/sql/handler'
WAIT_B = 'wait/synch/mutex/innodb/log_sys_mutex'


def _server():
    return perf_common.Server({'version': '8.4.3', 'version_comment': 'MySQL Community Server - GPL',
                               'performance_schema': 'ON'}, {'Uptime': '1000'})


def _sample(uptime, statements, rows, taken_at):
    return {'top': {'reading_server': IDENTITY, 'coverage': {'uptime_s': uptime}, 'statements': statements},
            'waits': {'uptime': uptime, 'rows': rows, 't': float(uptime), 'taken_at': taken_at},
            'server': _server()}


def build_partial():
    first = _sample(1000, [
        {'schema': 'shop', 'digest': 'd1', 'count': 100, 'total_ms': 400.0},
        {'schema': 'shop', 'digest': 'd2', 'count': 50, 'total_ms': 80.0}],
        {WAIT_A: (10, 1000000000, 5000), WAIT_B: (4, 200000000, 900)}, '2026-12-18T18:01:00+00:00')
    second = _sample(1030, [
        {'schema': 'shop', 'digest': 'd1', 'count': 140, 'total_ms': 520.5},
        {'schema': 'shop', 'digest': 'd2', 'count': 50, 'total_ms': 80.0},
        {'schema': 'shop', 'digest': 'new', 'count': 9, 'total_ms': 9.0}],
        {WAIT_A: (60, 9000000000, 7000), WAIT_B: (4, 200000000, 900)}, '2026-12-18T18:01:30+00:00')
    return remote_trace._context_compare(first, second, 30)


def build_reset():
    first = _sample(1000, [{'schema': 'shop', 'digest': 'd1', 'count': 100, 'total_ms': 400.0}], {},
                    '2026-12-18T18:01:00+00:00')
    second = _sample(1030, [{'schema': 'shop', 'digest': 'd1', 'count': 3, 'total_ms': 4.0}], {},
                     '2026-12-18T18:01:30+00:00')
    return remote_trace._context_compare(first, second, 30)


def build_unknown():
    first = _sample(1000, [{'schema': 'shop', 'digest': 'd1', 'count': 1, 'total_ms': 1.0}], {},
                    '2026-12-18T18:01:00+00:00')
    second = _sample(5, [{'schema': 'shop', 'digest': 'd1', 'count': 2, 'total_ms': 2.0}], {},
                     '2026-12-18T18:01:30+00:00')
    return remote_trace._context_compare(first, second, 30)


def build_waits_reset():
    first = _sample(1000, [{'schema': 'shop', 'digest': 'd1', 'count': 100, 'total_ms': 400.0}],
                    {WAIT_A: (50, 5000000000, 5000)}, '2026-12-18T18:01:00+00:00')
    second = _sample(1030, [{'schema': 'shop', 'digest': 'd1', 'count': 110, 'total_ms': 450.0}],
                     {WAIT_A: (5, 500000000, 5000)}, '2026-12-18T18:01:30+00:00')
    return remote_trace._context_compare(first, second, 30)


def build_waits_capped():
    # waits.DEFAULT_LIMIT is 20: 23 timed wait events yield 20 events + more=3,
    # and 2 untimed wait events (ps == 0) add 2 untimed entries (25 changed total).
    rows_second = {}
    for index in range(23):
        name = 'wait/io/file/innodb/ev_%02d' % index
        rows_second[name] = (index + 1, (index + 1) * 100000000, 1000)
    rows_second['wait/synch/mutex/innodb/untimed_1'] = (4, 0, 0)
    rows_second['wait/synch/mutex/innodb/untimed_2'] = (2, 0, 0)
    first = _sample(1000, [{'schema': 'shop', 'digest': 'd1', 'count': 100, 'total_ms': 400.0}],
                    {}, '2026-12-18T18:01:00+00:00')
    second = _sample(1030, [{'schema': 'shop', 'digest': 'd1', 'count': 115, 'total_ms': 460.0}],
                     rows_second, '2026-12-18T18:01:30+00:00')
    return remote_trace._context_compare(first, second, 30)


UNAVAILABLE = {'state': 'unavailable', 'reason': 'SQL context could not be sampled.'}


def build_all():
    return {'partial': build_partial(), 'reset': build_reset(), 'unknown': build_unknown(),
            'waits_reset': build_waits_reset(), 'waits_capped': build_waits_capped(),
            'unavailable': UNAVAILABLE}


class ContextShapeTest(unittest.TestCase):
    def test_backend_context_equals_committed_fixture(self):
        # Regenerate with: python3 test/test_remote_trace_context_shape.py --write
        with open(FIXTURE, encoding='utf-8') as handle:
            committed = json.load(handle)
        self.assertEqual(json.loads(json.dumps(build_all())), committed)

    def test_fixture_states_and_fields(self):
        built = build_all()
        self.assertEqual(built['partial']['top']['state'], 'partial')
        self.assertEqual(len(built['partial']['top']['statements']), 2)
        self.assertEqual(built['reset']['top'], dict(built['reset']['top'], state='reset', statements=[]))
        self.assertEqual(built['unknown']['top']['state'], 'unknown')
        self.assertIsNone(built['unknown']['waits'])
        events = built['partial']['waits']['window']['events']
        self.assertEqual([e['event'] for e in events], [WAIT_A])
        waits_reset = built['waits_reset']['waits']['window']
        self.assertEqual(waits_reset['status'], 'reset')
        self.assertEqual(waits_reset['events'], [])
        waits_capped = built['waits_capped']['waits']['window']
        self.assertEqual(waits_capped['status'], 'ok')
        self.assertEqual(len(waits_capped['events']), 20)
        self.assertEqual(waits_capped['more'], 3)
        self.assertEqual(len(waits_capped['untimed']), 2)


if __name__ == '__main__':
    import sys
    if '--write' in sys.argv:
        with open(FIXTURE, 'w', encoding='utf-8') as handle:
            json.dump(build_all(), handle, indent=1, sort_keys=True)
            handle.write('\n')
    else:
        unittest.main()
