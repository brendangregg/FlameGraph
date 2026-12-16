"""Local slow-log cache contracts, with real log fixtures and no server access.

All storage, including saved-connection records, lives below a temporary HOME.
The cache is exercised through its public APIs; the few fault injections cover
version upgrades, cancellation and operating-system failures.
"""
import collections
import contextlib
import copy
import os
from pathlib import Path
import shutil
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from myflames import connector, file_picker, read_cancel, slowlog, slowlog_api, slow_log_cache, slow_queries, ui
from myflames.workspace_store import WorkspaceStore
from test_slowlog import FakeConn, table_row, validate, REPORT_SCHEMA

FIXTURES = Path(__file__).parent / 'fixtures' / 'slowlog'
LOGS = sorted(FIXTURES.glob('*.log'))
SOURCE = {'kind': 'table', 'table': 'mysql.slow_log', 'rows': 3,
          'rows_read': 3, 'capped': False, 'kind_name': 'mysql.slow_log'}
IDENTITY = {'engine': 'mysql', 'host': 'cache-test.invalid', 'port': 3306,
            'server_uuid': 'first-server'}


def instant(second):
    return '2026-12-15 10:00:%02d.000000' % second


def synthetic(second, text='SELECT 42', query_us=1000, user='reader', db='shop'):
    entry = slowlog.Entry()
    entry.line = None
    entry.time = instant(second)
    entry.user = user
    entry.host = 'client.invalid'
    entry.db = db
    entry.thread_id = 7
    entry.query_us = query_us
    entry.lock_us = 12
    entry.values = {'rows_sent': 1, 'rows_examined': 2}
    entry.text = text
    return entry


def facts(entries):
    stats = slowlog.ParseStats()
    stats.entries = len(entries)
    stats.zones = collections.Counter(e.zone for e in entries if e.time)
    stats.present = {name for entry in entries for name in entry.values}
    times = [entry.time for entry in entries if entry.time]
    stats.first = min(times) if times else None
    stats.last = max(times) if times else None
    stats.no_time = sum(entry.time is None for entry in entries)
    return stats


def without_cache(report):
    result = copy.deepcopy(report)
    result.pop('cache', None)
    return result


class CacheCase(unittest.TestCase):
    def setUp(self):
        self.home = tempfile_home = tempfile.TemporaryDirectory()
        self.addCleanup(tempfile_home.cleanup)
        env = mock.patch.dict(os.environ, {'HOME': tempfile_home.name,
                                          'USERPROFILE': tempfile_home.name,
                                          'MYFLAMES_SECRET_BACKEND': 'vault'})
        env.start()
        self.addCleanup(env.stop)
        self.base = Path(tempfile_home.name)
        self.store = WorkspaceStore(self.base / 'private' / 'workspace.sqlite3')
        self.cache = slow_log_cache.SlowLogCache(self.store)
        self.directory = self.store.path.parent / 'cache' / 'slow-log'
        self.path = self.base / 'input.log'
        shutil.copyfile(str(LOGS[0]), str(self.path))

    def cached(self, **options):
        return slowlog.read_file(str(self.path), cache=self.cache, **options)

    def cache_files(self):
        if not self.directory.exists():
            return []
        return [p for p in self.directory.iterdir() if p.is_file()]

    def put_table(self, entries=None, low=None, high=None, **options):
        entries = [synthetic(1), synthetic(2), synthetic(3)] if entries is None else entries
        options.setdefault('identity', IDENTITY)
        return self.cache.table_store('saved-id', entries, facts(entries), dict(SOURCE),
                                      range_from=low, range_to=high, engine='mysql',
                                      server_version='8.4.13', **options)

    def table(self, low=None, high=None, **options):
        options.setdefault('identity', IDENTITY)
        return self.cache.table_report('saved-id', range_from=low, range_to=high, **options)


class TestFileCache(CacheCase):
    def test_sample_fingerprint_mismatch_with_same_size_and_mtime_rebuilds(self):
        for before, after in (("SELECT 'AAAA';", 'UPDATE x SET 1'),
                              ('# administrator command: Quit;', 'SELECT 1234567890123456789012;'),
                              ('# administrator command: Quit;', '# administrator command: Ping;')):
            with self.subTest(before=before):
                self.assertEqual(len(before), len(after))
                prefix = ('# Time: 2026-12-15T10:00:01Z\n'
                          '# Query_time: 0.01 Lock_time: 0 Rows_sent: 1 Rows_examined: 1\n')
                self.path.write_text(prefix + before + '\n', encoding='utf-8')
                self.cached(refresh=True)
                info = self.path.stat()
                self.path.write_text(prefix + after + '\n', encoding='utf-8')
                os.utime(str(self.path), ns=(info.st_atime_ns, info.st_mtime_ns))
                report = self.cached()
                self.assertEqual(report['cache']['state'], 'rebuilt')
                self.assertEqual(without_cache(report), slowlog.read_file(str(self.path)))

    def test_signature_change_before_replay_reads_no_samples(self):
        self.cached()
        snapshot = self.cache.load('file', slow_log_cache.file_key(str(self.path)))
        signature = slow_log_cache._signature(str(self.path))
        with self.path.open('ab') as handle:
            handle.write(b'\n')
        with mock.patch.object(slow_log_cache, 'sample_text',
                               side_effect=AssertionError('changed file sampled')):
            with self.assertRaisesRegex(ValueError, 'changed since it was cached'):
                self.cache._replay_file(str(self.path), snapshot, signature, None, None, {})

    def test_sample_descriptor_over_file_limit_is_rejected_before_reading(self):
        self.cached()
        signature = slow_log_cache._signature(str(self.path))
        entry = self.cache.load('file', slow_log_cache.file_key(str(self.path))).entries[0]
        with mock.patch.object(slowlog, 'MAX_FILE_BYTES', signature[2] - 1), \
                mock.patch.object(slowlog, 'iter_lines', side_effect=AssertionError('oversized sample read')):
            with self.assertRaises(ValueError):
                slow_log_cache.sample_text(str(self.path), entry, signature=signature)

    def test_registered_append_during_replay_rebuilds_but_inode_swap_is_refused(self):
        for change in ('append', 'inode'):
            with self.subTest(change=change):
                self.write_long_sample(32)
                identity = file_picker.file_identity(str(self.path))
                self.cached(identity=identity, refresh=True)
                original = slow_log_cache.sample_text
                changed = [False]

                def change_sample(*args, **kwargs):
                    result = original(*args, **kwargs)
                    if not changed[0]:
                        changed[0] = True
                        if change == 'append':
                            with self.path.open('ab') as handle:
                                handle.write(b'\n# Time: 2026-12-15T10:00:02Z\n'
                                             b'# Query_time: 0.02 Lock_time: 0 Rows_sent: 1 Rows_examined: 1\n'
                                             b'SELECT 987;\n')
                        else:
                            replacement = self.base / 'replacement.log'
                            shutil.copyfile(str(self.path), str(replacement))
                            os.replace(str(replacement), str(self.path))
                    return result

                with mock.patch.object(slow_log_cache, 'sample_text', side_effect=change_sample):
                    if change == 'inode':
                        with self.assertRaises(ValueError) as error:
                            self.cached(identity=identity)
                        self.assertEqual(str(error.exception), file_picker.FILE_CHANGED)
                    else:
                        report = self.cached(identity=identity)
                        self.assertEqual(report['cache']['state'], 'rebuilt')
                        self.assertEqual(report['parse']['entries'], 2)
                        self.assertIn(slow_log_cache._REASONS['file'], report['cache']['line'])
                        self.assertEqual(without_cache(report), slowlog.read_file(str(self.path)))

    def test_registered_append_after_replay_rebuilds(self):
        self.cached()
        identity = file_picker.file_identity(str(self.path))
        original = self.cache._replay_file

        def change_after_replay(*args, **kwargs):
            result = original(*args, **kwargs)
            with self.path.open('ab') as handle:
                handle.write(b'\n')
            return result

        with mock.patch.object(self.cache, '_replay_file', side_effect=change_after_replay):
            report = self.cached(identity=identity)
        self.assertEqual(report['cache']['state'], 'rebuilt')
        self.assertIn(slow_log_cache._REASONS['file'], report['cache']['line'])
        self.assertEqual(without_cache(report), slowlog.read_file(str(self.path)))

    def test_corrupt_file_snapshot_replay_falls_back_with_invalid_reason(self):
        for failure in (TypeError, OSError, KeyError, AttributeError, IndexError):
            with self.subTest(failure=failure):
                self.cached(refresh=True)
                with mock.patch.object(self.cache, '_replay_file', side_effect=failure('corrupt snapshot')):
                    report = self.cached()
                self.assertEqual(report['cache']['state'], 'rebuilt')
                self.assertIn(slow_log_cache._REASONS['invalid'], report['cache']['line'])
                self.assertEqual(without_cache(report), slowlog.read_file(str(self.path)))

    @contextlib.contextmanager
    def observe_sample_reads(self, after_read):
        """Observe real sample bytes without altering the parser or Stop policy."""
        original_sample = slow_log_cache.sample_text
        original_lines = slowlog.iter_lines
        original_open = file_picker.open_registered_file
        opened = []
        positions = []

        def open_sample(*args, **kwargs):
            stream = original_open(*args, **kwargs)
            opened.append(stream)
            return stream

        class ObservedStream(object):
            def __init__(self, stream):
                self.stream = stream

            def readline(self, size=-1):
                raw = self.stream.readline(size)
                # Inspect the underlying descriptor too: a buffered reader
                # must not prefetch past admission even if it yields less.
                positions.append(opened[-1].raw.tell())
                after_read(raw)
                return raw

        def lines(stream, *args, **kwargs):
            return original_lines(ObservedStream(stream), *args, **kwargs)

        def sample(*args, **kwargs):
            with mock.patch.object(file_picker, 'open_registered_file', side_effect=open_sample), \
                    mock.patch.object(slowlog, 'iter_lines', side_effect=lines):
                return original_sample(*args, **kwargs)

        with mock.patch.object(slow_log_cache, 'sample_text', side_effect=sample):
            yield positions

    def write_long_sample(self, size):
        # No final newline: an append extends the same oversized SQL line.
        self.path.write_bytes(b'# Time: 2026-12-15T10:00:01Z\n'
                              b'# Query_time: 0.01 Lock_time: 0 Rows_sent: 1 Rows_examined: 1\n'
                              b'SELECT ' + b'x' * size)

    def test_collection_byte_budget_bounds_distinct_out_of_range_statements(self):
        budget = 64 * 1024
        self.cache = slow_log_cache.SlowLogCache(self.store, max_bytes=budget)
        with self.path.open('w', encoding='utf-8') as handle:
            for index in range(160):
                handle.write('# Time: 2026-12-15T10:00:01Z\n'
                             '# Query_time: 0.01 Lock_time: 0 Rows_sent: 1 Rows_examined: 1\n'
                             'SELECT `column_%d_%s`;\n' % (index, '\u00e9' * 3000))
        options = {'range_from': instant(10), 'range_to': instant(20)}
        fresh = slowlog.read_file(str(self.path), **options)
        original_append = slow_log_cache.Entries.append
        observed = []
        collectors = []

        def append(entries, entry):
            collectors[:] = [entries]
            try:
                return original_append(entries, entry)
            finally:
                # Independently measure retained columns and UTF-8 strings,
                # so this test also detects the unbounded original collector.
                observed.append(sum(len(c) * c.itemsize for c in entries.columns) +
                                sum(len(v.encode('utf-8')) for d in entries.dictionaries
                                    for v in d if isinstance(v, str)))

        with mock.patch.object(slow_log_cache.Entries, 'append', append):
            report = self.cached(**options)
        self.assertEqual(without_cache(report), fresh)
        self.assertEqual(report['cache']['state'], 'too_large')
        self.assertEqual(self.cache_files(), [])
        self.assertLessEqual(max(observed), 2 * budget)
        self.assertLess(len(observed), 160)
        self.assertTrue(all(not column for column in collectors[0].columns))
        self.assertTrue(all(not dictionary for dictionary in collectors[0].dictionaries))
        self.assertTrue(all(not index for index in collectors[0]._indexes))
        self.assertFalse(collectors[0]._fingerprint.cache)

    def test_write_rejects_byte_estimate_before_header_serialization(self):
        self.cache.max_bytes = 64 * 1024
        entry = synthetic(1, text='SELECT ' + 'x' * (128 * 1024))
        entries = slow_log_cache.Entries()
        entries.append(entry)
        snapshot = slow_log_cache.Snapshot(entries, facts([entry]), {})
        with mock.patch.object(slow_log_cache.json, 'dumps',
                               side_effect=AssertionError('oversized header serialized')):
            self.assertFalse(self.cache._write('table', 'oversized', snapshot))
        self.assertEqual(self.cache_files(), [])

    def test_stop_inside_oversized_cached_sample_line(self):
        self.write_long_sample(12 * 1024 * 1024)
        self.assertEqual(self.cached()['cache']['state'], 'read')
        before = {p.name: p.read_bytes() for p in self.cache_files()}
        stopped = threading.Event()
        consumed = [0]

        def after_read(raw):
            consumed[0] += len(raw)
            if len(raw) >= slowlog.MAX_LINE_BYTES:
                stopped.set()

        with self.observe_sample_reads(after_read):
            with self.assertRaises(slowlog.Stopped):
                self.cached(stop=stopped.is_set)
        self.assertTrue(stopped.is_set())
        # The documented cadence is 4 MiB, with at most one chunk overshoot.
        self.assertLessEqual(consumed[0], 5 * 1024 * 1024)
        self.assertEqual({p.name: p.read_bytes() for p in self.cache_files()}, before)

    def test_growth_during_cached_sample_is_bounded_and_refused_or_rebuilt(self):
        for registered in (True, False):
            with self.subTest(registered=registered):
                self.write_long_sample(2 * 1024 * 1024)
                identity = file_picker.file_identity(str(self.path)) if registered else None
                self.cached(identity=identity, refresh=True)
                admitted = self.path.stat().st_size
                consumed = [0]
                grew = [False]

                def after_read(raw):
                    consumed[0] += len(raw)
                    if not grew[0]:
                        grew[0] = True
                        with self.path.open('ab') as handle:
                            handle.write(b'y' * (2 * 1024 * 1024) + b'\n')

                with self.observe_sample_reads(after_read) as positions:
                    report = self.cached(identity=identity)
                    self.assertEqual(report['cache']['state'], 'rebuilt')
                    self.assertIn(slow_log_cache._REASONS['file'], report['cache']['line'])
                    self.assertEqual(without_cache(report), slowlog.read_file(str(self.path)))
                self.assertTrue(grew[0])
                self.assertLessEqual(consumed[0], admitted)
                self.assertLessEqual(max(positions), admitted)

    def test_sample_checks_descriptor_size_and_mtime_before_reading(self):
        for change in ('size', 'mtime'):
            with self.subTest(change=change):
                self.write_long_sample(1024)
                identity = file_picker.file_identity(str(self.path))
                self.cached(identity=identity, refresh=True)
                original = slow_log_cache.sample_text

                def change_before_sample(*args, **kwargs):
                    if change == 'size':
                        with self.path.open('ab') as handle:
                            handle.write(b'\n')
                    else:
                        info = self.path.stat()
                        os.utime(str(self.path), ns=(info.st_atime_ns, info.st_mtime_ns + 1000000000))
                    with mock.patch.object(slowlog, 'iter_lines',
                                           side_effect=AssertionError('changed sample read')):
                        return original(*args, **kwargs)

                with mock.patch.object(slow_log_cache, 'sample_text', side_effect=change_before_sample):
                    report = self.cached(identity=identity)
                self.assertEqual(report['cache']['state'], 'rebuilt')
                self.assertIn(slow_log_cache._REASONS['file'], report['cache']['line'])
                self.assertEqual(without_cache(report), slowlog.read_file(str(self.path)))

    def test_registered_change_after_samples_is_rebuilt(self):
        self.write_long_sample(1024)
        identity = file_picker.file_identity(str(self.path))
        self.cached(identity=identity)
        original = slow_log_cache.sample_text

        def change_after_sample(*args, **kwargs):
            text = original(*args, **kwargs)
            with self.path.open('ab') as handle:
                handle.write(b'\n')
            return text

        with mock.patch.object(slow_log_cache, 'sample_text', side_effect=change_after_sample):
            report = self.cached(identity=identity)
        self.assertEqual(report['cache']['state'], 'rebuilt')
        self.assertIn(slow_log_cache._REASONS['file'], report['cache']['line'])
        self.assertEqual(without_cache(report), slowlog.read_file(str(self.path)))

    def test_round_trip_and_opt_in(self):
        fresh = slowlog.read_file(str(self.path))
        self.assertNotIn('cache', fresh)
        saved = self.cached()
        self.assertEqual(saved['cache']['state'], 'read')
        self.assertEqual(saved['cache']['coverage'], [])
        self.assertRegex(saved['cache']['read_at'], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$')
        hit = self.cached()
        self.assertEqual(hit['cache']['state'], 'hit')
        self.assertEqual(hit['cache']['read_at'], saved['cache']['read_at'])
        self.assertEqual(without_cache(hit), fresh)
        self.assertEqual(without_cache(saved), fresh)
        self.assertIsNone(hit['range']['quick'])
        snapshot = self.cache.load('file', slow_log_cache.file_key(str(self.path)))
        self.assertEqual(len(snapshot.entries), fresh['parse']['entries'])
        self.assertEqual(snapshot.stats.as_dict(), fresh['parse'])

    def test_every_fixture_every_order_limits_filters_and_inclusive_ranges(self):
        for fixture in LOGS:
            shutil.copyfile(str(fixture), str(self.path))
            base = slowlog.read_file(str(self.path), limit=1000)
            first, last = base['span']['first'], base['span']['last']
            variants = [{}, {'user': 'app'}, {'user': ''}, {'user': 'absent'},
                        {'database': 'shop'}, {'database': ''}, {'database': 'absent'},
                        {'user': 'app', 'database': 'shop'},
                        {'range_from': first, 'range_to': last},
                        {'range_from': first, 'range_to': first},
                        {'range_from': last, 'range_to': last},
                        {'range_from': last}, {'range_to': first},
                        {'range_from': '2099-01-01'}, {'range_to': '2000-01-01'}]
            times = sorted({s['first_seen'] for s in base['statements'] if s['first_seen']})
            if len(times) > 2:
                variants.append({'range_from': times[1], 'range_to': times[-2]})
            self.cached(refresh=True)
            for order in slowlog.ORDERS:
                for limit in (1, 3, 1000):
                    for options in variants:
                        with self.subTest(fixture=fixture.name, order=order, limit=limit, options=options):
                            fresh = slowlog.read_file(str(self.path), order=order, limit=limit, **options)
                            cached = self.cached(order=order, limit=limit, **options)
                            self.assertEqual(cached['cache']['state'], 'hit')
                            self.assertEqual(without_cache(cached), fresh)

    def test_sample_reread_matches_every_entry_of_every_fixture(self):
        for fixture in LOGS:
            shutil.copyfile(str(fixture), str(self.path))
            entries = []
            slowlog.read_file(str(self.path), on_entry=entries.append)
            self.cached(refresh=True)
            packed = self.cache.load('file', slow_log_cache.file_key(str(self.path)))
            cached_entries = list(packed.entries)
            self.assertEqual(len(cached_entries), len(entries))
            for original, stored in zip(entries, cached_entries):
                with self.subTest(fixture=fixture.name, line=original.line):
                    self.assertEqual(stored.offset, original.offset)
                    self.assertEqual(stored.line, original.line)
                    self.assertGreaterEqual(stored.offset, 0)
                    text = slow_log_cache.sample_text(str(self.path), stored,
                                                      identity=file_picker.file_identity(str(self.path)))
                    self.assertEqual(text, original.text)

    def test_file_cache_does_not_store_statement_literals(self):
        marker = 'cache_literal_must_not_persist_5a3c7f'
        self.path.write_text('# Time: 2026-12-15T10:00:01Z\n'
                             '# Query_time: 0.01 Lock_time: 0 Rows_sent: 1 Rows_examined: 1\n'
                             "SELECT '%s';\n" % marker, encoding='utf-8')
        self.cached()
        self.assertTrue(self.cache_files())
        for path in self.cache_files():
            self.assertNotIn(marker.encode('utf-8'), path.read_bytes())
        self.assertIn(marker, self.cached()['statements'][0]['sample_text'])

    def test_changed_size_mtime_truncation_and_inode_rebuild(self):
        self.cached()
        with self.path.open('ab') as stream:
            stream.write(b'\n')
        self.assertEqual(self.cache.file_status(str(self.path))['state'], 'changed')
        self.assertEqual(self.cached()['cache']['state'], 'rebuilt')
        stat = self.path.stat()
        os.utime(str(self.path), ns=(stat.st_atime_ns, stat.st_mtime_ns + 1000000))
        self.assertEqual(self.cached()['cache']['state'], 'rebuilt')
        self.path.write_bytes(b'')
        report = self.cached()
        self.assertEqual(report['cache']['state'], 'rebuilt')
        self.assertEqual(report['parse']['entries'], 0)
        replacement = self.base / 'replacement.log'
        shutil.copyfile(str(LOGS[0]), str(replacement))
        os.replace(str(replacement), str(self.path))
        self.assertEqual(self.cached()['cache']['state'], 'rebuilt')

    def test_rotation_and_same_size_same_mtime_inode_swap(self):
        self.cached()
        before = self.path.stat()
        rotated = self.base / 'rotated.log'
        os.rename(str(self.path), str(rotated))
        shutil.copyfile(str(rotated), str(self.path))
        os.utime(str(self.path), ns=(before.st_atime_ns, before.st_mtime_ns))
        self.assertNotEqual(self.path.stat().st_ino, before.st_ino)
        self.assertEqual(self.cached()['cache']['state'], 'rebuilt')
        self.assertEqual(self.cached()['cache']['state'], 'hit')

    def test_registered_identity_cannot_be_bypassed_by_cache_hit(self):
        identity = file_picker.file_identity(str(self.path))
        self.cached(identity=identity)
        self.assertEqual(self.cached(identity=identity)['cache']['state'], 'hit')
        before = {p.name: p.read_bytes() for p in self.cache_files()}
        original = self.path.stat()
        replacement = self.base / 'replacement.log'
        shutil.copyfile(str(self.path), str(replacement))
        os.utime(str(replacement), ns=(original.st_atime_ns, original.st_mtime_ns))
        os.replace(str(replacement), str(self.path))
        for refresh in (False, True):
            with self.subTest(refresh=refresh), \
                    mock.patch.object(self.cache, '_load', side_effect=AssertionError('cache consulted')), \
                    mock.patch.object(slowlog, 'read_stream', side_effect=AssertionError('replacement read')):
                with self.assertRaises(ValueError) as error:
                    self.cached(identity=identity, refresh=refresh)
                self.assertEqual(str(error.exception), file_picker.FILE_CHANGED)
        self.assertEqual({p.name: p.read_bytes() for p in self.cache_files()}, before)

    def test_registered_identity_is_checked_before_cache_miss(self):
        identity = file_picker.file_identity(str(self.path))
        self.path.rename(self.base / 'moved.log')
        shutil.copyfile(str(LOGS[0]), str(self.path))
        with mock.patch.object(self.cache, '_load', side_effect=AssertionError('cache consulted')):
            with self.assertRaises(ValueError) as error:
                self.cached(identity=identity)
        self.assertEqual(str(error.exception), file_picker.FILE_CHANGED)
        self.assertEqual(self.cache_files(), [])

    def test_registered_swap_before_unavailable_cache_fallback_is_refused(self):
        identity = file_picker.file_identity(str(self.path))

        def swap_during_lookup(*args, **kwargs):
            self.path.rename(self.base / 'moved.log')
            shutil.copyfile(str(LOGS[0]), str(self.path))
            return None, 'unavailable'

        with mock.patch.object(self.cache, '_load', side_effect=swap_during_lookup), \
                mock.patch.object(slowlog, 'read_stream', side_effect=AssertionError('replacement read')):
            with self.assertRaises(ValueError) as error:
                self.cached(identity=identity)
        self.assertEqual(str(error.exception), file_picker.FILE_CHANGED)

    def test_registered_status_after_swap_hides_old_cache(self):
        identity = file_picker.file_identity(str(self.path))
        self.cached(identity=identity)
        self.path.rename(self.base / 'moved.log')
        shutil.copyfile(str(LOGS[0]), str(self.path))
        with mock.patch.object(self.cache, '_load', side_effect=AssertionError('cache consulted')):
            status = self.cache.file_status(str(self.path), identity=identity)
        self.assertEqual(status['state'], 'changed')
        self.assertEqual(status['line'], file_picker.FILE_CHANGED)
        self.assertIn('Choose the file again', status['hint'])
        self.assertFalse(status['covers'])
        self.assertEqual(status['rows'], 0)
        self.assertEqual(status['bytes'], 0)
        self.assertIsNone(status['read_at'])

    def test_registered_sample_reread_after_swap_is_refused(self):
        identity = file_picker.file_identity(str(self.path))
        self.cached(identity=identity)
        snapshot = self.cache.load('file', slow_log_cache.file_key(str(self.path)))
        self.path.rename(self.base / 'moved.log')
        shutil.copyfile(str(LOGS[0]), str(self.path))
        with self.assertRaises(ValueError) as error:
            slow_log_cache.sample_text(str(self.path), snapshot.entries[0], identity=identity)
        self.assertEqual(str(error.exception), file_picker.FILE_CHANGED)

    def test_registered_swap_during_sample_reread_does_not_rebuild(self):
        identity = file_picker.file_identity(str(self.path))
        self.cached(identity=identity)
        original_sample = slow_log_cache.sample_text

        def swap_before_sample(*args, **kwargs):
            self.path.rename(self.base / 'moved.log')
            shutil.copyfile(str(LOGS[0]), str(self.path))
            return original_sample(*args, **kwargs)

        with mock.patch.object(slow_log_cache, 'sample_text', side_effect=swap_before_sample), \
                mock.patch.object(slowlog, 'read_stream', side_effect=AssertionError('replacement read')):
            with self.assertRaises(ValueError) as error:
                self.cached(identity=identity)
        self.assertEqual(str(error.exception), file_picker.FILE_CHANGED)

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlinks')
    def test_registered_file_under_linked_parent_can_be_read_and_cached(self):
        parent = self.base / 'real-parent'
        parent.mkdir()
        linked = self.base / 'linked-parent'
        linked.symlink_to(parent, target_is_directory=True)
        self.path = linked / 'input.log'
        shutil.copyfile(str(LOGS[0]), str(self.path))
        identity = file_picker.file_identity(str(self.path))
        fresh = slowlog.read_file(str(self.path), identity=identity)
        self.assertNotEqual(str(self.path), os.path.realpath(str(self.path)))
        for refresh, state in ((False, 'read'), (False, 'hit'), (True, 'read')):
            with self.subTest(refresh=refresh, state=state):
                report = self.cached(identity=identity, refresh=refresh)
                self.assertEqual(report['cache']['state'], state)
                self.assertEqual(without_cache(report), fresh)
        self.assertEqual(self.cache.file_status(str(self.path), identity=identity)['state'], 'ready')

    def test_registered_path_swapped_for_symlink_is_refused(self):
        identity = file_picker.file_identity(str(self.path))
        self.cached(identity=identity)
        moved = self.base / 'moved.log'
        self.path.rename(moved)
        self.path.symlink_to(moved)
        for refresh in (False, True):
            with self.subTest(refresh=refresh):
                with self.assertRaises(ValueError) as error:
                    self.cached(identity=identity, refresh=refresh)
                self.assertEqual(str(error.exception), file_picker.FILE_CHANGED)
        self.assertEqual(self.cache.file_status(str(self.path), identity=identity)['state'], 'changed')

    @unittest.skipUnless(hasattr(os, 'mkfifo') and hasattr(os, 'O_NONBLOCK'), 'POSIX FIFO')
    def test_registered_path_swapped_for_fifo_is_refused(self):
        identity = file_picker.file_identity(str(self.path))
        self.cached(identity=identity)
        snapshot = self.cache.load('file', slow_log_cache.file_key(str(self.path)))
        self.path.rename(self.base / 'moved.log')
        os.mkfifo(str(self.path))
        with self.assertRaises(ValueError) as error:
            self.cached(identity=identity)
        self.assertEqual(str(error.exception), file_picker.FILE_CHANGED)
        with self.assertRaises(ValueError) as error:
            slow_log_cache.sample_text(str(self.path), snapshot.entries[0], identity=identity)
        self.assertEqual(str(error.exception), file_picker.FILE_CHANGED)
        self.assertEqual(self.cache.file_status(str(self.path), identity=identity)['state'], 'changed')

    def test_sample_query_time_mismatch_rebuilds_even_with_same_file_signature(self):
        original = ('# Time: 2026-12-15T10:00:01Z\n'
                    '# Query_time: 0.01 Lock_time: 0 Rows_sent: 1 Rows_examined: 1\n'
                    'SELECT 123;\n')
        self.path.write_text(original, encoding='utf-8')
        self.cached()
        stat = self.path.stat()
        self.path.write_text(original.replace('Query_time: 0.01', 'Query_time: 0.02'), encoding='utf-8')
        os.utime(str(self.path), ns=(stat.st_atime_ns, stat.st_mtime_ns))
        report = self.cached()
        self.assertEqual(report['cache']['state'], 'rebuilt')
        self.assertEqual(report['totals']['total_ms'], 20.0)

    def test_save_failure_returns_the_source_report(self):
        fresh = slowlog.read_file(str(self.path))
        with mock.patch.object(slow_log_cache, '_replace', side_effect=OSError('disk full')):
            report = self.cached()
        self.assertEqual(report['cache']['state'], 'unavailable')
        self.assertEqual(without_cache(report), fresh)
        self.assertEqual(self.cache_files(), [])

    def test_refresh_skips_hit_but_preserves_report(self):
        first = self.cached()
        fresh = self.cached(refresh=True)
        self.assertEqual(fresh['cache']['state'], 'read')
        self.assertEqual(without_cache(first), without_cache(fresh))

    def test_stop_before_read_and_at_final_progress_writes_nothing(self):
        with self.assertRaises(slowlog.Stopped):
            self.cached(stop=lambda: True)
        self.assertEqual(self.cache_files(), [])
        cancelled = threading.Event()
        with self.assertRaises(slowlog.Stopped):
            self.cached(progress=lambda _: cancelled.set(), stop=cancelled.is_set)
        self.assertEqual(self.cache_files(), [])

    def test_stop_during_serialization_does_not_publish(self):
        self.cached()
        before = {p.name: p.read_bytes() for p in self.cache_files()}
        stopped = threading.Event()
        original = os.fsync

        def stop_at_flush(fd):
            original(fd)
            stopped.set()

        with mock.patch.object(os, 'fsync', side_effect=stop_at_flush):
            with self.assertRaises(slowlog.Stopped):
                self.cached(refresh=True, stop=stopped.is_set)
        self.assertEqual({p.name: p.read_bytes() for p in self.cache_files()}, before)

    def test_failed_and_cancelled_read_do_not_replace_previous_cache(self):
        self.cached()
        before = {p.name: p.read_bytes() for p in self.cache_files()}
        with mock.patch.object(slowlog, 'read_stream', side_effect=RuntimeError('read failed')):
            with self.assertRaisesRegex(RuntimeError, 'read failed'):
                self.cached(refresh=True)
        self.assertEqual({p.name: p.read_bytes() for p in self.cache_files()}, before)
        with self.assertRaises(slowlog.Stopped):
            self.cached(refresh=True, stop=lambda: True)
        self.assertEqual({p.name: p.read_bytes() for p in self.cache_files()}, before)

    def test_versions_invalidate_and_rebuild(self):
        for name in ('FORMAT_VERSION', 'APP_VERSION'):
            with self.subTest(version=name):
                self.cached(refresh=True)
                current = getattr(slow_log_cache, name)
                different = current + 1 if isinstance(current, int) else str(current) + '-changed'
                with mock.patch.object(slow_log_cache, name, different):
                    self.assertIsNone(self.cache.load('file', slow_log_cache.file_key(str(self.path))))
                    self.assertEqual(self.cached()['cache']['state'], 'rebuilt')
                    self.assertEqual(self.cached()['cache']['state'], 'hit')

    @unittest.skipUnless(os.name == 'posix', 'POSIX permissions')
    def test_private_permissions_and_hashed_file_names(self):
        self.cached()
        self.assertEqual(self.directory.stat().st_mode & 0o777, 0o700)
        for path in self.cache_files():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertRegex(path.name, r'^[0-9a-f]{64}$')

    def test_tiny_entry_limit_and_byte_limit_do_not_save(self):
        for cache in (slow_log_cache.SlowLogCache(self.store, file_limit=1),
                      slow_log_cache.SlowLogCache(self.store, max_bytes=1)):
            with self.subTest(cache=cache):
                report = slowlog.read_file(str(self.path), cache=cache)
                self.assertEqual(report['cache']['state'], 'too_large')
                self.assertEqual(self.cache_files(), [])

    def test_windows_replace_retries_permission_error(self):
        temporary = self.base / 'temporary'
        target = self.base / 'target'
        temporary.write_bytes(b'private data')
        real = os.replace
        calls = []

        def replace(src, dst):
            calls.append((src, dst))
            if len(calls) < 3:
                raise PermissionError('scanner has the file open')
            return real(src, dst)

        with mock.patch.object(slow_log_cache.sys, 'platform', 'win32'), \
                mock.patch.object(slow_log_cache.os, 'replace', side_effect=replace), \
                mock.patch.object(slow_log_cache.time, 'sleep'):
            slow_log_cache._replace(str(temporary), str(target))
        self.assertEqual(len(calls), 3)
        self.assertEqual(target.read_bytes(), b'private data')

    def test_per_key_lock_serializes_two_readers_and_reuses_the_first_read(self):
        entered, release, second_started = threading.Event(), threading.Event(), threading.Event()
        real = slowlog.read_stream
        results, failures = [], []

        def blocked(*args, **kwargs):
            entered.set()
            if not release.wait(10):
                raise AssertionError('test reader was not released')
            return real(*args, **kwargs)

        def read(second=False):
            try:
                if second:
                    second_started.set()
                # Separate instances must share the per-key lock.
                cache = slow_log_cache.SlowLogCache(self.store)
                results.append(slowlog.read_file(str(self.path), cache=cache))
            except BaseException as exc:
                failures.append(exc)

        with mock.patch.object(slowlog, 'read_stream', side_effect=blocked) as reader:
            threads = [threading.Thread(target=read), threading.Thread(target=read, args=(True,))]
            try:
                threads[0].start()
                self.assertTrue(entered.wait(10))
                threads[1].start()
                self.assertTrue(second_started.wait(10))
                time.sleep(0.05)
                self.assertEqual(reader.call_count, 1)
            finally:
                release.set()
                for thread in threads:
                    if thread.ident is not None:
                        thread.join(10)
            self.assertFalse(any(thread.is_alive() for thread in threads))
            self.assertEqual(failures, [])
            self.assertEqual(reader.call_count, 1)
        self.assertEqual(sorted(r['cache']['state'] for r in results), ['hit', 'read'])


class TestTableCache(CacheCase):
    def test_round_trip_preserves_entry_fields_and_report(self):
        entries = [synthetic(1, "SELECT 'original'", 1000), synthetic(2, "SELECT 'different'", 2000)]
        entries[0].flags = {'full_scan': True}
        entries[0].timestamp = 1797328801
        stats = facts(entries)
        stats.hints.add('iso')
        stats.present.add('full_scan')
        source = dict(SOURCE, rows=2, rows_read=2)
        result = self.cache.table_store('saved-id', entries, stats, source, identity=IDENTITY,
                                        engine='mysql', server_version='8.4.13')
        self.assertEqual(result['state'], 'read')
        snapshot = self.cache.load('table', 'saved-id')
        for original, restored in zip(entries, snapshot.entries):
            for field in slowlog.Entry.__slots__:
                self.assertEqual(getattr(restored, field), getattr(original, field), field)
        aggregator = slowlog.Aggregator()
        for entry in entries:
            aggregator.add(entry)
        fresh = slowlog.build_report(aggregator, stats, source, engine='mysql', server_version='8.4.13')
        report = self.table()
        self.assertEqual(report['cache']['state'], 'hit')
        self.assertEqual(without_cache(report), fresh)

    def test_coverage_union_disjoint_gap_and_interval_replace(self):
        self.put_table([synthetic(1), synthetic(2)], instant(0), instant(3))
        self.put_table([synthetic(7)], instant(6), instant(9))
        self.assertFalse(self.cache.table_covers('saved-id', instant(2), instant(7), identity=IDENTITY))
        self.assertIsNone(self.table(instant(2), instant(7)))
        self.put_table([synthetic(3), synthetic(4), synthetic(5), synthetic(6)], instant(3), instant(6))
        self.assertTrue(self.cache.table_covers('saved-id', instant(0), instant(9), identity=IDENTITY))
        self.assertEqual(self.table(instant(0), instant(9))['totals']['executions'], 7)
        self.put_table([synthetic(4, 'SELECT 999', 9000)], instant(2), instant(6))
        report = self.table(instant(0), instant(9))
        self.assertEqual(report['totals']['executions'], 3)
        self.assertEqual(report['totals']['total_ms'], 11.0)
        self.assertEqual(len(self.cache.table_status('saved-id')['coverage']), 1)

    def test_capped_read_drops_every_row_at_oldest_instant(self):
        entries = [synthetic(5, 'SELECT 1'), synthetic(5, 'SELECT 2'), synthetic(6), synthetic(7)]
        self.put_table(entries, instant(0), instant(9), capped=True)
        status = self.cache.table_status('saved-id')
        self.assertEqual(status['rows'], 2)
        self.assertEqual(status['coverage'], [{'from': '2026-12-15 10:00:05.000001', 'to': instant(9)}])
        self.assertFalse(self.cache.table_covers('saved-id', instant(5), instant(9), identity=IDENTITY))
        report = self.table('2026-12-15 10:00:05.000001', instant(9))
        self.assertEqual(report['totals']['executions'], 2)

    def test_capped_replacement_does_not_claim_oldest_boundary_complete(self):
        self.put_table([synthetic(1), synthetic(5), synthetic(7)], instant(0), instant(9))
        self.put_table([synthetic(5), synthetic(5), synthetic(6)], instant(3), instant(9), capped=True)
        # Replace the whole requested interval, including its incomplete part.
        self.assertFalse(self.cache.table_covers('saved-id', instant(0), instant(9), identity=IDENTITY))
        self.assertIsNone(self.table(instant(0), instant(9)))
        self.assertEqual(self.cache.table_status('saved-id')['coverage'], [
            {'from': instant(0), 'to': '2026-12-15 10:00:02.999999'},
            {'from': '2026-12-15 10:00:05.000001', 'to': instant(9)}])
        self.assertEqual(self.table(instant(0), instant(2))['totals']['executions'], 1)
        self.assertEqual(self.table(instant(6), instant(9))['totals']['executions'], 1)

    def test_oldest_row_and_identity_changes_require_rebuild(self):
        self.put_table(low=instant(0), high=instant(9), oldest=instant(0))
        self.assertFalse(self.cache.table_covers('saved-id', instant(0), instant(9),
                                                identity=IDENTITY, oldest=instant(2)))
        self.assertIsNone(self.table(instant(0), instant(9), oldest=instant(2)))
        rebuilt = self.put_table([synthetic(3)], instant(2), instant(9), oldest=instant(2))
        self.assertEqual(rebuilt['state'], 'rebuilt')
        self.assertRegex(rebuilt['line'].lower(), r'emptied|rotated')
        other = dict(IDENTITY, server_uuid='replacement-server')
        self.assertFalse(self.cache.table_covers('saved-id', instant(2), instant(9), identity=other))
        self.assertIsNone(self.table(instant(2), instant(9), identity=other))
        rebuilt = self.put_table([synthetic(4)], instant(2), instant(9), identity=other)
        self.assertEqual(rebuilt['state'], 'rebuilt')
        self.assertIn('server', rebuilt['line'].lower())
        self.assertEqual(self.table(instant(2), instant(9), identity=other)['totals']['executions'], 1)

    def test_unbounded_range_and_quick_status(self):
        self.put_table()
        self.assertTrue(self.cache.table_covers('saved-id', identity=IDENTITY))
        for quick in ('hour', 'day', 'today'):
            status = self.cache.table_status('saved-id', quick=quick)
            self.assertFalse(status['covers'])
            self.assertIn('server', status['hint'].lower())

    def test_user_database_and_range_replay(self):
        entries = [synthetic(1, user='alice'), synthetic(2, user='bob'),
                   synthetic(3, user='alice', db='other'), synthetic(4, user='alice')]
        self.put_table(entries, instant(0), instant(9))
        report = self.table(instant(1), instant(3), user='alice', database='shop')
        self.assertEqual(report['totals']['executions'], 1)
        self.assertEqual(report['totals']['total_ms'], 1.0)

    def test_incomplete_and_stopped_reads_never_write(self):
        for options in ({'complete': False}, {'stopped': True}):
            with self.subTest(options=options):
                self.put_table(**options)
                self.assertIsNone(self.cache.load('table', 'saved-id'))
        self.put_table()
        before = {p.name: p.read_bytes() for p in self.cache_files()}
        self.put_table([synthetic(5)], complete=False)
        self.put_table([synthetic(6)], stopped=True)
        self.assertEqual({p.name: p.read_bytes() for p in self.cache_files()}, before)

    def test_table_limit_and_union_limit(self):
        self.cache = slow_log_cache.SlowLogCache(self.store, table_limit=2)
        self.assertEqual(self.put_table()['state'], 'too_large')
        self.assertIsNone(self.cache.load('table', 'saved-id'))
        self.put_table([synthetic(1), synthetic(2)], instant(0), instant(3))
        result = self.put_table([synthetic(4)], instant(4), instant(5))
        self.assertEqual(result['state'], 'too_large')

    def test_default_200000_row_limit(self):
        entry = synthetic(1)
        entries = [entry] * 200001
        result = self.put_table(entries)
        self.assertEqual(result['state'], 'too_large')
        self.assertIsNone(self.cache.load('table', 'saved-id'))

    def test_lru_eviction_is_shared_across_file_and_table_sources(self):
        self.cached()
        self.put_table([synthetic(1)])
        other = self.base / 'other.log'
        shutil.copyfile(str(self.path), str(other))
        slowlog.read_file(str(other), cache=self.cache)
        budget = self.cache.file_status(str(self.path))['bytes'] + self.cache.file_status(str(other))['bytes']
        self.cache.clear_file(str(other))
        self.cache = slow_log_cache.SlowLogCache(self.store, max_bytes=budget)
        self.cached()  # The file was accessed after the table.
        slowlog.read_file(str(other), cache=self.cache)
        self.assertEqual(self.cache.file_status(str(self.path))['state'], 'ready')
        self.assertEqual(self.cache.file_status(str(other))['state'], 'ready')
        self.assertEqual(self.cache.table_status('saved-id')['state'], 'empty')


class TableConnection(FakeConn):
    """Apply the SQL range/order/limit, as the real server does."""
    def __init__(self, rows=None, engine='mysql', version=None, **options):
        super().__init__(rows or [], engine=engine, **options)
        self.uuid = 'first-server'
        self.hostname, self.server_port = 'db-host', '3306'
        self.host, self.port = 'cache-test.invalid', 3306
        self.version = version
        self.after_rows = None

    def server_version(self):
        return self.version or super().server_version()

    def run(self, sql, extra_flags=None):
        import re
        if 'NOW(6)' in sql:
            result = super().run(sql, extra_flags)
            fields = result.strip().split('\t')[:7]
            fields.extend([self.hostname, self.server_port] if self.engine == 'mariadb' else [self.uuid])
            return '\t'.join(fields) + '\n'
        if 'FROM mysql.slow_log WHERE' not in sql:
            return super().run(sql, extra_flags)
        original = self.rows
        low = re.search(r"start_time >= '([^']+)'", sql)
        high = re.search(r"start_time <= '([^']+)'", sql)
        limit = int(re.search(r'LIMIT (\d+)', sql).group(1))
        self.rows = sorted([r for r in original if (not low or r[0] >= low.group(1))
                            and (not high or r[0] <= high.group(1))], key=lambda r: r[0], reverse=True)[:limit]
        try:
            result = super().run(sql, extra_flags)
            if 'CHAR_LENGTH(sql_text)' in sql and self.after_rows:
                self.after_rows()
            return result
        finally:
            self.rows = original


class TestTableWiring(CacheCase):
    def setUp(self):
        super().setUp()
        self.rows = [table_row('2026-10-31 10:%02d:00.000000' % minute, user, duration, text, db=db)
                     for minute, user, duration, text, db in (
                         (10, 'alice', '00:00:00.001000', 'SELECT 1 FROM t', 'shop'),
                         (20, 'bob', '00:00:00.003000', 'SELECT 2 FROM t', 'shop'),
                         (30, 'alice', '00:00:00.003000', 'SELECT 3 FROM t', 'shop'),
                         (40, 'alice', '00:00:00.002000', 'SELECT 4 FROM u', 'other'))]
        self.conn = TableConnection(self.rows)
        self.low, self.high = '2026-10-31 10:00:00.000000', '2026-10-31 11:30:00.000000'

    def run_report(self, **options):
        options.setdefault('range_from', self.low)
        options.setdefault('range_to', self.high)
        options.setdefault('profile_id', 'saved-id')
        return slow_queries.slow_log_table_report(self.conn, cache=self.cache, **options)

    def test_miss_stores_and_hit_runs_only_context_select(self):
        fresh = self.run_report()
        self.assertEqual(fresh['cache']['state'], 'read')
        self.assertTrue(any('CHAR_LENGTH(sql_text)' in sql for sql in self.conn.sent))
        self.conn.sent.clear()
        hit = self.run_report()
        self.assertEqual(hit['cache']['state'], 'hit')
        self.assertEqual(without_cache(hit), without_cache(fresh))
        self.assertEqual(len(self.conn.sent), 1)
        self.assertIn('NOW(6)', self.conn.sent[0])
        self.assertIn('@@server_uuid', self.conn.sent[0])
        validate(hit, REPORT_SCHEMA)

    def test_refresh_reads_and_replaces(self):
        self.run_report()
        self.conn.rows = self.rows[:1]
        self.conn.sent.clear()
        report = self.run_report(refresh=True)
        self.assertEqual(report['cache']['state'], 'read')
        self.assertTrue(any('CHAR_LENGTH(sql_text)' in sql for sql in self.conn.sent))
        self.assertEqual(self.run_report()['totals']['executions'], 1)

    def test_quick_resolves_before_coverage_lookup(self):
        self.run_report()
        self.conn.sent.clear()
        hit = self.run_report(range_from=None, range_to=None, quick='hour')
        self.assertEqual(hit['cache']['state'], 'hit')
        self.assertEqual(hit['range']['from'], '2026-10-31 10:30:00.000000')
        self.assertEqual(hit['range']['to'], self.high)
        self.assertEqual(hit['range']['quick'], 'hour')
        self.assertEqual(hit['totals']['executions'], 2)
        self.assertEqual(len(self.conn.sent), 1)

    def test_identity_changes_rebuild_on_mysql57_and_mariadb1011(self):
        for engine, version in (('mysql', '5.7.44'), ('mariadb', '10.11.14-MariaDB')):
            with self.subTest(engine=engine):
                self.cache.clear_table('saved-id')
                self.conn = TableConnection(self.rows, engine=engine, version=version)
                self.run_report()
                if engine == 'mysql':
                    self.conn.uuid = 'second-server'
                else:
                    self.conn.server_port = '3307'
                report = self.run_report()
                self.assertEqual(report['cache']['state'], 'rebuilt')
                self.assertIn('server changed', report['cache']['line'])
                self.conn.sent.clear()
                self.assertEqual(self.run_report()['cache']['state'], 'hit')
                self.assertEqual(len(self.conn.sent), 1)
                context = self.conn.sent[0]
                self.assertEqual('@@server_uuid' in context, engine == 'mysql')
                self.assertEqual('@@hostname, @@port' in context, engine == 'mariadb')

    def test_oldest_row_check_rebuilds_on_a_server_read(self):
        self.run_report()
        self.conn.span = ('2026-10-31 10:20:00.000000', '2026-10-31 11:00:00.000000', '2')
        self.conn.rows = self.rows[1:]
        report = self.run_report(refresh=True)
        self.assertEqual(report['cache']['state'], 'rebuilt')
        self.assertIn('emptied or rotated', report['cache']['line'])
        self.assertEqual(report['cache']['rows'], 3)

    def test_emptied_table_rebuilds_and_removes_old_intervals(self):
        self.run_report()
        self.conn.rows = []
        self.conn.span = ('NULL', 'NULL', '0')
        report = self.run_report(range_from='2026-10-31 11:00', refresh=True)
        self.assertEqual(report['cache']['state'], 'rebuilt')
        self.assertEqual(report['cache']['rows'], 0)
        self.assertFalse(self.cache.table_covers('saved-id', self.low, self.high))

    def test_capped_read_of_only_ties_covers_the_empty_time_after_them(self):
        self.conn.rows = [self.rows[0]] * 3
        report = self.run_report(max_rows=2)
        self.assertEqual(report['cache']['rows'], 0)
        self.assertEqual(report['cache']['coverage'], [
            {'from': '2026-10-31 10:10:00.000001', 'to': self.high}])

    def test_capped_read_drops_boundary_and_only_covers_newer_times(self):
        report = self.run_report(max_rows=2)
        self.assertTrue(report['source']['capped'])
        self.assertEqual(report['cache']['coverage'], [
            {'from': '2026-10-31 10:30:00.000001', 'to': self.high}])
        self.assertEqual(report['cache']['rows'], 1)
        self.assertFalse(self.cache.table_covers('saved-id', self.low, self.high))
        self.conn.sent.clear()
        hit = self.run_report(range_from='2026-10-31 10:31')
        self.assertEqual(hit['cache']['state'], 'hit')
        self.assertEqual(hit['totals']['executions'], 1)
        self.assertFalse(hit['source']['capped'])
        self.assertFalse(any('Only the newest' in n for n in hit['notes']))
        self.assertEqual(len(self.conn.sent), 1)

    def test_unsaved_connection_off_and_cache_false_unchanged(self):
        fresh = slow_queries.slow_log_table_report(self.conn, self.low, self.high)
        off = self.run_report(profile_id=None)
        self.assertEqual(off['cache']['state'], 'off')
        self.assertEqual(without_cache(off), fresh)
        self.assertEqual(self.cache_files(), [])
        self.assertNotIn('cache', fresh)
        validate(off, REPORT_SCHEMA)

    def test_limit_error_failed_and_cancelled_reads_preserve_cache(self):
        self.run_report()
        before = {p.name: p.read_bytes() for p in self.cache_files()}
        for error in ('ERROR 3024 (HY000): Query execution was interrupted',
                      'ERROR 1969 (70100): max_statement_time exceeded', 'transport failed'):
            self.conn.fail = error
            with self.assertRaises(ValueError):
                self.run_report(refresh=True)
            self.assertEqual({p.name: p.read_bytes() for p in self.cache_files()}, before)
        self.conn.fail = None
        cancelled = threading.Event()
        self.conn.after_rows = cancelled.set
        with self.assertRaises(read_cancel.CancelledRead):
            with read_cancel.scope(cancelled):
                self.run_report(refresh=True)
        self.assertEqual({p.name: p.read_bytes() for p in self.cache_files()}, before)

    def test_cached_matches_fresh_for_orders_limits_users_databases_and_ranges(self):
        self.run_report()
        for order in slowlog.ORDERS:
            for limit in (1, 50):
                for user, database in ((None, None), ('alice', None), ('bob', 'shop'), ('', ''), ('absent', 'shop')):
                    for low, high in ((self.low, self.high), ('2026-10-31 10:20', '2026-10-31 10:30'),
                                      ('2026-10-31 11:00', self.high)):
                        options = dict(range_from=low, range_to=high, user=user, database=database,
                                       order=order, limit=limit)
                        with self.subTest(options=options):
                            fresh = slow_queries.slow_log_table_report(self.conn, **options)
                            hit = self.run_report(**options)
                            self.assertEqual(hit['cache']['state'], 'hit')
                            self.assertEqual(without_cache(hit), fresh)

    def test_missing_server_identity_never_hits_or_overwrites(self):
        self.run_report()
        before = {p.name: p.read_bytes() for p in self.cache_files()}
        self.conn.uuid = 'NULL'
        report = self.run_report()
        self.assertEqual(report['cache']['state'], 'unavailable')
        self.assertEqual({p.name: p.read_bytes() for p in self.cache_files()}, before)

    def test_live_endpoint_uses_same_saved_id_as_status(self):
        import contextlib
        profile = self.store.save('profile', {'name': 'cache test', 'host': self.conn.host,
                                              'port': self.conn.port, 'user': 'reader'}, remember=False)
        connection = dict(profile_id=profile['id'], host=self.conn.host, port=self.conn.port, user='reader')
        workspace = SimpleNamespace(store=self.store)
        payload = {'connection': connection, 'cache': True, 'from': self.low, 'to': self.high}
        with mock.patch.object(ui, '_group_guarded_connection',
                               side_effect=lambda *a, **k: contextlib.nullcontext(self.conn)):
            report = ui._discover_response('/api/live/slow-log', payload, workspace)
            self.assertEqual(report['cache']['state'], 'read')
            status = slowlog_api.response('/api/slow-log/cache', dict(payload, source='table', action='status'), workspace)
            self.assertTrue(status['covers'])
            self.assertEqual(status['rows'], len(self.rows))
            self.assertEqual(ui._discover_response('/api/live/slow-log', dict(payload, refresh=True), workspace)['cache']['state'], 'read')
            plain = ui._discover_response('/api/live/slow-log', dict(payload, cache=False), workspace)
            self.assertNotIn('cache', plain)
            self.assertEqual(plain, without_cache(report))
            changed = dict(connection, host='different.invalid')
            off = ui._discover_response('/api/live/slow-log', dict(payload, connection=changed), workspace)
            self.assertEqual(off['cache']['state'], 'off')

    def test_bad_boolean_flags_refused_before_connection(self):
        with mock.patch.object(ui, '_group_guarded_connection', side_effect=AssertionError('connected')):
            for field in ('cache', 'refresh'):
                with self.assertRaisesRegex(ValueError, 'must be true or false'):
                    ui._discover_response('/api/live/slow-log', {field: 'true'}, SimpleNamespace(store=self.store))


class TestCachePathSafety(CacheCase):
    def assert_unavailable(self):
        self.assertIsNone(self.cache.load('table', 'saved-id'))
        status = self.cache.table_status('saved-id')
        self.assertEqual(status['state'], 'empty')
        self.assertIn('unavailable', status['line'])
        self.assertFalse(status['covers'])
        self.assertEqual(self.put_table()['state'], 'unavailable')
        self.assertEqual(self.cached()['cache']['state'], 'unavailable')
        self.assertEqual(self.cache.clear_table('saved-id')['state'], 'empty')

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlinks')
    def test_each_cache_folder_symlink_is_refused_without_changing_target(self):
        self.put_table()
        self.cached()
        for folder in (self.directory, self.directory.parent, self.directory.parent.parent):
            with self.subTest(folder=folder.name):
                moved = folder.with_name(folder.name + '-moved')
                folder.rename(moved)
                folder.symlink_to(moved, target_is_directory=True)
                before = {p.name: p.read_bytes() for p in self.cache_files()}
                try:
                    self.assert_unavailable()
                    self.assertEqual({p.name: p.read_bytes() for p in self.cache_files()}, before)
                finally:
                    folder.unlink()
                    moved.rename(folder)

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlinks')
    def test_cache_file_symlink_is_refused_and_never_replaced(self):
        self.put_table()
        path = self.cache._path('table', 'saved-id')
        moved = self.base / 'cache-target'
        path.rename(moved)
        path.symlink_to(moved)
        before = moved.read_bytes()
        self.assertIsNone(self.cache.load('table', 'saved-id'))
        self.assertEqual(self.put_table()['state'], 'unavailable')
        self.assertEqual(self.cache.table_status('saved-id')['state'], 'empty')
        self.assertTrue(path.is_symlink())
        self.assertEqual(moved.read_bytes(), before)

    @unittest.skipUnless(os.name == 'posix', 'POSIX ownership')
    def test_wrong_owner_on_each_folder_and_file_is_refused(self):
        self.put_table()
        self.cached()
        original = os.lstat
        paths = [self.directory.parent.parent, self.directory.parent, self.directory,
                 self.cache._path('table', 'saved-id'), self.cache._path('file', slow_log_cache.file_key(str(self.path)))]
        for path in paths:
            def foreign(candidate, *args, **kwargs):
                info = original(candidate, *args, **kwargs)
                if Path(candidate) == path:
                    fields = {name: getattr(info, name) for name in dir(info) if name.startswith('st_')}
                    fields['st_uid'] = os.geteuid() + 1
                    info = SimpleNamespace(**fields)
                return info
            with self.subTest(path=path.name), mock.patch.object(os, 'lstat', side_effect=foreign):
                if path in paths[:3]:
                    self.assert_unavailable()
                elif path == paths[3]:
                    self.assertIsNone(self.cache.load('table', 'saved-id'))
                    self.assertEqual(self.put_table()['state'], 'unavailable')
                else:
                    self.assertEqual(self.cached()['cache']['state'], 'unavailable')


class TestCacheEndpoints(CacheCase):
    def setUp(self):
        super().setUp()
        self.workspace = SimpleNamespace(store=self.store)

    def call(self, payload):
        return slowlog_api.response('/api/slow-log/cache', payload, self.workspace)

    def test_file_status_clear_and_opt_in_read(self):
        opened = slowlog_api.response('/api/slow-log/open-path', {'path': str(self.path)}, self.workspace)
        request = {'source': 'file', 'file_id': opened['file_id'], 'action': 'status'}
        self.assertEqual(self.call(request)['state'], 'empty')
        read = slowlog_api.response('/api/slow-log/read', {'file_id': opened['file_id'], 'cache': True},
                                    self.workspace)
        self.assertEqual(read['cache']['state'], 'read')
        hit = slowlog_api.response('/api/slow-log/read', {'file_id': opened['file_id'], 'cache': True},
                                   self.workspace)
        self.assertEqual(hit['cache']['state'], 'hit')
        status = self.call(request)
        self.assertEqual(status['state'], 'ready')
        self.assertEqual(status['rows'], read['parse']['entries'])
        self.assertGreater(status['bytes'], 0)
        self.assertTrue(status['line'])
        self.assertTrue(status['hint'])
        self.assertEqual(self.call(dict(request, action='clear'))['state'], 'empty')
        self.assertEqual(self.call(request)['state'], 'empty')

    def test_file_endpoints_refuse_replaced_registered_inode_with_or_without_cache(self):
        opened = slowlog_api.response('/api/slow-log/open-path', {'path': str(self.path)}, self.workspace)
        request = {'file_id': opened['file_id'], 'cache': True}
        slowlog_api.response('/api/slow-log/read', request, self.workspace)
        before = {p.name: p.read_bytes() for p in self.cache_files()}
        self.path.rename(self.base / 'moved.log')
        shutil.copyfile(str(LOGS[0]), str(self.path))
        status_request = {'action': 'status', 'source': 'file', 'file_id': opened['file_id']}
        status = self.call(status_request)
        self.assertEqual(status['state'], 'changed')
        self.assertIn('Choose the file again', status['hint'])
        self.assertEqual(status['rows'], 0)
        for use_cache in (False, True):
            for refresh in (False, True):
                with self.subTest(cache=use_cache, refresh=refresh):
                    with self.assertRaises(ValueError) as error:
                        slowlog_api.response('/api/slow-log/read',
                                             dict(request, cache=use_cache, refresh=refresh), self.workspace)
                    self.assertEqual(str(error.exception), file_picker.FILE_CHANGED)
        self.assertEqual({p.name: p.read_bytes() for p in self.cache_files()}, before)
        self.assertEqual(slowlog_api.registry(self.workspace).running, 0)
        # Even a valid cache built directly for the new inode cannot authorize
        # the old registration to read it or report it as ready.
        self.cached()
        self.assertEqual(self.call(status_request)['state'], 'changed')
        with self.assertRaises(ValueError) as error:
            slowlog_api.response('/api/slow-log/read', request, self.workspace)
        self.assertEqual(str(error.exception), file_picker.FILE_CHANGED)

    def test_table_status_and_clear_never_open_a_server_connection(self):
        profile = self.store.save('profile', {'name': 'cache test', 'host': 'cache-test.invalid',
                                               'port': 3306, 'user': 'reader'}, remember=False)
        connection = {'profile_id': profile['id'], 'host': 'cache-test.invalid', 'port': 3306, 'user': 'reader'}
        entries = [synthetic(1)]
        self.cache.table_store(profile['id'], entries, facts(entries), SOURCE,
                               range_from=instant(0), range_to=instant(9), identity=IDENTITY)
        request = {'action': 'status', 'source': 'table', 'connection': connection,
                   'from': instant(1), 'to': instant(2)}
        with mock.patch.object(connector.MySQLConnection, '__init__', side_effect=AssertionError('connected')) as connect:
            status = self.call(request)
            self.assertEqual(status['state'], 'ready')
            self.assertTrue(status['covers'])
            quick = self.call({'action': 'status', 'source': 'table', 'connection': connection, 'quick': 'hour'})
            self.assertFalse(quick['covers'])
            self.assertEqual(self.call(dict(request, action='clear'))['state'], 'empty')
            self.assertEqual(self.call(request)['state'], 'empty')
            connect.assert_not_called()

    def test_unsaved_connection_is_off_without_connecting(self):
        with mock.patch.object(connector.MySQLConnection, '__init__', side_effect=AssertionError('connected')) as connect:
            for action in ('status', 'clear'):
                status = self.call({'action': action, 'source': 'table',
                                    'connection': {'host': 'unsaved.invalid', 'user': 'reader'}})
                self.assertEqual(status['state'], 'off')
                self.assertIn('saved connection', status['line'].lower())
            connect.assert_not_called()

    def test_deleting_saved_connection_removes_its_table_cache_only(self):
        profile = self.store.save('profile', {'name': 'cache test', 'host': 'cache-test.invalid',
                                               'user': 'reader'}, remember=False)
        entries = [synthetic(1)]
        self.cache.table_store(profile['id'], entries, facts(entries), SOURCE, identity=IDENTITY)
        self.put_table()
        self.cached()
        self.assertEqual(self.cache.table_status(profile['id'])['state'], 'ready')
        self.store.delete('profile', profile['id'])
        self.assertEqual(self.cache.table_status(profile['id'])['state'], 'empty')
        self.assertEqual(self.cache.table_status('saved-id')['state'], 'ready')
        self.assertEqual(self.cache.file_status(str(self.path))['state'], 'ready')



class TestReviewRegressions(CacheCase):
    def test_open_lower_bound_rotation_anchor(self):
        self.put_table([synthetic(10)], None, instant(20), oldest=instant(10))
        result = self.put_table([synthetic(35)], instant(30), instant(40), oldest=instant(10))
        self.assertEqual(result['state'], 'read')
        result = self.put_table([synthetic(50)], instant(45), instant(55), oldest=instant(25))
        self.assertEqual(result['state'], 'rebuilt')
        self.assertEqual(result['rows'], 1)

    def test_untimed_entries_replace_without_duplicates(self):
        entry = synthetic(1)
        entry.time = None
        for _ in range(3):
            result = self.put_table([entry])
            self.assertEqual(result['rows'], 1)
            self.assertEqual(self.table()['totals']['executions'], 1)

    def test_replay_append_recaptures_registered_signature(self):
        identity = file_picker.file_identity(str(self.path))
        self.cached(identity=identity)
        original = self.cache._replay_file

        def append(*args, **kwargs):
            with self.path.open('ab') as handle:
                handle.write(b'\n')
            return original(*args, **kwargs)

        with mock.patch.object(self.cache, '_replay_file', side_effect=append):
            report = self.cached(identity=identity)
        self.assertEqual(report['cache']['state'], 'rebuilt')
        self.assertEqual(without_cache(report), slowlog.read_file(str(self.path), identity=identity))

    def test_replay_rotation_recaptures_unregistered_identity(self):
        self.cached()

        def rotate(*args, **kwargs):
            self.path.rename(self.path.with_suffix('.old'))
            shutil.copyfile(str(LOGS[0]), str(self.path))
            raise ValueError(file_picker.FILE_CHANGED)

        with mock.patch.object(self.cache, '_replay_file', side_effect=rotate):
            report = self.cached()
        self.assertEqual(report['cache']['state'], 'rebuilt')
        self.assertEqual(without_cache(report), slowlog.read_file(str(self.path)))

    def test_numeric_overflow_does_not_abort_file_report(self):
        templates = [
            '# User@Host: a[a] @ h [1.1.1.1] Id: {big}\n# Query_time: 1 Lock_time: 0 Rows_sent: 1 Rows_examined: 1\n',
            '# Query_time: 1 Lock_time: 0 Rows_sent: 1 Rows_examined: 1\nSET timestamp={big};\n',
            '# Query_time: {big} Lock_time: 0 Rows_sent: 1 Rows_examined: 1\n',
            '# Query_time: 1 Lock_time: 0 Rows_sent: 1 Rows_examined: {big}\n',
        ]
        for template in templates:
            with self.subTest(template=template):
                self.path.write_text('# Time: 2026-12-15T10:00:00Z\n' +
                                     template.format(big=2 ** 63) + 'SELECT 1;\n')
                fresh = slowlog.read_file(str(self.path))
                report = self.cached(refresh=True)
                self.assertEqual(report['cache']['state'], 'unavailable')
                self.assertEqual(without_cache(report), fresh)

    def test_numeric_overflow_does_not_abort_table_store(self):
        for field in slow_log_cache._NUMERIC:
            entry = synthetic(1)
            setattr(entry, field, 2 ** 63)
            with self.subTest(field=field):
                self.assertEqual(self.put_table([entry])['state'], 'unavailable')

    def test_lru_touch_failure_preserves_loaded_snapshot(self):
        self.put_table()
        for error in (FileNotFoundError(), NotImplementedError()):
            with self.subTest(error=type(error).__name__), mock.patch.object(os, 'utime', side_effect=error):
                self.assertEqual(self.table()['cache']['state'], 'hit')

    def test_eviction_skips_locked_victim(self):
        entry = synthetic(1)
        for key in ('locked', 'available', 'new'):
            self.cache.table_store(key, [entry], facts([entry]), SOURCE)
        locked = self.cache._path('table', 'locked')
        available = self.cache._path('table', 'available')
        destination = self.cache._path('table', 'new')
        budget = locked.stat().st_size + destination.stat().st_size + 20
        destination.unlink()
        os.utime(str(locked), (1, 1))
        os.utime(str(available), (2, 2))
        self.cache.max_bytes = budget
        unlink = Path.unlink

        def deny(path, *args, **kwargs):
            if path == locked:
                raise PermissionError('open reader')
            return unlink(path, *args, **kwargs)

        with mock.patch.object(Path, 'unlink', deny):
            result = self.cache.table_store('new', [entry], facts([entry]), SOURCE)
        self.assertEqual(result['state'], 'read')
        self.assertTrue(locked.exists())
        self.assertFalse(available.exists())
        self.assertLessEqual(sum(p.stat().st_size for p in self.cache_files()), budget)

    def test_waiting_file_read_can_stop_and_status_clear_do_not_wait(self):
        entered, release, stopped = threading.Event(), threading.Event(), threading.Event()
        failures, results = [], []
        original = slowlog.read_stream

        def blocked(*args, **kwargs):
            entered.set()
            if not release.wait(5):
                raise AssertionError('reader not released')
            return original(*args, **kwargs)

        def first():
            try:
                results.append(self.cached())
            except BaseException as exc:
                failures.append(exc)

        def waiter():
            try:
                self.cached(stop=stopped.is_set)
                failures.append(AssertionError('waiting reader ignored Stop'))
            except slowlog.Stopped:
                pass
            except BaseException as exc:
                failures.append(exc)

        def status_clear():
            try:
                self.cache.file_status(str(self.path))
                self.assertEqual(self.cache.clear_file(str(self.path))['state'], 'empty')
            except BaseException as exc:
                failures.append(exc)

        threads = [threading.Thread(target=target) for target in (first, waiter, status_clear)]
        with mock.patch.object(slowlog, 'read_stream', side_effect=blocked):
            try:
                threads[0].start()
                self.assertTrue(entered.wait(2))
                threads[1].start()
                threads[2].start()
                stopped.set()
                threads[1].join(1)
                threads[2].join(1)
                self.assertFalse(threads[1].is_alive(), 'Stop blocked behind parser')
                self.assertFalse(threads[2].is_alive(), 'status/clear blocked behind parser')
            finally:
                release.set()
                for thread in threads:
                    if thread.ident:
                        thread.join(6)
        self.assertEqual(failures, [])
        self.assertFalse(any(t.is_alive() for t in threads))
        self.assertEqual(self.cache.file_status(str(self.path))['state'], 'empty')

    def test_clear_deleted_file_also_clears_too_large_marker(self):
        self.cache.file_limit = 0
        self.assertEqual(self.cached()['cache']['state'], 'too_large')
        self.path.unlink()
        self.assertEqual(self.cache.clear_file(str(self.path))['state'], 'empty')
        self.assertFalse(self.cache._too_large)

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlinks')
    def test_clear_registered_swapped_symlink_keeps_target_cache(self):
        workspace = SimpleNamespace(store=self.store, slow_log_cache=self.cache)
        chosen = slowlog_api.registry(workspace).add_file(str(self.path))
        self.cached()
        original_key = slow_log_cache.file_key(str(self.path))
        target = self.base / 'other.log'
        shutil.copyfile(str(self.path), str(target))
        slowlog.read_file(str(target), cache=self.cache)
        self.path.unlink()
        self.path.symlink_to(target)
        result = slowlog_api.response('/api/slow-log/cache',
                                     dict(action='clear', source='file', file_id=chosen['file_id']), workspace)
        self.assertEqual(result['state'], 'empty')
        self.assertEqual(self.cache.file_status(str(target))['state'], 'ready')
        self.assertIsNone(self.cache.load('file', original_key))

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlinks')
    def test_symlink_basename_stays_stable(self):
        alias = self.base / 'alias.log'
        alias.symlink_to(self.path)
        fresh = slowlog.read_file(str(alias))
        for _ in range(2):
            self.assertEqual(without_cache(slowlog.read_file(str(alias), cache=self.cache)), fresh)

    def test_file_status_reasons_and_enum(self):
        self.cached()
        for reason in ('version', 'invalid', 'unavailable'):
            with self.subTest(reason=reason), mock.patch.object(self.cache, '_load', return_value=(None, reason)):
                status = self.cache.file_status(str(self.path))
                self.assertIn(status['state'], ('empty', 'ready', 'changed', 'too_large', 'off'))
                self.assertNotIn('file changed', status['hint'])
                self.assertIn('Run reads the file', status['hint'])

    def test_all_tied_at_upper_bound_does_not_save_empty_coverage(self):
        result = self.put_table([synthetic(9)] * 2, instant(0), instant(9), capped=True)
        self.assertEqual(result['state'], 'unavailable')
        self.assertEqual(self.cache.table_status('saved-id')['state'], 'empty')
        self.assertIsNone(self.cache.load('table', 'saved-id'))

    def test_open_cleans_only_stale_private_temp_files(self):
        self.put_table()
        stale = self.directory / '.tmp-stale'
        recent = self.directory / '.tmp-recent'
        target = self.base / 'keep'
        stale.write_bytes(b'orphan')
        recent.write_bytes(b'active')
        target.write_bytes(b'outside')
        link = self.directory / '.tmp-link'
        if os.name == 'posix':
            link.symlink_to(target)
        os.utime(str(stale), (time.time() - 3700, time.time() - 3700))
        reopened = slow_log_cache.SlowLogCache(self.store)
        reopened.table_status('saved-id')
        self.assertFalse(stale.exists())
        self.assertTrue(recent.exists())
        self.assertEqual(target.read_bytes(), b'outside')
        if os.name == 'posix':
            self.assertTrue(link.is_symlink())

    def test_too_large_status_notices_in_place_truncation(self):
        self.cache.file_limit = 0
        self.assertEqual(self.cached()['cache']['state'], 'too_large')
        self.path.write_bytes(b'')
        self.assertNotEqual(self.cache.file_status(str(self.path))['state'], 'too_large')

    def test_result_wording_names_source_and_local_date(self):
        import datetime
        today = datetime.datetime.now().astimezone().replace(hour=10, minute=42, second=0, microsecond=0)
        yesterday = today - datetime.timedelta(days=1)
        for source in ('file', 'table'):
            noun = 'file' if source == 'file' else 'server'
            for when in (today, yesterday):
                stamp = when.astimezone(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
                label = '10:42' if when == today else when.strftime('%b %d 10:42').replace(' 0', ' ')
                snapshot = slow_log_cache.Snapshot(slow_log_cache.Entries(), facts([]),
                                                  dict(source={'kind': source}, read_at=stamp))
                expected = {
                    'hit': 'From the cache · read from the %s at %s' % (noun, label),
                    'read': 'Read from the %s at %s · saved to the cache' % (noun, label),
                    'rebuilt': 'The cached data could not be read. Read from the %s at %s · the cache was rebuilt' % (noun, label),
                    'too_large': 'Read from the %s at %s · too large for the cache, so each Run reads the %s' % (noun, label, noun),
                    'unavailable': 'Read from the %s at %s · the cache could not be used' % (noun, label),
                }
                for state, line in expected.items():
                    with self.subTest(source=source, state=state, date=when):
                        self.assertEqual(self.cache._result(state, snapshot, 'invalid')['line'], line)
        self.assertEqual(self.cache._result('off')['line'], 'The cache needs a saved connection.')

    def test_header_validation_applies_to_files_and_nested_fields(self):
        import json
        import struct
        self.cached()
        path = self.cache._path('file', slow_log_cache.file_key(str(self.path)))
        raw = path.read_bytes()
        size = struct.unpack('<Q', raw[8:16])[0]
        header = json.loads(raw[16:16 + size].decode('utf-8'))
        mutations = [('missing', field) for field in ('source', 'metadata', 'coverage', 'signature', 'read_at', 'stats')]
        mutations += [('nested', field) for field in ('source', 'coverage', 'stats', 'dictionaries')]
        for kind, field in mutations:
            broken = copy.deepcopy(header)
            if kind == 'missing':
                del broken[field]
            elif field == 'source':
                del broken[field]['name']
            elif field == 'coverage':
                broken[field] = [{}]
            elif field == 'stats':
                broken[field]['problems'] = [{}]
            else:
                broken[field][slow_log_cache._INTERN.index('text')] = [123]
            encoded = json.dumps(broken).encode('utf-8')
            path.write_bytes(slow_log_cache._MAGIC + struct.pack('<Q', len(encoded)) + encoded + raw[16 + size:])
            with self.subTest(kind=kind, field=field):
                self.assertEqual(self.cache._load('file', slow_log_cache.file_key(str(self.path)))[1], 'invalid')
                self.assertEqual(without_cache(self.cached()), slowlog.read_file(str(self.path)))

    def test_counters_outside_signed_format_return_unavailable(self):
        for value in (2 ** 63, 2 ** 64 - 1):
            entry = synthetic(1)
            entry.values['rows_examined'] = value
            with self.subTest(value=value):
                self.assertEqual(self.put_table([entry])['state'], 'unavailable')

    def test_missing_eviction_victim_does_not_abort_write(self):
        entries = [synthetic(1)]
        self.put_table(entries)
        victim = self.cache._path('table', 'saved-id')
        self.cache.max_bytes = victim.stat().st_size + 100
        unlink = Path.unlink

        def missing(path, *args, **kwargs):
            result = unlink(path, *args, **kwargs)
            if path == victim:
                raise FileNotFoundError('another process removed the victim')
            return result

        with mock.patch.object(Path, 'unlink', missing):
            result = self.cache.table_store('replacement', entries, facts(entries), SOURCE)
        self.assertEqual(result['state'], 'read')
        self.assertIsNotNone(self.cache.load('table', 'replacement'))



class TestConfirmationRegressions(CacheCase):
    """Confirmation review N1–N10: preserve reports and invalidate stale state."""

    def test_queued_table_reader_cannot_undo_clear_delete_or_retarget(self):
        for action in ('clear', 'delete', 'retarget'):
            with self.subTest(action=action):
                profile = self.store.save('profile', {'name': action, 'host': 'before.invalid'})
                pid = profile['id']
                conn = TableConnection([table_row('2026-10-31 10:15:00.000000', 'alice',
                                                 '00:00:01', 'SELECT 111')])
                reports = self._queued_read(
                    self.cache._lock('table-read', pid),
                    lambda: slow_queries.slow_log_table_report(conn, cache=self.cache, profile_id=pid),
                    lambda: self._clear_profile(action, profile))
                self.assertEqual(reports[0]['totals']['executions'], 1)
                self.assertEqual(reports[0]['cache']['state'], 'unavailable')
                self.assertFalse(self.cache._path('table', pid).exists())

    def _clear_profile(self, action, profile):
        if action == 'clear':
            slow_log_cache.SlowLogCache(self.store).clear_table(profile['id'])
        elif action == 'delete':
            self.store.delete('profile', profile['id'])
        else:
            self.store.save('profile', dict(profile, host='after.invalid'), key=profile['id'])

    def _queued_read(self, read_lock, run, clear):
        """Hold the first Run's lock until the second Run has queued behind it."""
        waiting = threading.Event()
        reports, failures = [], []
        original = slow_log_cache._reading

        @contextlib.contextmanager
        def observed(lock, stop=None):
            waiting.set()
            with original(lock, stop):
                yield

        def reader():
            try:
                reports.append(run())
            except BaseException as exc:
                failures.append(exc)

        thread = threading.Thread(target=reader)
        with mock.patch.object(slow_log_cache, '_reading', observed):
            try:
                with read_lock:
                    thread.start()
                    self.assertTrue(waiting.wait(2), 'reader did not queue')
                    clear()
            finally:
                thread.join(6)
        self.assertFalse(thread.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(len(reports), 1)
        return reports

    def test_queued_file_reader_cannot_undo_clear(self):
        fresh = slowlog.read_file(str(self.path))
        lock = self.cache._lock('file-read', slow_log_cache._hash(os.path.realpath(str(self.path))))
        reports = self._queued_read(lock, self.cached, lambda: self.cache.clear_file(str(self.path)))
        self.assertEqual(without_cache(reports[0]), fresh)
        self.assertEqual(reports[0]['cache']['state'], 'unavailable')
        self.assertEqual(self.cache.file_status(str(self.path))['state'], 'empty')

    def test_profile_cleanup_clears_shared_transient_markers(self):
        for marker in ('too_large', 'invalid'):
            for action in ('delete', 'retarget'):
                with self.subTest(marker=marker, action=action):
                    profile = self.store.save('profile', {'name': marker, 'host': 'before.invalid'})
                    pid = profile['id']
                    if marker == 'too_large':
                        with mock.patch.object(self.cache, 'table_limit', 0):
                            result = self.cache.table_store(pid, [synthetic(1)], facts([synthetic(1)]), SOURCE)
                        self.assertEqual(result['state'], 'too_large')
                    else:
                        self.cache.table_store(pid, [synthetic(1)], facts([synthetic(1)]), SOURCE)
                        with mock.patch.object(self.cache, '_replay_table', side_effect=ValueError('broken')):
                            self.assertIsNone(self.cache.table_report(pid))
                        self.assertEqual(self.cache._load('table', pid)[1], 'invalid')
                    self._clear_profile(action, profile)
                    self.assertEqual(self.cache.table_status(pid)['state'], 'empty')
                    self.assertEqual(self.cache._load('table', pid), (None, None))

    def test_header_budget_bounds_collection_and_publication(self):
        with mock.patch.object(slow_log_cache, 'MAX_HEADER_BYTES', 4096, create=True):
            self.path.write_text('# Time: 2026-12-15T10:00:01Z\n'
                                 '# Query_time: 0.01 Lock_time: 0 Rows_sent: 1 Rows_examined: 1\n'
                                 'SELECT `' + 'x' * 5000 + '`;\n', encoding='utf-8')
            fresh = slowlog.read_file(str(self.path))
            with mock.patch.object(self.cache, '_write', wraps=self.cache._write) as write:
                report = self.cached()
            self.assertEqual(without_cache(report), fresh)
            self.assertEqual(report['cache']['state'], 'too_large')
            write.assert_not_called()
            self.assertEqual(self.cache_files(), [])
            # Metadata is not part of the collection estimate; publication
            # must enforce the same header bound on its exact encoding.
            result = self.put_table(extra_notes=['x' * 5000])
            self.assertEqual(result['state'], 'too_large')
            self.assertEqual(self.cache_files(), [])

    def test_append_rejects_dictionary_strings_over_validator_limits(self):
        for field, limit in slow_log_cache._STRING_LIMITS.items():
            with self.subTest(field=field):
                entry = synthetic(1)
                setattr(entry, field, 'x' * (limit + 1))
                result = self.put_table([entry])
                self.assertIn(result['state'], ('too_large', 'unavailable'))
                self.assertFalse(self.cache._path('table', 'saved-id').exists())

    @unittest.skipIf(os.name == 'nt' or getattr(os, 'geteuid', lambda: 0)() == 0,
                     'requires POSIX permissions and a non-root user')
    def test_read_only_cache_cleanup_preserves_table_report(self):
        conn = TableConnection([table_row('2026-10-31 10:15:00.000000', 'alice',
                                         '00:00:01', 'SELECT 111')])
        fresh = slow_queries.slow_log_table_report(conn)
        self.cache.table_store('readonly', [synthetic(1)], facts([synthetic(1)]), SOURCE)
        self.directory.chmod(0o500)
        try:
            with mock.patch.object(self.cache, 'table_limit', 0):
                report = slow_queries.slow_log_table_report(conn, cache=self.cache, profile_id='readonly')
            self.assertEqual(without_cache(report), fresh)
            self.assertEqual(report['cache']['state'], 'unavailable')
        finally:
            self.directory.chmod(0o700)

    @unittest.skipIf(os.name == 'nt' or getattr(os, 'geteuid', lambda: 0)() == 0,
                     'requires POSIX permissions and a non-root user')
    def test_non_listable_cache_preserves_file_report(self):
        fresh = slowlog.read_file(str(self.path))
        self.cache._check_paths(create=True)
        self.directory.chmod(0o100)
        try:
            report = self.cached()
            self.assertEqual(without_cache(report), fresh)
            self.assertEqual(report['cache']['state'], 'unavailable')
        finally:
            self.directory.chmod(0o700)

    def test_workspace_startup_registers_profile_cleanup_before_slow_log_request(self):
        import subprocess
        import sys
        profile = self.store.save('profile', {'name': 'persisted', 'host': 'cache-test.invalid'})
        pid = profile['id']
        entries = [synthetic(1)]
        self.cache.table_store(pid, entries, facts(entries), SOURCE)
        path = self.cache._path('table', pid)
        code = """
import sys
from unittest import mock
from myflames.ui import WorkspaceServer
assert 'myflames.slowlog_api' not in sys.modules
with mock.patch('myflames.client_tools.discover'):
    workspace = WorkspaceServer(store_path=sys.argv[1])
    try:
        assert 'myflames.slowlog_api' not in sys.modules
        assert 'myflames.slow_log_cache' in sys.modules
        workspace.store.delete('profile', sys.argv[2])
    finally:
        workspace.server_close()
"""
        result = subprocess.run([sys.executable, '-c', code, str(self.store.path), pid],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(path.exists())

    def test_profile_cleanup_failure_does_not_undo_committed_changes(self):
        from myflames import workspace_store
        calls = []
        def failed(store, pid):
            calls.append((store, pid))
            raise RuntimeError('cleanup failed')
        callbacks = list(getattr(workspace_store, '_PROFILE_CLEANUPS', []))
        with mock.patch.object(workspace_store, '_PROFILE_CLEANUPS', callbacks, create=True):
            workspace_store.register_profile_cleanup(failed)
            workspace_store.register_profile_cleanup(failed)
            profile = self.store.save('profile', {'name': 'callback', 'host': 'before.invalid'})
            pid = profile['id']
            self.store.save('profile', dict(profile, host='after.invalid'), key=pid)
            self.assertEqual(self.store.get('profile', pid)['host'], 'after.invalid')
            self.store.delete('profile', pid)
            self.assertIsNone(self.store.get('profile', pid))
        self.assertEqual(calls, [(self.store, pid), (self.store, pid)])

    def test_clear_and_profile_delete_during_table_read_win(self):
        for action in ('clear', 'delete', 'retarget'):
            with self.subTest(action=action):
                profile = self.store.save('profile', {'name': action, 'host': 'cache-test.invalid', 'user': 'reader'})
                pid = profile['id']
                conn = TableConnection([table_row('2026-10-31 10:15:00.000000', 'alice', '00:00:01', 'SELECT 111')])
                # A second instance exercises the shared lock used by deletion.
                def clear():
                    if action == 'clear':
                        slow_log_cache.SlowLogCache(self.store).clear_table(pid)
                    elif action == 'delete':
                        self.store.delete('profile', pid)
                    else:
                        self.store.save('profile', dict(profile, host='replacement.invalid'), key=pid)
                conn.after_rows = clear
                report = slow_queries.slow_log_table_report(conn, cache=self.cache, profile_id=pid)
                self.assertEqual(report['totals']['executions'], 1)
                self.assertEqual(report['cache']['state'], 'unavailable')
                self.assertFalse(self.cache._path('table', pid).exists())

    def test_rotation_to_too_large_removes_prior_inode_and_markers(self):
        for mode in ('rows', 'collection_bytes', 'serialized_bytes'):
            with self.subTest(mode=mode):
                self.cache = slow_log_cache.SlowLogCache(self.store)
                self.cached()
                previous_key = slow_log_cache.file_key(str(self.path))
                previous = self.cache._path('file', previous_key)
                packed = slow_log_cache.Entries(file=True)
                for entry in self.cache.load('file', previous_key).entries:
                    packed.append(entry)
                self.path.rename(self.base / ('old-' + mode))
                shutil.copyfile(str(LOGS[0]), str(self.path))
                # Even a marker for a no-longer-current inode must be purged.
                self.cache._too_large[('file', 'previous')] = dict(path_hash=slow_log_cache._hash(str(self.path.resolve())),
                                                                  signature=[0, 0, 0, 0])
                if mode == 'rows':
                    self.cache.file_limit = 0
                elif mode == 'collection_bytes':
                    self.cache.max_bytes = 32
                else:
                    # Publication's budget also includes the header and stats.
                    self.cache.max_bytes = packed.estimated_bytes + 1
                with mock.patch.object(self.cache, '_save', wraps=self.cache._save) as save:
                    report = self.cached()
                self.assertEqual(save.call_count, int(mode == 'serialized_bytes'))
                self.assertEqual(report['cache']['state'], 'too_large')
                self.assertFalse(previous.exists())
                self.assertNotIn(('file', 'previous'), self.cache._too_large)
                self.assertEqual(self.cache.file_status(str(self.path))['state'], 'too_large')

    def test_registered_clear_after_rotation_removes_prior_inode_and_markers(self):
        self.cached()
        previous = self.cache._path('file', slow_log_cache.file_key(str(self.path)))
        self.path.rename(self.base / 'old.log')
        shutil.copyfile(str(LOGS[0]), str(self.path))
        self.cache._too_large[('file', 'previous')] = dict(path_hash=slow_log_cache._hash(str(self.path.resolve())))
        workspace = SimpleNamespace(store=self.store, slow_log_cache=self.cache)
        chosen = slowlog_api.registry(workspace).add_file(str(self.path))
        self.assertEqual(self.cache.file_status(str(self.path))['state'], 'changed')
        result = slowlog_api.response('/api/slow-log/cache',
                                     dict(action='clear', source='file', file_id=chosen['file_id']), workspace)
        self.assertEqual(result['state'], 'empty')
        self.assertFalse(previous.exists())
        self.assertFalse(self.cache._too_large)
        self.assertEqual(self.cache.file_status(str(self.path))['state'], 'empty')

    def test_scalar_metadata_and_empty_read_time_rebuild_from_source(self):
        import json
        import struct
        for source in ('file', 'table'):
            conn = TableConnection([table_row('2026-10-31 10:15:00.000000', 'alice', '00:00:01', 'SELECT 111')])
            def run():
                if source == 'file':
                    return self.cached()
                return slow_queries.slow_log_table_report(conn, None, '2026-10-31 10:30:00.000000', cache=self.cache, profile_id='metadata')
            fresh = without_cache(run())
            key = slow_log_cache.file_key(str(self.path)) if source == 'file' else 'metadata'
            path = self.cache._path(source, key)
            raw = path.read_bytes()
            length = struct.unpack('<Q', raw[8:16])[0]
            header = json.loads(raw[16:16 + length])
            for field in ('engine', 'server_version', 'flavor', 'server_product', 'anchor', 'read_at'):
                for bad in (123, [], {}, False, '') if field == 'read_at' else (123, [], {}, False):
                    with self.subTest(source=source, field=field, bad=bad):
                        broken = copy.deepcopy(header)
                        if field == 'read_at':
                            broken[field] = bad
                        else:
                            broken['metadata'][field] = bad
                        encoded = json.dumps(broken).encode('utf-8')
                        path.write_bytes(slow_log_cache._MAGIC + struct.pack('<Q', len(encoded)) + encoded + raw[16 + length:])
                        self.assertEqual(self.cache._load(source, key)[1], 'invalid')
                        report = run()
                        self.assertEqual(report['cache']['state'], 'rebuilt')
                        self.assertEqual(without_cache(report), fresh)

    def test_failed_table_replacement_never_serves_previous_rows(self):
        for failure in ('overflow', 'budget', 'too_large', 'busy_budget', 'serialization'):
            with self.subTest(failure=failure):
                self.cache = slow_log_cache.SlowLogCache(self.store)
                self.put_table([synthetic(1, text='SELECT 111')], instant(0), instant(50))
                entry = synthetic(2, text='SELECT 222')
                options = {}
                if failure == 'overflow':
                    entry.thread_id = 2 ** 63
                elif failure == 'budget':
                    self.cache.max_bytes = 32
                elif failure == 'too_large':
                    self.cache.table_limit = 0
                else:
                    options['oldest'] = instant(2)
                effect = OSError('budget held by busy reader') if failure == 'busy_budget' else ValueError('encoding failed')
                patch = mock.patch.object(self.cache, '_write', side_effect=effect) if failure in ('busy_budget', 'serialization') else contextlib.nullcontext()
                with patch:
                    result = self.put_table([entry], instant(0), instant(50), **options)
                self.assertIn(result['state'], ('unavailable', 'too_large'))
                self.assertFalse(self.cache._path('table', 'saved-id').exists())
                self.assertIsNone(self.table(instant(0), instant(50)))

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlinks')
    def test_direct_registered_clear_resolves_parent_links(self):
        real = self.base / 'real'
        real.mkdir()
        parent = self.base / 'parent'
        parent.symlink_to(real, target_is_directory=True)
        path = parent / 'slow.log'
        shutil.copyfile(str(self.path), str(path))
        identity = file_picker.file_identity(str(path))
        slowlog.read_file(str(path), identity=identity, cache=self.cache)
        self.assertEqual(self.cache.clear_file(str(path), identity=identity)['state'], 'empty')
        self.assertEqual(self.cache.file_status(str(path), identity=identity)['state'], 'empty')
        self.assertFalse(self.cache_files())

    def test_zero_timestamp_header_keys_round_trip(self):
        zero = '0000-00-00 00:00:00.000000'
        for malformed in (False, True):
            with self.subTest(malformed=malformed):
                entry = synthetic(1)
                entry.time = zero
                stats = facts([entry])
                problems = [(zero, 'bad query time')] if malformed else []
                if malformed:
                    stats.problem(None, 'bad query time')
                result = self.cache.table_store('zero', [] if malformed else [entry], stats, SOURCE,
                                                oldest=zero, malformed=problems)
                self.assertEqual(result['state'], 'read')
                self.assertEqual(self.cache.table_status('zero')['state'], 'ready')
                self.assertEqual(self.cache.table_report('zero')['cache']['state'], 'hit')

    def test_write_cleans_aged_orphan_before_budget_check(self):
        self.put_table()
        stale = self.directory / '.tmp-orphan'
        recent = self.directory / '.tmp-active'
        stale.write_bytes(b'x' * 100)
        recent.write_bytes(b'active')
        original = slow_log_cache._replace
        observed = []
        def replace(*args):
            observed.append(not stale.exists())
            return original(*args)
        with mock.patch.object(slow_log_cache.time, 'time', return_value=time.time() + 3700), \
                mock.patch.object(slow_log_cache, '_replace', side_effect=replace):
            # Keep the recent writer recent relative to the advanced clock.
            os.utime(str(recent), (time.time(), time.time()))
            self.put_table([synthetic(2)])
        self.assertEqual(observed, [True])
        self.assertFalse(stale.exists())
        self.assertTrue(recent.exists())
        stale.write_bytes(b'old orphan')
        stamp = time.time() - 3700
        os.utime(str(stale), (stamp, stamp))
        self.cache.max_bytes = 16
        entries = slow_log_cache.Entries()
        entries.append(synthetic(3))
        snapshot = slow_log_cache.Snapshot(entries, facts([synthetic(3)]), {})
        self.assertFalse(self.cache._write('table', 'too-large', snapshot))
        self.assertFalse(stale.exists())
        self.assertTrue(recent.exists())

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlinks')
    def test_retargeted_replay_fallback_obeys_new_target_clear(self):
        other = self.base / 'other.log'
        shutil.copyfile(str(self.path), str(other))
        alias = self.base / 'alias.log'
        alias.symlink_to(self.path)
        slowlog.read_file(str(alias), cache=self.cache)
        def retarget(*args, **kwargs):
            alias.unlink()
            alias.symlink_to(other)
            raise ValueError(slow_log_cache._REASONS['file'])
        read = slow_log_cache._read_file
        def clear_while_reading(*args, **kwargs):
            result = read(*args, **kwargs)
            slow_log_cache.SlowLogCache(self.store).clear_file(str(other))
            return result
        with mock.patch.object(self.cache, '_replay_file', side_effect=retarget), \
                mock.patch.object(slow_log_cache, '_read_file', side_effect=clear_while_reading):
            report = slowlog.read_file(str(alias), cache=self.cache)
        self.assertEqual(report['cache']['state'], 'unavailable')
        self.assertEqual(self.cache.file_status(str(other))['state'], 'empty')
        self.assertFalse(self.cache._path('file', slow_log_cache.file_key(str(other))).exists())

    def test_partial_prefix_replacement_keeps_covered_untimed_entries(self):
        untimed = synthetic(1, text='SELECT untimed')
        untimed.time = None
        timed = synthetic(2, text='SELECT timed')
        self.put_table([untimed, timed], malformed=[(None, 'untimed malformed')])
        self.put_table([timed], None, instant(5), malformed=[])
        snapshot = self.cache.load('table', 'saved-id')
        self.assertEqual(snapshot.header['coverage'], [{'from': None, 'to': None}])
        self.assertEqual(len(snapshot.entries), 2)
        self.assertEqual(snapshot.header['malformed'], [[None, 'untimed malformed']])
        self.assertEqual(self.table()['totals']['executions'], 2)


if __name__ == '__main__':
    unittest.main()
