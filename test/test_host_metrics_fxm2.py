"""FX-M2 regressions for host counter timing, identity and bounded threads."""
import os
import unittest

from myflames import host_metrics as hm, sftp

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'host')
PID = 1234
PATHS = {'datadir': '/var/lib/mysql/', 'redo': '/var/lib/mysql/#innodb_redo', 'binlog': '/var/lib/mysql/binlog',
         'tmpdir': '/tmp', 'port': 3306}


def load(case, name):
    files, errors, dirs, vfs, exists = {}, {}, {}, {}, set()
    current = None
    with open(os.path.join(FIXTURES, case, name + '.txt'), encoding='utf-8') as stream:
        for line in stream.read().split('\n'):
            if line.startswith('=== '):
                current = ('file', line[4:])
                files[current[1]] = []
            elif line.startswith('=!= '):
                path, _, reason = line[4:].partition(' ')
                errors[path] = reason
                current = None
            elif line.startswith('=d= '):
                current = ('dir', line[4:])
                dirs[current[1]] = []
            elif line.startswith('=v= '):
                parts = line[4:].split()
                vfs[parts[0]] = dict(zip(('bsize', 'frsize', 'blocks', 'bfree', 'bavail', 'files', 'ffree', 'favail'),
                                         [int(v) for v in parts[1:]]), fsid=0, flag=0, namemax=255)
                current = None
            elif line.startswith('=x= '):
                exists.add(line[4:])
                current = None
            elif current is not None and line != '':
                (files if current[0] == 'file' else dirs)[current[1]].append(line)
    return {'files': {k: '\n'.join(v) + '\n' for k, v in files.items()}, 'errors': errors, 'dirs': dirs,
            'vfs': vfs, 'exists': exists}


class Clock(object):
    def __init__(self, start=100.0):
        self.now = start

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class FakeRemote(object):
    def __init__(self, case='plain_vm'):
        self.snapshots = [load(case, 's1'), load(case, 's2')]
        self.index = 0
        self.reads, self.listings, self.statvfs_calls = [], [], []

    @property
    def current(self):
        return self.snapshots[self.index]

    def advance(self):
        self.index = min(self.index + 1, len(self.snapshots) - 1)

    def read_pseudo(self, path, limit=65536):
        self.reads.append(path)
        if path in self.current['errors']:
            raise sftp.SftpError('refused', reason=self.current['errors'][path])
        if path not in self.current['files']:
            raise sftp.SftpError('missing', code=2, reason='missing')
        return self.current['files'][path].encode('utf-8')

    def listdir(self, path, limit=None, timeout_s=None):
        self.listings.append((path, limit, timeout_s))
        if path not in self.current['dirs']:
            raise sftp.SftpError('missing', code=2, reason='missing')
        names = self.current['dirs'][path]
        return [{'name': name} for name in (names if limit is None else names[:limit])]

    def statvfs(self, path):
        self.statvfs_calls.append(path)
        if path not in self.current['vfs']:
            raise sftp.SftpError('missing', code=2, reason='missing')
        return dict(self.current['vfs'][path])

    def lstat(self, path):
        raise sftp.SftpError('missing', code=2, reason='missing')

    def realpath(self, path):
        return path


def sample_pair(interval=10):
    clock = Clock()
    remote = FakeRemote()
    first = hm.take_sample(remote, PID, PATHS, clock=clock)
    remote.advance()
    clock.now += interval
    second = hm.take_sample(remote, PID, PATHS, clock=clock)
    return first, second, clock, remote


class TestCounterTiming(unittest.TestCase):
    def test_delayed_source_uses_its_midpoint_elapsed_time_for_rate_and_psi(self):
        clock = Clock()

        class DelayedVmstat(FakeRemote):
            def read_pseudo(self, path, limit=65536):
                if path == '/proc/loadavg' and self.index == 1:
                    clock.sleep(3.0)
                if path == '/proc/vmstat':
                    data = FakeRemote.read_pseudo(self, path, limit)
                    clock.sleep(2.0)
                    return data
                return FakeRemote.read_pseudo(self, path, limit)

        remote = DelayedVmstat()
        first = hm.take_sample(remote, PID, PATHS, clock=clock)
        remote.advance()
        clock.now = 160.0
        second = hm.take_sample(remote, PID, PATHS, clock=clock)
        self.assertEqual(first['times']['/proc/vmstat'], 101.0)
        self.assertEqual(second['times']['/proc/vmstat'], 164.0)
        first['vmstat']['pswpout'] = 100
        second['vmstat']['pswpout'] = 163
        first['psi']['cpu']['some']['total'] = 0
        second['psi']['cpu']['some']['total'] = 31_500_000
        self.assertEqual(first['times']['/proc/pressure/cpu'], 102.0)
        self.assertEqual(second['times']['/proc/pressure/cpu'], 165.0)

        report = hm.compare(first, second)
        self.assertEqual(report['memory']['swap_out_per_s'], 1.0)  # 63 pages / 63 s, not / 60 s
        self.assertEqual(report['pressure']['cpu']['some_pct'], 50.0)  # 31.5 s / 63 s

    def test_raw_swap_delta_survives_rate_rounding(self):
        first, second, _clock, _remote = sample_pair(60)
        first['vmstat']['pswpin'] = second['vmstat']['pswpin'] = 0
        first['vmstat']['pswpout'] = 0
        second['vmstat']['pswpout'] = 1
        report = hm.compare(first, second)
        self.assertEqual(report['memory']['swap_out_pages'], 1)
        self.assertEqual(report['memory']['swap_out_per_s'], 0.0)

    def test_thread_samples_retain_starttime_for_matching(self):
        first, second, _clock, _remote = sample_pair()
        reused = '1301'
        self.assertIn('starttime', first['threads'][reused])
        second['threads'][reused]['starttime'] += 1
        report = hm.compare(first, second)
        self.assertNotIn(1301, [row['tid'] for row in report['threads']])
        connection = next(row for row in report['threads_by_name'] if row['name'] == 'connection')
        self.assertEqual(connection['measured'], 1)

    def test_name_group_without_a_usable_delta_is_unknown(self):
        first, second, _clock, _remote = sample_pair()
        for row in second['threads'].values():
            row['name'] = 'new-name'
        report = hm.compare(first, second)
        group = next(row for row in report['threads_by_name'] if row['name'] == 'new-name')
        self.assertEqual(group['measured'], 0)
        self.assertIsNone(group['cpu_pct'])


class TestDiskDeltas(unittest.TestCase):
    def test_disk_await_is_unknown_without_completion_and_in_flight_is_reported(self):
        first, second, _clock, _remote = sample_pair()
        row1, row2 = first['disks'][0], second['disks'][0]
        row1['stats'] = [10, 0, 10, 1, 20, 0, 20, 1, 0, 10, 0]
        row2['stats'] = [10, 0, 10, 1, 20, 0, 20, 1, 3, 40, 30]
        disk = hm.compare(first, second)['disks'][0]
        self.assertIsNone(disk['read_await_ms'])
        self.assertIsNone(disk['write_await_ms'])
        self.assertEqual(disk['in_flight'], 3)

    def test_replaced_device_under_same_mount_has_no_cross_device_deltas(self):
        first, second, _clock, _remote = sample_pair()
        row1, row2 = first['disks'][0], second['disks'][0]
        self.assertEqual(row1['identity']['name'], row1['name'])
        self.assertRegex(row1['identity']['major_minor'], r'^[0-9]+:[0-9]+$')
        row1['identity'] = {'major_minor': '8:0', 'name': 'sda'}
        row2['identity'] = {'major_minor': '8:16', 'name': 'sdb'}
        row2['stats'] = [100000, 0, 100000, 100000, 100000, 0, 100000, 100000, 5, 100000, 100000]
        disk = hm.compare(first, second)['disks'][0]
        for key in ('reads_per_s', 'writes_per_s', 'read_kib_per_s', 'write_kib_per_s',
                    'reads', 'writes', 'read_await_ms', 'write_await_ms', 'util_pct', 'queue_depth'):
            self.assertIsNone(disk[key], key)
        self.assertTrue(any('device at mount' in note for note in hm.compare(first, second)['notes']))


class TestBoundedThreadListing(unittest.TestCase):
    def test_100000_names_stop_at_cap_and_stay_inside_sample_budget(self):
        clock = Clock()

        class ManyNames(FakeRemote):
            def __init__(self):
                FakeRemote.__init__(self)
                self.examined = 0
                self.received = 0
                self.listing_timeout = None

            def listdir(self, path, limit=None, timeout_s=None):
                self.listing_timeout = timeout_s
                out = []
                for tid in range(1, 100001):
                    if len(out) >= limit:
                        break
                    out.append({'name': str(tid)})
                    self.examined += 1
                    clock.sleep(0.001)
                self.received = len(out)
                return out

            def read_pseudo(self, path, limit=65536):
                if '/task/' in path and path.endswith('/stat'):
                    tid = int(path.split('/')[-2])
                    return ('%d (worker) S 1 1 1 0 -1 0 0 0 0 0 1 1 0 0 20 0 5000 0 1 1 1 1 1 1 1 1 1 1 1 1 1 17 1 0 0 0 0 0\n'
                            % tid).encode()
                if '/task/' in path:
                    return b'voluntary_ctxt_switches:\t1\nnonvoluntary_ctxt_switches:\t1\n'
                return FakeRemote.read_pseudo(self, path, limit)

        remote = ManyNames()
        sample = hm.take_sample(remote, PID, PATHS, clock=clock)
        self.assertEqual(remote.received, hm.MAX_THREADS + 1)
        self.assertEqual(remote.examined, hm.MAX_THREADS + 1)
        self.assertLessEqual(remote.listing_timeout, hm.SAMPLE_BUDGET_S)
        self.assertGreater(remote.listing_timeout, 0)
        self.assertTrue(sample['threads_truncated'])
        self.assertLessEqual(clock.now - 100.0, hm.SAMPLE_BUDGET_S)


if __name__ == '__main__':
    unittest.main()
