"""Host metrics (Tier A): host_report through a fake remote, the read budget,
the allowlist, readiness and the session lease.

No SSH, no sockets: FakeRemote answers from test/fixtures/host/<case>/s1.txt
and s2.txt, text written from the documented procfs, sysfs and cgroup v2
formats (see the module doc of myflames/host_metrics.py for the sources). The
fixture format: "=== path" starts a file, "=!= path reason" an unreadable one,
"=d= path" a directory listing (one name per line), "=v= mount bsize frsize
blocks bfree bavail files ffree favail" a statvfs and "=x= path" an existing
file.
"""
import contextlib
import os
import threading
import unittest
from unittest import mock

from myflames import host_metrics as hm, sftp, sftp_api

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
            elif line.startswith('=p= '):
                current = None
            elif current is not None and line != '':
                (files if current[0] == 'file' else dirs)[current[1]].append(line)
    return {'files': {k: '\n'.join(v) + '\n' for k, v in files.items()}, 'errors': errors, 'dirs': dirs,
            'vfs': vfs, 'exists': exists}


class FakeRemote(object):
    """An SftpSession stand-in with two snapshots; ``advance`` moves to the next."""

    def __init__(self, case, on_read=None):
        self.snapshots = [load(case, 's1'), load(case, 's2')]
        self.index = 0
        self.reads, self.listings, self.statvfs_calls, self.lstats = [], [], [], []
        self.on_read = on_read

    @property
    def current(self):
        return self.snapshots[self.index]

    def advance(self):
        self.index = min(self.index + 1, len(self.snapshots) - 1)

    def read_pseudo(self, path, limit=65536):
        self.reads.append(path)
        if self.on_read:
            self.on_read(path)
        snap = self.current
        if path in snap['errors']:
            raise sftp.SftpError('refused', reason=snap['errors'][path])
        if path not in snap['files']:
            raise sftp.SftpError('missing', code=2, reason='missing')
        return snap['files'][path].encode('utf-8')

    def listdir(self, path, limit=None, timeout_s=None):
        self.listings.append(path)
        if path not in self.current['dirs']:
            raise sftp.SftpError('missing', code=2, reason='missing')
        names = self.current['dirs'][path]
        return [{'name': n} for n in (names if limit is None else names[:limit])]

    def lstat(self, path):
        self.lstats.append(path)
        if path in self.current['exists']:
            return {'mode': 0o100644, 'size': 0}
        raise sftp.SftpError('missing', code=2, reason='missing')

    def statvfs(self, path):
        self.statvfs_calls.append(path)
        if path not in self.current['vfs']:
            raise sftp.SftpError('missing', code=2, reason='missing')
        return dict(self.current['vfs'][path])

    def realpath(self, path):
        return path


class Clock(object):
    def __init__(self, start=1766080000.0, per_read=0.0):
        self.now, self.per_read = start, per_read

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def report_for(case, **kwargs):
    clock = Clock()
    remote = FakeRemote(case)

    def sleep(seconds):
        clock.sleep(seconds)
        if clock.now - 1766080000.0 >= kwargs.get('interval', 10.0) - 1e-9:
            remote.advance()
    kwargs.setdefault('interval', 10.0)
    report = hm.host_report(remote, PID, PATHS, sleep=sleep, clock=clock, **kwargs)
    return report, remote


class TestThreadMapKeys(unittest.TestCase):
    def test_integer_and_string_thread_maps_join_without_changing_unmatched_names(self):
        for key in (105, '105'):
            for tid in (105, '105'):
                with self.subTest(key=key, tid=tid):
                    before = {'name': 'mariadbd', 'starttime': 10, 'ticks': 1,
                              'vol': 0, 'invol': 0, 'majflt': 0}
                    after = dict(before, ticks=3)
                    first = {'pid': 104, 'threads': {tid: before, '106': before}}
                    second = {'pid': 104, 'threads': {tid: after, '106': after}}
                    rows, groups = hm._threads(first, second, 2, False,
                                               threads={key: {'NAME': 'thread/sql/one_connection'}})
                    self.assertEqual({row['tid']: row['kind'] for row in rows},
                                     {105: 'connection', 106: 'mariadbd'})
                    self.assertEqual({group['name'] for group in groups}, {'connection', 'mariadbd'})
                    self.assertEqual({row['name'] for row in rows}, {'mariadbd'})


class TestPlainVm(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report, cls.remote = report_for('plain_vm')

    def test_shape_and_identity(self):
        report = self.report
        self.assertEqual(report['schema'], 'host-1.0')
        self.assertEqual(report['interval_s'], 10.0)
        self.assertEqual(report['host']['hostname'], 'db1')
        self.assertEqual(report['host']['kernel'], '6.8.0-51-generic')
        self.assertEqual(report['host']['os'], {'id': 'ubuntu', 'version_id': '24.04',
                                                'pretty_name': 'Ubuntu 24.04.1 LTS'})
        self.assertEqual(report['host']['cpus'], 4)
        self.assertEqual(report['host']['mem_total_bytes'], 8127932 * 1024)
        self.assertEqual(report['host']['clock_ticks_per_s'], 100)
        self.assertEqual(report['mysqld']['pid'], PID)
        self.assertEqual(report['mysqld']['comm'], 'mysqld')
        self.assertEqual(report['mysqld']['start_ticks'], 5678901)
        self.assertEqual(report['mysqld']['rss_anon_bytes'], 4194304 * 1024)
        self.assertEqual(report['mysqld']['limits']['open_files'], {'soft': 10000, 'hard': 10000})
        self.assertEqual(report['mysqld']['cgroup'], '/system.slice/mysql.service')

    def test_cpu_percentages_from_tick_deltas(self):
        cpu = self.report['cpu']
        self.assertEqual((cpu['user_pct'], cpu['system_pct'], cpu['idle_pct'], cpu['iowait_pct']),
                         (31.2, 6.1, 55.0, 6.9))
        self.assertEqual((cpu['irq_pct'], cpu['softirq_pct'], cpu['steal_pct'], cpu['nice_pct']),
                         (0.1, 0.4, 0.3, 0.0))
        self.assertEqual(cpu['context_switches_per_s'], 15230.0)
        self.assertEqual((cpu['procs_running'], cpu['procs_blocked']), (3, 1))
        self.assertEqual(cpu['loadavg'], [2.1, 1.8, 1.5])

    def test_pressure_uses_total_deltas(self):
        pressure = self.report['pressure']
        self.assertEqual(pressure['cpu'], {'some_avg10': 4.2, 'some_pct': 3.9, 'full_pct': None})
        self.assertEqual(pressure['io']['some_pct'], 11.8)
        self.assertEqual(pressure['io']['full_pct'], 7.6)
        self.assertEqual(pressure['io']['full_avg10'], 8.1)
        self.assertEqual(pressure['memory']['some_pct'], 0.0)

    def test_memory_and_kernel_settings(self):
        memory = self.report['memory']
        self.assertEqual(memory['available_bytes'], 2097152 * 1024)
        self.assertEqual(memory['thp'], {'enabled': 'madvise', 'defrag': 'madvise'})
        self.assertEqual(memory['major_faults_per_s'], 0.2)
        # /proc/vmstat pswpin and pswpout, pages per second over the window.
        self.assertEqual((memory['swap_in_per_s'], memory['swap_out_per_s']), (0.0, 0.0))
        self.assertEqual(self.report['kernel']['vm.swappiness'], 60)
        self.assertEqual(self.report['kernel']['net.core.somaxconn'], 4096)

    def test_disk_rates_and_filesystem(self):
        disk, = self.report['disks']
        self.assertEqual((disk['device'], disk['partition'], disk['mount'], disk['fs_type']),
                         ('sda', 'sda2', '/', 'ext4'))
        self.assertEqual(disk['roles'], ['datadir', 'redo', 'binlog', 'tmpdir'])
        self.assertEqual((disk['reads'], disk['writes']), (120, 4100))
        self.assertEqual((disk['reads_per_s'], disk['writes_per_s']), (12.0, 410.0))
        self.assertEqual((disk['read_kib_per_s'], disk['write_kib_per_s']), (19.2, 980.0))
        self.assertEqual((disk['read_await_ms'], disk['write_await_ms']), (0.8, 2.4))
        self.assertEqual((disk['util_pct'], disk['queue_depth']), (37.0, 0.9))
        self.assertEqual((disk['scheduler'], disk['rotational'], disk['read_ahead_kb'], disk['write_cache']),
                         ('mq-deadline', False, 128, 'write back'))
        self.assertEqual(disk['total_bytes'], 26214400 * 4096)
        self.assertEqual(disk['free_bytes'], 7864320 * 4096)
        self.assertEqual(disk['free_inodes'], 6000000)
        self.assertEqual(disk['total_inodes'], 6553600)

    def test_network_counters_and_listen_queue(self):
        net = self.report['network']
        self.assertEqual((net['listen_overflows'], net['listen_drops']), (2, 2))
        self.assertEqual(net['retrans_segs_per_s'], 0.3)
        self.assertEqual(net['out_segs_per_s'], 2400.0)
        self.assertEqual(net['retrans_pct'], 0.0125)
        self.assertEqual(net['listen'], {'port': 3306, 'queue': 3, 'backlog_limit': None})

    def test_threads(self):
        threads = {t['tid']: t for t in self.report['threads']}
        self.assertEqual(self.report['threads'][0]['tid'], 1301)  # busiest first, ties by tid
        self.assertEqual(threads[1301]['cpu_pct'], 30.0)
        self.assertEqual(threads[1250]['cpu_pct'], 3.0)
        self.assertEqual(threads[1301]['voluntary_switches_per_s'], 120.0)
        self.assertEqual(threads[1301]['involuntary_switches_per_s'], 8.0)
        self.assertEqual(threads[1301]['major_faults'], 1)
        groups = {g['name']: g for g in self.report['threads_by_name']}
        self.assertEqual(groups['connection'], {'name': 'connection', 'threads': 2, 'measured': 2, 'cpu_pct': 60.0})
        self.assertEqual(self.report['mysqld']['threads'], 4)
        self.assertFalse(self.report['mysqld']['threads_truncated'])

    def test_process_io_rates(self):
        self.assertEqual(self.report['mysqld']['io']['read_bytes_per_s'], 204800.0)
        self.assertEqual(self.report['mysqld']['io']['write_bytes_per_s'], 10000000.0)
        self.assertEqual(self.report['unreadable'], [])

    def test_every_path_read_is_allowed_and_nothing_else(self):
        self.assertTrue(self.remote.reads)
        for path in self.remote.reads:
            self.assertIsNotNone(hm._allowed(path), path)
        self.assertEqual(self.remote.statvfs_calls, ['/', '/'])
        self.assertEqual(self.remote.listings, ['/proc/1234/task'] * 2)

    def test_cgroup_without_cpu_max_is_unlimited(self):
        self.assertIsNone(self.report['cgroup']['cpu']['max'])
        self.assertIsNone(self.report['cgroup']['memory']['max_bytes'])
        self.assertEqual(self.report['cgroup']['memory']['current_bytes'], 4400000000)
        self.assertEqual(self.report['cgroup']['version'], 2)

    def test_no_em_dashes_in_notes(self):
        for note in self.report['notes']:
            self.assertNotIn('—', note)


class TestCases(unittest.TestCase):
    def test_cgroup_cpu_max_and_throttling(self):
        report, _ = report_for('cgroup_cpu_max')
        cgroup = report['cgroup']
        self.assertEqual(cgroup['cpu']['max'], {'quota_us': 200000, 'period_us': 100000, 'cpus': 2.0})
        self.assertEqual(cgroup['cpu']['periods_per_s'], 10.0)
        self.assertEqual(cgroup['cpu']['throttled_periods_per_s'], 0.3)
        self.assertEqual(cgroup['cpu']['throttled_ms_per_s'], 2.0)
        self.assertEqual(cgroup['memory']['max_bytes'], 8000000000)
        self.assertIsNone(cgroup['memory']['high_bytes'])
        self.assertEqual(cgroup['memory']['events'], {'oom': 0, 'oom_kill': 0, 'max': 0, 'high': 0})
        self.assertEqual(report['unreadable'], [])

    def test_no_psi_kernel_gives_nulls_and_unreadable_entries(self):
        report, _ = report_for('no_psi')
        for resource in ('cpu', 'memory', 'io'):
            self.assertTrue(all(v is None for v in report['pressure'][resource].values()), resource)
        paths = [u['path'] for u in report['unreadable'] if u['reason'] == 'missing']
        self.assertEqual(sorted(p for p in paths if p.startswith('/proc/pressure')),
                         ['/proc/pressure/cpu', '/proc/pressure/io', '/proc/pressure/memory'])
        self.assertEqual(report['cpu']['user_pct'], 31.2)  # the rest still works

    def test_partition_on_lvm_reports_the_mapper_device(self):
        report, remote = report_for('lvm_dm0')
        disk, = report['disks']
        self.assertEqual((disk['device'], disk['partition'], disk['mount'], disk['fs_type']),
                         ('dm-0', None, '/', 'xfs'))
        self.assertEqual((disk['reads_per_s'], disk['read_kib_per_s'], disk['read_await_ms']), (12.0, 19.2, 0.8))
        self.assertEqual((disk['writes_per_s'], disk['write_kib_per_s']), (410.0, 8000.0))
        self.assertEqual((disk['util_pct'], disk['queue_depth']), (37.0, 0.37))
        self.assertEqual(disk['scheduler'], 'none')
        self.assertIn('/sys/block/dm-0/queue/scheduler', remote.reads)
        self.assertNotIn('/sys/block/sda/queue/scheduler', remote.reads)

    def test_hidden_proc_io_is_unreadable_not_an_error(self):
        report, _ = report_for('hidden_io')
        self.assertIsNone(report['mysqld']['io'])
        self.assertIn({'path': '/proc/1234/io', 'reason': 'permission'}, report['unreadable'])
        self.assertEqual(report['cpu']['user_pct'], 31.2)

    def test_partition_names(self):
        self.assertEqual(hm._parent_disk('sda2'), 'sda')
        self.assertEqual(hm._parent_disk('nvme0n1p3'), 'nvme0n1')
        self.assertEqual(hm._parent_disk('mmcblk0p1'), 'mmcblk0')
        self.assertIsNone(hm._parent_disk('dm-0'))
        self.assertIsNone(hm._parent_disk('nvme0n1'))


class TestBudgetAndLimits(unittest.TestCase):
    def test_fifteen_second_budget_skips_remaining_reads_with_reason_deadline(self):
        clock = Clock()
        remote = FakeRemote('plain_vm', on_read=lambda path: clock.sleep(1.0))
        sample = hm.take_sample(remote, PID, PATHS, clock=clock)
        self.assertEqual(sample['schema'], hm.SAMPLE_SCHEMA)
        self.assertLessEqual(len(remote.reads), 16)
        skipped = [u for u in sample['unreadable'] if u['reason'] == 'deadline']
        self.assertGreater(len(skipped), 5)
        self.assertEqual(sample['stat']['cpus'], 4)  # the first reads still landed
        self.assertTrue(any('budget' in n for n in sample['notes']))
        for note in sample['notes']:
            self.assertNotIn('—', note)

    def test_budget_is_injectable_and_checked_before_each_read(self):
        clock = Clock()
        remote = FakeRemote('plain_vm')
        sample = hm.take_sample(remote, PID, PATHS, clock=clock, budget_s=0)
        self.assertEqual(remote.reads, [])
        self.assertTrue(all(u['reason'] == 'deadline' for u in sample['unreadable']))
        self.assertIsNone(sample['stat'])

    def test_thread_cap_is_4096_and_deadline_entries_are_summarized(self):
        class Many(FakeRemote):
            def listdir(self, path, limit=None, timeout_s=None):
                names = [str(n) for n in range(1, 5001)]
                return [{'name': n} for n in (names if limit is None else names[:limit])]

            def read_pseudo(self, path, limit=65536):
                if '/task/' in path:
                    self.reads.append(path)
                    if self.on_read:
                        self.on_read(path)
                    tid = int(path.split('/')[4])
                    if path.endswith('/stat'):
                        return ('%d (w) S 1 1 1 0 -1 0 0 0 0 0 1 1 0 0 20 0 5000 0 1 1 1 1 1 1 1 1 1 1 1 1 1 17 1 0 0 0 0 0\n' % tid).encode()
                    return b'voluntary_ctxt_switches:\t1\nnonvoluntary_ctxt_switches:\t1\n'
                return FakeRemote.read_pseudo(self, path, limit)
        remote = Many('plain_vm')
        sample = hm.take_sample(remote, PID, PATHS, clock=Clock())
        self.assertTrue(sample['threads_truncated'])
        self.assertEqual(len([p for p in remote.reads if p.endswith('/stat') and '/task/' in p]), 4096)
        self.assertEqual(len(sample['threads']), 4096)
        clock = Clock()
        remote = Many('plain_vm', on_read=lambda path: clock.sleep(0.01))
        sample = hm.take_sample(remote, PID, PATHS, clock=clock)
        deadline = [u for u in sample['unreadable'] if u['reason'] == 'deadline']
        self.assertLessEqual(len(deadline), hm.MAX_DEADLINE_ENTRIES + 1)
        self.assertEqual(deadline[-1]['path'].startswith('('), True)
        self.assertGreater(deadline[-1]['count'], 1000)

    def test_interval_and_cancel(self):
        for bad in (0, 0.5, 61, '10', None, True):
            with self.assertRaises(ValueError):
                hm.host_report(FakeRemote('plain_vm'), PID, PATHS, interval=bad)
        stop = threading.Event()
        remote = FakeRemote('plain_vm')
        clock = Clock()

        def sleep(seconds):
            clock.sleep(seconds)
            stop.set()
        with self.assertRaises(hm.HostReadCancelled):
            hm.host_report(remote, PID, PATHS, sleep=sleep, clock=clock, cancel=stop)

    def test_counter_reset_is_null_not_negative(self):
        first = hm.take_sample(FakeRemote('plain_vm'), PID, PATHS, clock=Clock())
        later = FakeRemote('plain_vm')
        later.advance()
        second = hm.take_sample(later, PID, PATHS, clock=Clock(1766080010.0))
        second['stat']['ctxt'] = 5
        report = hm.compare(first, second)
        self.assertIsNone(report['cpu']['context_switches_per_s'])

    def test_restart_between_samples_empties_process_rates(self):
        first = hm.take_sample(FakeRemote('plain_vm'), PID, PATHS, clock=Clock())
        later = FakeRemote('plain_vm')
        later.advance()
        second = hm.take_sample(later, PID, PATHS, clock=Clock(1766080010.0))
        second['proc']['starttime'] += 1
        report = hm.compare(first, second)
        self.assertEqual(report['threads'], [])
        self.assertIsNone(report['mysqld']['io'])
        self.assertTrue(any('restarted' in n for n in report['notes']))


class TestAllowlist(unittest.TestCase):
    def reader(self, remote=None):
        remote = remote or FakeRemote('plain_vm')
        return hm._Reader(remote, PID, Clock(), 15.0), remote

    def test_refused_paths_never_reach_the_remote(self):
        reader, remote = self.reader()
        for path in ('/etc/shadow', '/proc/1/stat', '/proc/1/task/1/stat', '/proc/1234/environ',
                     '/proc/1234/../1/stat', '/proc/1234/task/../../1/stat', '/sys/fs/cgroup/../../etc/passwd',
                     '/sys/fs/cgroup/a/../memory.max', '/proc/1234/cmdline', '/root/.ssh/id_rsa',
                     '/proc/1234/stat\x00', '/proc/stat/', '/sys/block/sda/../queue/scheduler', None, 5):
            self.assertIsNone(reader.read(path), path)
        self.assertEqual(remote.reads, [])
        self.assertTrue(reader.unreadable)
        self.assertTrue(all(u['reason'] == 'not_allowed' for u in reader.unreadable))

    def test_listing_exists_and_statvfs_have_their_own_gates(self):
        reader, remote = self.reader()
        self.assertIsNone(reader.listing('/proc/1/task'))
        self.assertIsNone(reader.listing('/etc'))
        self.assertIsNone(reader.exists('/etc/passwd'))
        self.assertIsNone(reader.statvfs('/etc', set(['/'])))
        self.assertEqual((remote.listings, remote.lstats, remote.statvfs_calls), ([], [], []))

    def test_allowed_accepts_exactly_the_documented_files(self):
        for path in ('/proc/stat', '/proc/1234/task/1301/status', '/sys/block/nvme0n1/queue/scheduler',
                     '/sys/fs/cgroup/system.slice/mysql.service/cpu.max', '/sys/fs/cgroup/cpu.stat',
                     '/proc/net/tcp6', '/proc/pressure/io', '/proc/sys/vm/swappiness'):
            self.assertIsNotNone(hm._allowed(path), path)
        for path in ('/proc/sys/kernel/core_pattern', '/proc/kcore', '/sys/block/sda/queue/nr_requests',
                     '/sys/fs/cgroup/x/cgroup.procs', '/sys/fs/cgroup/.hidden/cpu.max'):
            self.assertIsNone(hm._allowed(path), path)

    def test_a_remote_error_becomes_an_unreadable_entry_with_its_reason(self):
        class Boom(FakeRemote):
            def read_pseudo(self, path, limit=65536):
                raise sftp.SftpError('x', reason='too_large')
        reader, _ = self.reader(Boom('plain_vm'))
        self.assertIsNone(reader.read('/proc/stat'))
        self.assertEqual(reader.unreadable, [{'path': '/proc/stat', 'reason': 'too_large'}])

    def test_pid_must_be_a_positive_integer(self):
        for bad in (0, -1, '1234', None, True):
            with self.assertRaises(ValueError):
                hm.take_sample(FakeRemote('plain_vm'), bad, PATHS)


class TestParsers(unittest.TestCase):
    def test_pid_stat_with_spaces_and_parentheses_in_comm(self):
        text = '12 (my (odd) name) S 1 1 1 0 -1 0 5 0 9 0 7 8 0 0 20 0 3 0 4242 1 1 1 1 1 1 1 1 1 1 1 1 1 17 1 0 0 0 0 0\n'
        parsed = hm.parse_pid_stat(text)
        self.assertEqual((parsed['comm'], parsed['majflt'], parsed['utime'], parsed['stime']),
                         ('my (odd) name', 9, 7, 8))
        self.assertEqual((parsed['num_threads'], parsed['starttime']), (3, 4242))
        self.assertIsNone(hm.parse_pid_stat('garbage'))

    def test_cpu_max_and_limits(self):
        self.assertIsNone(hm._cpu_max('max 100000'))
        self.assertEqual(hm._cpu_max('50000 100000')['cpus'], 0.5)
        self.assertIsNone(hm._cpu_max('x y'))
        self.assertEqual(hm.parse_limits('Max open files            unlimited            1024                 files\n'),
                         {'open_files': {'soft': 'unlimited', 'hard': 1024}})

    def test_cgroup_v1_is_named_not_read(self):
        self.assertEqual(hm._cgroup_path('4:cpu,cpuacct:/a\n1:name=systemd:/b\n'), (None, 1))
        self.assertEqual(hm._cgroup_path('0::/x.slice\n'), ('/x.slice', 2))
        self.assertEqual(hm._cgroup_path('0::/x.slice (deleted)\n'), (None, 2))

    def test_listen_queue_picks_the_port(self):
        text = ('header\n  0: 00000000:0CEA 00000000:0000 0A 00000000:00000007 00:0 0 0 0 1\n'
                '  1: 00000000:0050 00000000:0000 0A 00000000:00000009 00:0 0 0 0 1\n'
                '  2: 0100007F:0CEA 0100007F:C000 01 00000000:00000005 00:0 0 0 0 1\n')
        self.assertEqual(hm.parse_listen(text, 3306), {'queue': 7, 'inode': 1})
        self.assertIsNone(hm.parse_listen(text, 5432))

    def test_short_partition_counter_line_gives_null_latency(self):
        first = hm.take_sample(FakeRemote('plain_vm'), PID, PATHS, clock=Clock())
        later = FakeRemote('plain_vm')
        later.advance()
        second = hm.take_sample(later, PID, PATHS, clock=Clock(1766080010.0))
        for sample in (first, second):
            sample['disks'][0]['stats'] = sample['disks'][0]['stats'][:4]
        disk = hm.compare(first, second)['disks'][0]
        self.assertIsNone(disk['util_pct'])
        self.assertIsNone(disk['read_await_ms'])


class TestPaths(unittest.TestCase):
    def sql_paths(self, **variables):
        from myflames import remote_trace
        conn = mock.Mock()
        conn.query_rows.side_effect = lambda sql: [(key, value) for key, value in variables.items()
                                                 if "'%s'" % key in sql]
        result = remote_trace._paths(conn)
        return result

    def test_sql_binlog_prefix_reaches_its_mount_with_one_dirname(self):
        for prefix, directory in (('/mnt/binlog/mysql-bin', '/mnt/binlog'),
                                  ('/var/lib/mysql/mysql-bin', '/var/lib/mysql'),
                                  ('logs/mysql-bin', '/var/lib/mysql/logs'),
                                  ('mysql-bin', '/var/lib/mysql')):
            with self.subTest(prefix=prefix):
                paths = self.sql_paths(datadir='/var/lib/mysql', log_bin_basename=prefix, port='3306')
                self.assertEqual(paths['binlog'], prefix)
                self.assertEqual(hm._role_paths(paths)['binlog'], directory)

    def test_sql_absent_binlog_keeps_the_existing_fallback(self):
        paths = self.sql_paths(datadir='/var/lib/mysql', port='3306')
        self.assertIsNone(paths['binlog'])
        self.assertNotIn('binlog', hm._role_paths(paths))

    def test_sql_port_3307_selects_the_listener_and_namespace(self):
        for case, namespace in (('plain_vm', 'same'), ('container_namespaces', 'other')):
            with self.subTest(case=case):
                remote = FakeRemote(case)
                for snapshot in remote.snapshots:
                    for path in ('/proc/1234/net/tcp', '/proc/net/tcp'):
                        snapshot['files'][path] = snapshot['files'][path].replace(':0CEA', ':0CEB')
                paths = self.sql_paths(port='3307')
                self.assertEqual(paths['port'], 3307)
                sample = hm.take_sample(remote, PID, paths, clock=Clock())
                self.assertEqual(sample['listen'], {'port': 3307, 'queue': 3})
                self.assertEqual(sample['net']['namespace'], namespace)
                self.assertFalse(any('3306' in note for note in sample['notes']))

    def test_sql_port_zero_never_borrows_the_3306_listener(self):
        paths = self.sql_paths(port='0')
        self.assertEqual(paths['port'], 0)
        remote = FakeRemote('plain_vm')
        sample = hm.take_sample(remote, PID, paths, clock=Clock())
        self.assertEqual(sample['listen'], {'port': 0, 'queue': None})
        self.assertIsNone(sample['net']['namespace'])
        self.assertTrue(any('port 0' in note for note in sample['notes']))
        self.assertFalse(any('3306' in note for note in sample['notes']))
        self.assertNotIn('/proc/1234/net/tcp', remote.reads)

    def test_invalid_or_missing_sql_port_stays_unknown(self):
        for value in (None, '', '-1', '65536', '3307.0', True, 3307.5):
            with self.subTest(value=value):
                paths = self.sql_paths(port=value)
                self.assertIsNone(paths['port'])
                sample = hm.take_sample(FakeRemote('plain_vm'), PID, paths, clock=Clock())
                self.assertEqual(sample['listen'], {'port': None, 'queue': None})
                self.assertTrue(any('port' in note for note in sample['notes']))
        for value in ('1', '65535', 3307):
            self.assertEqual(self.sql_paths(port=value)['port'], int(value))

    def test_tmpdir_list_maps_and_checks_each_mount_once(self):
        remote = FakeRemote('plain_vm')
        snapshot = remote.current
        mounts = ('51 36 8:2 / /mnt/tmp-a rw - ext4 /dev/sda2 rw\n'
                  '52 36 8:3 / /mnt/tmp-b rw - ext4 /dev/sda3 rw\n')
        for path in ('/proc/1234/mountinfo', '/proc/self/mountinfo'):
            snapshot['files'][path] += mounts
        fields = next(line.split() for line in snapshot['files']['/proc/diskstats'].splitlines()
                      if line.split()[2] == 'sda2')
        fields[1:3] = ['3', 'sda3']
        snapshot['files']['/proc/diskstats'] += ' '.join(fields) + '\n'
        for mount, free in (('/mnt/tmp-a', 100), ('/mnt/tmp-b', 200)):
            snapshot['vfs'][mount] = dict(snapshot['vfs']['/'], bavail=free)
        paths = self.sql_paths(tmpdir='/mnt/tmp-a:/mnt/tmp-b:/mnt/tmp-a', port='3306')
        sample = hm.take_sample(remote, PID, paths, clock=Clock())
        self.assertEqual([d['mount'] for d in sample['disks']], ['/mnt/tmp-a', '/mnt/tmp-b'])
        self.assertEqual([d['roles'] for d in sample['disks']], [['tmpdir'], ['tmpdir']])
        self.assertEqual([d['vfs']['free_bytes'] for d in sample['disks']], [100 * 4096, 200 * 4096])
        self.assertEqual([d['name'] for d in sample['disks']], ['sda2', 'sda3'])
        self.assertEqual(remote.statvfs_calls, ['/mnt/tmp-a', '/mnt/tmp-b'])

    def test_role_paths(self):
        roles = hm._role_paths(PATHS)
        self.assertEqual(roles, {'datadir': '/var/lib/mysql', 'redo': '/var/lib/mysql/#innodb_redo',
                                 'binlog': '/var/lib/mysql', 'tmpdir': '/tmp'})
        self.assertEqual(hm._role_paths({'datadir': '/d/', 'redo': './redo'})['redo'], '/d/redo')
        self.assertEqual(hm._role_paths(None), {})
        self.assertEqual(hm._role_paths({'datadir': 5, 'redo': '', 'tmpdir': 'rel'}), {})

    def test_without_paths_no_disk_is_read(self):
        remote = FakeRemote('plain_vm')
        sample = hm.take_sample(remote, PID, None, clock=Clock())
        self.assertEqual(sample['disks'], [])
        self.assertNotIn('/proc/diskstats', remote.reads)
        self.assertEqual(remote.statvfs_calls, [])


class TestReadiness(unittest.TestCase):
    def remote(self, bpftrace=True):
        remote = FakeRemote('plain_vm')
        remote.snapshots[0]['exists'] = set(['/sys/kernel/btf/vmlinux'] + (['/usr/bin/bpftrace'] if bpftrace else []))
        remote.snapshots[0]['files'].update({
            '/sys/kernel/security/lockdown': 'none [integrity] confidentiality\n',
            '/proc/sys/kernel/unprivileged_bpf_disabled': '2\n', '/proc/sys/kernel/perf_event_paranoid': '4\n',
            '/proc/sys/kernel/kptr_restrict': '1\n'})
        return remote

    def test_allowed(self):
        calls = []

        def run(argv):
            calls.append(argv)
            return {'exit_code': 0, 'output': 'bpftrace v0.20.2\n' if argv[1] == '--version' else '/usr/bin/bpftrace'}
        result = hm.readiness(self.remote(), run)
        self.assertEqual(result['bpftrace'], {'path': '/usr/bin/bpftrace', 'version': '0.20.2'})
        self.assertEqual(calls, [('/usr/bin/bpftrace', '--version'),
                                 ('sudo', '-n', '-l', '-l', '--', '/usr/bin/bpftrace', '-f', 'json', '-')])
        self.assertTrue(result['btf'])
        self.assertEqual((result['lockdown'], result['unprivileged_bpf_disabled'], result['perf_event_paranoid'],
                          result['kptr_restrict']), ('integrity', 2, 4, 1))
        self.assertEqual(result['sudo']['status'], 'allowed')
        self.assertIsNone(result['sudo']['sudoers_line'])
        self.assertIsNone(result['install_command'])
        self.assertFalse(result['root_login'] is True)

    def test_sudo_refused_shows_the_one_sudoers_line(self):
        def run(argv):
            if argv[1] == '--version':
                return {'exit_code': 0, 'output': 'bpftrace v0.26.0'}
            return {'exit_code': 1, 'output': 'sudo: a password is required'}
        result = hm.readiness(self.remote(), run, user='ops')
        self.assertEqual(result['sudo']['status'], 'password_required')
        self.assertEqual(result['sudo']['sudoers_line'], 'ops ALL=(root) NOPASSWD: /usr/bin/bpftrace -f json -')
        self.assertEqual(hm.readiness(self.remote(), run, user='ALL')['sudo']['sudoers_line'],
                         '<ssh user> ALL=(root) NOPASSWD: /usr/bin/bpftrace -f json -')
        self.assertTrue(hm.readiness(self.remote(), run, user='root')['root_login'])

    def test_bpftrace_missing_gives_install_command_and_no_sudo_call(self):
        calls = []
        remote = self.remote(bpftrace=False)
        remote.snapshots[0]['files']['/etc/os-release'] = 'ID=rocky\nVERSION_ID="9.9"\n'
        result = hm.readiness(remote, lambda argv: calls.append(argv))
        self.assertEqual(calls, [])
        self.assertIsNone(result['bpftrace']['path'])
        self.assertEqual(result['install_command'], 'sudo dnf install bpftrace')
        self.assertEqual(result['sudo']['status'], 'unknown')

    def test_run_failure_is_a_status_not_an_exception(self):
        def run(argv):
            raise RuntimeError('ssh exploded')
        result = hm.readiness(self.remote(), run)
        self.assertEqual(result['sudo']['status'], 'unknown')
        self.assertNotIn('exploded', str(result))

    def test_host_report_attaches_readiness_only_with_run(self):
        remote = self.remote()
        remote.snapshots[1] = remote.snapshots[0]
        clock = Clock()
        report = hm.host_report(remote, PID, PATHS, sleep=clock.sleep, clock=clock, interval=1.0,
                                run=lambda argv: {'exit_code': 0, 'output': 'bpftrace v0.20.2'})
        self.assertEqual(report['ebpf']['bpftrace']['version'], '0.20.2')
        plain, _ = report_for('plain_vm')
        self.assertIsNone(plain['ebpf'])


class _FakeSftp(object):
    def __init__(self):
        self._password = None
        self.closed = False

    def alive(self):
        return not self.closed

    def close(self):
        self.closed = True


class TestSessionLease(unittest.TestCase):
    def setUp(self):
        sftp._SESSIONS.clear()
        self.addCleanup(self.cleanup)
        record = {'id': 'ssh-1', 'updated_at': 'v1'}
        self.patches = [mock.patch.object(sftp_api.ssh_connections, 'get', lambda store, key: dict(record)),
                        mock.patch.object(sftp_api, '_cache_key', lambda record: ('ssh-1', 'k')),
                        mock.patch.object(sftp_api.request_secrets, 'capture', lambda value: None)]
        for patch in self.patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.store = mock.Mock()
        self.store.remote_access_effective.return_value = {'ssh_connection_id': 'ssh-1', 'unit': 'mysql.service'}

    def cleanup(self):
        for entry in list(sftp._SESSIONS.values()):
            if entry.get('timer') is not None:
                entry['timer'].cancel()
        sftp._SESSIONS.clear()

    def test_session_for_never_opens_a_session(self):
        with mock.patch.object(sftp_api.ssh_connections, 'open_session',
                               side_effect=AssertionError('a session was opened')) as opener:
            with hm.session_for(self.store, 'p1') as session:
                self.assertIsNone(session)
            with hm.session_for(self.store, 'p1', open_new=False) as session:
                self.assertIsNone(session)
            opener.assert_not_called()
        self.assertEqual(len(sftp._SESSIONS), 0)  # looking leaves no entry behind

    def test_session_for_without_a_link_yields_none(self):
        self.store.remote_access_effective.return_value = None
        with hm.session_for(self.store, 'p1', open_new=True) as session:
            self.assertIsNone(session)
        self.store.remote_access_effective.return_value = {'ssh_connection_id': None}
        with hm.session_for(self.store, 'p1', open_new=True) as session:
            self.assertIsNone(session)

    def test_click_opens_and_later_lookups_reuse_the_open_session(self):
        fake = _FakeSftp()
        with mock.patch.object(sftp_api.ssh_connections, 'open_session', return_value=fake) as opener:
            with hm.session_for(self.store, 'p1', open_new=True) as session:
                self.assertIs(session, fake)
            with hm.session_for(self.store, 'p1') as session:
                self.assertIs(session, fake)
            opener.assert_called_once()
        fake.closed = True  # a dead session is not handed out
        with mock.patch.object(sftp_api.ssh_connections, 'open_session',
                               side_effect=AssertionError('opened')):
            with hm.session_for(self.store, 'p1') as session:
                self.assertIsNone(session)

    def test_missing_ssh_connection_yields_none(self):
        with mock.patch.object(sftp_api.ssh_connections, 'get', side_effect=ValueError('No SSH connection has that ID.')):
            with hm.session_for(self.store, 'p1') as session:
                self.assertIsNone(session)

    def test_caller_errors_still_propagate(self):
        with self.assertRaises(KeyError):
            with hm.session_for(self.store, 'p1'):
                raise KeyError('mine')

    def test_underscore_session_still_opens_and_caches(self):
        fake = _FakeSftp()
        with mock.patch.object(sftp_api.ssh_connections, 'open_session', return_value=fake):
            with sftp_api._session(self.store, 'ssh-1') as session:
                self.assertIs(session, fake)
        with sftp_api.cached_session(self.store, 'ssh-1', False) as session:
            self.assertIs(session, fake)


if __name__ == '__main__':
    unittest.main()


class TestSwapRates(unittest.TestCase):
    def test_swap_pages_per_second_over_the_window(self):
        report, _remote = report_for('cgroup_cpu_max')
        self.assertEqual((report['memory']['swap_in_per_s'], report['memory']['swap_out_per_s']), (50.0, 60.0))

    def test_unreadable_vmstat_leaves_swap_rates_unknown_not_zero(self):
        report, _remote = report_for('no_psi')
        self.assertIsNone(report['memory']['swap_in_per_s'])
        self.assertIsNone(report['memory']['swap_out_per_s'])
        self.assertIn('/proc/vmstat', [u['path'] for u in report['unreadable']])

    def test_parse_vmstat_keeps_only_the_swap_counters(self):
        self.assertEqual(hm.parse_vmstat('nr_free_pages 5\npswpin 7\npswpout 9\nbad line here\n'),
                         {'pswpin': 7, 'pswpout': 9})
