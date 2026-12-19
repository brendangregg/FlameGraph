"""FX-M1 regressions: namespace identity, inherited limits, and resident memory.

The fixture loader is intentionally local to this module. It uses the same
block format as test_host_metrics.py without importing another test module.
"""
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
        self.realpath_calls = []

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
        self.realpath_calls.append(path)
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


LEAF = '/system.slice/mysql.service'
PARENT = '/system.slice'
CG = '/sys/fs/cgroup'


def samples(remote, interval=10):
    first = hm.take_sample(remote, PID, PATHS, clock=Clock())
    remote.advance()
    second = hm.take_sample(remote, PID, PATHS, clock=Clock(1766080000.0 + interval))
    return first, second


def fail_file(remote, path, reason):
    for snapshot in remote.snapshots:
        snapshot['files'].pop(path, None)
        snapshot['errors'][path] = reason


def put_file(remote, path, text):
    for snapshot in remote.snapshots:
        snapshot['errors'].pop(path, None)
        snapshot['files'][path] = text


class TestMountNamespace(unittest.TestCase):
    def assert_no_capacity(self, report, remote, state):
        self.assertEqual(remote.realpath_calls, [])
        self.assertEqual(remote.statvfs_calls, [])
        self.assertTrue(report['disks'])
        for disk in report['disks']:
            self.assertEqual(disk['filesystem_view'], state)
            for key in ('free_bytes', 'total_bytes', 'free_inodes', 'total_inodes'):
                self.assertIsNone(disk[key], key)
        notes = [note for note in report['notes'] if note.startswith('Free space on ')]
        self.assertEqual(len(notes), len(report['disks']))
        self.assertIn('different filesystem' if state == 'other' else 'could not be compared', notes[0])

    def test_mount_root_is_preserved(self):
        mount, = hm.parse_mountinfo('36 1 8:2 /container /data rw - ext4 /dev/sda2 rw\n')
        self.assertEqual(mount['root'], '/container')

    def test_equal_tables_enable_realpath_and_capacity(self):
        report, remote = report_for('plain_vm')
        self.assertEqual(report['mount_namespace'], 'same')
        self.assertEqual(report['disks'][0]['filesystem_view'], 'same')
        self.assertEqual(remote.statvfs_calls, ['/', '/'])
        self.assertEqual(len(remote.realpath_calls), 8)
        self.assertEqual(report['disks'][0]['free_bytes'], 7864320 * 4096)

    def test_tables_are_compared_as_sets_of_only_identity_fields(self):
        remote = FakeRemote('plain_vm')
        for snapshot in remote.snapshots:
            lines = snapshot['files']['/proc/self/mountinfo'].splitlines()
            snapshot['files']['/proc/self/mountinfo'] = '\n'.join(reversed(lines)).replace('36 1 ', '99 2 ').replace('rw,relatime', 'ro')
        self.assertEqual(hm.compare(*samples(remote))['mount_namespace'], 'same')

    def test_each_identity_field_prevents_capacity_from_another_mount_table(self):
        for old, new in (('8:2', '8:3'), ('8:2 / /', '8:2 /container /'),
                         (' / rw,', ' /data rw,'), ('ext4', 'xfs')):
            with self.subTest(field=(old, new)):
                remote = FakeRemote('plain_vm')
                for snapshot in remote.snapshots:
                    text = snapshot['files']['/proc/self/mountinfo']
                    self.assertIn(old, text)
                    snapshot['files']['/proc/self/mountinfo'] = text.replace(old, new)
                report = hm.compare(*samples(remote))
                self.assertEqual(report['mount_namespace'], 'other')
                self.assert_no_capacity(report, remote, 'other')
                self.assertEqual(report['disks'][0]['reads_per_s'], 12.0)

    def test_container_retains_device_rates_without_cross_namespace_path_calls(self):
        report, remote = report_for('container_namespaces')
        self.assert_no_capacity(report, remote, 'other')
        self.assertEqual(report['disks'][0]['roles'], ['datadir', 'redo', 'binlog', 'tmpdir'])
        self.assertEqual(report['disks'][0]['writes_per_s'], 410.0)

    def test_unreadable_or_malformed_tables_never_enable_path_calls(self):
        for path in ('/proc/1234/mountinfo', '/proc/self/mountinfo'):
            for value in (None, '', 'invalid mount table\n'):
                with self.subTest(path=path, value=value):
                    remote = FakeRemote('plain_vm')
                    if value is None:
                        fail_file(remote, path, 'permission')
                    else:
                        put_file(remote, path, value)
                    report = hm.compare(*samples(remote))
                    self.assertIsNone(report['mount_namespace'])
                    if path == '/proc/self/mountinfo':
                        self.assert_no_capacity(report, remote, None)
                    else:  # mysqld's own table maps the folders: without it no disk is read.
                        self.assertEqual((report['disks'], remote.realpath_calls, remote.statvfs_calls), ([], [], []))
                    if value != '':
                        self.assertIn({'path': path, 'reason': 'permission' if value is None else 'parse'},
                                      report['unreadable'])

    def test_statvfs_gate_itself_requires_positive_namespace_evidence(self):
        for state in (None, 'other'):
            remote = FakeRemote('plain_vm')
            reader = hm._Reader(remote, PID, Clock(), 15)
            self.assertIsNone(reader.statvfs('/', {'/'}, state))
            self.assertEqual(remote.statvfs_calls, [])

    def test_cgroup_mount_check_uses_only_the_sftp_readers_view(self):
        for path, expected in (('/proc/1234/mountinfo', 'limit'), ('/proc/self/mountinfo', 'unknown')):
            with self.subTest(path=path):
                remote = FakeRemote('cgroup_parent_limits')
                for snapshot in remote.snapshots:
                    text = snapshot['files'][path]
                    snapshot['files'][path] = '\n'.join(line for line in text.splitlines() if 'cgroup2' not in line)
                report = hm.compare(*samples(remote))
                self.assertEqual(report['cgroup']['cpu']['max_state'], expected)
                if expected == 'unknown':
                    self.assertFalse(any(p.startswith(CG + '/') for p in remote.reads))
                    self.assertTrue(any('SFTP reader' in note for note in report['notes']))


class TestCgroupAncestors(unittest.TestCase):
    def test_effective_cpu_and_memory_limits_come_from_parent(self):
        report, remote = report_for('cgroup_parent_limits')
        cpu, memory = report['cgroup']['cpu'], report['cgroup']['memory']
        self.assertEqual(cpu['max'], {'quota_us': 50000, 'period_us': 100000, 'cpus': 0.5})
        self.assertEqual((cpu['max_state'], cpu['max_source'], cpu['unknown_levels']), ('limit', PARENT, []))
        self.assertEqual(cpu['leaf_max_state'], 'unlimited')  # the quota is set on the parent only
        self.assertEqual((memory['max_bytes'], memory['max_state'], memory['max_source']),
                         (4000000000, 'limit', PARENT))
        self.assertEqual((memory['high_bytes'], memory['high_state'], memory['high_source']),
                         (3000000000, 'limit', PARENT))
        self.assertEqual(memory['max_unknown_levels'], [])
        self.assertEqual(memory['high_unknown_levels'], [])
        self.assertEqual(memory['current_bytes'], 4400000000)
        self.assertEqual(cpu['throttled_periods'], 0)
        self.assertEqual(cpu['throttled_usec'], 0)
        self.assertEqual(cpu['ancestors'], [{'path': PARENT, 'max': cpu['max'], 'max_state': 'limit',
                         'throttled_periods': 3, 'throttled_usec': 20000,
                         'throttled_periods_per_s': 0.3, 'throttled_ms_per_s': 2.0}])
        self.assertEqual([p for p in remote.reads if p.endswith('/memory.events')],
                         [CG + LEAF + '/memory.events'] * 2)
        for filename in ('cpu.max', 'cpu.stat', 'memory.max', 'memory.high'):
            self.assertNotIn(CG + '/' + filename, remote.reads)
        self.assertEqual(report['unreadable'], [])

    def test_permission_failure_is_unknown_not_unlimited(self):
        report, _ = report_for('cgroup_cpu_permission')
        cpu = report['cgroup']['cpu']
        self.assertIsNone(cpu['max'])
        self.assertEqual(cpu['max_state'], 'unknown')
        self.assertIsNone(cpu['max_source'])
        self.assertEqual(cpu['unknown_levels'], [LEAF])
        self.assertEqual(cpu['leaf_max_state'], 'unknown')
        self.assertIn({'path': CG + LEAF + '/cpu.max', 'reason': 'permission'}, report['unreadable'])

    def test_missing_controller_is_unlimited_and_not_unreadable(self):
        report, _ = report_for('cgroup_cpu_missing')
        cpu = report['cgroup']['cpu']
        self.assertIsNone(cpu['max'])
        self.assertEqual(cpu['max_state'], 'unlimited')
        self.assertEqual(cpu['leaf_max_state'], 'unlimited')
        self.assertIsNone(cpu['max_source'])
        self.assertEqual(cpu['unknown_levels'], [])
        self.assertEqual(report['unreadable'], [])

    def test_permission_at_an_ancestor_is_retained_even_with_a_known_limit(self):
        for case, state in (('plain_vm', 'unknown'), ('cgroup_cpu_max', 'limit')):
            with self.subTest(case=case):
                remote = FakeRemote(case)
                fail_file(remote, CG + PARENT + '/cpu.max', 'permission')
                report = hm.compare(*samples(remote))
                cpu = report['cgroup']['cpu']
                self.assertEqual(cpu['max_state'], state)
                self.assertEqual(cpu['unknown_levels'], [PARENT])
                self.assertEqual(cpu['ancestors'][0]['max_state'], 'unknown')
                self.assertEqual(cpu['max_source'], LEAF if state == 'limit' else None)

    def test_memory_failure_states_distinguish_missing_permission_and_limits(self):
        for key in ('max', 'high'):
            for reason, state in (('missing', 'unlimited'), ('permission', 'unknown')):
                with self.subTest(key=key, reason=reason):
                    remote = FakeRemote('plain_vm')
                    fail_file(remote, CG + LEAF + '/memory.' + key, reason)
                    report = hm.compare(*samples(remote))
                    memory = report['cgroup']['memory']
                    self.assertEqual(memory[key + '_state'], state)
                    self.assertIsNone(memory[key + '_bytes'])
                    self.assertIsNone(memory[key + '_source'])
                    self.assertEqual(memory[key + '_unknown_levels'], [LEAF] if reason == 'permission' else [])
                    self.assertEqual(report['unreadable'],
                                     [{'path': CG + LEAF + '/memory.' + key, 'reason': reason}] if reason == 'permission' else [])
            remote = FakeRemote('cgroup_parent_limits')
            fail_file(remote, CG + LEAF + '/memory.' + key, 'permission')
            memory = hm.compare(*samples(remote))['cgroup']['memory']
            self.assertEqual(memory[key + '_state'], 'limit')
            self.assertEqual(memory[key + '_source'], PARENT)
            self.assertEqual(memory[key + '_unknown_levels'], [LEAF])

    def test_missing_events_are_all_null_and_are_still_unreadable(self):
        for reason in ('missing', 'permission'):
            remote = FakeRemote('plain_vm')
            fail_file(remote, CG + LEAF + '/memory.events', reason)
            report = hm.compare(*samples(remote))
            self.assertEqual(report['cgroup']['memory']['events'], dict.fromkeys(('oom', 'oom_kill', 'max', 'high')))
            self.assertIn({'path': CG + LEAF + '/memory.events', 'reason': reason}, report['unreadable'])

    def test_raw_deltas_survive_display_rounding_at_leaf_and_parent(self):
        remote = FakeRemote('cgroup_parent_limits')
        for path in (LEAF, PARENT):
            key = CG + path + '/cpu.stat'
            remote.snapshots[0]['files'][key] = 'nr_periods 1\nnr_throttled 1\nthrottled_usec 1\n'
            remote.snapshots[1]['files'][key] = 'nr_periods 2\nnr_throttled 2\nthrottled_usec 2\n'
        cpu = hm.compare(*samples(remote, interval=60))['cgroup']['cpu']
        for row in (cpu, cpu['ancestors'][0]):
            self.assertEqual(row['throttled_periods'], 1)
            self.assertEqual(row['throttled_usec'], 1)
            self.assertEqual(row['throttled_periods_per_s'], 0.0)
            self.assertEqual(row['throttled_ms_per_s'], 0.0)

    def test_counter_resets_or_unreadable_stats_keep_raw_deltas_null(self):
        for reason in ('reset', 'missing', 'permission'):
            remote = FakeRemote('cgroup_cpu_max')
            for path in (LEAF, PARENT):
                key = CG + path + '/cpu.stat'
                if reason == 'reset':
                    remote.snapshots[0]['files'][key] = 'nr_throttled 10\nthrottled_usec 100\n'
                    remote.snapshots[1]['files'][key] = 'nr_throttled 1\nthrottled_usec 10\n'
                else:
                    fail_file(remote, key, reason)
            cpu = hm.compare(*samples(remote))['cgroup']['cpu']
            for row in (cpu, cpu['ancestors'][0]):
                for field in ('throttled_periods', 'throttled_usec', 'throttled_periods_per_s', 'throttled_ms_per_s'):
                    self.assertIsNone(row[field], (reason, field))

    def test_tightest_quota_uses_exact_ratios_even_when_cpu_display_values_tie(self):
        remote = FakeRemote('plain_vm')
        put_file(remote, CG + LEAF + '/cpu.max', '50004 100000\n')
        put_file(remote, CG + PARENT + '/cpu.max', '100001 200000\n')
        cpu = hm.compare(*samples(remote))['cgroup']['cpu']
        self.assertEqual(cpu['max']['cpus'], 0.5)
        self.assertEqual(cpu['max']['quota_us'], 100001)
        self.assertEqual(cpu['max_source'], PARENT)

    def test_zero_memory_limit_is_finite(self):
        remote = FakeRemote('plain_vm')
        put_file(remote, CG + LEAF + '/memory.max', '0\n')
        memory = hm.compare(*samples(remote))['cgroup']['memory']
        self.assertEqual((memory['max_bytes'], memory['max_state'], memory['max_source']), (0, 'limit', LEAF))

    def test_malformed_limits_are_unknown(self):
        for name, body in (('cpu.max', ''), ('cpu.max', 'max'), ('cpu.max', '-1 100000'),
                           ('cpu.max', 'max 0'), ('memory.max', 'garbage'), ('memory.high', '-1')):
            with self.subTest(name=name, body=body):
                remote = FakeRemote('plain_vm')
                put_file(remote, CG + LEAF + '/' + name, body)
                report = hm.compare(*samples(remote))
                section, field = name.split('.')
                self.assertEqual(report['cgroup'][section][field + '_state'], 'unknown')
                self.assertIn({'path': CG + LEAF + '/' + name, 'reason': 'parse'}, report['unreadable'])

    def test_cgroup_not_read_is_unknown(self):
        remote = FakeRemote('plain_vm')
        fail_file(remote, '/proc/1234/cgroup', 'permission')
        report = hm.compare(*samples(remote))
        self.assertEqual(report['cgroup']['cpu']['max_state'], 'unknown')
        self.assertEqual(report['cgroup']['memory']['max_state'], 'unknown')
        self.assertEqual(report['cgroup']['memory']['high_state'], 'unknown')

    def test_walk_is_nearest_first_bounded_to_16_and_never_escapes_root(self):
        path = '/' + '/'.join('a%d' % i for i in range(16))
        remote = FakeRemote('plain_vm')
        put_file(remote, '/proc/1234/cgroup', '0::' + path + '\n')
        for snapshot in remote.snapshots:
            for current in (path, path.rsplit('/', 1)[0]):
                snapshot['files'][CG + current + '/cpu.max'] = 'max 100000\n'
        report = hm.compare(*samples(remote))
        ancestors = report['cgroup']['cpu']['ancestors']
        self.assertEqual(len(ancestors), 15)
        self.assertEqual(ancestors[0]['path'], path.rsplit('/', 1)[0])
        self.assertEqual(ancestors[-1]['path'], '/a0')
        for filename in ('cpu.max', 'cpu.stat', 'memory.max', 'memory.high'):
            self.assertNotIn(CG + '/' + filename, remote.reads)
        for bad_path in (path + '/too_deep', '/a/../b', '/.hidden/b'):
            remote = FakeRemote('plain_vm')
            put_file(remote, '/proc/1234/cgroup', '0::' + bad_path + '\n')
            report = hm.compare(*samples(remote))
            self.assertFalse(any(p.startswith(CG + '/') for p in remote.reads))
            self.assertEqual(report['cgroup']['cpu']['max_state'], 'unknown')


class TestNetworkNamespace(unittest.TestCase):
    def test_counters_and_queue_are_all_read_from_target_namespace(self):
        remote = FakeRemote('container_namespaces')
        for snapshot in remote.snapshots:
            key = '/proc/net/tcp'
            snapshot['files'][key] = snapshot['files'][key].replace('00000000:00000003', '00000000:000000FF')
        report = hm.compare(*samples(remote))
        net = report['network']
        self.assertEqual(net['namespace'], 'other')
        self.assertEqual((net['listen_overflows'], net['listen_drops']), (2, 2))
        self.assertEqual((net['retrans_segs_per_s'], net['out_segs_per_s']), (0.3, 2400.0))
        self.assertEqual(net['listen']['queue'], 3)
        for name in ('snmp', 'netstat', 'tcp', 'tcp6'):
            self.assertEqual(remote.reads.count('/proc/1234/net/' + name), 2)
        self.assertNotIn('/proc/net/snmp', remote.reads)
        self.assertNotIn('/proc/net/netstat', remote.reads)
        self.assertIsNone(report['kernel']['net.core.somaxconn'])
        self.assertIsNone(report['kernel']['net.ipv4.tcp_keepalive_time'])
        self.assertEqual(report['kernel']['vm.swappiness'], 60)
        self.assertTrue(any('another network namespace' in note for note in report['notes']))

    def test_same_inode_keeps_namespace_sysctls(self):
        report, _ = report_for('plain_vm')
        self.assertEqual(report['network']['namespace'], 'same')
        self.assertEqual(report['kernel']['net.core.somaxconn'], 4096)
        self.assertEqual(report['kernel']['net.ipv4.tcp_keepalive_time'], 7200)

    def test_unreadable_socket_view_cannot_prove_other_namespace(self):
        for prefix in ('/proc/1234/net/', '/proc/net/'):
            for name in ('tcp', 'tcp6'):
                remote = FakeRemote('container_namespaces')
                fail_file(remote, prefix + name, 'permission')
                report = hm.compare(*samples(remote))
                self.assertIsNone(report['network']['namespace'], prefix + name)
                self.assertEqual(report['kernel']['net.core.somaxconn'], 4096)

    def test_no_listener_or_unavailable_inode_leaves_namespace_unknown(self):
        for replacement in ('01', '0A'):
            remote = FakeRemote('plain_vm')
            for snapshot in remote.snapshots:
                key = '/proc/1234/net/tcp'
                snapshot['files'][key] = snapshot['files'][key].replace(' 0A ', ' ' + replacement + ' ').replace('12345', '0')
            report = hm.compare(*samples(remote))
            self.assertIsNone(report['network']['namespace'])
            self.assertEqual(report['network']['listen']['queue'], None if replacement == '01' else 3)

    def test_ipv6_listener_inode_is_compared_with_both_ssh_views(self):
        remote = FakeRemote('plain_vm')
        for snapshot in remote.snapshots:
            files = snapshot['files']
            tcp = files['/proc/1234/net/tcp'].replace('00000000:0CEA', '00000000000000000000000000000000:0CEA')
            files['/proc/1234/net/tcp6'] = tcp
            files['/proc/1234/net/tcp'] = tcp.splitlines()[0] + '\n'
        self.assertEqual(hm.compare(*samples(remote))['network']['namespace'], 'same')

    def test_listener_parser_returns_inode_before_trailing_numeric_fields(self):
        text = ('header\n'
                '0: 00000000:0CEA 00000000:0000 0A 00000000:00000003 00:0 0 110 0 12345 1 0 100 5\n'
                '1: 0100007F:0CEA 00000000:0000 0A 00000000:00000007 00:0 0 110 0 67890 1 0 100 8\n')
        self.assertEqual(hm.parse_listen(text, 3306), {'queue': 7, 'inode': 67890})
        self.assertIsNone(hm.parse_listen(text, 5432))

    def test_allowlist_binds_network_reads_to_target_pid(self):
        remote = FakeRemote('plain_vm')
        reader = hm._Reader(remote, PID, Clock(), 15)
        for path in ('/proc/1/net/snmp', '/proc/1/net/netstat', '/proc/1/net/tcp',
                     '/proc/1/net/tcp6', '/proc/1234/net/../status', '/proc/1234/net/route'):
            self.assertIsNone(reader.read(path))
        self.assertEqual(remote.reads, [])
        self.assertTrue(all(item['reason'] == 'not_allowed' for item in reader.unreadable))
        for name in ('snmp', 'netstat', 'tcp', 'tcp6'):
            self.assertEqual(hm._allowed('/proc/1234/net/' + name).group('pid'), '1234')
        self.assertIsNotNone(hm._allowed('/proc/self/mountinfo'))


class TestResidentMemory(unittest.TestCase):
    def test_all_resident_components_and_total_are_bytes(self):
        remote = FakeRemote('plain_vm')
        first, second = samples(remote)
        report = hm.compare(first, second)
        for status in (second['status'], report['mysqld']):
            self.assertEqual(status['rss_shmem_bytes'], 1024 * 1024)
            self.assertEqual(status['vm_rss_bytes'], (4194304 + 51200 + 1024) * 1024)
            self.assertEqual(status['vm_rss_bytes'], sum(status[k] for k in
                             ('rss_anon_bytes', 'rss_file_bytes', 'rss_shmem_bytes')))

    def test_missing_resident_fields_are_null_not_zero(self):
        remote = FakeRemote('plain_vm')
        for snapshot in remote.snapshots:
            key = '/proc/1234/status'
            snapshot['files'][key] = '\n'.join(line for line in snapshot['files'][key].splitlines()
                                                if not line.startswith(('RssShmem:', 'VmRSS:')))
        first, second = samples(remote)
        for status in (second['status'], hm.compare(first, second)['mysqld']):
            self.assertIsNone(status['rss_shmem_bytes'])
            self.assertIsNone(status['vm_rss_bytes'])
            self.assertEqual(status['rss_anon_bytes'], 4194304 * 1024)


if __name__ == '__main__':
    unittest.main()


class TestPrivateMountNamespace(unittest.TestCase):
    """systemd ProtectSystem=full and ProtectHome=true (MariaDB's shipped unit)
    give mysqld its own mount namespace with extra bind mounts; the data mounts
    are still the host's, so their free space is read."""

    def protect(self, remote, extra):
        for snapshot in remote.snapshots:
            text = snapshot['files']['/proc/1234/mountinfo']
            snapshot['files']['/proc/1234/mountinfo'] = text + extra

    def test_extra_bind_mounts_elsewhere_keep_capacity(self):
        remote = FakeRemote('plain_vm')
        self.protect(remote, '901 36 8:2 /usr /usr ro,relatime - ext4 /dev/sda2 rw\n'
                             '902 36 0:77 / /home ro,nosuid - tmpfs tmpfs ro\n')
        report = hm.compare(*samples(remote))
        self.assertEqual(report['mount_namespace'], 'other')
        self.assertEqual(report['disks'][0]['filesystem_view'], 'same')
        self.assertEqual(report['disks'][0]['free_bytes'], 7864320 * 4096)
        self.assertTrue(remote.statvfs_calls)

    def test_private_tmp_has_unknown_capacity_while_datadir_keeps_it(self):
        remote = FakeRemote('plain_vm')
        self.protect(remote, '903 36 8:2 /tmp/systemd-private-x-mysql.service-y/tmp /tmp rw,relatime - ext4 /dev/sda2 rw\n')
        report = hm.compare(*samples(remote))
        by_mount = dict((disk['mount'], disk) for disk in report['disks'])
        self.assertEqual(by_mount['/']['filesystem_view'], 'same')
        self.assertIsNotNone(by_mount['/']['free_bytes'])
        self.assertEqual(by_mount['/tmp']['filesystem_view'], 'other')
        self.assertIsNone(by_mount['/tmp']['free_bytes'])
        self.assertEqual(by_mount['/tmp']['roles'], ['tmpdir'])
        self.assertTrue(any(note.startswith('Free space on /tmp is unknown') for note in report['notes']))
        self.assertNotIn('/tmp', remote.realpath_calls)

    def test_realpath_stops_at_the_sample_budget(self):
        remote = FakeRemote('plain_vm')
        clock = Clock()
        reader = hm._Reader(remote, PID, clock, 15)
        clock.now += 16
        self.assertIsNone(reader.realpath('/var/lib/mysql'))
        self.assertEqual(remote.realpath_calls, [])

    def test_overlong_sql_folder_is_ignored(self):
        self.assertEqual(hm._role_paths({'datadir': '/' + 'a' * 5000}), {})

    def test_unreadable_entries_keep_long_paths_short(self):
        reader = hm._Reader(None, 1, lambda: 0.0, 1.0)
        reader.fail('/' + 'b' * 4000, 'unmapped')
        reader.fail('/' + 'b' * 4000, 'unmapped')
        self.assertEqual(len(reader.unreadable), 1)
        self.assertEqual(len(reader.unreadable[0]['path']), 200)
        self.assertTrue(reader.unreadable[0]['path'].endswith('...'))
