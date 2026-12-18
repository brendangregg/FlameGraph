"""HM3 regressions: os-release symlink fallback, btrfs mount-source mapping,
memory-backed/device-less filesystems, and per-disk capacity under extra mounts.
"""
import os
import unittest

from myflames import host_metrics as hm, host_rules, sftp

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'host')
PID = 1234
PATHS_FEDORA = {'datadir': '/var/lib/mysql/', 'redo': './', 'binlog': '', 'tmpdir': '/tmp', 'port': 3306}
PATHS_RHEL = {'datadir': '/var/lib/mysql/', 'redo': './', 'binlog': '', 'tmpdir': '/tmp', 'port': 3306}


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


class FakeRemote(object):
    def __init__(self, case):
        self.snapshots = [load(case, 's1'), load(case, 's2')]
        self.index = 0
        self.reads, self.listings, self.statvfs_calls, self.realpath_calls = [], [], [], []

    @property
    def current(self):
        return self.snapshots[self.index]

    def advance(self):
        self.index = min(self.index + 1, len(self.snapshots) - 1)

    def read_pseudo(self, path, limit=65536):
        self.reads.append(path)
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
    def __init__(self, start=1766080000.0):
        self.now = start

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def samples(remote, paths=PATHS_FEDORA, interval=10.0):
    first = hm.take_sample(remote, PID, paths, clock=Clock())
    remote.advance()
    second = hm.take_sample(remote, PID, paths, clock=Clock(1766080000.0 + interval))
    return first, second


class TestOsReleaseFallback(unittest.TestCase):
    def test_usr_lib_os_release_exact_path_only_is_allowed(self):
        self.assertIsNotNone(hm._allowed('/usr/lib/os-release'))
        for bad in ('/usr/lib/os-release/', '/usr/lib/os-release/sub',
                    '/usr/lib/../etc/os-release', '/usr/local/lib/os-release'):
            self.assertIsNone(hm._allowed(bad), bad)

    def test_symlink_not_regular_falls_back_without_unreadable_entry(self):
        remote = FakeRemote('fedora_btrfs')
        report = hm.compare(*samples(remote))
        self.assertEqual(report['host']['os'], {
            'id': 'fedora',
            'version_id': '45',
            'pretty_name': 'Fedora Linux 45 (Server Edition)',
        })
        self.assertNotIn('/etc/os-release', [u['path'] for u in report['unreadable']])
        self.assertNotIn('/usr/lib/os-release', [u['path'] for u in report['unreadable']])

    def test_missing_etc_os_release_falls_back_to_usr_lib(self):
        remote = FakeRemote('rhel9_symlink')
        for snap in remote.snapshots:
            snap['errors'].pop('/etc/os-release', None)
            snap['files'].pop('/etc/os-release', None)
        report = hm.compare(*samples(remote, PATHS_RHEL))
        self.assertEqual(report['host']['os'], {
            'id': 'rhel',
            'version_id': '9.5',
            'pretty_name': 'Red Hat Enterprise Linux 9.5 (Plow)',
        })
        self.assertNotIn('/etc/os-release', [u['path'] for u in report['unreadable']])

    def test_etc_os_release_takes_precedence_over_usr_lib(self):
        remote = FakeRemote('fedora_btrfs')
        for snap in remote.snapshots:
            snap['errors'].pop('/etc/os-release', None)
            snap['files']['/etc/os-release'] = 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Custom"\n'
        report = hm.compare(*samples(remote))
        self.assertEqual(report['host']['os']['id'], 'ubuntu')
        self.assertNotIn('/usr/lib/os-release', remote.reads)

    def test_permission_error_does_not_fall_back_and_double_failure_keeps_unreadable(self):
        remote = FakeRemote('fedora_btrfs')
        for snap in remote.snapshots:
            snap['errors']['/etc/os-release'] = 'permission'
        report = hm.compare(*samples(remote))
        self.assertEqual(report['host']['os'], {'id': None, 'version_id': None, 'pretty_name': None})
        self.assertIn({'path': '/etc/os-release', 'reason': 'permission'}, report['unreadable'])
        self.assertNotIn('/usr/lib/os-release', remote.reads)

        # If /usr/lib/os-release is also a symlink (not_regular), never follow arbitrary links.
        remote2 = FakeRemote('fedora_btrfs')
        for snap in remote2.snapshots:
            snap['files'].pop('/usr/lib/os-release', None)
            snap['errors']['/usr/lib/os-release'] = 'not_regular'
        report2 = hm.compare(*samples(remote2))
        self.assertEqual(report2['host']['os'], {'id': None, 'version_id': None, 'pretty_name': None})
        self.assertIn({'path': '/etc/os-release', 'reason': 'not_regular'}, report2['unreadable'])
        self.assertIn({'path': '/usr/lib/os-release', 'reason': 'not_regular'}, report2['unreadable'])

    def test_readiness_also_falls_back_to_usr_lib_os_release(self):
        remote = FakeRemote('fedora_btrfs')
        result = hm.readiness(remote, lambda argv: {'exit_code': 1, 'output': ''})
        self.assertEqual(result['install_command'], 'sudo dnf install bpftrace')
        self.assertNotIn('/etc/os-release', [u['path'] for u in result['unreadable']])

    def test_parse_os_release_comments_quotes_and_empty(self):
        text = ('# comment\n'
                'ID="fedora"\n'
                'VERSION_ID=""\n'
                'PRETTY_NAME="Fedora \\"45\\" Server"\n')
        self.assertEqual(hm.parse_os_release(text), {
            'id': 'fedora',
            'version_id': None,
            'pretty_name': 'Fedora "45" Server',
        })


class TestBtrfsAndMountSourceMapping(unittest.TestCase):
    def test_parse_mountinfo_retains_source(self):
        mounts = hm.parse_mountinfo(
            '57 38 0:32 /var /var rw,relatime shared:157 - btrfs /dev/sda3 rw,compress=zstd:1\n'
            '52 38 0:45 / /tmp rw,nosuid,nodev shared:115 - tmpfs tmpfs rw\n'
        )
        self.assertEqual(mounts[0]['source'], '/dev/sda3')
        self.assertEqual(mounts[1]['source'], 'tmpfs')

    def test_fedora_btrfs_maps_sda3_from_mount_source_with_note(self):
        remote = FakeRemote('fedora_btrfs')
        report = hm.compare(*samples(remote))
        by_mount = dict((d['mount'], d) for d in report['disks'])
        var = by_mount['/var']
        self.assertEqual((var['device'], var['partition'], var['fs_type']), ('sda', 'sda3', 'btrfs'))
        self.assertEqual(var['roles'], ['datadir', 'redo'])
        self.assertGreater(var['reads_per_s'], 0)
        self.assertGreater(var['writes_per_s'], 0)
        self.assertIsNotNone(var['read_await_ms'])
        self.assertIsNotNone(var['write_await_ms'])
        self.assertGreater(var['util_pct'], 0)
        self.assertEqual(var['scheduler'], 'mq-deadline')
        self.assertFalse(var['rotational'])
        self.assertNotIn({'path': '/var', 'reason': 'unmapped'}, report['unreadable'])
        btrfs_notes = [n for n in report['notes'] if '/var' in n and 'mount source' in n]
        self.assertEqual(len(btrfs_notes), 1)
        self.assertIn('spanning several devices', btrfs_notes[0])
        self.assertIn('device named at mount', btrfs_notes[0])

    def test_non_btrfs_source_fallback_and_rejected_source_forms(self):
        remote = FakeRemote('fedora_btrfs')
        for snap in remote.snapshots:
            snap['files']['/proc/diskstats'] += '  254       0 vda 10 0 80 10 20 0 160 20 0 30 30 0 0 0 0 0 0\n'
            snap['files']['/proc/1234/mountinfo'] += (
                '999 438 0:99 / /mnt/custom rw - customfs /dev/vda rw\n'
                '998 438 0:98 / /mnt/byuuid rw - btrfs /dev/disk/by-uuid/1234 rw\n'
                '997 438 0:97 / /mnt/mapper rw - btrfs /dev/mapper/vg-data rw\n'
            )
            snap['files']['/proc/self/mountinfo'] += (
                '999 38 0:99 / /mnt/custom rw - customfs /dev/vda rw\n'
                '998 38 0:98 / /mnt/byuuid rw - btrfs /dev/disk/by-uuid/1234 rw\n'
                '997 38 0:97 / /mnt/mapper rw - btrfs /dev/mapper/vg-data rw\n'
            )
            snap['files']['/sys/block/vda/queue/scheduler'] = '[none]\n'
        first = hm.take_sample(remote, PID, {'datadir': '/mnt/custom', 'redo': '/mnt/byuuid', 'binlog': '/mnt/mapper/'},
                               clock=Clock())
        remote.advance()
        second = hm.take_sample(remote, PID, {'datadir': '/mnt/custom', 'redo': '/mnt/byuuid', 'binlog': '/mnt/mapper/'},
                                clock=Clock(1766080010.0))
        report = hm.compare(first, second)
        by_mount = dict((d['mount'], d) for d in report['disks'])
        self.assertEqual(by_mount['/mnt/custom']['device'], 'vda')
        self.assertTrue(any('/mnt/custom' in n and 'mount source' in n for n in report['notes']))
        self.assertIsNone(by_mount['/mnt/byuuid']['device'])
        self.assertIsNone(by_mount['/mnt/mapper']['device'])
        self.assertIn({'path': '/mnt/byuuid', 'reason': 'unmapped'}, report['unreadable'])
        self.assertIn({'path': '/mnt/mapper', 'reason': 'unmapped'}, report['unreadable'])


class TestMemoryBackedAndDevicelessFilesystems(unittest.TestCase):
    def test_tmpfs_is_not_unmapped_keeps_statvfs_and_null_io(self):
        remote = FakeRemote('fedora_btrfs')
        report = hm.compare(*samples(remote))
        by_mount = dict((d['mount'], d) for d in report['disks'])
        tmp = by_mount['/tmp']
        self.assertIsNone(tmp['device'])
        self.assertIsNone(tmp['partition'])
        self.assertEqual(tmp['fs_type'], 'tmpfs')
        self.assertEqual(tmp['roles'], ['tmpdir'])
        for key in ('reads_per_s', 'writes_per_s', 'read_kib_per_s', 'write_kib_per_s',
                    'read_await_ms', 'write_await_ms', 'util_pct', 'queue_depth', 'in_flight',
                    'scheduler', 'rotational', 'read_ahead_kb', 'write_cache'):
            self.assertIsNone(tmp[key], key)
        self.assertEqual(tmp['total_bytes'], 262144 * 4096)
        self.assertEqual(tmp['free_bytes'], 250000 * 4096)
        self.assertEqual(tmp['free_inodes'], 1048500)
        self.assertEqual(tmp['total_inodes'], 1048576)
        self.assertNotIn({'path': '/tmp', 'reason': 'unmapped'}, report['unreadable'])
        tmp_notes = [n for n in report['notes'] if '/tmp' in n]
        self.assertTrue(any('no block device' in n and 'memory and swap' in n for n in tmp_notes), tmp_notes)

    def test_ramfs_and_other_deviceless_filesystems_not_unmapped(self):
        for fs_type, source in (('ramfs', 'none'), ('hugetlbfs', 'hugetlbfs'),
                                ('nfs4', '10.0.0.1:/export'), ('virtiofs', 'myshare')):
            with self.subTest(fs_type=fs_type):
                remote = FakeRemote('rhel9_symlink')
                for snap in remote.snapshots:
                    snap['files']['/proc/1234/mountinfo'] += (
                        '950 466 0:77 / /mnt/mem rw,relatime - %s %s rw\n' % (fs_type, source)
                    )
                    snap['files']['/proc/self/mountinfo'] += (
                        '950 72 0:77 / /mnt/mem rw,relatime - %s %s rw\n' % (fs_type, source)
                    )
                    snap['vfs']['/mnt/mem'] = dict(bsize=4096, frsize=4096, blocks=1000, bfree=900,
                                                   bavail=900, files=0, ffree=0, favail=0, fsid=0, flag=0, namemax=255)
                paths = {'datadir': '/var/lib/mysql/', 'tmpdir': '/mnt/mem'}
                report = hm.compare(*samples(remote, paths))
                by_mount = dict((d['mount'], d) for d in report['disks'])
                row = by_mount['/mnt/mem']
                self.assertIsNone(row['device'])
                self.assertIsNone(row['util_pct'])
                self.assertEqual(row['total_bytes'], 1000 * 4096)
                self.assertEqual(row['free_bytes'], 900 * 4096)
                self.assertNotIn({'path': '/mnt/mem', 'reason': 'unmapped'}, report['unreadable'])
                self.assertTrue(any('/mnt/mem' in n and 'no block device' in n for n in report['notes']))


class TestFedoraCapacityWithExtraMounts(unittest.TestCase):
    def test_var_and_tmp_keep_capacity_under_systemd_extra_mounts(self):
        remote = FakeRemote('fedora_btrfs')
        report = hm.compare(*samples(remote))
        self.assertEqual(report['mount_namespace'], 'other')
        by_mount = dict((d['mount'], d) for d in report['disks'])
        for mount in ('/var', '/tmp'):
            self.assertEqual(by_mount[mount]['filesystem_view'], 'same', mount)
            self.assertIsNotNone(by_mount[mount]['total_bytes'], mount)
            self.assertIsNotNone(by_mount[mount]['free_bytes'], mount)
        self.assertEqual(remote.statvfs_calls.count('/var'), 2)
        self.assertEqual(remote.statvfs_calls.count('/tmp'), 2)
        family = host_rules.host_family(report)
        diags = dict((d['key'], d) for d in family['diagnostics'])
        self.assertEqual(diags['disk_free_space']['status'], 'ok')
        self.assertEqual(diags['disk_latency']['status'], 'info')
        self.assertEqual(diags['disk_utilization']['status'], 'info')
        for note in report['notes']:
            self.assertNotIn('—', note)


if __name__ == '__main__':
    unittest.main()
