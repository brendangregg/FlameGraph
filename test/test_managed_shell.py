"""Installer trust and confinement gates with synthetic, checksum-pinned archives.

All transports are patched build_opener transports, as in test_app_update:
no sockets, Oracle downloads, gpg, or archive executables are needed.
"""
import contextlib
import copy
from email.message import Message
import hashlib
import io
import json
import ntpath
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import Mock, call as mock_call, patch
import urllib.error
import urllib.request
import zipfile

from myflames import managed_shell as shell

_REAL_CHECK_BINARY = shell._check_binary

# Measured Oracle 9.7.0 archive roots, independent of the installer's checks.
REAL_ARCHIVE_ROOTS = {
    'darwin-arm64': 'mysql-shell-9.7.0-macos15-arm64',
    'darwin-x64': 'mysql-shell-9.7.0-macos15-x86-64bit',
    'linux-x64': 'mysql-shell-9.7.0-linux-glibc2.28-x86-64bit',
    'win32-x64': 'mysql-shell-9.7.0-windows-x86-64bit',
}


class Response(io.BytesIO):
    def __init__(self, body, url, declared=None, remaining=None):
        super().__init__(body)
        self.url, self.length, self.status = url, remaining, 200
        self.headers = Message()
        self.read_count = 0
        if declared is not None:
            self.headers['Content-Length'] = str(declared)

    def geturl(self):
        return self.url

    def read(self, amount=-1):
        self.read_count += 1
        return super(Response, self).read(amount)


def archive_bytes(key, root, extras=(), omit=()):
    """Small representatives of the measured layouts, not full vendor payloads."""
    zipped = key == 'win32-x64'
    # kind, relative name, data/target, optional mode
    entries = [('dir', '', b''), ('dir', 'bin', b''), ('dir', 'lib', b''),
               ('dir', 'lib/mysqlsh', b''), ('dir', 'libexec', b''),
               ('dir', 'libexec/mysqlsh', b''), ('dir', 'share', b''),
               ('dir', 'share/mysqlsh', b'')]
    if zipped:
        entries += [('file', 'LICENSE.txt', b'license'), ('file', 'README.txt', b'readme'),
                    ('file', 'bin/mysqlsh.exe', b'program', 0o755),
                    ('file', 'bin/python313.dll', b'library'),
                    ('file', 'bin/python3.dll', b'library'),
                    ('file', 'bin/mysql-secret-store-windows-credential.exe', b'helper', 0o755),
                    ('dir', 'bin/sasl2', b''), ('dir', 'lib/Python3.13', b''),
                    ('dir', 'lib/mysql', b'')]
    else:
        entries += [('file', 'bin/mysqlsh', b'program', 0o755),
                    ('file', 'bin/mysql-secret-store-login-path', b'helper', 0o755),
                    ('file', 'bin/mysql-secret-store-keychain', b'helper', 0o755),
                    ('file', 'libexec/mysqlsh/mysqlbinlog', b'helper', 0o755),
                    ('file', 'share/mysqlsh/LICENSE', b'license'),
                    ('dir', 'lib/mysqlsh/plugins', b''),
                    ('dir', 'lib/mysqlsh/ossl-modules', b''),
                    ('file', 'lib/mysqlsh/libssl.3.dylib', b'library'),
                    # Forward sibling chains must work in the default fixture,
                    # including when both links precede the regular target.
                    ('sym', 'lib/mysqlsh/libfido2.dylib', 'libfido2.1.dylib'),
                    ('sym', 'lib/mysqlsh/libfido2.1.dylib', 'libfido2.1.15.0.dylib'),
                    ('file', 'lib/mysqlsh/libfido2.1.15.0.dylib', b'library')]
    # Omitting a directory removes its subtree too, so extraction cannot
    # implicitly recreate a supposedly missing required directory.
    entries = [e for e in entries if not any(
        e[1] == name or e[1].startswith(name + '/') for name in omit)] + list(extras)
    stream = io.BytesIO()
    if zipped:
        with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as contents:
            for item in entries:
                kind, name, data = item[:3]
                # '@' is an explicit full archive path for malicious names.
                path = name[1:] if name.startswith('@') else root + ('/' + name if name else '')
                info = zipfile.ZipInfo(path + ('/' if kind == 'dir' else ''))
                info.create_system = 3
                mode = (item[3] if len(item) > 3 else 0o644)
                info.external_attr = ((stat.S_IFDIR if kind == 'dir' else stat.S_IFLNK if kind == 'sym' else stat.S_IFREG) | mode) << 16
                contents.writestr(info, data.encode() if isinstance(data, str) else data)
    else:
        with tarfile.open(fileobj=stream, mode='w:gz') as contents:
            for item in entries:
                kind, name, data = item[:3]
                path = name[1:] if name.startswith('@') else root + ('/' + name if name else '')
                info = tarfile.TarInfo(path)
                info.mode = item[3] if len(item) > 3 else 0o755 if kind == 'dir' else 0o644
                if kind == 'dir':
                    info.type = tarfile.DIRTYPE
                elif kind in ('sym', 'hard'):
                    info.type = tarfile.SYMTYPE if kind == 'sym' else tarfile.LNKTYPE
                    info.linkname = data
                elif kind == 'fifo':
                    info.type = tarfile.FIFOTYPE
                else:
                    info.size = len(data)
                contents.addfile(info, io.BytesIO(data) if kind == 'file' else None)
    return stream.getvalue()


class ArchiveLayoutTests(unittest.TestCase):
    """Exercise the unpatched verifier, extractor and structure gate together."""

    def setUp(self):
        self.lock = shell.load_lock()

    def unpack(self, key, omit=(), extras=()):
        temp = tempfile.TemporaryDirectory(prefix='myflames-shell-layout-')
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        entry = dict(self.lock['archives'][key])
        self.assertEqual(entry['root'], REAL_ARCHIVE_ROOTS[key])
        body = archive_bytes(key, REAL_ARCHIVE_ROOTS[key], extras=extras, omit=omit)
        entry['size'] = len(body)
        entry['sha256'] = hashlib.sha256(body).hexdigest()
        archive = root / 'archive.part'
        archive.write_bytes(body)
        archive.chmod(0o600)
        stage = root / 'stage'
        stage.mkdir(mode=0o700)
        job = shell.InstallJob(key, entry, str(root))
        with shell.open_verified(str(archive), entry, job) as handle:
            shell._extract(handle, str(stage), entry, key, job)
        return stage

    def test_each_measured_platform_layout_passes_structure(self):
        for key in REAL_ARCHIVE_ROOTS:
            with self.subTest(platform=key):
                stage = self.unpack(key)
                binary = 'mysqlsh.exe' if key == 'win32-x64' else 'mysqlsh'
                self.assertEqual(shell._structure(str(stage), key), str(stage / 'bin' / binary))
                top_level = {'bin', 'lib', 'libexec', 'share'}
                if key == 'win32-x64':
                    top_level.update(('LICENSE.txt', 'README.txt'))
                    for relative in ('bin/sasl2', 'lib/Python3.13', 'lib/mysql',
                                     'lib/mysqlsh', 'libexec/mysqlsh', 'share/mysqlsh'):
                        self.assertTrue((stage / relative).is_dir(), relative)
                    self.assertFalse((stage / 'share/mysqlsh/LICENSE.txt').exists())
                    self.assertFalse(any(path.is_symlink() for path in stage.rglob('*')))
                else:
                    self.assertEqual((stage / 'lib/mysqlsh/libfido2.dylib').read_bytes(), b'library')
                    self.assertTrue((stage / 'lib/mysqlsh/libfido2.dylib').is_symlink())
                    self.assertTrue((stage / 'lib/mysqlsh/libfido2.1.dylib').is_symlink())
                    self.assertTrue((stage / 'share/mysqlsh/LICENSE').is_file())
                self.assertEqual({path.name for path in stage.iterdir()}, top_level)

    def test_each_layout_refuses_each_missing_required_item(self):
        for key in REAL_ARCHIVE_ROOTS:
            binary = 'bin/mysqlsh.exe' if key == 'win32-x64' else 'bin/mysqlsh'
            license_file = 'LICENSE.txt' if key == 'win32-x64' else 'share/mysqlsh/LICENSE'
            for missing in ('bin', binary, 'lib/mysqlsh', 'share/mysqlsh', license_file):
                with self.subTest(platform=key, missing=missing):
                    stage = self.unpack(key, omit=(missing,))
                    self.assertFalse((stage / missing).exists())
                    with self.assertRaisesRegex(shell.Refused, 'missing required program files'):
                        shell._structure(str(stage), key)

    def test_windows_license_in_macos_location_does_not_replace_root_license(self):
        stage = self.unpack('win32-x64', omit=('LICENSE.txt',),
                            extras=[('file', 'share/mysqlsh/LICENSE.txt', b'license')])
        with self.assertRaisesRegex(shell.Refused, 'missing required program files'):
            shell._structure(str(stage), 'win32-x64')

    def test_fixtures_preserve_zip_directory_slashes_and_tar_forward_links(self):
        for key, root in REAL_ARCHIVE_ROOTS.items():
            with self.subTest(platform=key):
                body = io.BytesIO(archive_bytes(key, root))
                if key == 'win32-x64':
                    with zipfile.ZipFile(body) as archive:
                        directories = [member for member in archive.infolist() if member.is_dir()]
                        self.assertTrue(directories)
                        self.assertTrue(all(member.filename.endswith('/') for member in directories))
                        self.assertIn(root + '/lib/Python3.13/', archive.namelist())
                        self.assertIn(root + '/LICENSE.txt', archive.namelist())
                else:
                    with tarfile.open(fileobj=body, mode='r:gz') as archive:
                        names = archive.getnames()
                        first = archive.getmember(root + '/lib/mysqlsh/libfido2.dylib')
                        second = archive.getmember(root + '/lib/mysqlsh/' + first.linkname)
                        target = root + '/lib/mysqlsh/' + second.linkname
                        self.assertTrue(first.issym())
                        self.assertTrue(second.issym())
                        self.assertLess(names.index(first.name), names.index(second.name))
                        self.assertLess(names.index(second.name), names.index(target))


class ManagedShellTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='myflames-shell-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.tools = self.root / 'tools'
        self.tools.mkdir(mode=0o700)
        self.directory = self.tools / 'mysqlsh'
        self.base_lock = shell.load_lock()
        self.lock = copy.deepcopy(self.base_lock)
        self.start_patch(patch.dict(os.environ, {'MYFLAMES_TOOLS_DIR': str(self.tools),
            'MYFLAMES_DESKTOP_DATA': '', 'MYFLAMES_BUNDLED_CLIENT_DIR': ''}))
        self.start_patch(patch.object(shell, '_JOB', None))
        self.start_patch(patch.object(shell.connector, 'MYSQLSH_SYSTEM_CONFIG_DIR', str(self.root / 'etc-mysql')))
        self.start_patch(patch.object(shell, 'host_platform', return_value='darwin-arm64'))
        self.start_patch(patch.object(shell, 'load_lock', side_effect=lambda: shell.validate_lock(copy.deepcopy(self.lock))))
        self.start_patch(patch.object(shell.tls, 'https_context', return_value=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)))
        self.network = self.start_patch(patch.object(shell.urllib.request, 'build_opener'))
        self.opener = self.network.return_value
        self.opener.open.side_effect = AssertionError('Unexpected network request')
        self.binary_check = self.start_patch(patch.object(shell, '_check_binary'))
        self.probe = self.start_patch(patch.object(shell, '_probe_version'))
        self.exec = self.start_patch(patch.object(shell.subprocess, 'Popen', side_effect=AssertionError('No executable may run')))
        self.addCleanup(self.join)

    def start_patch(self, patcher):
        value = patcher.start()
        self.addCleanup(patcher.stop)
        return value

    def join(self):
        job = shell._JOB
        if job and job.thread:
            job.thread.join(5)
            self.assertFalse(job.thread.is_alive(), 'Installer worker did not stop')

    def configure(self, key='darwin-arm64', extras=(), omit=(), body=None, declared='exact', remaining=None):
        shell.host_platform.return_value = key
        root = self.lock['archives'][key]['root']
        self.body = archive_bytes(key, root, extras, omit) if body is None else body
        entry = self.lock['archives'][key]
        entry['size'] = len(self.body)
        entry['sha256'] = hashlib.sha256(self.body).hexdigest()
        self.response = Response(self.body, entry['url'], len(self.body) if declared == 'exact' else declared, remaining)
        self.opener.open.side_effect = None
        self.opener.open.return_value = self.response
        return entry

    def finish(self):
        shell.start_install()
        self.join()
        return shell.status()['job']

    def assert_refused(self, body=None):
        try:
            result = self.finish()
            self.assertEqual(result['state'], 'failed', result)
            self.assertTrue(result['error'].endswith('.'))
        except shell.Refused:
            pass  # Pre-network path/lock validation refuses synchronously.
        self.probe.assert_not_called()
        self.exec.assert_not_called()
        self.assertFalse((self.directory / 'installed.json').exists())
        self.assertFalse(any(self.directory.glob('mysqlsh-*')))
        self.assertFalse(any(self.directory.glob('.mysqlsh-*')))
        self.assertFalse((self.directory / shell._INSTALL_LOCK).exists())
        return shell._JOB.snapshot() if shell._JOB else None

    def test_tar_happy_path_and_sibling_symlink(self):
        self.configure(extras=[('sym', 'lib/mysqlsh/libssl.dylib', 'libssl.3.dylib')])
        result = self.finish()
        self.assertEqual(result['state'], 'done', result)
        self.assertEqual(result['received'], result['total'])
        target = Path(shell.installed_bin_dir()).parent
        self.assertEqual((target / 'lib/mysqlsh/libssl.dylib').read_bytes(), b'library')
        self.assertEqual((target / 'bin/mysqlsh').stat().st_mode & 0o777, 0o755)
        self.assertEqual((target / 'share/mysqlsh/LICENSE').stat().st_mode & 0o777, 0o644)
        self.assertEqual((self.directory / 'installed.json').stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads((target / 'myflames-shell.json').read_text())['sha256'], self.lock['archives']['darwin-arm64']['sha256'])
        self.assertFalse(any(self.directory.glob('.mysqlsh-*')))
        self.assertFalse((self.directory / shell._INSTALL_LOCK).exists())
        self.probe.assert_called_once()
        self.exec.assert_not_called()
        self.assertEqual(shell.start_install()['state'], 'done')
        self.assertEqual(self.opener.open.call_count, 1, 'Already installed does not download again')
        handlers = self.network.call_args[0]
        self.assertTrue(any(isinstance(h, shell.tls.WatchedHTTPSHandler) for h in handlers))
        self.assertTrue(any(isinstance(h, shell._ShellRedirectHandler) for h in handlers))
        self.assertEqual(next(h for h in handlers if isinstance(h, urllib.request.ProxyHandler)).proxies, {})

    def test_linux_tar_happy_path_and_sibling_symlink(self):
        self.configure('linux-x64', extras=[('sym', 'lib/mysqlsh/libssl.so', 'libssl.so.3'),
                                            ('file', 'lib/mysqlsh/libssl.so.3', b'linux-ssl')])
        result = self.finish()
        self.assertEqual(result['state'], 'done', result)
        target = Path(shell.installed_bin_dir()).parent
        self.assertEqual((target / 'lib/mysqlsh/libssl.so').read_bytes(), b'linux-ssl')
        self.assertEqual((target / 'bin/mysqlsh').stat().st_mode & 0o777, 0o755)
        self.assertEqual(json.loads((target / 'myflames-shell.json').read_text())['platform'], 'linux-x64')
        self.probe.assert_called_once()
        self.exec.assert_not_called()

    def test_zip_happy_path(self):
        self.configure('win32-x64')
        self.assertEqual(self.finish()['state'], 'done')
        target = Path(shell.installed_bin_dir()).parent
        self.assertEqual((target / 'bin/mysqlsh.exe').read_bytes(), b'program')
        self.assertTrue((target / 'LICENSE.txt').is_file())
        self.assertTrue((target / 'README.txt').is_file())
        self.assertTrue((target / 'lib/Python3.13').is_dir())
        self.assertFalse((target / 'share/mysqlsh/LICENSE.txt').exists())
        self.probe.assert_called_once()
        self.exec.assert_not_called()

    def test_forward_sibling_chain_is_valid_after_every_link_exists(self):
        self.configure()
        self.assertEqual(self.finish()['state'], 'done')
        target = Path(shell.installed_bin_dir()).parent
        self.assertEqual((target / 'lib/mysqlsh/libfido2.dylib').read_bytes(), b'library')

    def test_zip_directory_trailing_slash_strips_exactly_one_separator(self):
        self.configure('win32-x64', extras=[('dir', 'lib/mysqlsh/extra', b''),
                                          ('file', 'lib/mysqlsh/extra/data', b'data')])
        self.assertEqual(self.finish()['state'], 'done')
        with self.assertRaises(shell.Refused):
            shell._member_path(self.lock['archives']['win32-x64']['root'] + '/lib//',
                               self.lock['archives']['win32-x64']['root'], True)

    def test_wrong_hash_before_archive_reader_or_staging(self):
        for key in ('darwin-arm64', 'linux-x64', 'win32-x64'):
            with self.subTest(key=key):
                self.configure(key)
                self.lock['archives'][key]['sha256'] = '0' * 64
                with patch.object(shell.tarfile, 'open') as tar, patch.object(shell.zipfile, 'ZipFile') as zip_reader, patch.object(shell.tempfile, 'mkdtemp') as stage:
                    self.assertIn('SHA-256', self.assert_refused()['error'])
                    tar.assert_not_called()
                    zip_reader.assert_not_called()
                    stage.assert_not_called()

    def test_both_truncated_forms(self):
        for key in ('darwin-arm64', 'linux-x64', 'win32-x64'):
            for declared in ('exact', None):
                with self.subTest(key=key, content_length=declared):
                    entry = self.configure(key, declared=declared)
                    self.response = Response(self.body[:-1], entry['url'], len(self.body) if declared else None,
                                             1 if declared else None)
                    self.opener.open.return_value = self.response
                    self.assertEqual(self.assert_refused()['error'], 'The download ended early.')

    def test_ragged_tls_eof(self):
        self.configure()
        self.response.read = Mock(side_effect=__import__('http.client', fromlist=['IncompleteRead']).IncompleteRead(b'part', 3))
        self.assertEqual(self.assert_refused()['error'], 'The download ended early.')
        self.configure()
        self.response.read = Mock(side_effect=ssl.SSLEOFError())
        self.assertEqual(self.assert_refused()['error'], 'The download ended early.')

    def test_path_traversal_absolute_drive_and_wrong_root(self):
        names = ['@../escape.sh', '../../escape.sh', '@/tmp/abs.sh', '@\\evil.dll',
                 '@C:evil.exe', '@other-root/bin/mysqlsh', 'bin/../evil', 'bin//evil',
                 'bin/CON.txt', 'bin/NUL', 'bin/evil.', 'bin/evil ', 'bin/COM1.log',
                 'bin/evil\x01', 'bin/evil\x7f', 'bin/x:stream', 'bin/./evil']
        for key in ('darwin-arm64', 'linux-x64', 'win32-x64'):
            for name in names:
                with self.subTest(key=key, name=name):
                    self.configure(key, [('file', name, b'evil')])
                    self.assert_refused()
                    self.assertFalse((self.root / 'escape.sh').exists())

    def test_tar_backslashes_and_depth(self):
        for name in ('bin\\evil', '/'.join(['nested'] * 33) + '/evil'):
            with self.subTest(name=name):
                self.configure(extras=[('file', name, b'evil')])
                self.assert_refused()

    def test_tar_link_and_special_file_abuse(self):
        cases = [ [('sym', 'lib/x.dylib', '../../../outside')],
                  [('sym', 'share/mysqlsh/mysqlshrc.js', '/etc/passwd')],
                  [('sym', 'lib/sub', '..'), ('sym', 'lib/sub/out', '../../outside')],
                  [('hard', 'lib/x.dylib', 'lib/mysqlsh/libssl.3.dylib')],
                  [('sym', 'lib/mysqlsh/non-sibling', '../mysqlsh/libssl.3.dylib')],
                  [('sym', 'lib/mysqlsh/first', 'second'), ('sym', 'lib/mysqlsh/second', 'first')],
                  [('sym', 'lib/mysqlsh/dangling', 'missing')],
                  [('sym', 'lib/mysqlsh/nul', '')],
                  [('fifo', 'lib/fifo', b'')] ]
        for key in ('darwin-arm64', 'linux-x64'):
            for extras in cases:
                with self.subTest(key=key, extras=extras):
                    self.configure(key, extras=extras)
                    self.assert_refused()

    def test_zip_symlink(self):
        self.configure('win32-x64', [('sym', 'bin/evil.dll', 'python313.dll')])
        self.assert_refused()

    def test_private_tools_and_mysqlsh_before_network(self):
        for which in (self.tools, self.directory):
            for mode in (0o755, 0o777):
                with self.subTest(folder=which.name, mode=mode):
                    self.configure()
                    which.mkdir(mode=0o700, exist_ok=True)
                    which.chmod(mode)
                    try:
                        report = shell.status()
                        self.assertIsNone(report['installed'])
                        self.assertIn('private to your user account', report['unsupported_reason'])
                        self.assert_refused()
                        self.network.assert_not_called()
                    finally:
                        which.chmod(0o700)

    def test_symlink_tools_and_mysqlsh_before_network(self):
        for which in (self.directory, self.tools):
            with self.subTest(folder=which.name):
                self.configure()
                target = self.root / ('target-' + which.name)
                target.mkdir(mode=0o700)
                if which == self.tools and self.directory.exists():
                    self.directory.rmdir()
                if which.exists():
                    which.rmdir()
                which.symlink_to(target, target_is_directory=True)
                try:
                    report = shell.status()
                    self.assertIsNone(report['installed'])
                    self.assertIn('real private folder, not a link', report['unsupported_reason'])
                    self.assert_refused()
                    self.network.assert_not_called()
                    self.assertEqual(list(target.iterdir()), [])
                finally:
                    which.unlink()
                    which.mkdir(mode=0o700)

    def test_writable_ancestor_before_network(self):
        self.configure()
        self.root.chmod(0o777)
        try:
            self.assert_refused()
            self.network.assert_not_called()
        finally:
            self.root.chmod(0o700)

    def test_foreign_owned_tools_refused_before_transport_is_built(self):
        self.configure()
        original = os.lstat

        def lstat(path, *args, **kwargs):
            info = original(path, *args, **kwargs)
            if str(path) == str(self.tools):
                values = list(info)
                values[4] = os.geteuid() + 1
                return os.stat_result(values)
            return info
        with patch.object(shell.os, 'lstat', side_effect=lstat):
            self.assert_refused()
        self.network.assert_not_called()

    def test_windows_custom_data_guard_before_network(self):
        self.configure('win32-x64')
        with patch.object(shell.sys, 'platform', 'win32'), patch.dict(os.environ, {'MYFLAMES_DESKTOP_DATA': str(self.root)}):
            self.assert_refused()
        self.network.assert_not_called()

    def test_not_enough_disk_before_network(self):
        self.configure()
        with patch.object(shell.shutil, 'disk_usage', return_value=Mock(free=1)):
            self.assertIn('1.3 GB', self.assert_refused()['error'])
        self.network.assert_not_called()

    def test_header_limits_rejected_without_reading_body(self):
        for value in ('+1', 'invalid', -1, '262144001', 0, 99999):
            with self.subTest(content_length=value):
                self.configure(declared=value)
                self.assert_refused()
                self.assertEqual(self.response.read_count, 0)

    def test_duplicate_content_lengths_rejected(self):
        self.configure()
        self.response.headers['Content-Length'] = str(len(self.body))
        self.assert_refused()
        self.assertEqual(self.response.read_count, 0)

    def test_running_size_over_pin_and_over_global_cap(self):
        for cap in (shell.MAX_SHELL_ARCHIVE_BYTES, 10):
            with self.subTest(cap=cap):
                entry = self.configure(declared=None)
                self.opener.open.return_value = Response(self.body + b'excess', entry['url'])
                with patch.object(shell, 'MAX_SHELL_ARCHIVE_BYTES', cap):
                    # For the tiny-cap case keep the lock valid and reach the
                    # transport using a small pinned opaque body.
                    if cap == 10:
                        entry = self.configure(body=b'1234567890', declared=None)
                        for other in self.lock['archives'].values():
                            other['size'] = 10
                        self.opener.open.return_value = Response(b'12345678901', entry['url'])
                    self.assert_refused()

    def test_entry_and_expanded_byte_caps(self):
        for limit, value in (('MAX_EXTRACTED_FILES', 3), ('MAX_EXTRACTED_BYTES', 5)):
            for key in ('darwin-arm64', 'linux-x64', 'win32-x64'):
                with self.subTest(limit=limit, key=key):
                    self.configure(key)
                    with patch.object(shell, limit, value):
                        self.assert_refused()

    def test_header_exact_pin_plus_one_rejected_without_body_read(self):
        self.configure()
        self.response.headers.replace_header('Content-Length', str(len(self.body) + 1))
        self.assert_refused()
        self.assertEqual(self.response.read_count, 0)

    def test_binary_gate_refuses_wrong_architecture_before_probe(self):
        for key in ('darwin-arm64', 'linux-x64', 'win32-x64'):
            with self.subTest(key=key):
                self.configure(key)
                self.binary_check.side_effect = _REAL_CHECK_BINARY
                self.assert_refused()

    def test_safe_sibling_directory_symlink(self):
        self.configure(extras=[('dir', 'lib/mysqlsh/real', b''),
                               ('file', 'lib/mysqlsh/real/data', b'data'),
                               ('sym', 'lib/mysqlsh/alias', 'real')])
        self.assertEqual(self.finish()['state'], 'done')
        target = Path(shell.installed_bin_dir()).parent
        self.assertEqual((target / 'lib/mysqlsh/alias/data').read_bytes(), b'data')

    def test_symlink_archive_descriptor_refused_without_parsing(self):
        self.configure()
        downloaded = self.root / 'archive.part'
        downloaded.write_bytes(self.body)
        downloaded.chmod(0o600)
        link = self.root / 'archive-link.part'
        link.symlink_to(downloaded)
        job = shell.InstallJob('darwin-arm64', self.lock['archives']['darwin-arm64'], str(self.directory))
        with self.assertRaises(shell.Refused):
            with shell.open_verified(str(link), job.entry, job):
                self.fail('A symlink must not be verified')
        self.probe.assert_not_called()
        self.exec.assert_not_called()
        self.assertFalse((self.directory / 'installed.json').exists())
        self.assertFalse(any(self.directory.glob('mysqlsh-*')))

    def test_verified_descriptor_is_used_even_if_path_replaced(self):
        entry = self.configure()
        archive = self.root / 'archive.part'
        archive.write_bytes(self.body)
        archive.chmod(0o600)
        job = shell.InstallJob('darwin-arm64', entry, str(self.directory))
        with shell.open_verified(str(archive), entry, job) as handle:
            archive.unlink()
            archive.write_bytes(b'not the verified archive')
            self.assertEqual(handle.read(), self.body)
        self.exec.assert_not_called()

    def test_cancel_during_verification_leaves_no_artifacts(self):
        self.configure()
        original = shell._extract

        def extract(handle, stage, entry, key, job):
            job.cancel_event.set()
            return original(handle, stage, entry, key, job)
        with patch.object(shell, '_extract', side_effect=extract):
            self.assertEqual(self.finish()['state'], 'cancelled')
        self.assertEqual(list(self.directory.iterdir()), [])
        self.probe.assert_not_called()
        self.exec.assert_not_called()

    def runtime_bundle(self):
        bundle = self.root / 'bundle' / 'bin'
        bundle.mkdir(parents=True)
        header = bytearray(128)
        header[:2] = b'MZ'
        struct.pack_into('<I', header, 60, 64)
        header[64:68] = b'PE\0\0'
        struct.pack_into('<H', header, 68, 0x8664)
        struct.pack_into('<H', header, 88, 0x20b)
        for name in shell.VC_RUNTIME:
            (bundle / name).write_bytes(header)
        manifest = {'schema_version': 'mysql-client-manifest-1.0', 'files': [
            {'path': 'bin/' + name, 'sha256': hashlib.sha256(header).hexdigest()}
            for name in shell.VC_RUNTIME]}
        (bundle.parent / 'manifest.json').write_text(json.dumps(manifest))
        return bundle, header

    def test_windows_runtime_is_copied_only_from_checked_bundle(self):
        self.configure('win32-x64')
        bundle, header = self.runtime_bundle()
        with patch.dict(os.environ, {'MYFLAMES_BUNDLED_CLIENT_DIR': str(bundle)}):
            self.assertEqual(self.finish()['state'], 'done')
        target = Path(shell.installed_bin_dir())
        for name in shell.VC_RUNTIME:
            self.assertEqual((target / name).read_bytes(), header)
        self.exec.assert_not_called()

    def test_windows_runtime_digest_mismatch_fails_without_copy_or_probe(self):
        self.configure('win32-x64')
        bundle, header = self.runtime_bundle()
        (bundle / shell.VC_RUNTIME[-1]).write_bytes(header + b'planted code')
        with patch.dict(os.environ, {'MYFLAMES_BUNDLED_CLIENT_DIR': str(bundle)}), \
                patch.object(shell.shutil, 'copyfileobj') as copy_file:
            result = self.assert_refused()
        self.assertIn('Visual C++ Redistributable', result['error'])
        copy_file.assert_not_called()

    def test_windows_runtime_link_outside_bundle_is_never_copied(self):
        self.configure('win32-x64')
        bundle, header = self.runtime_bundle()
        source = bundle / shell.VC_RUNTIME[0]
        source.unlink()
        outside = self.root / 'outside.dll'
        outside.write_bytes(header)  # Even the pinned digest cannot authorize this path.
        source.symlink_to(outside)
        with patch.dict(os.environ, {'MYFLAMES_BUNDLED_CLIENT_DIR': str(bundle)}):
            self.assertIn('Visual C++ Redistributable', self.assert_refused()['error'])

    def test_untrusted_windows_runtime_fails_before_probe(self):
        self.configure('win32-x64')
        with patch.dict(os.environ, {'MYFLAMES_BUNDLED_CLIENT_DIR': str(self.root / 'missing-bundle')}):
            result = self.assert_refused()
        self.assertIn('Microsoft Visual C++ Redistributable (x64)', result['error'])

    def test_conflicting_duplicate_paths(self):
        self.configure(extras=[('file', 'bin/mysqlsh', b'evil')])
        self.assert_refused()

    def test_case_and_unicode_aliases_refuse_and_remove_stage(self):
        for key, extras in (
                ('darwin-arm64', [('file', 'lib/A', b'a'), ('sym', 'lib/a', 'A')]),
                ('win32-x64', [('file', 'bin/X.dll', b'a'), ('file', 'bin/x.dll', b'b')]),
                ('darwin-arm64', [('file', 'lib/\u00e9', b'a'), ('file', 'lib/e\u0301', b'b')])):
            with self.subTest(key=key, extras=extras):
                self.configure(key, extras=extras)
                self.assert_refused()

    def test_implicit_ancestor_aliases_refuse_and_remove_stage(self):
        for key in ('darwin-arm64', 'linux-x64', 'win32-x64'):
            for first, alias in (('Foo', 'foo'), ('\u00e9', 'e\u0301')):
                for explicit_directory in (False, True):
                    extras = [('file', 'lib/' + first + '/a', b'a')]
                    if explicit_directory:
                        extras.append(('dir', 'lib/' + alias, b''))
                    extras.append(('file', 'lib/' + alias + '/b', b'b'))
                    with self.subTest(key=key, first=first, explicit=explicit_directory):
                        self.configure(key, extras=extras)
                        self.assertIn('conflicting file paths', self.assert_refused()['error'])

    def test_implicit_directory_can_be_declared_later_with_the_same_spelling(self):
        self.configure(extras=[('file', 'lib/Foo/a', b'a'), ('dir', 'lib/Foo', b''),
                               ('file', 'lib/Foo/b', b'b')])
        self.assertEqual(self.finish()['state'], 'done')
        target = Path(shell.installed_bin_dir()).parent
        self.assertEqual((target / 'lib/Foo/a').read_bytes(), b'a')
        self.assertEqual((target / 'lib/Foo/b').read_bytes(), b'b')

    def test_filesystem_eexist_never_merges_files_or_links(self):
        # Simulate filesystem aliases not detected by Unicode/case folding.
        self.configure(extras=[('file', 'lib/twin', b'evil')])
        original = os.open

        def open_file(path, *args, **kwargs):
            if str(path).endswith('/lib/twin'):
                raise FileExistsError('filesystem alias')
            return original(path, *args, **kwargs)
        with patch.object(shell.os, 'open', side_effect=open_file):
            self.assertIn('conflicting', self.assert_refused()['error'])
        self.configure(extras=[('sym', 'lib/mysqlsh/alias', 'libssl.3.dylib')])
        with patch.object(shell.os, 'symlink', side_effect=FileExistsError('filesystem alias')):
            self.assertIn('conflicting', self.assert_refused()['error'])

    def test_missing_structure(self):
        self.configure(omit=('share/mysqlsh/LICENSE',))
        self.assert_refused()

    def test_bad_archive_after_valid_checksum(self):
        self.configure(body=b'this is not a tarball')
        self.assert_refused()

    def test_setuid_and_writable_modes_are_stripped(self):
        self.configure(extras=[('file', 'bin/helper', b'helper', 0o7777)])
        self.assertEqual(self.finish()['state'], 'done')
        target = Path(shell.installed_bin_dir()).parent
        self.assertEqual((target / 'bin/helper').stat().st_mode & 0o7777, 0o755)

    def test_single_flight_and_cancel_download_clean_up(self):
        self.configure()
        entered, release = threading.Event(), threading.Event()
        original = self.response.read

        def read(amount=-1):
            entered.set()
            self.assertTrue(release.wait(3))
            return original(amount)
        self.response.read = read
        first = shell.start_install()
        self.assertTrue(entered.wait(2))
        self.assertEqual(shell.start_install()['id'], first['id'])
        watchdog = shell._JOB.watchdog
        try:
            with patch.object(watchdog, '_expire', wraps=watchdog._expire) as stop:
                shell.cancel(first['id'])
                stop.assert_called_once()
        finally:
            release.set()
        self.join()
        self.assertEqual(shell.status()['job']['state'], 'cancelled')
        self.probe.assert_not_called()
        self.exec.assert_not_called()
        self.assertEqual(list(self.directory.iterdir()), [])
        with shell._acquire_install_lock(str(self.directory)):
            pass  # Cancellation released the kernel lock after cleanup.

    def test_lock_is_held_through_publish_and_released_after_failure(self):
        self.configure()
        original = shell._publish
        entered, release = threading.Event(), threading.Event()

        def publish(stage, job):
            entered.set()
            if not release.wait(3):
                raise AssertionError('Test did not release publish')
            return original(stage, job)
        with patch.object(shell, '_publish', side_effect=publish):
            shell.start_install()
            try:
                self.assertTrue(entered.wait(2))
                with self.assertRaisesRegex(shell.Refused, 'already running'):
                    shell._acquire_install_lock(str(self.directory))
            finally:
                release.set()
                self.join()
        self.assertEqual(shell._JOB.state, 'done')
        self.assertFalse((self.directory / shell._INSTALL_LOCK).exists())
        with shell._acquire_install_lock(str(self.directory)):
            pass
        self.configure(body=b'bad archive')
        self.assertEqual(self.finish()['state'], 'failed')
        self.assertFalse((self.directory / shell._INSTALL_LOCK).exists())
        with shell._acquire_install_lock(str(self.directory)):
            pass

    def test_thread_start_failure_releases_install_lock(self):
        self.configure()
        with patch.object(shell.threading.Thread, 'start', side_effect=RuntimeError('thread unavailable')):
            with self.assertRaisesRegex(RuntimeError, 'thread unavailable'):
                shell.start_install()
        self.assertIsNone(shell._JOB)
        self.assertFalse((self.directory / shell._INSTALL_LOCK).exists())
        with shell._acquire_install_lock(str(self.directory)):
            pass
        self.network.assert_not_called()

    def test_cancel_requires_exact_active_job_id_and_stale_id_cannot_stop_new_job(self):
        entry = self.configure()
        older = shell.InstallJob('darwin-arm64', dict(entry, version=self.lock['version']), str(self.directory))
        newer = shell.InstallJob('darwin-arm64', older.entry, str(self.directory))
        shell._JOB = newer
        for bad_id in (None, '', older.id, 123):
            with self.subTest(job_id=bad_id), self.assertRaises(shell.Refused):
                shell.cancel(bad_id)
            self.assertFalse(newer.cancel_event.is_set())
        shell.cancel(newer.id)
        self.assertTrue(newer.cancel_event.is_set())

    def test_cancel_without_a_job_refuses_plainly(self):
        with self.assertRaisesRegex(shell.Refused, '^No MySQL Shell download is running\\.$'):
            shell.cancel('a' * 32)

    def test_snapshot_cleaning_only_while_failed_or_cancelled_worker_is_alive(self):
        entry = dict(self.configure(), version=self.lock['version'])
        job = shell.InstallJob('darwin-arm64', entry, str(self.directory))
        release = threading.Event()
        job.thread = threading.Thread(target=release.wait, args=(5,))
        job.thread.start()
        try:
            for state in shell._ACTIVE + ('done', 'failed', 'cancelled'):
                with self.subTest(state=state):
                    job.update(state=state)
                    self.assertIs(job.snapshot()['cleaning'], state in ('failed', 'cancelled'))
        finally:
            release.set()
            job.thread.join(2)
        self.assertFalse(job.thread.is_alive())
        for state in ('failed', 'cancelled'):
            job.update(state=state)
            self.assertIs(job.snapshot()['cleaning'], False)
        job.thread = None
        self.assertIs(job.snapshot()['cleaning'], False)

    def test_start_reuses_cleaning_snapshot_then_starts_a_new_job(self):
        for state in ('failed', 'cancelled'):
            with self.subTest(state=state):
                entry = dict(self.configure(), version=self.lock['version'])
                job = shell.InstallJob('darwin-arm64', entry, str(self.directory))
                job.update(state=state, finished=time.monotonic())
                release = threading.Event()
                job.thread = threading.Thread(target=release.wait, args=(5,))
                shell._JOB = job
                job.thread.start()
                try:
                    before = job.snapshot()
                    self.assertTrue(before['cleaning'])
                    with patch.object(shell, '_acquire_install_lock', side_effect=AssertionError('New install')):
                        self.assertEqual(shell.start_install(), before)
                    self.assertIs(shell._JOB, job)
                finally:
                    release.set()
                    job.thread.join(2)
                self.assertFalse(job.snapshot()['cleaning'])
                self.assertNotEqual(shell.start_install()['id'], job.id)
                self.join()
                self.assertEqual(shell._JOB.state, 'done')

    def test_shutdown_cancels_worker_without_holding_the_job_lock(self):
        entry = dict(self.configure(), version=self.lock['version'])
        job = shell.InstallJob('darwin-arm64', entry, str(self.directory))
        shell._JOB = job

        def worker():
            job.cancel_event.wait(3)
            job.update(state='cancelled', finished=time.monotonic())

        job.thread = threading.Thread(target=worker)
        job.thread.start()
        try:
            shell.shutdown(timeout=1)
            self.assertTrue(job.cancel_event.is_set())
            self.assertFalse(job.thread.is_alive())
            self.assertEqual(job.state, 'cancelled')
            self.assertFalse(job.snapshot()['cleaning'])
        finally:
            job.cancel_event.set()
            self.join()
        self.network.assert_not_called()

    def test_shutdown_expires_the_watchdog_so_a_blocked_socket_read_ends(self):
        entry = dict(self.configure(), version=self.lock['version'])
        job = shell.InstallJob('darwin-arm64', entry, str(self.directory))
        shell._JOB = job
        watchdog = shell.tls.Watchdog(time.monotonic() + 600)
        self.addCleanup(watchdog.stop)
        job.update(watchdog=watchdog)
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        registered, ended = threading.Event(), threading.Event()

        def worker():
            watchdog.watch(left)
            registered.set()
            try:
                left.recv(1)  # Ends only when the watchdog shuts the socket.
            except OSError:
                pass
            job.update(state='cancelled', finished=time.monotonic())
            ended.set()

        job.thread = threading.Thread(target=worker)
        job.thread.start()
        try:
            self.assertTrue(registered.wait(2))
            started = time.monotonic()
            shell.shutdown(timeout=1)
            self.assertLess(time.monotonic() - started, 1)
            self.assertTrue(ended.is_set())
            self.assertFalse(job.thread.is_alive())
            self.assertTrue(watchdog.expired)
        finally:
            job.cancel_event.set()
            self.join()
        self.network.assert_not_called()

    def test_shutdown_wait_is_bounded_even_if_worker_cannot_finish(self):
        entry = dict(self.configure(), version=self.lock['version'])
        job = shell.InstallJob('darwin-arm64', entry, str(self.directory))
        release = threading.Event()
        job.thread = threading.Thread(target=release.wait, args=(5,))
        shell._JOB = job
        job.thread.start()
        try:
            started = time.monotonic()
            shell.shutdown(timeout=0.03)
            self.assertLess(time.monotonic() - started, 0.5)
            self.assertTrue(job.cancel_event.is_set())
            self.assertTrue(job.thread.is_alive())
        finally:
            release.set()
            self.join()

    def test_shutdown_without_a_job_is_harmless(self):
        shell.shutdown(timeout=0)
        self.assertIsNone(shell._JOB)

    def test_next_install_cleans_stage_and_retire_left_after_shutdown(self):
        entry = dict(self.configure(), version=self.lock['version'])
        self.directory.mkdir(mode=0o700)
        stale = [self.directory / '.mysqlsh-stage-interrupted',
                 self.directory / ('.retire-' + 'd' * 32)]
        for path in stale:
            path.mkdir(mode=0o700)
            (path / 'partial').write_bytes(b'interrupted installation')
        job = shell.InstallJob('darwin-arm64', entry, str(self.directory))

        def worker():
            job.cancel_event.wait(3)
            job.update(state='cancelled', finished=time.monotonic())

        job.thread = threading.Thread(target=worker)
        shell._JOB = job
        job.thread.start()
        try:
            shell.shutdown(timeout=1)
            self.assertFalse(job.thread.is_alive())
            self.assertTrue(all(path.exists() for path in stale))
        finally:
            job.cancel_event.set()
            self.join()
        self.assertEqual(self.finish()['state'], 'done')
        self.assertTrue(all(not path.exists() for path in stale))

    @unittest.skipIf(os.name == 'nt', 'Synthetic macOS installation uses mysqlsh without .exe')
    def test_discovery_never_lists_stage_retire_or_tampered_pointer(self):
        from myflames import client_tools
        self.configure()
        self.assertEqual(self.finish()['state'], 'done')
        target = Path(shell.installed_bin_dir()).parent
        for name in ('.mysqlsh-stage-unpublished', '.retire-' + 'c' * 32):
            # Even a complete tree with its own matching manifest is unpublished.
            shell.shutil.copytree(str(target), str(self.directory / name), symlinks=True)
        pointer = self.directory / 'installed.json'
        original = pointer.read_bytes()
        with patch.object(client_tools, 'probe', return_value={
                'available': True, 'version': 'mysqlsh 9.7.0', 'version_tuple': [9, 7, 0],
                'engine': 'mysql'}) as probe:
            found = client_tools.discover(path='', common_dirs=(), bundled=False)
            self.assertEqual([s['path'] for s in found['shells']], [str(target / 'bin/mysqlsh')])
            self.assertEqual(found['shells'][0]['origin_label'], 'Downloaded by myflames')
            for value in (None, dict(json.loads(original), sha256='0' * 64),
                          dict(json.loads(original), folder='.mysqlsh-stage-unpublished'),
                          dict(json.loads(original), folder='.retire-' + 'c' * 32)):
                with self.subTest(pointer=value):
                    if value is None:
                        pointer.unlink()
                    else:
                        pointer.write_text(json.dumps(value))
                    probe.reset_mock()
                    found = client_tools.discover(path='', common_dirs=(), bundled=False)
                    self.assertEqual(found['shells'], [])
                    probe.assert_not_called()

    def test_deadline_closes_transport_and_cleans(self):
        self.configure()
        with patch.object(shell, 'DOWNLOAD_DEADLINE', -1):
            self.assertIn('too long', self.assert_refused()['error'])
        self.opener.open.assert_not_called()

    def test_no_server_or_exception_text_in_error(self):
        self.configure()
        self.opener.open.side_effect = urllib.error.URLError('SECRET raw server error')
        result = self.assert_refused()
        self.assertNotIn('SECRET', result['error'])

    def test_status_is_read_only(self):
        with patch.object(shell.os, 'mkdir', side_effect=AssertionError('Status must not mkdir')):
            self.assertIsNone(shell.status()['installed'])
        self.network.assert_not_called()
        self.probe.assert_not_called()
        self.exec.assert_not_called()

    def test_invalid_pointer_or_record_never_probed_or_preferred(self):
        self.configure()
        self.assertEqual(self.finish()['state'], 'done')
        target = Path(shell.installed_bin_dir()).parent
        pointer_path = self.directory / 'installed.json'
        record_path = target / 'myflames-shell.json'
        pointer = pointer_path.read_bytes()
        record = record_path.read_bytes()
        self.probe.reset_mock()
        self.network.reset_mock()
        for invalid in ('escape', 'wrong_hash', 'missing_record', 'outside_folder', 'untrusted_code'):
            with self.subTest(invalid=invalid):
                pointer_path.write_bytes(pointer)
                record_path.write_bytes(record)
                outside = self.root / 'outside-install'
                if invalid == 'escape':
                    value = json.loads(pointer)
                    value['folder'] = '../../tmp/x'
                    pointer_path.write_text(json.dumps(value))
                elif invalid == 'wrong_hash':
                    value = json.loads(record)
                    value['sha256'] = '0' * 64
                    record_path.write_text(json.dumps(value))
                elif invalid == 'missing_record':
                    record_path.unlink()
                elif invalid == 'outside_folder':
                    target.rename(outside)
                    target.symlink_to(outside, target_is_directory=True)
                else:
                    (target / 'lib/mysqlsh/libssl.3.dylib').chmod(0o777)
                try:
                    self.assertIsNone(shell.installed_bin_dir())
                    self.assertIsNone(shell.status()['installed'])
                    self.probe.assert_not_called()
                    self.network.assert_not_called()
                    self.exec.assert_not_called()
                finally:
                    if invalid == 'outside_folder':
                        target.unlink()
                        outside.rename(target)
                    (target / 'lib/mysqlsh/libssl.3.dylib').chmod(0o644)

    def test_lock_bump_does_not_report_old_install_as_done(self):
        self.configure()
        self.assertEqual(self.finish()['state'], 'done')
        self.configure(extras=[('file', 'newfile', b'new version')])
        self.assertIsNone(shell.installed_bin_dir())
        self.assertEqual(self.finish()['state'], 'done')
        self.assertEqual(self.opener.open.call_count, 2)

    def test_status_polling_caches_walk_but_install_idempotency_checks_fresh(self):
        self.configure()
        self.assertEqual(self.finish()['state'], 'done')
        with patch.object(shell.connector, '_check_shell_tree_trust',
                          wraps=shell.connector._check_shell_tree_trust) as walk:
            shell.status()
            shell.status()
            self.assertEqual(walk.call_count, 0, 'finish already populated the status cache')
            self.assertEqual(shell.start_install()['state'], 'done')
            self.assertEqual(walk.call_count, 1, 'Already installed requires a fresh trust walk')
        self.assertFalse((self.directory / shell._INSTALL_LOCK).exists())

    @unittest.skipIf(os.name == 'nt', 'Synthetic macOS installation uses mysqlsh without .exe')
    def test_cached_inventory_reads_walk_the_install_once_and_launch_rechecks(self):
        from myflames import client_tools
        self.configure()
        self.assertEqual(self.finish()['state'], 'done')
        binary = str(Path(shell.installed_bin_dir()) / 'mysqlsh')
        with shell.connector._SHELL_TRUST_LOCK:
            shell.connector._SHELL_TRUST_CACHE.clear()
        with patch.object(shell.connector, '_check_shell_tree_trust',
                          wraps=shell.connector._check_shell_tree_trust) as walk, \
                patch.object(client_tools, 'probe', return_value={
                    'available': True, 'version': 'mysqlsh 9.7.0', 'version_tuple': [9, 7, 0],
                    'engine': 'mysql'}):
            for unused in range(2):
                found = client_tools.discover(path='', common_dirs=(), bundled=False,
                                              cache_shell_trust=True)
                self.assertEqual([s['path'] for s in found['shells']], [binary])
            self.assertEqual(walk.call_count, 1, 'Cached inventory reads share one trust walk')
            refresh = client_tools.discover(path='', common_dirs=(), bundled=False,
                                            cache_shell_trust=True, refresh=True)
            self.assertEqual([s['path'] for s in refresh['shells']], [binary])
            self.assertGreater(walk.call_count, 1, 'Refresh walks the tree afresh')
        # A version-probe launch always checks the whole tree without the cache.
        with patch.object(shell.connector, '_check_shell_tree_trust',
                          wraps=shell.connector._check_shell_tree_trust) as walk, \
                patch.object(client_tools.subprocess, 'run') as run:
            run.return_value = Mock(stdout=b'mysqlsh 9.7.0\n', returncode=0)
            self.assertTrue(client_tools.probe('mysqlsh', binary)['available'])
            self.assertEqual(walk.call_count, 1)
            self.assertEqual(run.call_count, 1)

    def test_stale_files_and_links_cleaned_only_inside_private_folder(self):
        self.configure()
        self.directory.mkdir(mode=0o700)
        sentinel = self.root / 'keep'
        sentinel.write_bytes(b'original')
        (self.directory / '.mysqlsh-download-abcdefgh.part').symlink_to(sentinel)
        stage = self.directory / '.mysqlsh-stage-abcdefgh'
        stage.mkdir(mode=0o700)
        (stage / 'link').symlink_to(self.root)
        probe = self.directory / '.mysqlsh-probe-abcdefgh'
        probe.mkdir(mode=0o700)
        (probe / 'link').symlink_to(self.root)
        retired = self.directory / ('.retire-' + 'a' * 32)
        retired.mkdir(mode=0o700)
        (retired / 'old-library').write_bytes(b'old')
        (retired / 'link').symlink_to(self.root)
        retired_link = self.directory / ('.retire-' + 'b' * 32)
        retired_link.symlink_to(self.root, target_is_directory=True)
        probe_link = self.directory / '.mysqlsh-probe-link'
        probe_link.symlink_to(self.root, target_is_directory=True)
        (self.directory / 'notes.txt').write_text('mine')
        self.assertEqual(self.finish()['state'], 'done')
        self.assertEqual(sentinel.read_bytes(), b'original')
        self.assertEqual((self.directory / 'notes.txt').read_text(), 'mine')
        self.assertFalse(stage.exists())
        for stale in (probe, retired, retired_link, probe_link):
            self.assertFalse(os.path.lexists(str(stale)))

    def test_previous_install_intact_on_bad_download(self):
        self.configure()
        self.assertEqual(self.finish()['state'], 'done')
        bin_dir = Path(shell.installed_bin_dir())
        pointer = (self.directory / 'installed.json').read_bytes()
        self.configure(extras=[('file', 'newfile', b'upgrade')])
        self.lock['archives']['darwin-arm64']['sha256'] = '0' * 64
        self.probe.reset_mock()
        self.assertEqual(self.finish()['state'], 'failed')
        self.assertEqual((self.directory / 'installed.json').read_bytes(), pointer)
        self.assertEqual((bin_dir / 'mysqlsh').read_bytes(), b'program')
        self.probe.assert_not_called()
        self.exec.assert_not_called()

    def test_failed_pointer_publish_rolls_back_same_version(self):
        self.configure()
        self.assertEqual(self.finish()['state'], 'done')
        pointer = (self.directory / 'installed.json').read_bytes()
        target = Path(shell.installed_bin_dir()).parent
        self.configure(extras=[('file', 'newfile', b'new')])
        original = shell.os.replace

        def replace(source, dest):
            if str(dest).endswith('installed.json'):
                raise OSError('secret filesystem detail')
            return original(source, dest)
        with patch.object(shell.os, 'replace', side_effect=replace):
            self.assertEqual(self.finish()['state'], 'failed')
        self.assertEqual((self.directory / 'installed.json').read_bytes(), pointer)
        self.assertEqual((target / 'bin/mysqlsh').read_bytes(), b'program')
        self.assertFalse((target / 'newfile').exists())
        self.assertFalse(any(self.directory.glob('.retire-*')))
        self.assertFalse(any(self.directory.glob('.mysqlsh-*')))
        self.exec.assert_not_called()

    def test_redirects_refused_without_reading_body(self):
        for location in ('http://cdn.mysql.com/Downloads/MySQL-Shell/mysql-shell-evil.tar.gz',
                         'https://evil.example/mysql-shell-evil.tar.gz',
                         'https://cdn.mysql.com:443/Downloads/MySQL-Shell/mysql-shell-evil.tar.gz',
                         'https://cdn.mysql.com/Downloads/MySQL-Shell/../mysql-shell-evil.tar.gz',
                         'https://cdn.mysql.com/Downloads/MySQL-Shell/mysql-shell-%2e%2e.tar.gz',
                         'https://cdn.mysql.com/Downloads/MySQL-Shell/child/../mysql-shell-evil.tar.gz',
                         './mysql-shell-evil.tar.gz'):
            with self.subTest(location=location):
                entry = self.configure()
                body = Response(b'', entry['url'])
                body.read = Mock(side_effect=AssertionError('Redirect body must not be read'))
                headers = Message()
                headers['location'] = location
                handler = shell._ShellRedirectHandler()
                handler.parent = Mock()

                def redirect(request, timeout):
                    request.timeout = timeout
                    return handler.http_error_302(request, body, 302, 'moved', headers)
                self.opener.open.side_effect = redirect
                self.assert_refused()
                body.read.assert_not_called()
                self.assertTrue(body.closed)
                handler.parent.open.assert_not_called()

    def test_allowed_redirect_closes_body_and_preserves_timeout(self):
        entry = self.configure()
        response = Response(b'', entry['url'])
        handler = shell._ShellRedirectHandler()
        handler.parent = Mock()
        request = urllib.request.Request(entry['url'])
        request.timeout = 15
        headers = Message()
        headers['location'] = entry['url'] + '.mirror'
        handler.http_error_302(request, response, 302, 'moved', headers)
        self.assertTrue(response.closed)
        self.assertEqual(response.read_count, 0)
        self.assertEqual(handler.parent.open.call_args[1]['timeout'], 15)

    def test_extract_and_publish_give_tree_os_calls_the_extended_path(self):
        # Fails if any OS call inside a stage, installed or retired tree skips
        # connector.extended_path (a Store copy's paths pass 260 characters).
        mark, spelling = marked_spelling()
        calls = []
        self.configure('win32-x64', extras=[('dir', 'lib/Python3.13/Lib', b''),
                                            ('file', 'lib/Python3.13/Lib/deep.py', b'deep')])
        with patch.object(shell.connector, 'extended_path', side_effect=spelling), \
                record_os_paths(calls, 'open', 'mkdir', 'chmod', 'lstat', 'stat', 'replace', 'listdir', 'unlink'):
            self.assertEqual(self.finish()['state'], 'done')
            # A new pin retires the first tree, then removes it.
            self.configure('win32-x64', extras=[('file', 'newfile', b'new')])
            self.assertEqual(self.finish()['state'], 'done')
        inside_stage = [(name, path) for name, path in calls if re.search(r'\.mysqlsh-stage-[^/\\]+[/\\]', path)]
        self.assertTrue({'open', 'mkdir', 'chmod', 'lstat'} <= {name for name, path in inside_stage}, inside_stage)
        opened = [path for name, path in inside_stage if name == 'open']
        self.assertTrue(any(path.endswith('deep.py') for path in opened), opened)
        self.assertTrue(any(path.endswith('myflames-shell.json') for path in opened), opened)
        self.assertEqual([call for call in inside_stage if not call[1].startswith(mark)], [])
        trees = [(name, path) for name, path in calls if name in ('replace', 'rmtree') and re.search(
            r'(?:\.mysqlsh-stage-[^/\\]+|\.retire-[0-9a-f]{32}|mysqlsh-[0-9.]+-win32-x64)$', path)]
        self.assertTrue(any('.retire-' in path for name, path in trees if name == 'rmtree'), trees)
        self.assertTrue(any('.mysqlsh-stage-' in path for name, path in trees if name == 'replace'), trees)
        self.assertEqual([call for call in trees if not call[1].startswith(mark)], [])
        listings = [path for name, path in calls if name == 'listdir']
        self.assertTrue(listings and all(path.startswith(mark) for path in listings), listings)
        removed = [path for name, path in calls if name == 'unlink' and '.mysqlsh-download-' in path]
        self.assertTrue(removed and all(path.startswith(mark) for path in removed), removed)
        target = Path(shell.installed_bin_dir()).parent
        self.assertEqual((target / 'newfile').read_bytes(), b'new')
        self.assertFalse(any(self.directory.glob('.retire-*')))
        self.assertFalse(any(self.directory.glob('.mysqlsh-*')))


class WindowsToolsDirectoryTests(unittest.TestCase):
    """Exercise Windows folder policy without a Windows filesystem or sockets."""
    def setUp(self):
        self.directory = r'C:\Users\tester\AppData\Local\myflames\tools'
        self.windows = Mock(wraps=os)
        self.windows.name = 'nt'
        self.windows.path = Mock(wraps=ntpath)
        self.windows.path.realpath.side_effect = ntpath.normpath
        self.windows.path.lexists.return_value = True
        self.windows.environ = {'MYFLAMES_TOOLS_DIR': self.directory,
                                'USERPROFILE': r'C:\Users\tester'}
        self.info = os.stat_result((stat.S_IFDIR | 0o700, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        self.windows.lstat.return_value = self.info

    def test_windows_plain_directory_does_not_use_executable_name_trust_check(self):
        with patch.object(shell, 'os', self.windows), patch.object(shell.sys, 'platform', 'win32'), \
                patch.object(shell.connector, '_check_client_trust', side_effect=AssertionError('Not an executable')):
            self.assertEqual(shell._directories(), ntpath.join(self.directory, 'mysqlsh'))

    def test_junctioned_environment_root_does_not_veto_clean_user_profile(self):
        bad_root = r'C:\JunctionLocalAppData'
        self.windows.environ['LOCALAPPDATA'] = bad_root
        reparse = type('Reparse', (), {'st_mode': stat.S_IFDIR | 0o700,
                                      'st_file_attributes': 0x400})()
        for failure in (reparse, PermissionError('unreadable environment root')):
            def lstat(path):
                if ntpath.normcase(path) == ntpath.normcase(bad_root):
                    if isinstance(failure, OSError):
                        raise failure
                    return failure
                return self.info
            self.windows.lstat.side_effect = lstat
            self.windows.path.realpath.reset_mock()
            with self.subTest(failure=failure), patch.object(shell, 'os', self.windows), \
                    patch.object(shell.sys, 'platform', 'win32'):
                self.assertEqual(shell._directories(), ntpath.join(self.directory, 'mysqlsh'))
            self.assertNotIn(bad_root, [call[0][0] for call in self.windows.path.realpath.call_args_list])

    def test_windows_location_links_and_custom_data_refuse_before_network(self):
        reparse = type('Reparse', (), {'st_mode': stat.S_IFDIR | 0o700,
                                      'st_file_attributes': 0x400})()
        for cause in ('outside', 'unc', 'junction', 'symlink', 'custom_data'):
            self.windows.environ = {'MYFLAMES_TOOLS_DIR': self.directory,
                                    'USERPROFILE': r'C:\Users\tester'}
            self.windows.lstat.return_value = self.info
            if cause == 'outside':
                self.windows.environ['MYFLAMES_TOOLS_DIR'] = r'D:\outside\tools'
            elif cause == 'unc':
                self.windows.environ['MYFLAMES_TOOLS_DIR'] = r'\\server\share\tools'
            elif cause == 'junction':
                self.windows.lstat.return_value = reparse
            elif cause == 'symlink':
                self.windows.lstat.return_value = os.stat_result((stat.S_IFLNK | 0o700, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            else:
                self.windows.environ['MYFLAMES_DESKTOP_DATA'] = r'C:\custom'
            with self.subTest(cause=cause), patch.object(shell, 'os', self.windows), \
                    patch.object(shell.sys, 'platform', 'win32'), patch.object(shell, 'host_platform', return_value='win32-x64'), \
                    patch.object(shell, '_JOB', None), patch.object(shell.urllib.request, 'build_opener') as network:
                with self.assertRaises(shell.Refused):
                    shell.start_install()
                network.assert_not_called()


class InstallLockTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='myflames-shell-lock-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.tools = self.root / 'tools'
        self.tools.mkdir(mode=0o700)
        self.directory = self.tools / 'mysqlsh'
        self.directory.mkdir(mode=0o700)
        environment = patch.dict(os.environ, {'MYFLAMES_TOOLS_DIR': str(self.tools),
            'MYFLAMES_DESKTOP_DATA': '', 'MYFLAMES_BUNDLED_CLIENT_DIR': ''})
        environment.start()
        self.addCleanup(environment.stop)

    def test_other_backend_cannot_clean_live_entries_and_crash_releases_lock(self):
        # A real separate process owns both the lock and its partial artifacts.
        # It exits without closing its handle to exercise kernel stale recovery.
        script = (
            'import os, pathlib, sys\n'
            'from myflames import managed_shell as shell\n'
            'directory = pathlib.Path(sys.argv[1])\n'
            'handle = shell._acquire_install_lock(str(directory))\n'
            '(directory / ".mysqlsh-download-live.part").write_bytes(b"live")\n'
            '(directory / ".mysqlsh-stage-live").mkdir()\n'
            '(directory / ".ready").write_text("ready")\n'
            'sys.stdin.read(1)\n'
            'os._exit(0)\n')
        process = subprocess.Popen([sys.executable, '-c', script, str(self.directory)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        try:
            deadline = time.monotonic() + 5
            while not (self.directory / '.ready').exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.025)
            self.assertTrue((self.directory / '.ready').exists(), 'Lock holder did not become ready')
            with patch.object(shell, '_JOB', None), patch.object(shell, 'host_platform', return_value='darwin-arm64'), \
                    patch.object(shell.urllib.request, 'build_opener') as network, \
                    patch.object(shell, '_clean_stale', wraps=shell._clean_stale) as clean:
                with self.assertRaisesRegex(shell.Refused, 'already running in another myflames process'):
                    shell.start_install()
                network.assert_not_called()
                clean.assert_not_called()
                self.assertIsNone(shell._JOB)
            self.assertEqual((self.directory / '.mysqlsh-download-live.part').read_bytes(), b'live')
            self.assertTrue((self.directory / '.mysqlsh-stage-live').is_dir())
            self.assertEqual((self.directory / shell._INSTALL_LOCK).read_text(), '%d\n' % process.pid)
        finally:
            try:
                stdout, stderr = process.communicate('x', timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                stdout, stderr = process.communicate()
        self.assertEqual(process.returncode, 0, stderr)
        with patch.object(shell, '_JOB', None), patch.object(shell, 'host_platform', return_value='darwin-arm64'), \
                patch.object(shell, '_download', side_effect=shell.Refused('Test stops before network.')):
            shell.start_install()
            shell._JOB.thread.join(5)
            self.assertFalse(shell._JOB.thread.is_alive())
            self.assertEqual(shell._JOB.state, 'failed')
        self.assertFalse((self.directory / '.mysqlsh-download-live.part').exists())
        self.assertFalse((self.directory / '.mysqlsh-stage-live').exists())
        self.assertFalse((self.directory / shell._INSTALL_LOCK).exists())
        with shell._acquire_install_lock(str(self.directory)) as handle:
            inode = os.fstat(handle.fileno()).st_ino
            self.assertEqual((self.directory / shell._INSTALL_LOCK).read_text(), '%d\n' % os.getpid())
        self.assertEqual((self.directory / shell._INSTALL_LOCK).stat().st_ino, inode)

    @unittest.skipIf(os.name == 'nt', 'POSIX unlink and flock race')
    def test_waiter_retries_if_previous_owner_removed_open_lock(self):
        import fcntl
        path = self.directory / shell._INSTALL_LOCK
        flock = fcntl.flock
        old_descriptors = []

        def remove_before_recheck(descriptor, operation):
            flock(descriptor, operation)
            if not old_descriptors:
                old_descriptors.append(descriptor)
                path.unlink()  # Previous owner finished after this open.

        with patch.object(fcntl, 'flock', side_effect=remove_before_recheck):
            with shell._acquire_install_lock(str(self.directory)) as handle:
                self.assertEqual(fcntl.flock.call_count, 2)
                self.assertTrue(os.path.samestat(os.fstat(handle.fileno()), path.stat()))

    @unittest.skipIf(os.name == 'nt', 'POSIX unlink and flock race')
    def test_waiter_cannot_install_with_unlinked_lock_while_successor_owns_path(self):
        import fcntl
        path = self.directory / shell._INSTALL_LOCK
        flock = fcntl.flock
        successor = []
        replaced = False

        def replace_before_recheck(descriptor, operation):
            nonlocal replaced
            flock(descriptor, operation)
            if not replaced:
                replaced = True
                path.unlink()
                successor.append(shell._acquire_install_lock(str(self.directory)))

        try:
            with patch.object(fcntl, 'flock', side_effect=replace_before_recheck):
                with self.assertRaisesRegex(shell.Refused, 'already running'):
                    shell._acquire_install_lock(str(self.directory))
            self.assertEqual(path.read_text(), '%d\n' % os.getpid())
            with self.assertRaisesRegex(shell.Refused, 'already running'):
                shell._acquire_install_lock(str(self.directory))
        finally:
            for handle in successor:
                handle.close()

    @unittest.skipIf(os.name == 'nt', 'POSIX unlink and flock race')
    def test_release_never_removes_a_successors_lock(self):
        path = self.directory / shell._INSTALL_LOCK
        original = shell._acquire_install_lock(str(self.directory))
        job = Mock(directory=str(self.directory), install_lock=original)
        path.unlink()
        with shell._acquire_install_lock(str(self.directory)) as successor:
            shell._release_install_lock(job)
            self.assertTrue(original.closed)
            self.assertIsNone(job.install_lock)
            self.assertTrue(os.path.samestat(os.fstat(successor.fileno()), path.stat()))
            with self.assertRaisesRegex(shell.Refused, 'already running'):
                shell._acquire_install_lock(str(self.directory))

    @unittest.skipIf(os.name == 'nt', 'POSIX permissions and links')
    def test_untrusted_lock_is_never_followed_or_truncated(self):
        path = self.directory / shell._INSTALL_LOCK
        sentinel = self.root / 'keep'
        sentinel.write_bytes(b'original')
        path.symlink_to(sentinel)
        with self.assertRaisesRegex(shell.Refused, 'private regular file'):
            shell._acquire_install_lock(str(self.directory))
        self.assertEqual(sentinel.read_bytes(), b'original')
        path.unlink()
        path.write_bytes(b'original')
        path.chmod(0o644)
        with self.assertRaisesRegex(shell.Refused, 'private regular file'):
            shell._acquire_install_lock(str(self.directory))
        self.assertEqual(path.read_bytes(), b'original')
        path.chmod(0o600)
        path.unlink()
        os.link(str(sentinel), str(path))
        with self.assertRaisesRegex(shell.Refused, 'private regular file'):
            shell._acquire_install_lock(str(self.directory))
        self.assertEqual(sentinel.read_bytes(), b'original')

    def test_windows_lock_uses_nonblocking_first_byte_and_closes_on_contention(self):
        windows = Mock(wraps=os)
        windows.name = 'nt'
        # Mock(wraps=os) wraps functions, but its constants are still Mocks.
        for name in ('O_RDWR', 'O_CREAT', 'O_NOFOLLOW', 'O_NONBLOCK', 'O_BINARY'):
            setattr(windows, name, getattr(os, name, 0))
        temporary_flag = 1 << 29
        windows.O_TEMPORARY = temporary_flag

        def open_shared(path, flags, mode):
            self.assertTrue(flags & temporary_flag, 'Windows needs atomic delete on close')
            return os.open(path, flags & ~temporary_flag, mode)
        windows.open.side_effect = open_shared
        runtime = Mock(LK_NBLCK=1)
        with patch.object(shell, 'os', windows), patch.dict(sys.modules, {'msvcrt': runtime}):
            handle = shell._acquire_install_lock(str(self.directory))
            descriptor = handle.fileno()
            runtime.locking.assert_called_once_with(descriptor, runtime.LK_NBLCK, 1)
            handle.close()
            runtime.locking.side_effect = OSError('locked')
            before = (self.directory / shell._INSTALL_LOCK).read_bytes()
            with self.assertRaisesRegex(shell.Refused, 'already running'):
                shell._acquire_install_lock(str(self.directory))
            descriptor = runtime.locking.call_args[0][0]
            with self.assertRaises(OSError):
                os.fstat(descriptor)
            self.assertEqual((self.directory / shell._INSTALL_LOCK).read_bytes(), before)


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='myflames-shell-probe-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.binary = self.root / 'mysqlsh'
        self.binary.write_bytes(b'never executed')
        self.binary.chmod(0o700)
        self.entry = dict(shell.load_lock()['archives']['darwin-arm64'])
        self.job = shell.InstallJob('darwin-arm64', self.entry, str(self.root))

    def process(self, stdout=b'mysqlsh   Ver 9.7.0 for macos on arm64\n', returncode=0):
        process = Mock()
        process.stdout, process.stderr = io.BytesIO(stdout), io.BytesIO(b'')
        process.returncode = returncode
        process.poll.return_value = returncode
        process.wait.return_value = returncode
        return process

    def run_probe(self, process):
        with patch.object(shell.subprocess, 'Popen', return_value=process) as spawn, patch.object(shell, '_kill_probe') as kill:
            shell._probe_version(str(self.binary), self.entry, self.job)
        kill.assert_called_once()
        process.wait.assert_called_once()
        self.assertTrue(process.stdout.closed)
        self.assertTrue(process.stderr.closed)
        return spawn

    def test_real_probe_logic_uses_clean_environment_and_exact_banner(self):
        with patch.dict(os.environ, {'MYSQL_PWD': 'secret', 'PYTHONPATH': '/evil', 'DYLD_INSERT_LIBRARIES': '/evil'}):
            spawn = self.run_probe(self.process())
        argv = spawn.call_args[0][0]
        self.assertEqual(argv, [str(self.binary.resolve()), '--no-defaults', '--disable-plugins',
                                '--disable-builtin-plugins', '--version'])
        options = spawn.call_args[1]
        for name in ('MYSQL_PWD', 'PYTHONPATH', 'DYLD_INSERT_LIBRARIES'):
            self.assertNotIn(name, options['env'])
        self.assertEqual(options['env']['MYSQLSH_USER_CONFIG_HOME'], options['env']['HOME'])
        self.assertEqual(options['env']['OPENSSL_CONF'], os.devnull)
        self.assertFalse(Path(options['env']['HOME']).exists(), 'Probe home is removed')

    def test_probe_failure_never_exposes_child_text(self):
        for body, code in [(b'mysqlsh 9.6.0 SECRET', 0), (b'SECRET raw output', 1)]:
            with self.subTest(code=code):
                with self.assertRaises(shell.Refused) as caught:
                    self.run_probe(self.process(body, code))
                self.assertNotIn('SECRET', str(caught.exception))

    def test_windows_missing_runtime_is_named(self):
        self.job.platform = 'win32-x64'
        with self.assertRaises(shell.Refused) as caught:
            self.run_probe(self.process(b'', -1073741515))
        self.assertIn('Microsoft Visual C++ Redistributable (x64)', str(caught.exception))

    def test_cancel_stops_and_reaps_a_probe_in_progress(self):
        process = self.process()
        process.poll.return_value = None
        polls = threading.Event()

        def poll():
            polls.set()
            self.job.cancel_event.set()
            return None
        process.poll.side_effect = poll
        with patch.object(shell.subprocess, 'Popen', return_value=process) as spawn, patch.object(shell, '_kill_probe') as kill:
            with self.assertRaises(shell._Cancelled):
                shell._probe_version(str(self.binary), self.entry, self.job)
        self.assertTrue(polls.is_set())
        spawn.assert_called_once()
        kill.assert_called_once()
        process.wait.assert_called_once()
        self.assertTrue(process.stdout.closed)
        self.assertTrue(process.stderr.closed)


class LockAndBinaryTests(unittest.TestCase):
    def test_shipped_lock_and_all_field_validation(self):
        original = shell.load_lock()
        self.assertEqual(set(original['archives']), set(shell.PLATFORMS))
        self.assertEqual(original['archives']['linux-x64']['root'], 'mysql-shell-9.7.0-linux-glibc2.28-x86-64bit')
        self.assertEqual(original['archives']['win32-x64']['size'], 200100890)
        changes = [('schema_version', 'wrong'), ('version', '../9.7.0'), ('product', 'evil'),
                   ('signing_key', 'A' * 40), ('license_url', 'https://evil.example/'),
                   ('downloads_url', 'https://dev.mysql.com.evil/downloads/shell/'), ('macos_team_id', 'ignored')]
        for field, value in changes:
            with self.subTest(field=field):
                lock = copy.deepcopy(original)
                lock[field] = value
                with self.assertRaises(shell.Refused):
                    shell.validate_lock(lock)

    def test_archive_entry_field_validation(self):
        original = shell.load_lock()
        bad_entries = [('size', True), ('size', 0), ('size', shell.MAX_SHELL_ARCHIVE_BYTES + 1),
                       ('sha256', 'A' * 64), ('sha256', 'a' * 63), ('md5', '0' * 31),
                       ('root', '../escape'), ('root', '/root'), ('root', 'mysql-shell-9.7.0-macos15-x86-64bit'),
                       ('url', 'https://cdn.mysql.com.evil/Downloads/MySQL-Shell/mysql-shell-evil.tar.gz'),
                       ('url', original['archives']['darwin-arm64']['url'] + '?token=x'),
                       ('url', original['archives']['darwin-arm64']['url'] + '#x'),
                       ('url', original['archives']['darwin-arm64']['url'].replace('cdn.mysql.com', 'user@cdn.mysql.com')),
                       ('url', original['archives']['darwin-arm64']['url'].replace('cdn.mysql.com', 'cdn.mysql.com:443'))]
        for field, value in bad_entries:
            with self.subTest(entry_field=field, value=value):
                lock = copy.deepcopy(original)
                lock['archives']['darwin-arm64'][field] = value
                with self.assertRaises(shell.Refused):
                    shell.validate_lock(lock)
        for field, value in (('root', 'mysql-shell-9.7.0-macos15-arm64'),
                             ('root', 'mysql-shell-9.7.0-linux-glibc2.28-arm64'),
                             ('url', original['archives']['linux-x64']['url'].replace('.tar.gz', '.zip'))):
            with self.subTest(linux_field=field, value=value):
                lock = copy.deepcopy(original)
                lock['archives']['linux-x64'][field] = value
                with self.assertRaises(shell.Refused):
                    shell.validate_lock(lock)

    def test_license_and_download_links_must_stay_on_allowed_https_hosts(self):
        original = shell.load_lock()
        for field in ('license_url', 'downloads_url'):
            for url in ('http://dev.mysql.com/downloads/shell/', 'https://evil.example/',
                        'https://user@www.mysql.com/', 'https://www.mysql.com.evil/',
                        'https://dev.mysql.com:443/downloads/shell/', '//dev.mysql.com/downloads/shell/'):
                with self.subTest(field=field, url=url):
                    lock = copy.deepcopy(original)
                    lock[field] = url
                    with self.assertRaises(shell.Refused):
                        shell.validate_lock(lock)

    def test_host_mapping(self):
        for system, machine, expected in [('darwin', 'arm64', 'darwin-arm64'), ('darwin', 'x86_64', 'darwin-x64'),
                ('win32', 'AMD64', 'win32-x64'), ('win32', 'ARM64', None),
                ('linux', 'x86_64', 'linux-x64'), ('linux', 'amd64', 'linux-x64'),
                ('linux', 'aarch64', None), ('linux', 'arm64', None)]:
            with self.subTest(system=system, machine=machine), patch.object(shell.sys, 'platform', system), patch.object(shell.platform, 'machine', return_value=machine):
                self.assertEqual(shell.host_platform(), expected)

    def test_binary_formats_without_executing_anything(self):
        with tempfile.TemporaryDirectory() as temp:
            binary = Path(temp) / 'mysqlsh'
            for key, cpu in [('darwin-arm64', 0x0100000c), ('darwin-x64', 0x01000007)]:
                binary.write_bytes(struct.pack('<II', 0xfeedfacf, cpu) + b'\0' * 24)
                shell._check_binary(str(binary), key)
                with self.assertRaises(shell.Refused):
                    shell._check_binary(str(binary), 'darwin-x64' if key.endswith('arm64') else 'darwin-arm64')
                with self.assertRaises(shell.Refused):
                    shell._check_binary(str(binary), 'linux-x64')
            for e_type in (2, 3):
                elf_header = bytearray(64)
                elf_header[0:7] = b'\x7fELF\x02\x01\x01'
                struct.pack_into('<HH', elf_header, 16, e_type, 0x3e)
                binary.write_bytes(bytes(elf_header))
                shell._check_binary(str(binary), 'linux-x64')
                with self.assertRaises(shell.Refused):
                    shell._check_binary(str(binary), 'darwin-x64')
            for offset, value in ((4, 1), (5, 2), (16, 1), (18, 0xb7), (18, 0x03)):
                broken = bytearray(elf_header)
                if offset < 16:
                    broken[offset] = value
                else:
                    struct.pack_into('<H', broken, offset, value)
                binary.write_bytes(bytes(broken))
                with self.assertRaises(shell.Refused):
                    shell._check_binary(str(binary), 'linux-x64')
            binary.write_bytes(b'\x7fELF\x02\x01\x01')
            with self.assertRaises(shell.Refused):
                shell._check_binary(str(binary), 'linux-x64')
            exe = Path(temp) / 'mysqlsh.exe'
            header = bytearray(128)
            header[:2] = b'MZ'
            struct.pack_into('<I', header, 60, 64)
            header[64:68] = b'PE\0\0'
            struct.pack_into('<H', header, 68, 0x8664)
            struct.pack_into('<H', header, 88, 0x20b)
            exe.write_bytes(header)
            shell._check_pe(str(exe))
            for offset, value in [(68, 0x14c), (88, 0x10b)]:
                broken = bytearray(header)
                struct.pack_into('<H', broken, offset, value)
                exe.write_bytes(broken)
                with self.assertRaises(shell.Refused):
                    shell._check_pe(str(exe))


# A Microsoft Store copy's tools folder (122 characters) and the path that
# failed there with LongPathsEnabled=0: 263 characters, one of 1,722 Shell
# 9.7.0 members at or over 260 under that folder (win11-2 lab, 2026-12-09).
STORE_TOOLS = (r'C:\Users\tester\AppData\Local\Packages\ViniciusGrippa.myflames_y4hxs55rx2ny4'
               r'\LocalCache\Local\myflames-desktop-store\tools')
STORE_DEEP_RELATIVE = (r'lib\mysqlsh\plugins\gui_plugin\debugger\scripts\regression\sql_editor'
                       r'\columns_ordered_by_ordinal_position.js')
STORE_DEEP_FILE = STORE_TOOLS + r'\mysqlsh\.mysqlsh-stage-gpjwm_uq' + '\\' + STORE_DEEP_RELATIVE


def marked_spelling():
    """A stand-in for connector.extended_path that this host's OS accepts.

    POSIX cannot open extended-length Windows paths, so the stand-in adds a
    leading '/.' (the same file); Windows uses the real extended form. A call
    site that skips the helper reaches the OS without the mark.
    """
    real = shell.connector.extended_path
    if os.name == 'nt':
        return '\\\\?\\', lambda path, nt=None: real(path, nt=True)
    return '/./', lambda path, nt=None: (os.fspath(path) if os.fspath(path).startswith('/./')
                                         else '/.' + os.fspath(path))


@contextlib.contextmanager
def record_os_paths(calls, *names):
    """Record the path arguments the named os functions, rmtree and (when
    named) os.path.realpath receive. realpath's own lstat calls build their
    paths from the argument it got, so they are not recorded.
    """
    inside_realpath = threading.local()
    with contextlib.ExitStack() as stack:
        for name in names:
            module = os.path if name == 'realpath' else os

            def call(*args, _original=getattr(module, name), _name=name, **kwargs):
                if not getattr(inside_realpath, 'value', False):
                    calls.extend((_name, os.fspath(arg)) for arg in args[:2] if isinstance(arg, (str, os.PathLike)))
                if _name != 'realpath':
                    return _original(*args, **kwargs)
                inside_realpath.value = True
                try:
                    return _original(*args, **kwargs)
                finally:
                    inside_realpath.value = False
            stack.enter_context(patch.object(module, name, side_effect=call))

        def rmtree(path, *args, _original=shutil.rmtree, **kwargs):
            calls.append(('rmtree', os.fspath(path)))
            return _original(path, *args, **kwargs)
        stack.enter_context(patch.object(shell.shutil, 'rmtree', side_effect=rmtree))
        yield calls


class ExtendedPathTests(unittest.TestCase):
    """The one spelling rule for OS calls inside a MySQL Shell tree."""

    def test_windows_form_is_absolute_normalized_and_prefixed(self):
        extended = shell.connector.extended_path
        self.assertEqual(extended(r'C:\a\..\b', nt=True), r'\\?\C:\b')
        self.assertEqual(extended('C:/a/b', nt=True), r'\\?\C:\a\b')
        self.assertEqual(extended(r'\\server\share\x\..\y', nt=True), r'\\?\UNC\server\share\y')
        with patch.object(os, 'getcwd', return_value=r'C:\work'):
            self.assertEqual(extended(r'tools\mysqlsh', nt=True), r'\\?\C:\work\tools\mysqlsh')
        self.assertEqual(len(STORE_DEEP_FILE), 263)
        self.assertEqual(extended(STORE_DEEP_FILE, nt=True), '\\\\?\\' + STORE_DEEP_FILE)

    def test_already_extended_and_posix_paths_are_unchanged(self):
        extended = shell.connector.extended_path
        for path in (r'\\?\C:\x\..\y', r'\\?\UNC\server\share\x', r'\\.\pipe\x'):
            with self.subTest(path=path):
                self.assertEqual(extended(path, nt=True), path)
        for path in ('/tmp/x/../y', r'C:\a\..\b', 'relative/x', r'\\server\share', r'\\?\C:\x'):
            with self.subTest(path=path):
                self.assertEqual(extended(path, nt=False), path)
                self.assertEqual(shell.connector.logical_path(path, nt=False), path)
        if os.name != 'nt':
            self.assertEqual(extended('/tmp/x'), '/tmp/x')
            self.assertEqual(extended(Path('/tmp/x')), '/tmp/x')

    def test_logical_path_undoes_only_drive_and_unc_forms(self):
        logical = shell.connector.logical_path
        self.assertEqual(logical(r'\\?\C:\Users\x', nt=True), r'C:\Users\x')
        self.assertEqual(logical(r'\\?\C:', nt=True), 'C:')
        self.assertEqual(logical(r'\\?\UNC\server\share\x', nt=True), r'\\server\share\x')
        # A volume path keeps its prefix, so "must be local" checks refuse it.
        self.assertEqual(logical(r'\\?\Volume{0}\x', nt=True), r'\\?\Volume{0}\x')
        self.assertEqual(logical(r'C:\x', nt=True), r'C:\x')
        for path in (r'C:\a\..\b', r'\\server\share\x'):
            with self.subTest(path=path):
                self.assertEqual(logical(shell.connector.extended_path(path, nt=True), nt=True),
                                 ntpath.normpath(path))


class LongPathErrorTests(unittest.TestCase):
    GENERIC = 'MySQL Shell could not be installed. Check the tools folder and available disk space.'

    def store_error(self, name=STORE_DEEP_FILE, winerror=None):
        error = FileNotFoundError(2, 'No such file or directory', name)
        if winerror is not None:
            error.winerror = winerror  # Only Windows fills it in.
        return error

    def test_windows_long_path_names_the_length_and_that_nothing_was_installed(self):
        text = shell._error_text(self.store_error(), nt=True)
        self.assertEqual(text, 'MySQL Shell could not be installed: a file path inside the tools folder '
                               'is longer than Windows allows (263 characters). Nothing was installed.')
        # Windows' own codes: "too long" at any length, "path not found" for a
        # folder past CreateDirectory's 248-character limit.
        short = STORE_TOOLS + r'\mysqlsh\x'
        self.assertIn('(%d characters). Nothing' % len(short), shell._error_text(self.store_error(short, 206), nt=True))
        folder = (STORE_TOOLS + '\\' + 'f' * 200)[:250]
        self.assertIn('(250 characters). Nothing', shell._error_text(self.store_error(folder, 3), nt=True))

    def test_other_failures_keep_their_messages(self):
        self.assertEqual(shell._error_text(self.store_error(), nt=False), self.GENERIC)
        self.assertEqual(shell._error_text(self.store_error(STORE_TOOLS + r'\mysqlsh\x'), nt=True), self.GENERIC)
        self.assertEqual(shell._error_text(self.store_error(STORE_TOOLS + r'\mysqlsh\x', 3), nt=True), self.GENERIC)
        # An extended path has no 260 limit: a missing file there is not a length problem.
        self.assertEqual(shell._error_text(self.store_error('\\\\?\\' + STORE_DEEP_FILE), nt=True), self.GENERIC)
        self.assertEqual(shell._error_text(OSError('secret detail'), nt=True), self.GENERIC)
        self.assertEqual(shell._error_text(shell.Refused('A plain refusal.'), nt=True), 'A plain refusal.')
        self.assertEqual(shell._error_text(zipfile.BadZipFile('x'), nt=True),
                         'The MySQL Shell archive could not be read safely.')

    def test_log_line_names_type_errno_and_length_but_never_the_path(self):
        stream = io.StringIO()
        with patch.object(shell.sys, 'stderr', stream):
            shell._log_failure(self.store_error(winerror=3), nt=True)
            shell._log_failure(OSError('secret detail'), nt=True)
            shell._log_failure(zipfile.BadZipFile('secret detail'), nt=True)
        self.assertEqual(stream.getvalue().splitlines(), [
            'myflames: MySQL Shell install failed (FileNotFoundError, errno 2, winerror 3, '
            'path of 263 characters, longer than Windows allows).',
            'myflames: MySQL Shell install failed (OSError).',
            'myflames: MySQL Shell install failed (BadZipFile).'])

    def test_log_line_prints_only_numeric_codes_never_exception_text(self):
        # OSError('a', 'b') stores its first argument as errno and the second
        # as strerror; a winerror can be anything a caller assigned.
        odd = OSError(2, 'x')
        odd.winerror = 'secret three'
        flag = OSError(True, 'secret four')
        flag.winerror = False
        for nt in (True, False):
            with self.subTest(nt=nt):
                stream = io.StringIO()
                with patch.object(shell.sys, 'stderr', stream):
                    shell._log_failure(OSError('secret one C:\\Users\\jane', 'secret two'), nt=nt)
                    shell._log_failure(odd, nt=nt)
                    shell._log_failure(flag, nt=nt)
                text = stream.getvalue()
                for leak in ('secret', 'jane', 'True', 'False'):
                    self.assertNotIn(leak, text)
                self.assertEqual(text.splitlines(), [
                    'myflames: MySQL Shell install failed (OSError).',
                    'myflames: MySQL Shell install failed (FileNotFoundError, errno 2).',
                    'myflames: MySQL Shell install failed (PermissionError).'])

    def test_failed_worker_reports_the_long_path_and_logs_its_cause(self):
        with tempfile.TemporaryDirectory() as temp:
            job = shell.InstallJob('win32-x64', shell.load_lock()['archives']['win32-x64'], temp)
            stream = io.StringIO()
            # The guard is the first call; nothing below it may run or write.
            with patch.object(shell.connector, '_NT_HOST', True), patch.object(shell.sys, 'stderr', stream), \
                    patch.object(shell, '_windows_guard', side_effect=self.store_error()), \
                    patch.object(shell, '_download', side_effect=AssertionError('No download')):
                shell._install(job)
        self.assertEqual(job.state, 'failed')
        self.assertTrue(job.error.endswith('(263 characters). Nothing was installed.'), job.error)
        self.assertEqual(stream.getvalue(), 'myflames: MySQL Shell install failed (FileNotFoundError, errno 2, '
                                            'path of 263 characters, longer than Windows allows).\n')


class ShellTreeWalkLongPathTests(unittest.TestCase):
    """connector._check_shell_tree_trust reads deep trees through extended paths."""

    def test_walk_gives_each_os_call_the_extended_path(self):
        mark, spelling = marked_spelling()
        with tempfile.TemporaryDirectory(prefix='myflames-shell-walk-') as temp:
            root = os.path.realpath(temp)
            prefix = os.path.join(root, 'mysqlsh-9.7.0-win32-x64')
            deep = os.path.join(prefix, *STORE_DEEP_RELATIVE.split('\\'))
            os.makedirs(os.path.dirname(deep), 0o755)
            for path in (deep, os.path.join(prefix, 'bin', 'mysqlsh.exe')):
                os.makedirs(os.path.dirname(path), 0o755, exist_ok=True)
                with open(path, 'wb') as handle:
                    handle.write(b'x')
            os.makedirs(os.path.join(prefix, 'share', 'mysqlsh'), 0o755)
            binary = os.path.join(prefix, 'bin', 'mysqlsh.exe')
            calls = []
            with patch.dict(os.environ, {'MYFLAMES_USER_PROFILE': root}), \
                    patch.object(shell.connector, 'MYSQLSH_SYSTEM_CONFIG_DIR', os.path.join(root, 'etc-mysql')), \
                    patch.object(shell.connector, 'extended_path', side_effect=spelling), \
                    record_os_paths(calls, 'lstat', 'scandir', 'realpath'):
                shell.connector._check_shell_tree_trust(binary)
        tree = [(name, path) for name, path in calls if os.path.basename(root) in path]
        self.assertIn(('lstat', spelling(deep)), tree)
        self.assertTrue({'lstat', 'scandir', 'realpath'} <= {name for name, path in tree}, tree)
        self.assertEqual([call for call in tree if not call[1].startswith(mark)], [])

    def test_windows_walk_reads_deep_files_and_compares_logical_paths(self):
        program = STORE_TOOLS + r'\mysqlsh\mysqlsh-9.7.0-win32-x64\bin\mysqlsh.exe'
        prefix = ntpath.dirname(ntpath.dirname(program))
        oci = prefix + r'\lib\Python3.13\Lib\site-packages\oci\distributed_database\models'
        deep_python = oci + r'\upload_distributed_autonomous_database_signed_certificate_and_generate_wallet_details.py'
        deep_plugin = prefix + '\\' + STORE_DEEP_RELATIVE
        # A folder past the limit too, so listing it needs the extended form.
        deep_folder = oci + '\\' + 'n' * 40
        self.assertGreater(len(deep_python), 300)
        self.assertEqual(len(deep_plugin), 263)
        self.assertGreaterEqual(len(deep_folder), 260)
        files = {program, prefix + r'\bin\python313.dll', deep_python, deep_plugin, deep_folder + r'\__init__.py'}
        folders = {prefix, prefix + r'\share\mysqlsh'}
        for path in files | set(folders):
            while len(path) > len(prefix):
                path = ntpath.dirname(path)
                folders.add(path)
        folders -= files
        directory = os.stat_result((stat.S_IFDIR | 0o755, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        regular = os.stat_result((stat.S_IFREG | 0o644, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        resolved = {}

        def native(path):
            # Windows without LongPathsEnabled: an ordinary path of 260 or more
            # characters is "not found"; the extended form always works.
            if not path.startswith('\\\\?\\') and len(path) >= 260:
                raise FileNotFoundError(2, 'No such file or directory', path)
            return path[4:] if path.startswith('\\\\?\\') else path

        def lstat(path):
            logical = native(path)
            if logical in files:
                return regular
            if logical in folders:
                return directory
            raise FileNotFoundError(2, 'No such file or directory', path)

        def scandir(path):
            logical = native(path)
            children = sorted(child for child in files | folders if ntpath.dirname(child) == logical)
            context = Mock()
            context.__enter__ = Mock(return_value=iter(
                type('Entry', (), {'name': ntpath.basename(child), 'path': ntpath.join(path, ntpath.basename(child))})()
                for child in children))
            context.__exit__ = Mock(return_value=False)
            return context

        def realpath(path):
            logical = native(path)
            return resolved.get(logical, path)  # _getfinalpathname keeps a given prefix.

        windows = Mock(wraps=os)
        windows.name = 'nt'
        windows.path = Mock(wraps=ntpath)
        windows.path.realpath.side_effect = realpath
        windows.path.isdir.side_effect = lambda path: native(path) in folders
        windows.lstat.side_effect = lstat
        windows.scandir.side_effect = scandir
        windows.environ = {'LOCALAPPDATA': r'C:\Users\tester\AppData\Local'}
        with patch.object(shell.connector, 'os', windows), patch.object(shell.connector, '_NT_HOST', True):
            shell.connector._check_shell_tree_trust(program)
            checked = [call[0][0] for call in windows.lstat.call_args_list]
            self.assertIn('\\\\?\\' + deep_python, checked)
            self.assertIn('\\\\?\\' + deep_plugin, checked)
            self.assertIn('\\\\?\\' + deep_folder + r'\__init__.py', checked)
            self.assertTrue(all(path.startswith('\\\\?\\') for path in checked), checked)
            self.assertIn(mock_call('\\\\?\\' + deep_folder), windows.scandir.call_args_list)
            for target, reason in ((r'\\?\D:\outside', 'outside'), (r'\\?\UNC\server\share\oci', 'local'),
                                   (r'\\?\C:\Users\tester\AppData\Roaming\oci', 'outside')):
                resolved[oci] = target
                with self.subTest(target=target), self.assertRaisesRegex(ValueError, reason):
                    shell.connector._check_shell_tree_trust(program)



def win32_normalized(path):
    r"""What Windows makes of an ordinary drive path: dot segments resolved, a
    middle segment's single trailing period and the last segment's trailing
    periods and spaces dropped. A \\?\ path is never normalized."""
    drive, parts, out = path[:2], [part for part in path[2:].replace('/', '\\').split('\\') if part], []
    for index, part in enumerate(parts):
        if part == '.':
            continue
        if part == '..':
            if out:
                out.pop()
            continue
        if index == len(parts) - 1:
            part = part.rstrip('. ')
        elif part.endswith('.') and not part.endswith('..'):
            part = part[:-1]
        if part:
            out.append(part)
    return drive + '\\' + '\\'.join(out)


class WindowsTreeModel(object):
    r"""A small Windows file system: folders, files and junctions, ordinary
    paths normalized as Win32 does, \\?\ paths literal, realpath keeping a
    given prefix (ntpath.realpath 3.8+)."""

    ROOT = r'C:\Users\tester\AppData\Local'
    PROGRAM = ROOT + r'\tools\mysqlsh\mysqlsh-9.7.0-win32-x64\bin\mysqlsh.exe'
    OUTSIDE = r'C:\Users\Public\evil'

    def __init__(self):
        self.folders, self.files, self.links = {'C:\\'}, set(), {}
        prefix = ntpath.dirname(ntpath.dirname(self.PROGRAM))
        for folder in (prefix + r'\bin', prefix + r'\lib\mysqlsh', prefix + r'\share\mysqlsh', self.OUTSIDE):
            self.folder(folder)
        self.files.update({self.PROGRAM, self.OUTSIDE + r'\evil.py'})

    def folder(self, path):
        while len(path) > 3:
            self.folders.add(path)
            path = ntpath.dirname(path)

    def literal(self, path):
        return path[4:] if path.startswith('\\\\?\\') else win32_normalized(path)

    def follow(self, literal, last=True):
        for unused in range(40):
            parts = [part for part in literal[3:].split('\\') if part]
            current = literal[:2]
            for index, part in enumerate(parts):
                current += '\\' + part
                if current in self.links and (last or index < len(parts) - 1):
                    literal = self.links[current] + ''.join('\\' + rest for rest in parts[index + 1:])
                    break
            else:
                return literal
        raise OSError(1921, 'The name of the file cannot be resolved by the system.', literal)

    def missing(self, path):
        error = FileNotFoundError(2, 'No such file or directory', path)
        error.winerror = 2
        return error

    def lstat(self, path):
        literal = self.follow(self.literal(path), last=False)
        if literal in self.links:
            return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o777, st_file_attributes=0x410, st_uid=0)
        if literal in self.folders:
            return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x10, st_uid=0)
        if literal in self.files:
            return types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_file_attributes=0x20, st_uid=0)
        raise self.missing(path)

    def realpath(self, path):
        literal = self.follow(self.literal(path))
        if literal not in self.folders | self.files:
            return path
        # An ordinary path round-trips here: the model only builds real names.
        return '\\\\?\\' + literal if path.startswith('\\\\?\\') else literal

    def scandir(self, path):
        literal = self.follow(self.literal(path))
        names = sorted({ntpath.basename(child) for child in self.folders | self.files | set(self.links)
                        if ntpath.dirname(child) == literal and child != literal})
        context = Mock()
        context.__enter__ = Mock(return_value=iter(
            types.SimpleNamespace(name=name, path=ntpath.join(path, name)) for name in names))
        context.__exit__ = Mock(return_value=False)
        return context

    def isdir(self, path):
        return self.follow(self.literal(path)) in self.folders

    def check(self):
        windows = Mock(wraps=os)
        windows.name = 'nt'
        windows.path = Mock(wraps=ntpath)
        windows.path.realpath.side_effect = self.realpath
        windows.path.isdir.side_effect = self.isdir
        windows.lstat.side_effect = self.lstat
        windows.scandir.side_effect = self.scandir
        windows.environ = {'LOCALAPPDATA': self.ROOT}
        real_abspath = ntpath.abspath

        def abspath(path):
            return win32_normalized(path) if re.match(r'[A-Za-z]:\\', path) else real_abspath(path)
        with patch.object(shell.connector, 'os', windows), patch.object(shell.connector, '_NT_HOST', True), \
                patch.object(ntpath, 'abspath', side_effect=abspath):
            shell.connector._check_shell_tree_trust(self.PROGRAM)


class ShellTreeWalkTrailingAliasTests(unittest.TestCase):
    r"""Windows drops trailing periods and spaces from an ordinary path, so a
    name "foo." (creatable only through \\?\) reads as its twin "foo". The walk
    must never check the twin in place of what Shell loads."""

    PLUG = ntpath.dirname(ntpath.dirname(WindowsTreeModel.PROGRAM)) + r'\lib\mysqlsh\plug'
    STASH = WindowsTreeModel.ROOT + r'\stash'

    def layout(self, dotted, clean):
        """*dotted* holds a junction out of the trusted root; its twin *clean* does not."""
        model = WindowsTreeModel()
        model.folder(dotted)
        model.folder(clean)
        model.links[dotted + r'\inner'] = WindowsTreeModel.OUTSIDE
        return model

    def test_a_link_to_a_dotted_or_spaced_folder_with_a_twin_is_refused(self):
        for dotted, clean in ((self.STASH + r'\foo.', self.STASH + r'\foo'),
                              (self.STASH + '\\foo ', self.STASH + r'\foo'),
                              (self.STASH + r'\bar.\sub', self.STASH + r'\bar\sub')):
            with self.subTest(target=dotted):
                model = self.layout(dotted, clean)
                model.links[self.PLUG] = dotted
                self.assertEqual(model.realpath('\\\\?\\' + self.PLUG), '\\\\?\\' + dotted)
                with self.assertRaisesRegex(ValueError, 'must be local'):
                    model.check()
                # The same link to the twin itself is an ordinary, trusted folder.
                model.links[self.PLUG] = clean
                model.check()

    def test_a_plain_entry_ending_in_a_period_or_space_is_refused(self):
        folder = ntpath.dirname(self.PLUG)
        lib = ntpath.dirname(folder)
        for dotted, clean in ((folder + r'\foo.', folder + r'\foo'), (folder + '\\foo ', folder + r'\foo'),
                              (lib + r'\Python3.13.', lib + r'\Python3.13')):
            with self.subTest(entry=dotted):
                model = self.layout(dotted, clean)
                with self.assertRaisesRegex(ValueError, 'ends in a period or a space'):
                    model.check()
                # Without the dotted twin the tree passes.
                model = WindowsTreeModel()
                model.folder(clean)
                model.check()

    def test_posix_names_ending_in_a_period_or_space_stay_allowed(self):
        with tempfile.TemporaryDirectory(prefix='myflames-shell-walk-') as temp:
            root = os.path.realpath(temp)
            prefix = os.path.join(root, 'mysqlsh')
            for folder in ('bin', os.path.join('lib', 'mysqlsh', 'foo.'), os.path.join('lib', 'mysqlsh', 'foo '),
                           os.path.join('share', 'mysqlsh')):
                os.makedirs(os.path.join(prefix, folder), 0o755)
            for folder, unused, names in os.walk(root):
                os.chmod(folder, 0o755)
            binary = os.path.join(prefix, 'bin', 'mysqlsh')
            with open(binary, 'wb') as handle:
                handle.write(b'x')
            if os.name == 'nt':
                self.skipTest('POSIX names are literal; Windows refuses them')
            with patch.object(shell.connector, 'MYSQLSH_SYSTEM_CONFIG_DIR', os.path.join(root, 'etc-mysql')):
                shell.connector._check_shell_tree_trust(binary)


if __name__ == '__main__':
    unittest.main()
