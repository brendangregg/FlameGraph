"""apps/desktop/scripts/fetch-mysql-client.py: the bundled MySQL client.

Synthetic Mach-O, ELF and PE files in synthetic archives stand in for Oracle's
archives, so these tests need no network: the archive is placed in the cache
under the name and digest a test lock pins.
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import struct
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, 'apps', 'desktop', 'scripts', 'fetch-mysql-client.py')
LOCK = os.path.join(ROOT, 'apps', 'desktop', 'mysql-client.lock.json')
_spec = importlib.util.spec_from_file_location('fetch_mysql_client', SCRIPT)
fetcher = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fetcher)


def macho(dylibs=(), cputype=0x0100000c, magic=0xfeedfacf, rpath=None):
    """A thin Mach-O header with one LC_LOAD_DYLIB per install name."""
    commands = b''
    for name in dylibs:
        raw = name.encode() + b'\0'
        size = (24 + len(raw) + 7) // 8 * 8
        commands += struct.pack('<IIIIII', 0xc, size, 24, 2, 0x10000, 0x10000) + raw.ljust(size - 24, b'\0')
    count = len(dylibs)
    if rpath:
        raw = rpath.encode() + b'\0'
        size = (12 + len(raw) + 7) // 8 * 8
        commands += struct.pack('<III', 0x8000001c, size, 12) + raw.ljust(size - 12, b'\0')
        count += 1
    return struct.pack('<IiiIIIII', magic, cputype, 0, 2, count, len(commands), 0, 0) + commands


def pe(imports=(), delayed=(), machine=0x8664, version=None):
    """A minimal PE32+ file whose import and delay-import tables name *imports* and *delayed*."""
    va, raw = 0x1000, 0x200
    names = b''
    offsets = []
    for name in list(imports) + list(delayed):
        offsets.append(len(names))
        names += name.encode() + b'\0'
    table_size = 20 * (len(imports) + 1)
    delay_size = 32 * (len(delayed) + 1) if delayed else 0
    names_at = va + table_size + delay_size
    section = b''
    for i in range(len(imports)):
        section += struct.pack('<IIIII', 0, 0, 0, names_at + offsets[i], 0)
    section += b'\0' * 20
    for j in range(len(delayed)):
        section += struct.pack('<IIIIIIII', 1, names_at + offsets[len(imports) + j], 0, 0, 0, 0, 0, 0)
    if delayed:
        section += b'\0' * 32
    section += names
    if version:
        ms, ls = (version[0] << 16) | version[1], (version[2] << 16) | version[3]
        section += struct.pack('<IIII', 0xfeef04bd, 0x10000, ms, ls)
    dos = bytearray(0x40)
    dos[0:2] = b'MZ'
    struct.pack_into('<I', dos, 0x3c, 0x40)
    optional = bytearray(240)
    struct.pack_into('<H', optional, 0, 0x20b)
    struct.pack_into('<I', optional, 108, 16)
    struct.pack_into('<II', optional, 112 + 8, va, table_size)
    if delayed:
        struct.pack_into('<II', optional, 112 + 8 * 13, va + table_size, delay_size)
    coff = struct.pack('<HHIIIHH', machine, 1, 0, 0, 0, len(optional), 0x22)
    header = struct.pack('<8sIIIIIIHHI', b'.idata', len(section), va, len(section), raw, 0, 0, 0, 0, 0)
    head = bytes(dos) + b'PE\0\0' + coff + bytes(optional) + header
    return head.ljust(raw, b'\0') + section


class Lab(object):
    """A temporary cache, output folder and lock for one synthetic archive."""

    def __init__(self, test, platform, files, links=()):
        self.tmp = tempfile.TemporaryDirectory()
        test.addCleanup(self.tmp.cleanup)
        base = self.tmp.name
        self.cache, self.out = os.path.join(base, 'cache'), os.path.join(base, 'build', 'mysql-client')
        os.makedirs(self.cache)
        if platform == 'darwin-arm64':
            self.root, suffix, tar_mode = 'mysql-8.4.99-macos15-arm64', '.tar.gz', 'w:gz'
        elif platform == 'linux-x64':
            self.root, suffix, tar_mode = 'mysql-8.4.99-linux-glibc2.28-x86_64-minimal', '.tar.xz', 'w:xz'
        else:
            self.root, suffix, tar_mode = 'mysql-8.4.99-winx64', '.zip', None
        name = self.root + suffix
        self.archive = os.path.join(self.cache, name)
        buffer = io.BytesIO()
        if tar_mode is not None:
            with tarfile.open(fileobj=buffer, mode=tar_mode) as tar:
                for path, data in files.items():
                    info = tarfile.TarInfo(self.root + '/' + path)
                    info.size, info.mode = len(data), 0o755
                    tar.addfile(info, io.BytesIO(data))
                for path, target in links:
                    info = tarfile.TarInfo(self.root + '/' + path)
                    info.type, info.linkname = tarfile.SYMTYPE, target
                    tar.addfile(info)
        else:
            with zipfile.ZipFile(buffer, 'w') as archive:
                for path, data in files.items():
                    archive.writestr(self.root + '/' + path, data)
                for path, target in links:
                    info = zipfile.ZipInfo(self.root + '/' + path)
                    info.create_system, info.external_attr = 3, 0o120777 << 16
                    archive.writestr(info, target)
        self.data = buffer.getvalue()
        with open(self.archive, 'wb') as handle:
            handle.write(self.data)
        lock = json.load(open(LOCK))
        lock['archives'] = {platform: {
            'url': 'https://cdn.mysql.com/Downloads/MySQL-8.4/' + name, 'size': len(self.data),
            'md5': hashlib.md5(self.data).hexdigest(), 'sha256': hashlib.sha256(self.data).hexdigest(),
            'root': self.root}}
        self.lock = os.path.join(base, 'lock.json')
        with open(self.lock, 'w') as handle:
            json.dump(lock, handle)
        self.platform = platform

    def fetch(self, **extra):
        with contextlib.redirect_stdout(io.StringIO()):
            return fetcher.fetch(self.platform, self.lock, self.cache, self.out, run_check=False, **extra)

    def tree(self):
        found = []
        for folder, _, names in os.walk(self.out):
            found += [os.path.relpath(os.path.join(folder, name), self.out).replace(os.sep, '/') for name in names]
        return sorted(found)


SYSTEM = '/usr/lib/libSystem.B.dylib'


def mac_files(**override):
    files = {
        'bin/mysql': macho(['@loader_path/../lib/libssl.3.dylib', '@loader_path/../lib/libcrypto.3.dylib', SYSTEM]),
        'bin/mysqldump': macho(['@loader_path/../lib/libssl.3.dylib', SYSTEM]),
        'bin/mysqld': macho([SYSTEM]),
        'lib/libssl.3.dylib': macho(['@loader_path/libcrypto.3.dylib', SYSTEM]),
        'lib/libcrypto.3.dylib': macho([SYSTEM]),
        'lib/libprotobuf.24.4.0.dylib': macho([SYSTEM]),
        'LICENSE': b'GPLv2 with the Universal FOSS Exception',
        'README': b'MySQL',
    }
    files.update(override)
    return files


CRT = ['KERNEL32.dll', 'api-ms-win-crt-runtime-l1-1-0.dll']


def win_files(**override):
    files = {
        'bin/mysql.exe': pe(['libssl-3-x64.dll', 'libcrypto-3-x64.dll', 'MSVCP140.dll', 'VCRUNTIME140.dll',
                             'VCRUNTIME140_1.dll', 'DNSAPI.dll'] + CRT, version=(8, 4, 99, 0)),
        'bin/mysqldump.exe': pe(['libssl-3-x64.dll', 'MSVCP140.dll', 'Secur32.dll'] + CRT, delayed=['WS2_32.dll']),
        'bin/mysqld.exe': pe(CRT),
        'bin/libssl-3-x64.dll': pe(['libcrypto-3-x64.dll', 'VCRUNTIME140.dll'] + CRT),
        'bin/libcrypto-3-x64.dll': pe(['CRYPT32.dll', 'VCRUNTIME140.dll'] + CRT),
        'bin/libprotobuf.dll': pe(CRT),
        'LICENSE': b'GPLv2 with the Universal FOSS Exception',
        'README': b'MySQL',
    }
    files.update(override)
    return files


def vc_runtime(test, names=('msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140_2.dll')):
    folder = tempfile.TemporaryDirectory()
    test.addCleanup(folder.cleanup)
    for name in names:
        imports = ['vcruntime140.dll'] + CRT if name.startswith('msvcp') else CRT
        with open(os.path.join(folder.name, name), 'wb') as handle:
            handle.write(pe(imports, version=(14, 44, 35211, 0)))
    return folder.name


class TestMacOS(unittest.TestCase):
    def test_extracts_the_programs_and_exactly_the_libraries_they_load(self):
        lab = Lab(self, 'darwin-arm64', mac_files())
        lab.fetch()
        # mysqld and the unused protobuf library stay out; the bin/lib layout
        # keeps @loader_path/../lib working.
        self.assertEqual(lab.tree(), ['LICENSE', 'README', 'bin/mysql', 'bin/mysqldump',
                                      'lib/libcrypto.3.dylib', 'lib/libssl.3.dylib', 'manifest.json'])
        with open(os.path.join(lab.out, 'bin', 'mysql'), 'rb') as handle:
            self.assertEqual(handle.read(), mac_files()['bin/mysql'])
        if os.name != 'nt':
            self.assertTrue(os.access(os.path.join(lab.out, 'bin', 'mysql'), os.X_OK))
        manifest = json.load(open(os.path.join(lab.out, 'manifest.json')))
        self.assertEqual(manifest['archive']['sha256'], hashlib.sha256(lab.data).hexdigest())
        self.assertEqual({item['path']: item['from'] for item in manifest['files']}['lib/libssl.3.dylib'],
                         lab.root + '/lib/libssl.3.dylib')
        # The source pin (archive, size, sha256) travels into the bundled manifest unchanged.
        with open(LOCK) as handle:
            self.assertEqual(manifest['source'], json.load(handle)['source'])
        self.assertRegex(manifest['source']['sha256'], r'^[0-9a-f]{64}$')

    def test_a_rerun_replaces_the_previous_output(self):
        lab = Lab(self, 'darwin-arm64', mac_files())
        lab.fetch()
        with open(os.path.join(lab.out, 'stale'), 'w') as handle:
            handle.write('x')
        lab.fetch()
        self.assertNotIn('stale', lab.tree())

    def test_refuses_references_outside_the_archive_and_the_system(self):
        for dylib in ('@rpath/libssl.3.dylib', '/opt/homebrew/lib/libssl.3.dylib', '@executable_path/../lib/x.dylib',
                      '@loader_path/../../etc/x.dylib', '@loader_path/../share/x.dylib'):
            lab = Lab(self, 'darwin-arm64', mac_files(**{'bin/mysql': macho([dylib, SYSTEM])}))
            with self.assertRaises(fetcher.Refused, msg=dylib):
                lab.fetch()
            self.assertFalse(os.path.exists(lab.out), dylib)

    def test_refuses_rpath_fat_and_foreign_architecture_files(self):
        for bad in (macho([SYSTEM], rpath='@loader_path/../lib'), macho([SYSTEM], cputype=0x01000007),
                    macho([SYSTEM], magic=0xcafebabe), b'#!/bin/sh\n'):
            lab = Lab(self, 'darwin-arm64', mac_files(**{'bin/mysqldump': bad}))
            with self.assertRaises(fetcher.Refused):
                lab.fetch()

    def test_refuses_a_symlink_where_a_program_or_library_should_be(self):
        files = mac_files()
        del files['lib/libcrypto.3.dylib']
        lab = Lab(self, 'darwin-arm64', files, links=[('lib/libcrypto.3.dylib', '/etc/passwd')])
        with self.assertRaisesRegex(fetcher.Refused, 'not a regular file'):
            lab.fetch()

    def test_refuses_an_archive_that_lacks_a_program(self):
        files = mac_files()
        del files['bin/mysqldump']
        with self.assertRaisesRegex(fetcher.Refused, 'no .*bin/mysqldump'):
            Lab(self, 'darwin-arm64', files).fetch()


class TestDigest(unittest.TestCase):
    def test_a_cached_archive_that_does_not_match_is_downloaded_again_and_refused(self):
        lab = Lab(self, 'darwin-arm64', mac_files())
        with open(lab.archive, 'r+b') as handle:
            handle.seek(100)
            handle.write(b'tampered')

        def download(url, size, target):
            fd, partial = tempfile.mkstemp(dir=os.path.dirname(target))
            with os.fdopen(fd, 'wb') as handle:
                handle.write(b'x' * size)  # right size, wrong content
            return partial

        with mock.patch.object(fetcher, 'download', download):
            with self.assertRaisesRegex(fetcher.Refused, 'refusing .*SHA-256'):
                lab.fetch()
        self.assertEqual(os.listdir(lab.cache), [])
        self.assertFalse(os.path.exists(lab.out))

    @unittest.skipIf(os.name == 'nt', 'Windows does not rename over a file that is open')
    def test_the_verified_bytes_are_the_ones_extracted_even_if_the_file_is_swapped(self):
        # Abuse case: another writer replaces the cached archive right after
        # its digest was checked. Extraction reads the handle that was hashed.
        lab = Lab(self, 'darwin-arm64', mac_files())
        evil = Lab(self, 'darwin-arm64', mac_files(**{'bin/mysql': macho([SYSTEM]) + b'evil'}))
        real_hash = fetcher._hash

        def hash_then_swap(handle, limit):
            result = real_hash(handle, limit)
            os.replace(evil.archive, lab.archive)
            return result

        with mock.patch.object(fetcher, '_hash', hash_then_swap):
            lab.fetch()
        with open(os.path.join(lab.out, 'bin', 'mysql'), 'rb') as handle:
            self.assertEqual(handle.read(), mac_files()['bin/mysql'])

    @unittest.skipUnless(hasattr(os, 'symlink') and os.name != 'nt', 'POSIX symlinks')
    def test_a_symlink_in_the_cache_is_refused(self):
        lab = Lab(self, 'darwin-arm64', mac_files())
        elsewhere = os.path.join(lab.tmp.name, 'elsewhere.tar.gz')
        os.replace(lab.archive, elsewhere)
        os.symlink(elsewhere, lab.archive)
        with self.assertRaisesRegex(fetcher.Refused, 'symbolic link'):
            lab.fetch()
        self.assertFalse(os.path.exists(lab.out))

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'POSIX FIFOs')
    def test_a_fifo_in_the_cache_is_refused_without_hanging(self):
        lab = Lab(self, 'darwin-arm64', mac_files())
        os.unlink(lab.archive)
        os.mkfifo(lab.archive)
        with self.assertRaisesRegex(fetcher.Refused, 'not a regular file'):
            lab.fetch()

    @unittest.skipUnless(hasattr(os, 'getuid'), 'POSIX ownership')
    def test_a_cached_archive_others_can_write_is_refused(self):
        lab = Lab(self, 'darwin-arm64', mac_files())
        os.chmod(lab.archive, 0o666)
        with self.assertRaisesRegex(fetcher.Refused, 'others can write'):
            lab.fetch()

    def test_a_matching_cached_archive_is_used_without_a_download(self):
        lab = Lab(self, 'darwin-arm64', mac_files())
        with mock.patch.object(fetcher, 'download', side_effect=AssertionError('no download')):
            lab.fetch()

    def test_a_download_larger_than_the_lock_is_stopped(self):
        class Response(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        class Opener(object):
            def open(self, url, timeout):
                return Response(b'y' * 100)

        cache = tempfile.TemporaryDirectory()
        self.addCleanup(cache.cleanup)
        with mock.patch.object(fetcher.urllib.request, 'build_opener', return_value=Opener()):
            with self.assertRaisesRegex(fetcher.Refused, 'larger than the 10 bytes'):
                fetcher.download('https://cdn.mysql.com/x.zip', 10, os.path.join(cache.name, 'x.zip'))
        self.assertEqual(os.listdir(cache.name), [])

    def test_a_redirect_away_from_https_is_refused(self):
        handler = fetcher._HttpsOnly()
        with self.assertRaises(fetcher.Refused):
            handler.redirect_request(None, None, 302, 'Found', {}, 'http://cdn.mysql.com/x.zip')


class TestLock(unittest.TestCase):
    def test_the_shipped_lock_is_valid(self):
        lock = fetcher.load_lock(LOCK)
        self.assertEqual(sorted(lock['archives']), ['darwin-arm64', 'linux-x64', 'win32-x64'])

    def test_refuses_a_lock_that_is_not_strict(self):
        with open(LOCK) as handle:
            good = json.load(handle)
        for platform, field, value in (('darwin-arm64', 'url', 'http://cdn.mysql.com/Downloads/x.tar.gz'),
                                       ('darwin-arm64', 'url', 'https://example.com/x.tar.gz'),
                                       ('linux-x64', 'url', 'https://example.com/x.tar.xz'),
                                       ('linux-x64', 'sha256', 'short'),
                                       ('linux-x64', 'size', 0),
                                       ('linux-x64', 'root', '../evil'),
                                       ('win32-x64', 'sha256', 'ABC'),
                                       ('win32-x64', 'size', True),
                                       ('win32-x64', 'root', '../evil')):
            lock = json.loads(json.dumps(good))
            lock['archives'][platform][field] = value
            with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as handle:
                json.dump(lock, handle)
            self.addCleanup(os.unlink, handle.name)
            with self.assertRaises(fetcher.Refused, msg=(field, value)):
                fetcher.load_lock(handle.name)
        unknown = json.loads(json.dumps(good))
        unknown['archives']['linux-arm64'] = unknown['archives']['linux-x64']
        with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as handle:
            json.dump(unknown, handle)
        self.addCleanup(os.unlink, handle.name)
        with self.assertRaisesRegex(fetcher.Refused, 'unknown platform'):
            fetcher.load_lock(handle.name)


class TestWindows(unittest.TestCase):
    def test_extracts_the_programs_their_dlls_and_the_imported_vc_runtime(self):
        lab = Lab(self, 'win32-x64', win_files())
        lab.fetch(vc_runtime=vc_runtime(self))
        # msvcp140_2.dll is in the runtime folder but nothing imports it.
        self.assertEqual(lab.tree(), ['LICENSE', 'README', 'bin/libcrypto-3-x64.dll', 'bin/libssl-3-x64.dll',
                                      'bin/msvcp140.dll', 'bin/mysql.exe', 'bin/mysqldump.exe',
                                      'bin/vcruntime140.dll', 'bin/vcruntime140_1.dll', 'manifest.json'])
        manifest = json.load(open(os.path.join(lab.out, 'manifest.json')))
        versions = {item['path']: item.get('file_version') for item in manifest['files']}
        self.assertEqual(versions['bin/mysql.exe'], '8.4.99.0')
        self.assertEqual(versions['bin/msvcp140.dll'], '14.44.35211.0')
        self.assertTrue({item['path']: item['from'] for item in manifest['files']}['bin/msvcp140.dll']
                        .startswith('vc-runtime:'))

    def test_follows_delay_loaded_imports(self):
        files = win_files(**{'bin/mysqldump.exe': pe(['MSVCP140.dll'] + CRT, delayed=['libcrypto-3-x64.dll'])})
        files['bin/mysql.exe'] = pe(['MSVCP140.dll'] + CRT)
        lab = Lab(self, 'win32-x64', files)
        lab.fetch(vc_runtime=vc_runtime(self))
        self.assertIn('bin/libcrypto-3-x64.dll', lab.tree())
        self.assertNotIn('bin/libssl-3-x64.dll', lab.tree())

    def test_refuses_an_unknown_dll(self):
        lab = Lab(self, 'win32-x64', win_files(**{'bin/mysql.exe': pe(['libmysterious.dll'] + CRT)}))
        with self.assertRaisesRegex(fetcher.Refused, 'libmysterious.dll'):
            lab.fetch(vc_runtime=vc_runtime(self))
        self.assertFalse(os.path.exists(lab.out))

    def test_refuses_a_missing_vc_runtime_dll(self):
        lab = Lab(self, 'win32-x64', win_files())
        with self.assertRaisesRegex(fetcher.Refused, 'VCRUNTIME140_1.dll'):
            lab.fetch(vc_runtime=vc_runtime(self, names=('msvcp140.dll', 'vcruntime140.dll')))

    def test_requires_a_vc_runtime_folder(self):
        lab = Lab(self, 'win32-x64', win_files())
        with mock.patch.object(fetcher, 'find_vc_runtime', return_value=None):
            with self.assertRaisesRegex(fetcher.Refused, 'Visual C\\+\\+ runtime'):
                lab.fetch()

    def test_refuses_dll_names_that_are_not_plain_file_names(self):
        # Abuse case: a member named bin/..\\..\\outside.dll, imported by that
        # name, must never become a path outside the output folder.
        for name in ('..\\..\\outside.dll', 'C:outside.dll', 'sub/outside.dll'):
            files = win_files(**{'bin/mysql.exe': pe([name] + CRT)})
            files['bin/' + name] = pe(CRT)
            lab = Lab(self, 'win32-x64', files)
            with self.assertRaisesRegex(fetcher.Refused, 'plain DLL file name', msg=name):
                lab.fetch(vc_runtime=vc_runtime(self))
            self.assertFalse(os.path.exists(lab.out), name)
            self.assertFalse(os.path.exists(os.path.join(lab.tmp.name, 'outside.dll')), name)

    def test_refuses_a_symlink_in_the_zip(self):
        files = win_files()
        del files['bin/libssl-3-x64.dll']
        lab = Lab(self, 'win32-x64', files, links=[('bin/libssl-3-x64.dll', 'C:/Windows/System32/evil.dll')])
        with self.assertRaisesRegex(fetcher.Refused, 'not a regular file'):
            lab.fetch(vc_runtime=vc_runtime(self))

    def test_refuses_foreign_architecture_programs(self):
        lab = Lab(self, 'win32-x64', win_files(**{'bin/mysql.exe': pe(CRT, machine=0x14c)}))
        with self.assertRaisesRegex(fetcher.Refused, 'x64'):
            lab.fetch(vc_runtime=vc_runtime(self))

    def test_refuses_to_empty_an_unrelated_folder(self):
        lab = Lab(self, 'win32-x64', win_files())
        lab.out = os.path.join(lab.tmp.name, 'Documents')
        os.makedirs(lab.out)
        with open(os.path.join(lab.out, 'keep.txt'), 'w') as handle:
            handle.write('mine')
        with self.assertRaisesRegex(fetcher.Refused, 'refusing to empty'):
            lab.fetch(vc_runtime=vc_runtime(self))
        self.assertTrue(os.path.exists(os.path.join(lab.out, 'keep.txt')))


MICROSOFT_SUBJECT = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'


class TestVcRuntimeSignature(unittest.TestCase):
    """The VC runtime DLLs are Authenticode-checked before they are bundled."""

    def test_every_copied_vc_runtime_dll_is_checked(self):
        lab = Lab(self, 'win32-x64', win_files())
        checked = []
        lab.fetch(vc_runtime=vc_runtime(self), signature_check=checked.append)
        # Only the imported DLLs are copied and checked; msvcp140_2.dll is not.
        self.assertEqual(sorted(os.path.basename(path).lower() for path in checked),
                         ['msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll'])

    def test_the_check_sees_a_private_copy_of_the_bundled_bytes(self):
        # Release gate F4: a DLL swapped after the verdict must not be bundled.
        lab = Lab(self, 'win32-x64', win_files())
        runtime = vc_runtime(self)
        seen = {}

        def check(path):
            name = os.path.basename(path).lower()
            source = os.path.join(runtime, os.path.basename(path))
            self.assertNotEqual(os.path.realpath(path), os.path.realpath(source))
            with open(path, 'rb') as handle:
                seen[name] = handle.read()
            with open(source, 'wb') as handle:
                handle.write(b'swapped after the check')
        lab.fetch(vc_runtime=runtime, signature_check=check)
        self.assertTrue(seen)
        for name, data in seen.items():
            self.assertNotEqual(data, b'swapped after the check')
        bundled = [os.path.join(root, f) for root, _d, files in os.walk(lab.out) for f in files
                   if f.lower() in seen]
        self.assertTrue(bundled)
        for path in bundled:
            with open(path, 'rb') as handle:
                self.assertEqual(handle.read(), seen[os.path.basename(path).lower()])

    def test_powershell_runs_from_system32(self):
        with mock.patch.dict(os.environ, {'SystemRoot': r'C:\Windows'}):
            self.assertTrue(fetcher._powershell().lower().endswith(
                os.path.join('system32', 'windowspowershell', 'v1.0', 'powershell.exe').lower()))

    def test_a_dll_that_fails_the_check_stops_the_build(self):
        lab = Lab(self, 'win32-x64', win_files())

        def refuse(path):
            raise fetcher.Refused('%s: Authenticode status is NotSigned' % path)

        with self.assertRaisesRegex(fetcher.Refused, 'NotSigned'):
            lab.fetch(vc_runtime=vc_runtime(self), signature_check=refuse)
        self.assertFalse(os.path.exists(lab.out))

    def test_a_valid_microsoft_signature_passes(self):
        fetcher.verify_vc_dll(r'C:\CRT\msvcp140.dll',
                              lambda path: {'Status': 'Valid', 'Subject': MICROSOFT_SUBJECT})

    def test_an_unsigned_dll_is_refused_naming_the_file_and_status(self):
        with self.assertRaisesRegex(fetcher.Refused, r'msvcp140\.dll.*NotSigned'):
            fetcher.verify_vc_dll(r'C:\CRT\msvcp140.dll',
                                  lambda path: {'Status': 'NotSigned', 'Subject': None})

    def test_a_valid_signature_from_another_signer_is_refused(self):
        for subject in ('CN=Contoso, O=Contoso Ltd, C=US',
                        'CN=Bad, O=Microsoft Corporationally, C=US',
                        'CN=Microsoft Corporation, O=Microsoft Corporation Ltd, C=US',
                        # Release gate F4: the organization text inside a quoted value.
                        'CN="Evil, O=Microsoft Corporation, x", O=Evil Ltd, C=US'):
            with self.assertRaisesRegex(fetcher.Refused, 'Microsoft Corporation', msg=subject):
                fetcher.verify_vc_dll(r'C:\CRT\msvcp140.dll',
                                      lambda path, subject=subject: {'Status': 'Valid', 'Subject': subject})

    def test_the_path_reaches_powershell_unchanged_never_joined_into_the_command(self):
        # Abuse case: a path holding quotes and command separators must reach
        # Get-AuthenticodeSignature verbatim and stay out of the command text.
        seen = {}

        def run(argv, **kwargs):
            seen['argv'], seen['env'] = argv, kwargs.get('env')
            return subprocess.CompletedProcess(argv, 0, stdout=b'{"Status": "Valid", "Subject": null}', stderr=b'')

        tricky = r'C:\weird\evil"; calc; ".dll'
        with mock.patch.object(fetcher.subprocess, 'run', run):
            verdict = fetcher._authenticode_verdict(tricky)
        self.assertEqual(verdict, {'Status': 'Valid', 'Subject': None})
        self.assertEqual(seen['env']['MYFLAMES_VC_DLL_PATH'], tricky)
        self.assertFalse(any(tricky in word for word in seen['argv']))

    def test_powershell_failures_are_refused(self):
        with mock.patch.object(fetcher.subprocess, 'run', side_effect=OSError('no powershell.exe')):
            with self.assertRaisesRegex(fetcher.Refused, 'Get-AuthenticodeSignature'):
                fetcher._authenticode_verdict('x.dll')
        boom = subprocess.CompletedProcess([], 2, stdout=b'', stderr=b'boom')
        with mock.patch.object(fetcher.subprocess, 'run', return_value=boom):
            with self.assertRaisesRegex(fetcher.Refused, 'boom'):
                fetcher._authenticode_verdict('x.dll')
        empty = subprocess.CompletedProcess([], 0, stdout=b'', stderr=b'')
        with mock.patch.object(fetcher.subprocess, 'run', return_value=empty):
            with self.assertRaisesRegex(fetcher.Refused, 'no JSON'):
                fetcher._authenticode_verdict('x.dll')


def elf(needed=(), runpaths=(), machine=0x3e, e_class=2, e_data=1, e_type=2,
        interp='/lib64/ld-linux-x86-64.so.2', dynamic=True):
    """A minimal ELF64 file with PT_LOAD, optional PT_INTERP and PT_DYNAMIC."""
    base_va = 0x400000
    ph_count = 1 + (1 if interp is not None else 0) + (1 if dynamic else 0)
    data = bytearray(64 + ph_count * 56)

    def add_str(buf, text):
        off = len(buf)
        buf.extend(text.encode('utf-8') + b'\0')
        return off

    interp_off = interp_len = 0
    if interp is not None:
        interp_off = len(data)
        raw_interp = interp.encode('utf-8') + b'\0'
        interp_len = len(raw_interp)
        data.extend(raw_interp)

    dyn_off = dyn_len = 0
    if dynamic:
        strtab = bytearray(b'\0')
        entries = []
        for soname in needed:
            entries.append((1, add_str(strtab, soname)))
        for item in runpaths:
            tag, value = item if isinstance(item, tuple) else (29, item)
            entries.append((tag, add_str(strtab, value)))
        strtab_off = len(data)
        data.extend(strtab)
        dyn_entries = [(5, base_va + strtab_off), (10, len(strtab))] + entries + [(0, 0)]
        dyn_off = len(data)
        for tag, val in dyn_entries:
            data.extend(struct.pack('<qQ', tag, val))
        dyn_len = len(data) - dyn_off

    data[0:4] = b'\x7fELF'
    data[4], data[5], data[6] = e_class, e_data, 1
    struct.pack_into('<HHIQQQIHHHHHH', data, 16, e_type, machine, 1, 0, 64, 0, 0, 64, 56, ph_count, 0, 0, 0)
    ph_at = 64
    struct.pack_into('<IIQQQQQQ', data, ph_at, 1, 5, 0, base_va, base_va, len(data), len(data), 0x1000)
    ph_at += 56
    if interp is not None:
        struct.pack_into('<IIQQQQQQ', data, ph_at, 3, 4, interp_off, base_va + interp_off, base_va + interp_off,
                         interp_len, interp_len, 1)
        ph_at += 56
    if dynamic:
        struct.pack_into('<IIQQQQQQ', data, ph_at, 2, 6, dyn_off, base_va + dyn_off, base_va + dyn_off,
                         dyn_len, dyn_len, 8)
    return bytes(data)


LINUX_SYS = ['libpthread.so.0', 'libdl.so.2', 'libresolv.so.2', 'librt.so.1',
             'libstdc++.so.6', 'libm.so.6', 'libgcc_s.so.1', 'libc.so.6']


def linux_files(**override):
    files = {
        'bin/mysql': elf(['libssl.so.3', 'libcrypto.so.3', 'libncurses.so.6', 'libtinfo.so.6'] + LINUX_SYS,
                         runpaths=['$ORIGIN/../lib/private']),
        'bin/mysqldump': elf(['libssl.so.3', 'libcrypto.so.3'] + LINUX_SYS,
                             runpaths=['$ORIGIN/../lib/private']),
        'bin/mysqld': elf(LINUX_SYS),
        'lib/libmysqlclient.a': b'archive',
        'lib/plugin/authentication_kerberos_client.so': elf(LINUX_SYS, e_type=3, interp=None),
        'lib/private/libssl.so.3': elf(['libcrypto.so.3'] + LINUX_SYS, runpaths=['$ORIGIN'], e_type=3, interp=None),
        'lib/private/libcrypto.so.3': elf(LINUX_SYS, runpaths=['$ORIGIN'], e_type=3, interp=None),
        'lib/private/libprotobuf.so.24.4.0': elf(LINUX_SYS, e_type=3, interp=None),
        'LICENSE': b'GPLv2 with the Universal FOSS Exception',
        'README': b'MySQL',
    }
    files.update(override)
    return files


class TestPlatformDetection(unittest.TestCase):
    def test_host_platform_detection(self):
        for name, platform_name, machine, expected in (
                ('posix', 'darwin', 'arm64', 'darwin-arm64'),
                ('posix', 'darwin', 'x86_64', None),
                ('posix', 'linux', 'x86_64', 'linux-x64'),
                ('posix', 'linux', 'amd64', 'linux-x64'),
                ('posix', 'linux', 'aarch64', None),
                ('nt', 'win32', 'AMD64', 'win32-x64'),
                ('nt', 'win32', 'ARM64', None)):
            with self.subTest(name=name, platform=platform_name, machine=machine):
                uname = mock.Mock(machine=machine)
                env = {'PROCESSOR_ARCHITECTURE': machine} if name == 'nt' else {}
                with mock.patch.object(fetcher.os, 'name', name), \
                        mock.patch.object(fetcher.sys, 'platform', platform_name), \
                        mock.patch.object(fetcher.os, 'uname', return_value=uname, create=True), \
                        mock.patch.dict(fetcher.os.environ, env, clear=True):
                    self.assertEqual(fetcher.host_platform(), expected)


def _raw_elf(phdrs, payload_chunks, e_type=2):
    """Assemble a minimal 64-bit little-endian x86_64 ELF from (p_type, flags, off, va, fsz, memsz) tuples."""
    ph_end = 64 + len(phdrs) * 56
    size = max([ph_end] + [off + len(chunk) for off, chunk in payload_chunks])
    data = bytearray(size)
    data[0:4] = b'\x7fELF'
    data[4], data[5], data[6] = 2, 1, 1
    struct.pack_into('<HHIQQQIHHHHHH', data, 16, e_type, 0x3e, 1, 0, 64, 0, 0, 64, 56, len(phdrs), 0, 0, 0)
    for index, (p_type, flags, off, va, fsz, memsz) in enumerate(phdrs):
        align = 8 if p_type == 2 else (1 if p_type == 3 else 0x1000)
        struct.pack_into('<IIQQQQQQ', data, 64 + index * 56, p_type, flags, off, va, va, fsz, memsz, align)
    for off, chunk in payload_chunks:
        data[off:off + len(chunk)] = chunk
    return bytes(data)


def _dyn_bytes(entries):
    return b''.join(struct.pack('<qQ', tag, val) for tag, val in entries)


class TestLinux(unittest.TestCase):
    def test_extracts_the_programs_and_exactly_the_libraries_they_load(self):
        lab = Lab(self, 'linux-x64', linux_files())
        lab.fetch()
        # mysqld, static libs, plugins and unused private libraries stay out.
        self.assertEqual(lab.tree(), ['LICENSE', 'README', 'bin/mysql', 'bin/mysqldump',
                                      'lib/private/libcrypto.so.3', 'lib/private/libssl.so.3', 'manifest.json'])
        with open(os.path.join(lab.out, 'bin', 'mysql'), 'rb') as handle:
            self.assertEqual(handle.read(), linux_files()['bin/mysql'])
        if os.name != 'nt':
            self.assertTrue(os.access(os.path.join(lab.out, 'bin', 'mysql'), os.X_OK))
        with open(os.path.join(lab.out, 'manifest.json')) as handle:
            manifest = json.load(handle)
        self.assertEqual(manifest['platform'], 'linux-x64')
        self.assertEqual(manifest['archive']['sha256'], hashlib.sha256(lab.data).hexdigest())
        self.assertEqual({item['path']: item['from'] for item in manifest['files']}['lib/private/libssl.so.3'],
                         lab.root + '/lib/private/libssl.so.3')

    def test_refuses_unknown_libraries_bad_names_and_unsafe_runpaths(self):
        bad_programs = (
            elf(['libmysterious.so.1'] + LINUX_SYS, runpaths=['$ORIGIN/../lib/private']),
            elf(['../../outside.so'] + LINUX_SYS, runpaths=['$ORIGIN/../lib/private']),
            elf(['/tmp/evil.so'] + LINUX_SYS, runpaths=['$ORIGIN/../lib/private']),
            elf(['sub/evil.so'] + LINUX_SYS, runpaths=['$ORIGIN/../lib/private']),
            elf(LINUX_SYS, runpaths=['/opt/custom/lib']),
            elf(LINUX_SYS, runpaths=[(15, '/opt/custom/lib')]),
            elf(LINUX_SYS, runpaths=['']),
            elf(LINUX_SYS, runpaths=['$ORIGIN/../../etc']),
            elf(LINUX_SYS, runpaths=['$ORIGIN/../share']),
            elf(LINUX_SYS, runpaths=['$ORIGIN/../lib/private:$ORIGIN/../../outside']),
            elf(LINUX_SYS, runpaths=['$ORIGIN/../lib/private'], interp='/tmp/evil-ld.so'),
        )
        for bad in bad_programs:
            lab = Lab(self, 'linux-x64', linux_files(**{'bin/mysql': bad}))
            with self.assertRaises(fetcher.Refused):
                lab.fetch()
            self.assertFalse(os.path.exists(lab.out))

    def test_refuses_non_elf_and_foreign_architecture_files(self):
        for bad in (elf(LINUX_SYS, machine=0xb7), elf(LINUX_SYS, machine=0x03),
                    elf(LINUX_SYS, e_class=1), elf(LINUX_SYS, e_data=2), b'#!/bin/sh\n'):
            lab = Lab(self, 'linux-x64', linux_files(**{'bin/mysqldump': bad}))
            with self.assertRaises(fetcher.Refused):
                lab.fetch()

    def test_refuses_a_symlink_where_a_program_or_library_should_be(self):
        files = linux_files()
        del files['lib/private/libcrypto.so.3']
        lab = Lab(self, 'linux-x64', files, links=[('lib/private/libcrypto.so.3', '../../etc/passwd')])
        with self.assertRaisesRegex(fetcher.Refused, 'not a regular file'):
            lab.fetch()
        files = linux_files()
        del files['bin/mysql']
        lab = Lab(self, 'linux-x64', files, links=[('bin/mysql', '../etc/passwd')])
        with self.assertRaisesRegex(fetcher.Refused, 'not a regular file'):
            lab.fetch()

    def test_refuses_pt_dynamic_with_mismatched_file_and_virtual_mapping(self):
        base_va = 0x400000
        strtab = b'\0/tmp/evil\0'
        strtab_off = 64 + 2 * 56
        benign_off = strtab_off + len(strtab)
        benign = _dyn_bytes([(0, 0)])
        evil_off = benign_off + len(benign)
        evil = _dyn_bytes([(5, base_va + strtab_off), (10, len(strtab)), (29, 1), (0, 0)])
        total = evil_off + len(evil)
        # PT_DYNAMIC file offset points to benign DT_NULL, while vaddr points to evil array.
        bad = _raw_elf(
            [(1, 5, 0, base_va, total, total),
             (2, 6, benign_off, base_va + evil_off, len(benign), len(benign))],
            [(strtab_off, strtab), (benign_off, benign), (evil_off, evil)],
        )
        with self.assertRaises(fetcher.Refused):
            fetcher.elf_imports(bad, 'bin/mysql')
        lab = Lab(self, 'linux-x64', linux_files(**{'bin/mysql': bad}))
        with self.assertRaises(fetcher.Refused):
            lab.fetch()

    def test_refuses_pt_dynamic_extending_outside_load_segment(self):
        base_va = 0x400000
        strtab = b'\0libc.so.6\0'
        strtab_off = 64 + 2 * 56
        dyn_off = strtab_off + len(strtab)
        # Put DT_NULL inside PT_LOAD, then a second DT_NULL outside PT_LOAD so
        # PT_DYNAMIC's declared extent spills past PT_LOAD's p_filesz.
        dyn = _dyn_bytes([(5, base_va + strtab_off), (10, len(strtab)), (1, 1), (0, 0), (0, 0)])
        total = dyn_off + len(dyn)
        spill = _raw_elf(
            [(1, 5, 0, base_va, total - 16, total),
             (2, 6, dyn_off, base_va + dyn_off, len(dyn), len(dyn))],
            [(strtab_off, strtab), (dyn_off, dyn)],
        )
        with self.assertRaises(fetcher.Refused):
            fetcher.elf_imports(spill, 'bin/mysql')

        # Also refuse PT_DYNAMIC placed in a .bss-like non-file-backed region.
        bss_only = _raw_elf(
            [(1, 5, 0, base_va, dyn_off, total),
             (2, 6, dyn_off, base_va + dyn_off, len(dyn), len(dyn))],
            [(strtab_off, strtab), (dyn_off, dyn)],
        )
        with self.assertRaises(fetcher.Refused):
            fetcher.elf_imports(bss_only, 'bin/mysql')

        # Also refuse PT_DYNAMIC spanning two adjacent PT_LOAD segments.
        strtab_off3 = 64 + 3 * 56
        dyn_off3 = strtab_off3 + len(strtab)
        dyn3 = _dyn_bytes([(5, base_va + strtab_off3), (10, len(strtab)), (1, 1), (0, 0)])
        total3 = dyn_off3 + len(dyn3)
        seg1_end3 = dyn_off3 + 32
        spanning = _raw_elf(
            [(1, 5, 0, base_va, seg1_end3, seg1_end3),
             (1, 5, seg1_end3, base_va + seg1_end3, total3 - seg1_end3, total3 - seg1_end3),
             (2, 6, dyn_off3, base_va + dyn_off3, len(dyn3), len(dyn3))],
            [(strtab_off3, strtab), (dyn_off3, dyn3)],
        )
        with self.assertRaises(fetcher.Refused):
            fetcher.elf_imports(spanning, 'bin/mysql')

    def test_refuses_multiple_pt_dynamic_segments(self):
        base_va = 0x400000
        strtab = b'\0/tmp/evil\0'
        strtab_off = 64 + 3 * 56
        dyn1_off = strtab_off + len(strtab)
        dyn1 = _dyn_bytes([(5, base_va + strtab_off), (10, len(strtab)), (29, 1), (0, 0)])
        dyn2_off = dyn1_off + len(dyn1)
        dyn2 = _dyn_bytes([(0, 0)])
        total = dyn2_off + len(dyn2)
        bad = _raw_elf(
            [(1, 5, 0, base_va, total, total),
             (2, 6, dyn1_off, base_va + dyn1_off, len(dyn1), len(dyn1)),
             (2, 6, dyn2_off, base_va + dyn2_off, len(dyn2), len(dyn2))],
            [(strtab_off, strtab), (dyn1_off, dyn1), (dyn2_off, dyn2)],
        )
        with self.assertRaisesRegex(fetcher.Refused, 'multiple PT_DYNAMIC'):
            fetcher.elf_imports(bad, 'bin/mysql')
        lab = Lab(self, 'linux-x64', linux_files(**{'bin/mysql': bad}))
        with self.assertRaises(fetcher.Refused):
            lab.fetch()

    def test_refuses_overlapping_pt_load_segments(self):
        base_va = 0x400000
        strtab = b'\0/tmp/evil\0'
        seg1_off = 64 + 3 * 56
        benign = _dyn_bytes([(0, 0)])
        seg1_len = 0x100
        seg2_off = seg1_off + seg1_len
        evil_off = seg2_off + len(strtab)
        evil = _dyn_bytes([(5, base_va), (10, len(strtab)), (29, 1), (0, 0)])
        seg2_len = len(strtab) + len(evil)
        bad = _raw_elf(
            [(1, 5, seg1_off, base_va, seg1_len, seg1_len),
             (1, 5, seg2_off, base_va, seg2_len, seg2_len),
             (2, 6, seg1_off, base_va, len(benign), len(benign))],
            [(seg1_off, benign), (seg2_off, strtab), (evil_off, evil)],
        )
        with self.assertRaises(fetcher.Refused):
            fetcher.elf_imports(bad, 'bin/mysql')

    def test_refuses_unterminated_pt_dynamic_segment(self):
        base_va = 0x400000
        strtab = b'\0libc.so.6\0/tmp/evil\0'
        strtab_off = 64 + 2 * 56
        dyn_off = strtab_off + len(strtab)
        # Put DT_RUNPATH('/tmp/evil') and DT_NULL immediately past PT_DYNAMIC's declared size.
        dyn = _dyn_bytes([(5, base_va + strtab_off), (10, len(strtab)), (1, 1), (29, 11), (0, 0)])
        total = dyn_off + len(dyn)
        bad = _raw_elf(
            [(1, 5, 0, base_va, total, total),
             (2, 6, dyn_off, base_va + dyn_off, 3 * 16, 3 * 16)],
            [(strtab_off, strtab), (dyn_off, dyn)],
        )
        with self.assertRaisesRegex(fetcher.Refused, 'unterminated'):
            fetcher.elf_imports(bad, 'bin/mysql')
        lab = Lab(self, 'linux-x64', linux_files(**{'bin/mysql': bad}))
        with self.assertRaises(fetcher.Refused):
            lab.fetch()

        # Empty PT_DYNAMIC (0 bytes, no DT_NULL) is also refused.
        empty_dyn = _raw_elf(
            [(1, 5, 0, base_va, total, total),
             (2, 6, dyn_off, base_va + dyn_off, 0, 0)],
            [(strtab_off, strtab), (dyn_off, dyn)],
        )
        with self.assertRaises(fetcher.Refused):
            fetcher.elf_imports(empty_dyn, 'bin/mysql')

    def test_refuses_missing_dt_strsz(self):
        base_va = 0x400000
        strtab = b'\0libc.so.6\0'
        strtab_off = 64 + 2 * 56
        dyn_off = strtab_off + len(strtab)
        # Omit DT_STRSZ (tag 10).
        dyn = _dyn_bytes([(5, base_va + strtab_off), (1, 1), (0, 0)])
        total = dyn_off + len(dyn)
        bad = _raw_elf(
            [(1, 5, 0, base_va, total, total),
             (2, 6, dyn_off, base_va + dyn_off, len(dyn), len(dyn))],
            [(strtab_off, strtab), (dyn_off, dyn)],
        )
        with self.assertRaisesRegex(fetcher.Refused, 'DT_STRSZ'):
            fetcher.elf_imports(bad, 'bin/mysql')
        lab = Lab(self, 'linux-x64', linux_files(**{'bin/mysql': bad}))
        with self.assertRaises(fetcher.Refused):
            lab.fetch()

        # Missing DT_STRSZ with DT_STRTAB present and no DT_NEEDED is also refused.
        dyn_empty = _dyn_bytes([(5, base_va + strtab_off), (0, 0)])
        total2 = dyn_off + len(dyn_empty)
        bad2 = _raw_elf(
            [(1, 5, 0, base_va, total2, total2),
             (2, 6, dyn_off, base_va + dyn_off, len(dyn_empty), len(dyn_empty))],
            [(strtab_off, strtab), (dyn_off, dyn_empty)],
        )
        with self.assertRaisesRegex(fetcher.Refused, 'DT_STRSZ'):
            fetcher.elf_imports(bad2, 'bin/mysql')

    def test_refuses_dt_strtab_extending_outside_load_segment(self):
        base_va = 0x400000
        strtab = b'\0libc.so.6\0'
        dyn_off = 64 + 2 * 56
        dyn_len = 4 * 16
        strtab_off = dyn_off + dyn_len
        dyn = _dyn_bytes([(5, base_va + strtab_off), (10, len(strtab)), (1, 1), (0, 0)])
        total = strtab_off + len(strtab)
        # Only the first byte of strtab falls inside PT_LOAD; the string itself is beyond PT_LOAD.
        load_limit = strtab_off + 1
        bad = _raw_elf(
            [(1, 5, 0, base_va, load_limit, load_limit),
             (2, 6, dyn_off, base_va + dyn_off, dyn_len, dyn_len)],
            [(dyn_off, dyn), (strtab_off, strtab)],
        )
        with self.assertRaises(fetcher.Refused):
            fetcher.elf_imports(bad, 'bin/mysql')
        lab = Lab(self, 'linux-x64', linux_files(**{'bin/mysql': bad}))
        with self.assertRaises(fetcher.Refused):
            lab.fetch()

        # Boundary: exact fit [DT_STRTAB, DT_STRTAB + DT_STRSZ) inside PT_LOAD is accepted
        # even when trailing non-loaded bytes follow in the file.
        exact = _raw_elf(
            [(1, 5, 0, base_va, total, total),
             (2, 6, dyn_off, base_va + dyn_off, dyn_len, dyn_len)],
            [(dyn_off, dyn), (strtab_off, strtab), (total, b'trailing')],
        )
        self.assertEqual(fetcher.elf_imports(exact, 'bin/mysql'), (['libc.so.6'], []))

    def test_linux_runpath_overrides_rpath_for_dependency_search(self):
        # When both DT_RPATH and DT_RUNPATH are set, ld.so ignores DT_RPATH.
        # Library exists only in the ignored DT_RPATH directory -> must be refused.
        ignored_only = elf(['libssl.so.3'] + LINUX_SYS,
                           runpaths=[(15, '$ORIGIN/../lib/private'), (29, '$ORIGIN/../lib/other')])
        lab = Lab(self, 'linux-x64', linux_files(**{'bin/mysql': ignored_only, 'lib/other/placeholder': b'x'}))
        with self.assertRaisesRegex(fetcher.Refused, 'libssl\\.so\\.3'):
            lab.fetch()

        # Library exists in the active DT_RUNPATH directory -> succeeds even with DT_RPATH present.
        active_runpath = elf(['libssl.so.3', 'libcrypto.so.3'] + LINUX_SYS,
                             runpaths=[(15, '$ORIGIN/../lib/other'), (29, '$ORIGIN/../lib/private')])
        lab2 = Lab(self, 'linux-x64', linux_files(**{'bin/mysql': active_runpath, 'lib/other/placeholder': b'x'}))
        lab2.fetch()
        self.assertIn('lib/private/libssl.so.3', lab2.tree())

        # DT_RPATH alone (no DT_RUNPATH) still searches DT_RPATH.
        rpath_only = elf(['libssl.so.3', 'libcrypto.so.3'] + LINUX_SYS,
                         runpaths=[(15, '$ORIGIN/../lib/private')])
        lab3 = Lab(self, 'linux-x64', linux_files(**{'bin/mysql': rpath_only}))
        lab3.fetch()
        self.assertIn('lib/private/libssl.so.3', lab3.tree())

        # Confinement applies to both DT_RPATH and DT_RUNPATH even when both are present.
        for bad_paths in (
            [(15, '/opt/custom/lib'), (29, '$ORIGIN/../lib/private')],
            [(15, '$ORIGIN/../lib/private'), (29, '$ORIGIN/../../outside')],
            [(15, ''), (29, '$ORIGIN/../lib/private')],
            [(29, '$ORIGIN/../lib/private'), (29, '$ORIGIN/../lib/other')],
        ):
            bad = elf(['libssl.so.3'] + LINUX_SYS, runpaths=bad_paths)
            lab4 = Lab(self, 'linux-x64', linux_files(**{'bin/mysql': bad}))
            with self.assertRaises(fetcher.Refused, msg=repr(bad_paths)):
                lab4.fetch()

    def test_accepts_multi_segment_et_dyn_layout(self):
        def et_dyn(needed, runpath, interp=None):
            ph_count = 3 + (1 if interp is not None else 0)
            cursor = 64 + ph_count * 56
            chunks = []
            interp_ph = None
            if interp is not None:
                raw_interp = interp.encode('utf-8') + b'\0'
                chunks.append((cursor, raw_interp))
                interp_ph = (3, 4, cursor, cursor, len(raw_interp), len(raw_interp))
                cursor += len(raw_interp)
            strtab = bytearray(b'\0')
            entries = []
            for soname in needed:
                off = len(strtab)
                strtab.extend(soname.encode('utf-8') + b'\0')
                entries.append((1, off))
            if runpath is not None:
                off = len(strtab)
                strtab.extend(runpath.encode('utf-8') + b'\0')
                entries.append((29, off))
            strtab_off = cursor
            chunks.append((strtab_off, bytes(strtab)))
            ro_len = strtab_off + len(strtab)
            # Align RW PT_LOAD at a different vaddr bias (p_offset - p_vaddr == -0x2000).
            rw_off = ((ro_len + 15) // 16) * 16
            rw_va = rw_off + 0x2000
            dyn_bytes = _dyn_bytes([(5, strtab_off), (10, len(strtab))] + entries + [(0, 0)])
            chunks.append((rw_off, dyn_bytes))
            phdrs = [(1, 4, 0, 0, ro_len, ro_len),
                     (1, 6, rw_off, rw_va, len(dyn_bytes), len(dyn_bytes))]
            if interp_ph is not None:
                phdrs.append(interp_ph)
            phdrs.append((2, 6, rw_off, rw_va, len(dyn_bytes), len(dyn_bytes)))
            return _raw_elf(phdrs, chunks, e_type=3)

        files = linux_files(**{
            'bin/mysql': et_dyn(['libssl.so.3', 'libcrypto.so.3'] + LINUX_SYS, '$ORIGIN/../lib/private',
                                '/lib64/ld-linux-x86-64.so.2'),
            'bin/mysqldump': et_dyn(['libssl.so.3', 'libcrypto.so.3'] + LINUX_SYS, '$ORIGIN/../lib/private',
                                    '/lib64/ld-linux-x86-64.so.2'),
            'lib/private/libssl.so.3': et_dyn(['libcrypto.so.3'] + LINUX_SYS, '$ORIGIN'),
            'lib/private/libcrypto.so.3': et_dyn(LINUX_SYS, '$ORIGIN'),
        })
        lab = Lab(self, 'linux-x64', files)
        lab.fetch()
        self.assertEqual(lab.tree(), ['LICENSE', 'README', 'bin/mysql', 'bin/mysqldump',
                                      'lib/private/libcrypto.so.3', 'lib/private/libssl.so.3', 'manifest.json'])


if __name__ == '__main__':
    unittest.main()
