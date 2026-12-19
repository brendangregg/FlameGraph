"""Tests for myflames.file_picker (the native CSV file chooser and the
typed-path check). Every platform helper is mocked; no dialog opens. Files
live in a throwaway HOME (vault secret backend, no keychain)."""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))

from myflames import file_picker, folder_picker  # noqa: E402


def recording_run(stdout='', returncode=0, stderr=''):
    calls = []

    def run(argv, **kwargs):
        calls.append({'argv': argv, 'kwargs': kwargs})
        return subprocess.CompletedProcess(argv, returncode, stdout=stdout, stderr=stderr)
    run.calls = calls
    return run


class FilePickerTest(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.addCleanup(self.home.cleanup)
        env = mock.patch.dict(os.environ, {'HOME': self.home.name, 'USERPROFILE': self.home.name,
                                          'MYFLAMES_SECRET_BACKEND': 'vault'})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE', None)
        self.path = os.path.join(self.home.name, 'orders file.csv')
        with open(self.path, 'w') as handle:
            handle.write('a,b\n1,2\n')

    def choose(self, platform, run):
        with mock.patch('sys.platform', platform), mock.patch('myflames.file_picker.subprocess.run', side_effect=run):
            return file_picker.choose_file()

    def test_takes_no_arguments(self):
        import inspect
        self.assertEqual(list(inspect.signature(file_picker.choose_file).parameters), [])

    def test_macos_selection_and_fixed_script(self):
        run = recording_run(self.path + '\n')
        self.assertEqual(self.choose('darwin', run), {'path': os.path.realpath(self.path), 'cancelled': False})
        call = run.calls[0]
        self.assertEqual(call['argv'], ['/usr/bin/osascript'])
        self.assertIn('choose file', call['kwargs']['input'])
        self.assertIn('"csv", "tsv", "txt"', call['kwargs']['input'])
        self.assertEqual(call['kwargs']['timeout'], 120)

    def test_cancel(self):
        self.assertEqual(self.choose('darwin', recording_run('\n')), {'path': None, 'cancelled': True})
        self.assertEqual(self.choose('linux', recording_run('', returncode=1)), {'path': None, 'cancelled': True})

    def test_windows_uses_an_open_file_dialog(self):
        run = recording_run(self.path + '\r\n')
        with mock.patch.dict(os.environ, {'SystemRoot': 'C:\\Windows'}):
            self.assertEqual(self.choose('win32', run)['path'], os.path.realpath(self.path))
        argv = run.calls[0]['argv']
        self.assertTrue(argv[0].endswith('powershell.exe'))
        self.assertIn('OpenFileDialog', argv[-1])
        self.assertIn('*.csv;*.tsv;*.txt', argv[-1])

    def test_linux_zenity_filters(self):
        run = recording_run(self.path + '\n')
        self.choose('linux', run)
        self.assertIn('--file-filter=CSV, TSV and text files | *.csv *.tsv *.txt', run.calls[0]['argv'])

    def test_failures_point_at_the_typed_path(self):
        cases = [(recording_run('relative.csv\n'), 'relative'), (recording_run(self.home.name + '\n'), 'folder'),
                 (recording_run('/no/such/file.csv\n'), 'No file'), (recording_run('/x\x07y\n'), 'control'),
                 (recording_run('', returncode=1, stderr='boom'), 'status 1')]
        for run, words in cases:
            with self.subTest(words=words), self.assertRaisesRegex(ValueError, words) as caught:
                self.choose('darwin', run)
            self.assertIn('Type the file path instead.', str(caught.exception))
        with self.assertRaisesRegex(ValueError, 'timed out'):
            self.choose('darwin', mock.Mock(side_effect=subprocess.TimeoutExpired('osascript', 120)))
        with self.assertRaisesRegex(ValueError, 'Could not start'):
            self.choose('darwin', mock.Mock(side_effect=OSError('missing')))
        with self.assertRaisesRegex(ValueError, 'No native file chooser'):
            self.choose('sunos5', recording_run(''))

    def test_one_dialog_at_a_time(self):
        self.assertTrue(folder_picker._DIALOG_LOCK.acquire(blocking=False))
        try:
            with self.assertRaisesRegex(ValueError, 'already open'):
                self.choose('darwin', recording_run(self.path))
        finally:
            folder_picker._DIALOG_LOCK.release()

    def test_check_file(self):
        self.assertEqual(file_picker.check_file(self.path), os.path.realpath(self.path))
        self.assertEqual(file_picker.check_file('  %s  ' % self.path), os.path.realpath(self.path))
        for value, words in (('', 'full path'), (None, 'full path'), ('x.csv', 'full path'),
                             (self.home.name, 'folder'), ('/no/such.csv', 'No file'), ('/a\x00b', 'characters')):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, words):
                file_picker.check_file(value)
        if hasattr(os, 'mkfifo'):
            fifo = os.path.join(self.home.name, 'pipe')
            os.mkfifo(fifo)
            with self.assertRaisesRegex(ValueError, 'not a regular file'):
                file_picker.check_file(fifo)
        big = os.stat(self.path)
        fake = os.stat_result((big.st_mode, big.st_ino, big.st_dev, big.st_nlink, big.st_uid, big.st_gid,
                               file_picker.MAX_BYTES + 1, int(big.st_atime), int(big.st_mtime), int(big.st_ctime)))
        with mock.patch('myflames.file_picker.os.stat', return_value=fake):
            with self.assertRaisesRegex(ValueError, '4 GiB'):
                file_picker.check_file(self.path)
        with mock.patch('myflames.file_picker.os.access', return_value=False):
            with self.assertRaisesRegex(ValueError, 'cannot read'):
                file_picker.check_file(self.path)

    def _private_folder(self):
        from myflames import secret_store
        folder = os.path.join(self.home.name, '.myflames')
        os.makedirs(os.path.join(folder, 'sub'))
        names = ('vault.key', 'credentials.vault', 'workspace.sqlite3', 'workspace.sqlite3-wal',
                 'workspace.sqlite3-shm', 'workspace.sqlite3-journal')
        for name in names:
            with open(os.path.join(folder, name), 'w') as handle:
                handle.write('x')
        return secret_store, folder, names

    def _private_spellings(self, folder, name):
        direct = os.path.join(folder, name)
        spellings = [direct, os.path.join(folder, 'sub', '..', name)]
        if hasattr(os, 'symlink'):
            link = os.path.join(self.home.name, 'outside-%s' % name)
            os.symlink(direct, link)
            spellings.append(link)
        return spellings

    def test_check_file_refuses_myflames_private_files(self):
        secret_store, folder, names = self._private_folder()
        for name in names:
            for spelling in self._private_spellings(folder, name):
                with self.subTest(path=spelling), self.assertRaisesRegex(ValueError, 'private to myflames'):
                    file_picker.check_file(spelling)
        with self.assertRaisesRegex(ValueError, 'private to myflames'):
            file_picker.check_file(folder)
        try:
            file_picker.check_file(os.path.join(folder, 'vault.key'))
        except ValueError as exc:
            self.assertNotIn('vault', str(exc), 'the refusal names no secret')

    def test_check_file_refuses_a_registered_workspace_store_folder(self):
        from myflames import secret_store
        folder = os.path.join(self.home.name, 'elsewhere')
        os.makedirs(folder)
        secret_store.register_private_folder(folder)
        chosen = os.path.join(folder, 'data.csv')
        with open(chosen, 'w') as handle:
            handle.write('a\n1\n')
        for spelling in self._private_spellings(folder, 'data.csv'):
            with self.subTest(path=spelling), self.assertRaisesRegex(ValueError, 'private to myflames'):
                file_picker.check_file(spelling)

    def test_private_folder_refusal_ignores_letter_case(self):
        """Release gate F1: on a case-insensitive volume (the macOS default)
        ~/.MYFLAMES/vault.key is the private key; comparing spellings let it
        through."""
        secret_store, folder, _names = self._private_folder()
        upper = os.path.join(os.path.dirname(folder), '.MYFLAMES')
        if not os.path.exists(os.path.join(upper, 'vault.key')):
            self.skipTest('case-sensitive volume')
        for spelling in (os.path.join(upper, 'vault.key'), os.path.join(os.path.dirname(folder), '.MyFlames', 'credentials.vault'),
                         os.path.join(upper, 'sub')):
            with self.subTest(path=spelling):
                with self.assertRaisesRegex(ValueError, 'private to myflames'):
                    secret_store.check_public_path(spelling)
        with self.assertRaisesRegex(ValueError, 'private to myflames'):
            file_picker.check_file(os.path.join(upper, 'vault.key'))
        with self.assertRaisesRegex(ValueError, 'private to myflames|symbolic link'):
            file_picker.check_save_destination(os.path.join(upper, 'dump.sql'))
        # A public neighbour of the private folder stays usable.
        public = os.path.join(self.home.name, 'public.csv')
        with open(public, 'w') as handle:
            handle.write('a\n1\n')
        secret_store.check_public_path(public)

    def test_check_save_destination_refuses_myflames_private_files(self):
        _, folder, _ = self._private_folder()
        for spelling in self._private_spellings(folder, 'dump.sql'):
            # A save target that is itself a link is refused earlier, by the
            # rule that never writes through a link; either refusal is safe.
            expected = 'symbolic link|private to myflames' if os.path.islink(spelling) else 'private to myflames'
            with self.subTest(path=spelling), self.assertRaisesRegex(ValueError, expected):
                file_picker.check_save_destination(spelling)

    def test_desktop_private_roots_refused_by_check_file_csv_preview_slowlog_and_save(self):
        """Security abuse case (#1): live runtime option files, askpass files,
        tool-groups, updates, tools and chromium profile under desktop private
        roots must be refused while normal folders such as ~/Downloads stay usable."""
        import json
        from myflames import csv_import_api, slowlog
        data_dir = os.path.join(self.home.name, '.config', 'myflames-desktop')
        machine_dir = os.path.join(self.home.name, '.local', 'share', 'myflames-desktop')
        runtime_dir = os.path.join(machine_dir, 'runtime')
        temp_dir = os.path.join(runtime_dir, 'temp-12345678-1234-1234-1234-123456789abc')
        ssh_dir = os.path.join(temp_dir, 'myflames-ssh-1')
        updates_dir = os.path.join(machine_dir, 'updates')
        tools_dir = os.path.join(machine_dir, 'tools')
        chromium_dir = os.path.join(data_dir, 'chromium')
        downloads_dir = os.path.join(self.home.name, 'Downloads')
        for directory in (ssh_dir, updates_dir, tools_dir, chromium_dir, downloads_dir):
            os.makedirs(directory)
        option_file = os.path.join(temp_dir, 'myflames-secret.cnf')
        askpass_file = os.path.join(ssh_dir, 'askpass')
        groups_file = os.path.join(runtime_dir, 'tool-groups-1.json')
        cookies_file = os.path.join(chromium_dir, 'Cookies')
        public_csv = os.path.join(downloads_dir, 'orders.csv')
        for target, body in (
            (option_file, '[client]\npassword="db-secret-value"\n'),
            (askpass_file, '#!/bin/sh\necho ssh-secret-value\n'),
            (groups_file, '{"schema_version":"tool-groups-1.0","groups":[]}\n'),
            (cookies_file, 'sqlite-cookie-data\n'),
            (public_csv, 'id,name\n1,ok\n'),
        ):
            with open(target, 'w') as handle:
                handle.write(body)
        env = {
            'MYFLAMES_PRIVATE_DIRS': json.dumps([data_dir, machine_dir, runtime_dir, temp_dir]),
            'MYFLAMES_UPDATES_DIR': updates_dir,
            'MYFLAMES_TOOLS_DIR': tools_dir,
            'MYFLAMES_TOOL_GROUPS_FILE': groups_file,
        }
        with mock.patch.dict(os.environ, env):
            for secret_file in (option_file, askpass_file, groups_file, cookies_file):
                with self.subTest(secret_file=secret_file):
                    with self.assertRaisesRegex(ValueError, 'private to myflames') as caught:
                        file_picker.check_file(secret_file)
                    self.assertNotIn('myflames-secret', str(caught.exception))
                    self.assertNotIn('askpass', str(caught.exception))
                    with self.assertRaisesRegex(ValueError, 'private to myflames'):
                        slowlog.check_path(secret_file)
            # CSV preview endpoint path (/api/import/csv/open-path) must refuse the runtime option file.
            class _Workspace(object):
                pass
            workspace = _Workspace()
            with self.assertRaisesRegex(ValueError, 'private to myflames'):
                csv_import_api.response('/api/import/csv/open-path', {'path': option_file}, workspace, lambda c: c)
            # Save destination inside updates or runtime must be refused.
            for dest in (os.path.join(updates_dir, 'staged.sql'), os.path.join(runtime_dir, 'out.sql')):
                with self.subTest(dest=dest), self.assertRaisesRegex(ValueError, 'private to myflames'):
                    file_picker.check_save_destination(dest)
            # Normal ~/Downloads files remain accepted for reading, CSV preview and saving.
            self.assertEqual(file_picker.check_file(public_csv), os.path.realpath(public_csv))
            opened = csv_import_api.response('/api/import/csv/open-path', {'path': public_csv}, workspace, lambda c: c)
            self.assertIn('file_id', opened)
            inspected = csv_import_api.response(
                '/api/import/csv/inspect', {'file_id': opened['file_id']}, workspace, lambda c: c)
            self.assertIn('columns', inspected)
            save_path, _parent_id, _explicit = file_picker.check_save_destination(
                os.path.join(downloads_dir, 'export.sql'))
            self.assertEqual(save_path, os.path.join(os.path.realpath(downloads_dir), 'export.sql'))

    def test_open_registered_file(self):
        identity = file_picker.file_identity(self.path)
        with file_picker.open_registered_file(self.path, identity) as handle:
            self.assertEqual(handle.read(), b'a,b\n1,2\n')
        # A different regular file at the same path: the identity changed.
        # The old file is moved aside, not removed, so the new one cannot
        # reuse its inode number (Linux reuses a freed inode at once).
        moved = self.path + '.old'
        os.replace(self.path, moved)
        with open(self.path, 'w') as handle:
            handle.write('a,b\n1,2\n')
        with self.assertRaisesRegex(ValueError, 'file changed'):
            file_picker.open_registered_file(self.path, identity)
        os.remove(moved)
        # A removed file cannot be read now; it never opens another file.
        os.remove(self.path)
        with self.assertRaisesRegex(ValueError, 'cannot be read now'):
            file_picker.open_registered_file(self.path, identity)

    @unittest.skipUnless(hasattr(os, 'symlink'), 'symlinks required')
    def test_open_registered_file_refuses_a_link_swap(self):
        identity = file_picker.file_identity(self.path)
        other = os.path.join(self.home.name, 'other.csv')
        with open(other, 'w') as handle:
            handle.write('secret\n')
        os.remove(self.path)
        os.symlink(other, self.path)
        with self.assertRaisesRegex(ValueError, 'file changed'):
            file_picker.open_registered_file(self.path, identity)

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'FIFOs require POSIX')
    def test_open_registered_file_fifo_swap_never_blocks(self):
        identity = file_picker.file_identity(self.path)
        os.remove(self.path)
        os.mkfifo(self.path)
        start = time.monotonic()
        with self.assertRaisesRegex(ValueError, 'file changed'):
            file_picker.open_registered_file(self.path, identity)
        self.assertLess(time.monotonic() - start, 5, 'opening the FIFO waited for a writer')


class WindowsChooserEnvironmentTest(unittest.TestCase):
    """Every Windows dialog here (CSV, SQL file, Save as) runs with
    folder_picker.chooser_environment(): USERPROFILE is the real profile from
    MYFLAMES_USER_PROFILE, never the desktop backend's isolated home, and
    only when that is a plain local drive path."""
    REAL = 'C:\\Users\\name'
    UNUSABLE = (None, 'Users\\name', '\\\\server\\share\\x', '\\\\?\\C:\\x', '\\\\.\\C:\\x',
                'C:\\Users\\na\x07me', '\\\\attacker\\share')

    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.addCleanup(self.home.cleanup)
        env = mock.patch.dict(os.environ, {'HOME': self.home.name, 'USERPROFILE': self.home.name,
                                          'MYFLAMES_SECRET_BACKEND': 'vault', 'SystemRoot': 'C:\\Windows'})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop('MYFLAMES_VAULT_PASSPHRASE', None)
        os.environ.pop('MYFLAMES_USER_PROFILE', None)

    DIALOGS = (('csv', lambda: file_picker.choose_file()), ('sql', lambda: file_picker.choose_sql_file()),
               ('save', lambda: file_picker.choose_save_file('q.sql')))

    def open_dialog(self, launch, profile, platform='win32'):
        """(the dialog's env, this process's env) for a cancelled dialog."""
        run = recording_run('')
        with mock.patch.dict(os.environ, {} if profile is None else {'MYFLAMES_USER_PROFILE': profile}), \
                mock.patch('sys.platform', platform), mock.patch('myflames.file_picker.subprocess.run', side_effect=run):
            backend = dict(os.environ)
            self.assertEqual(launch(), {'path': None, 'cancelled': True})
        return run.calls[0]['kwargs'].get('env'), backend

    def test_every_windows_dialog_gets_the_real_profile(self):
        for name, launch in self.DIALOGS:
            with self.subTest(dialog=name):
                env, backend = self.open_dialog(launch, self.REAL)
                self.assertEqual(env['USERPROFILE'], self.REAL)
                self.assertEqual(env['HOME'], self.home.name)
                if name == 'save':
                    # The suggested name still travels as data, never as script.
                    self.assertEqual(env.pop('MYFLAMES_SAVE_NAME'), 'q.sql')
                self.assertEqual(env, dict(backend, USERPROFILE=self.REAL))
                self.assertEqual(os.environ['USERPROFILE'], self.home.name)

    def test_unusable_profiles_leave_every_windows_dialog_unchanged(self):
        # Absent, relative, UNC, device paths and control characters; a
        # \\attacker\share profile must never reach a dialog.
        for value in self.UNUSABLE:
            for name, launch in self.DIALOGS:
                with self.subTest(dialog=name, value=value):
                    env, backend = self.open_dialog(launch, value)
                    self.assertEqual(env['USERPROFILE'], self.home.name)
                    self.assertEqual(env['HOME'], self.home.name)
                    if name == 'save':
                        self.assertEqual(env.pop('MYFLAMES_SAVE_NAME'), 'q.sql')
                    self.assertEqual(env, backend)

    def test_macos_dialogs_keep_their_environment(self):
        for name, launch in self.DIALOGS:
            with self.subTest(dialog=name):
                env, _ = self.open_dialog(launch, self.REAL, platform='darwin')
                if name == 'save':
                    self.assertEqual(env['USERPROFILE'], self.home.name)
                    self.assertEqual(env['MYFLAMES_SAVE_NAME'], 'q.sql')
                else:
                    self.assertIsNone(env)


if __name__ == '__main__':
    unittest.main()
